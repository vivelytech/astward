// src/proxy.js
// The LLM guard proxy — now AUTO-ROUTING. Point any agent's base URL here;
// Astward detects the provider (Anthropic/OpenAI/Google/…) per request and
// forwards to the correct upstream. Inspects:
//   • OUTBOUND prompts  -> blocks/redacts secrets & PII leaving for the model
//   • INBOUND responses -> flags prompt-injection / suspicious instructions
// Dependency-free (node:http/https). Fires webhook alerts on block.

import { createServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { loadConfig } from "./config.js";
import { scannerOpts } from "./engine.js";
import { scanText } from "./scanners/secrets.js";
import { detectProvider } from "./router.js";
import { sendAlert, shouldAlert } from "./alerts.js";
import {
  redactSecrets,
  inspectInbound,
  pushProxyEvent,
  decodeBody,
  MAX_PROXY_BODY_BYTES,
} from "./proxy-common.js";

import c from "./colors.js";

export function startProxy(root = process.cwd(), opts = {}) {
  const config = loadConfig(root);
  const port = opts.port || config.proxy?.port || 8788;
  const mode = opts.mode || config.proxy?.mode || "warn";
  const fallback = (() => {
    try { return new URL(opts.upstream || config.proxy?.upstream || "https://api.anthropic.com").hostname; }
    catch { return "api.anthropic.com"; }
  })();
  const customRules = config.customRules || [];
  const so = scannerOpts(config);
  function inspectOutbound(t) {
    return scanText(t, "<llm-request>", customRules, so).map((f) => ({ ...f, direction: "outbound" }));
  }

  console.log(c.bold("\n  Astward auto-routing LLM proxy"));
  console.log(c.dim("  Point any agent's base URL at ") + c.cyan(`http://127.0.0.1:${port}`) + c.dim(`  (mode: ${mode})`));
  console.log(c.dim("  Detects Anthropic / OpenAI / Google / Mistral / Groq automatically.\n"));

  const server = createServer((clientReq, clientRes) => {
    const chunks = [];
    let totalBytes = 0;
    let aborted = false;

    clientReq.on("data", (d) => {
      totalBytes += d.length;
      if (totalBytes > MAX_PROXY_BODY_BYTES) {
        aborted = true;
        clientRes.writeHead(413, { "Content-Type": "application/json" });
        clientRes.end(JSON.stringify({ error: "payload_too_large" }));
        clientReq.destroy();
        return;
      }
      chunks.push(d);
    });

    clientReq.on("end", () => {
      if (aborted) return;
      const rawBuf = Buffer.concat(chunks);
      let bodyText = decodeBody(rawBuf, clientReq.headers["content-encoding"]);
      const ts = new Date().toISOString();
      const provider = detectProvider(clientReq, fallback);
      const outFindings = inspectOutbound(bodyText);
      let modifiedBody = false;

      if (outFindings.length) {
        for (const f of outFindings) {
          console.log(`  ${c.dim(new Date().toLocaleTimeString())} ${c.yellow("LEAK?")} ${f.description} ${c.dim("→ " + provider.name)}`);
        }

        if (mode === "block") {
          pushProxyEvent(root, { ts, direction: "outbound", action: "blocked", provider: provider.name, findings: outFindings });
          if (shouldAlert(config, "block")) {
            sendAlert(config, { summary: `blocked an outbound prompt to ${provider.name}`, details: outFindings.map((f) => `• ${f.description}`).join("\n") });
          }
          clientRes.writeHead(403, { "Content-Type": "application/json" });
          clientRes.end(JSON.stringify({ error: "astward_blocked", reason: "secret/PII detected in outbound prompt", findings: outFindings }));
          console.log(c.red("  ⛔ Outbound request blocked — secret detected in prompt.\n"));
          return;
        }
        if (mode === "redact") {
          bodyText = redactSecrets(bodyText, customRules);
          modifiedBody = true;
        }
        pushProxyEvent(root, { ts, direction: "outbound", action: mode, provider: provider.name, findings: outFindings });
      }

      const headers = { ...clientReq.headers, host: provider.host };
      delete headers["content-length"];
      delete headers["transfer-encoding"];
      if (modifiedBody) delete headers["content-encoding"];

      const useHttp = provider.protocol === "http:";
      const reqFn = useHttp ? httpRequest : httpsRequest;
      const upPort = provider.port || (useHttp ? 80 : 443);

      const fwd = reqFn(
        { hostname: provider.host, port: upPort, method: clientReq.method, path: clientReq.url, headers },
        (upRes) => {
          const isStream = String(upRes.headers["content-type"] || "").includes("text/event-stream");
          if (isStream) {
            clientRes.writeHead(upRes.statusCode || 200, upRes.headers);
            const streamChunks = [];
            upRes.on("data", (d) => {
              clientRes.write(d);
              if (streamChunks.length < 256) streamChunks.push(d);
            });
            upRes.on("end", () => {
              clientRes.end();
              const respText = Buffer.concat(streamChunks).toString("utf8");
              const inFindings = inspectInbound(respText);
              if (inFindings.length) {
                for (const f of inFindings) {
                  console.log(`  ${c.dim(new Date().toLocaleTimeString())} ${c.red("INJECT")} ${f.description} ${c.dim("(inbound)")}`);
                }
                pushProxyEvent(root, { ts: new Date().toISOString(), direction: "inbound", action: "flagged", provider: provider.name, findings: inFindings });
                if (shouldAlert(config, "block")) {
                  sendAlert(config, { summary: `flagged a suspicious response from ${provider.name}`, details: inFindings.map((f) => `• ${f.description}`).join("\n") });
                }
              }
            });
            return;
          }

          const upChunks = [];
          upRes.on("data", (d) => upChunks.push(d));
          upRes.on("end", () => {
            const rawResp = Buffer.concat(upChunks);
            const respText = decodeBody(rawResp, upRes.headers["content-encoding"]);
            const inFindings = inspectInbound(respText);
            if (inFindings.length) {
              for (const f of inFindings) {
                console.log(`  ${c.dim(new Date().toLocaleTimeString())} ${c.red("INJECT")} ${f.description} ${c.dim("(inbound)")}`);
              }
              pushProxyEvent(root, { ts: new Date().toISOString(), direction: "inbound", action: "flagged", provider: provider.name, findings: inFindings });
              if (shouldAlert(config, "block")) {
                sendAlert(config, { summary: `flagged a suspicious response from ${provider.name}`, details: inFindings.map((f) => `• ${f.description}`).join("\n") });
              }
            }
            clientRes.writeHead(upRes.statusCode || 200, upRes.headers);
            clientRes.end(rawResp);
          });
        }
      );
      fwd.on("error", (e) => {
        if (!clientRes.headersSent) {
          clientRes.writeHead(502, { "Content-Type": "application/json" });
          clientRes.end(JSON.stringify({ error: "astward_upstream_error", provider: provider.name, message: e.message }));
        }
      });
      fwd.write(modifiedBody ? bodyText : rawBuf);
      fwd.end();
    });
  });

  server.listen(port, "127.0.0.1");
  process.on("SIGINT", () => { console.log(c.dim("\n  Proxy stopped.\n")); process.exit(0); });
  return server;
}

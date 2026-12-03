// src/transparent-proxy.js
// System-level transparent proxy that intercepts ALL HTTP/HTTPS traffic from
// coding agents — no manual base URL configuration needed.

import { createServer, request as httpRequest } from "node:http";
import { connect as netConnect } from "node:net";
import { request as httpsRequest } from "node:https";
import { spawn } from "node:child_process";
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

// ─── Known LLM provider hosts ───────────────────────────────────────────────
const LLM_HOSTS = new Set([
  "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com",
  "api.mistral.ai", "api.groq.com", "api.cohere.ai", "api.together.xyz",
  "openrouter.ai", "api.fireworks.ai", "api.deepseek.com", "api.perplexity.ai",
]);

function isLLMHost(hostname) {
  if (LLM_HOSTS.has(hostname)) return true;
  for (const h of LLM_HOSTS) {
    if (hostname.endsWith("." + h)) return true;
  }
  return false;
}

// ─── The main transparent proxy server ──────────────────────────────────────
export function startTransparentProxy(root = process.cwd(), opts = {}) {
  const config = loadConfig(root);
  const port = opts.port || config.proxy?.port || 8788;
  const mode = opts.mode || config.proxy?.mode || "redact";
  const customRules = config.customRules || [];
  const so = scannerOpts(config);

  function inspectOutbound(t) {
    return scanText(t, "<llm-request>", customRules, so).map((f) => ({ ...f, direction: "outbound" }));
  }

  console.log(c.bold("\n  Astward transparent proxy (shield mode)"));
  console.log(c.dim("  Intercepting ALL outbound traffic on ") + c.cyan(`http://127.0.0.1:${port}`));
  console.log(c.dim(`  Mode: ${mode} — ${mode === "redact" ? "secrets are stripped before leaving your machine" : mode === "block" ? "requests with secrets are killed" : "warnings only, traffic passes through"}`));
  console.log(c.dim("  Detects: Anthropic · OpenAI · Google · Mistral · Groq · Cohere · Together · DeepSeek · and more\n"));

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

      let targetHost;
      let targetPort;
      let isExplicitUrl = false;
      try {
        const url = new URL(clientReq.url);
        targetHost = url.hostname;
        targetPort = url.port ? Number(url.port) : undefined;
        isExplicitUrl = true;
      } catch {
        targetHost = clientReq.headers.host?.split(":")[0] || "unknown";
      }

      let targetProtocol;
      // If client sent a relative URL directly to this proxy (e.g. BASE_URL=http://localhost:8788),
      // auto-route to the detected LLM provider rather than looping to localhost:80.
      const providerHint = detectProvider(clientReq, targetHost);
      const isDirectLocal = !isExplicitUrl && (targetHost === "localhost" || targetHost === "127.0.0.1");
      if (isDirectLocal && providerHint.name !== "fallback") {
        targetHost = providerHint.host;
        targetPort = providerHint.port;
        targetProtocol = providerHint.protocol;
      }

      const isLLM = isLLMHost(targetHost) || (isDirectLocal && providerHint.name !== "fallback");
      const providerName = isLLM ? providerHint.name : "non-llm";
      let modifiedBody = false;

      if (isLLM && bodyText.length > 0) {
        const outFindings = inspectOutbound(bodyText);

        if (outFindings.length) {
          for (const f of outFindings) {
            console.log(`  ${c.dim(new Date().toLocaleTimeString())} ${c.red("LEAK!")} ${f.description} ${c.dim("→ " + targetHost)}`);
          }

          if (mode === "block") {
            pushProxyEvent(root, { ts, direction: "outbound", action: "blocked", provider: providerName, host: targetHost, findings: outFindings });
            if (shouldAlert(config, "block")) {
              sendAlert(config, { summary: `blocked outbound prompt to ${targetHost}`, details: outFindings.map((f) => `• ${f.description}`).join("\n") });
            }
            clientRes.writeHead(403, { "Content-Type": "application/json" });
            clientRes.end(JSON.stringify({ error: "astward_blocked", reason: "secret/PII detected in outbound prompt", findings: outFindings }));
            console.log(c.red(`  ⛔ Blocked request to ${targetHost} — secret detected in prompt.\n`));
            return;
          }

          if (mode === "redact") {
            bodyText = redactSecrets(bodyText, customRules);
            modifiedBody = true;
            console.log(c.yellow(`  🔒 Redacted secrets in outbound prompt to ${targetHost} (${outFindings.length} finding(s))\n`));
            pushProxyEvent(root, { ts, direction: "outbound", action: "redacted", provider: providerName, host: targetHost, findings: outFindings });
          } else {
            pushProxyEvent(root, { ts, direction: "outbound", action: "warned", provider: providerName, host: targetHost, findings: outFindings });
          }
        } else {
          console.log(c.dim(`  ${new Date().toLocaleTimeString()} ✓ clean → ${targetHost}`));
        }
      }

      const isTargetHttps = targetProtocol ? targetProtocol === "https:" : (clientReq.url.startsWith("https://") || isLLM);
      const fwdModule = isTargetHttps ? httpsRequest : httpRequest;

      let fwdPath = clientReq.url;
      try {
        const parsed = new URL(clientReq.url);
        fwdPath = parsed.pathname + parsed.search;
      } catch {}

      const fwdHeaders = { ...clientReq.headers };
      delete fwdHeaders["proxy-connection"];
      delete fwdHeaders["content-length"];
      delete fwdHeaders["transfer-encoding"];
      if (modifiedBody) delete fwdHeaders["content-encoding"];
      fwdHeaders.host = isDirectLocal ? targetHost : (clientReq.headers.host || targetHost);

      const fwd = fwdModule(
        { hostname: targetHost, port: targetPort || (isTargetHttps ? 443 : 80), method: clientReq.method, path: fwdPath, headers: fwdHeaders },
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
              if (isLLM) {
                const inFindings = inspectInbound(Buffer.concat(streamChunks).toString("utf8"));
                if (inFindings.length) {
                  for (const f of inFindings) {
                    console.log(`  ${c.dim(new Date().toLocaleTimeString())} ${c.red("INJECT")} ${f.description} ${c.dim("← " + targetHost)}`);
                  }
                  pushProxyEvent(root, { ts: new Date().toISOString(), direction: "inbound", action: "flagged", provider: providerName, host: targetHost, findings: inFindings });
                  if (shouldAlert(config, "block")) {
                    sendAlert(config, { summary: `flagged suspicious response from ${targetHost}`, details: inFindings.map((f) => `• ${f.description}`).join("\n") });
                  }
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

            if (isLLM) {
              const inFindings = inspectInbound(respText);
              if (inFindings.length) {
                for (const f of inFindings) {
                  console.log(`  ${c.dim(new Date().toLocaleTimeString())} ${c.red("INJECT")} ${f.description} ${c.dim("← " + targetHost)}`);
                }
                pushProxyEvent(root, { ts: new Date().toISOString(), direction: "inbound", action: "flagged", provider: providerName, host: targetHost, findings: inFindings });
                if (shouldAlert(config, "block")) {
                  sendAlert(config, { summary: `flagged suspicious response from ${targetHost}`, details: inFindings.map((f) => `• ${f.description}`).join("\n") });
                }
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
          clientRes.end(JSON.stringify({ error: "astward_upstream_error", host: targetHost, message: e.message }));
        }
      });
      fwd.write(modifiedBody ? bodyText : rawBuf);
      fwd.end();
    });
  });

  // ── HTTPS CONNECT tunnel ─────────────────────────────────────────────────
  server.on("connect", (req, clientSocket, head) => {
    const [hostname, portStr] = (req.url || "").split(":");
    const targetPort = parseInt(portStr, 10) || 443;
    const isLLM = isLLMHost(hostname);
    const ts = new Date().toISOString();

    if (isLLM) {
      console.log(c.dim(`  ${new Date().toLocaleTimeString()} 🔗 TLS tunnel → ${hostname}`));
      pushProxyEvent(root, { ts, direction: "tunnel", action: "allowed", provider: detectProvider({ url: `/${hostname}`, headers: {} }, hostname).name, host: hostname, findings: [] });
    }

    const serverSocket = netConnect(targetPort, hostname, () => {
      clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head && head.length) serverSocket.write(head);
      serverSocket.pipe(clientSocket);
      clientSocket.pipe(serverSocket);
    });

    serverSocket.on("error", () => {
      clientSocket.end();
    });
    clientSocket.on("error", () => {
      serverSocket.end();
    });
  });

  server.listen(port, "127.0.0.1", () => {
    console.log(c.green(`  ✓ Transparent proxy listening on http://127.0.0.1:${port}\n`));

    if (opts.command && opts.command.length) {
      const env = {
        ...process.env,
        HTTP_PROXY: `http://127.0.0.1:${port}`,
        HTTPS_PROXY: `http://127.0.0.1:${port}`,
        http_proxy: `http://127.0.0.1:${port}`,
        https_proxy: `http://127.0.0.1:${port}`,
        NO_PROXY: "localhost,127.0.0.1",
        no_proxy: "localhost,127.0.0.1",
      };

      console.log(c.bold("  🚀 Launching your agent with proxy env vars set:"));
      console.log(c.cyan(`    ${opts.command.join(" ")}`));
      console.log(c.dim(`    HTTP_PROXY=http://127.0.0.1:${port}`));
      console.log(c.dim(`    HTTPS_PROXY=http://127.0.0.1:${port}\n`));

      const child = spawn(opts.command[0], opts.command.slice(1), {
        cwd: root,
        env,
        stdio: "inherit",
      });

      child.on("error", (err) => {
        console.log(c.red(`  ✘ Failed to start: ${err.message}`));
        console.log(c.dim("  Make sure the command exists in your PATH.\n"));
      });

      child.on("exit", (code) => {
        console.log(c.dim(`\n  Agent exited (code ${code}). Stopping proxy…`));
        process.exit(code || 0);
      });
    } else {
      console.log(c.bold("  To auto-launch your agent, run:"));
      console.log(c.cyan("    astward shield claude-code"));
      console.log(c.dim("  or"));
      console.log(c.cyan("    astward shield -- cursor ."));
      console.log(c.dim("  or"));
      console.log(c.cyan("    astward shield -- npx @anthropic-ai/claude-code\n"));
      console.log(c.bold("  Or set env vars manually in another terminal:"));
      console.log(c.cyan(`    export HTTP_PROXY=http://127.0.0.1:${port}`));
      console.log(c.cyan(`    export HTTPS_PROXY=http://127.0.0.1:${port}`));
      console.log(c.dim("    then run your agent normally\n"));
    }
  });

  process.on("SIGINT", () => {
    console.log(c.dim("\n  Transparent proxy stopped.\n"));
    process.exit(0);
  });

  return server;
}

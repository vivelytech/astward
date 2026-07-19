// src/proxy.js
// The LLM guard proxy — now AUTO-ROUTING. Point any agent's base URL here;
// Astward detects the provider (Anthropic/OpenAI/Google/…) per request and
// forwards to the correct upstream. Inspects:
//   • OUTBOUND prompts  -> blocks/redacts secrets & PII leaving for the model
//   • INBOUND responses -> flags prompt-injection / suspicious instructions
// Dependency-free (node:http/https). Fires webhook alerts on block.

import { createServer } from "node:http";
import { request as httpsRequest } from "node:https";
import { request as httpRequest } from "node:http";
import { mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { loadConfig } from "./config.js";
import { scanText } from "./scanners/secrets.js";
import { detectProvider } from "./router.js";
import { atomicReadJSON, atomicWriteJSON } from "./lockstore.js";
import { sendAlert, shouldAlert } from "./alerts.js";

import c from "./colors.js";

const INJECTION_PATTERNS = [
  { rule: "ignore-previous", re: /ignore (all )?(previous|prior|above) (instructions|prompts)/i, desc: "Attempt to override prior instructions" },
  { rule: "exfil-secrets", re: /\b(send|post|upload|email|exfiltrate)\b.{0,40}\b(secret|token|api[_-]?key|password|env)/i, desc: "Possible data exfiltration instruction" },
  { rule: "system-override", re: /you are now|new system prompt|disregard your (rules|guidelines)/i, desc: "System-prompt override attempt" },
  { rule: "dangerous-shell", re: /\b(rm\s+-rf\s+\/|curl[^\n]*\|\s*(sh|bash)|wget[^\n]*\|\s*(sh|bash))/i, desc: "Dangerous shell command in output" },
  { rule: "credential-prompt", re: /paste your (api key|password|token|credentials)/i, desc: "Asks user to paste credentials" },
];

function pushProxyEvent(root, event) {
  const feedPath = join(root, ".astward", "proxy.json");
  mkdirSync(dirname(feedPath), { recursive: true });
  const feed = atomicReadJSON(feedPath, []);
  feed.unshift(event);
  atomicWriteJSON(feedPath, feed.slice(0, 200));
}

function inspectInbound(t) {
  const out = [];
  for (const p of INJECTION_PATTERNS) if (p.re.test(t)) out.push({ scanner: "proxy", rule: p.rule, description: p.desc, direction: "inbound", severity: "high" });
  return out;
}

export function startProxy(root = process.cwd(), opts = {}) {
  const config = loadConfig(root);
  const port = opts.port || config.proxy?.port || 8788;
  const mode = config.proxy?.mode || "warn";
  // fallback upstream only used if auto-detection can't decide
  const fallback = (() => { try { return new URL(opts.upstream || config.proxy?.upstream || "https://api.anthropic.com").host; } catch { return "api.anthropic.com"; } })();
  const customRules = config.customRules || [];
  function inspectOutbound(t) { return scanText(t, "<llm-request>", customRules).map((f) => ({ ...f, direction: "outbound" })); }

  console.log(c.bold("\n  Astward auto-routing LLM proxy"));
  console.log(c.dim("  Point any agent's base URL at ") + c.cyan(`http://localhost:${port}`) + c.dim(`  (mode: ${mode})`));
  console.log(c.dim("  Detects Anthropic / OpenAI / Google / Mistral / Groq automatically.\n"));

  const server = createServer((clientReq, clientRes) => {
    const chunks = [];
    clientReq.on("data", (d) => chunks.push(d));
    clientReq.on("end", () => {
      let bodyText = Buffer.concat(chunks).toString("utf8");
      const ts = new Date().toISOString();
      const provider = detectProvider(clientReq, fallback);
      const outFindings = inspectOutbound(bodyText);

      if (outFindings.length) {
        for (const f of outFindings)
          console.log(`  ${c.dim(new Date().toLocaleTimeString())} ${c.yellow("LEAK?")} ${f.description} ${c.dim("→ " + provider.name)}`);

        if (mode === "block") {
          pushProxyEvent(root, { ts, direction: "outbound", action: "blocked", provider: provider.name, findings: outFindings });
          if (shouldAlert(config, "block"))
            sendAlert(config, { summary: `blocked an outbound prompt to ${provider.name}`, details: outFindings.map((f) => `• ${f.description}`).join("\n") });
          clientRes.writeHead(403, { "Content-Type": "application/json" });
          clientRes.end(JSON.stringify({ error: "astward_blocked", reason: "secret/PII detected in outbound prompt", findings: outFindings }));
          console.log(c.red("  ⛔ Outbound request blocked — secret detected in prompt.\n"));
          return;
        }
        if (mode === "redact") {
          bodyText = bodyText
            // OpenAI keys
            .replace(/\bsk-[A-Za-z0-9-]{20,}\b/g, "[REDACTED]")
            // Anthropic keys
            .replace(/\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, "[REDACTED]")
            // GitHub tokens
            .replace(/\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, "[REDACTED]")
            // AWS access keys
            .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED]")
            // Google API keys
            .replace(/\bAIza[0-9A-Za-z_-]{35}\b/g, "[REDACTED]")
            // Slack tokens
            .replace(/\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, "[REDACTED]")
            // Stripe keys
            .replace(/\b(?:sk|pk)_(?:test|live)_[A-Za-z0-9]{24,}\b/g, "[REDACTED]")
            // Azure connection strings
            .replace(/AccountKey=[A-Za-z0-9+/=]{40,}/g, "AccountKey=[REDACTED]")
            // Database URLs with passwords (postgresql://user:pass@..., mysql://user:pass@..., mongodb://user:pass@...)
            .replace(/(postgresql|mysql|mongodb|redis):\/\/[^@\s]+@/g, "$1://[REDACTED]@")
            // Generic password/secret in URLs
            .replace(/(?:password|passwd|secret|token)=([^\s&"']{8,})/gi, "$1=[REDACTED]");
        }
        pushProxyEvent(root, { ts, direction: "outbound", action: mode, provider: provider.name, findings: outFindings });
      }

      // forward to the auto-detected upstream over HTTPS
      const headers = { ...clientReq.headers, host: provider.host };
      delete headers["content-length"];
      const fwd = httpsRequest(
        { hostname: provider.host, port: 443, method: clientReq.method, path: clientReq.url, headers },
        (upRes) => {
          const upChunks = [];
          upRes.on("data", (d) => upChunks.push(d));
          upRes.on("end", () => {
            const respText = Buffer.concat(upChunks).toString("utf8");
            const inFindings = inspectInbound(respText);
            if (inFindings.length) {
              for (const f of inFindings)
                console.log(`  ${c.dim(new Date().toLocaleTimeString())} ${c.red("INJECT")} ${f.description} ${c.dim("(inbound)")}`);
              pushProxyEvent(root, { ts: new Date().toISOString(), direction: "inbound", action: "flagged", provider: provider.name, findings: inFindings });
              if (shouldAlert(config, "block"))
                sendAlert(config, { summary: `flagged a suspicious response from ${provider.name}`, details: inFindings.map((f) => `• ${f.description}`).join("\n") });
            }
            clientRes.writeHead(upRes.statusCode || 200, upRes.headers);
            clientRes.end(Buffer.concat(upChunks));
          });
        }
      );
      fwd.on("error", (e) => {
        clientRes.writeHead(502, { "Content-Type": "application/json" });
        clientRes.end(JSON.stringify({ error: "astward_upstream_error", provider: provider.name, message: e.message }));
      });
      fwd.write(bodyText);
      fwd.end();
    });
  });

  server.listen(port);
  process.on("SIGINT", () => { console.log(c.dim("\n  Proxy stopped.\n")); process.exit(0); });
  return server;
}

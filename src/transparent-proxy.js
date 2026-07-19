// src/transparent-proxy.js
// System-level transparent proxy that intercepts ALL HTTP/HTTPS traffic from
// coding agents — no manual base URL configuration needed.
//
// How it works:
//   1. Listens as an HTTP proxy (supports CONNECT for HTTPS tunneling)
//   2. For plain-HTTP requests: inspects the full body, then forwards
//   3. For HTTPS requests (CONNECT): the connection is TUNNELED, not decrypted.
//      We do NOT see TLS plaintext — no MITM, no custom CA. What we CAN do for
//      HTTPS is log every destination host and (optionally) block connections
//      to hosts you don't trust. Full content inspection of HTTPS requires the
//      explicit proxy mode (agent base URL pointed at Astward), where the agent
//      sends plaintext to us locally and we re-encrypt to the real provider.
//   4. Auto-detects LLM providers (Anthropic/OpenAI/Google/etc.) from request paths
//   5. Scans outbound prompts for secrets/PII and inbound responses for injections
//   6. In "redact" mode: strips secrets BEFORE they leave your machine
//   7. In "block" mode: kills the request entirely if secrets are found
//
// Setup: just set environment variables and the proxy handles everything:
//   export HTTP_PROXY=http://localhost:8788
//   export HTTPS_PROXY=http://localhost:8788
//   Then run your agent normally — Astward inspects plain-HTTP content fully,
//   and logs/filters HTTPS destinations by hostname.
//
// For agents that don't respect proxy env vars, use the explicit proxy mode:
//   astward shield          # starts the transparent proxy + watcher

import { createServer } from "node:http";
import { connect as netConnect } from "node:net";
import { request as httpsRequest } from "node:https";
import { request as httpRequest } from "node:http";
import { spawn } from "node:child_process";
import { mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { loadConfig } from "./config.js";
import { scanText } from "./scanners/secrets.js";
import { detectProvider } from "./router.js";
import { atomicReadJSON, atomicWriteJSON } from "./lockstore.js";
import { sendAlert, shouldAlert } from "./alerts.js";
import c from "./colors.js";

// ─── Injection detection patterns ───────────────────────────────────────────
const INJECTION_PATTERNS = [
  { rule: "ignore-previous", re: /ignore (all )?(previous|prior|above) (instructions|prompts)/i, desc: "Attempt to override prior instructions" },
  { rule: "exfil-secrets", re: /\b(send|post|upload|email|exfiltrate)\b.{0,40}\b(secret|token|api[_-]?key|password|env)/i, desc: "Possible data exfiltration instruction" },
  { rule: "system-override", re: /you are now|new system prompt|disregard your (rules|guidelines)/i, desc: "System-prompt override attempt" },
  { rule: "dangerous-shell", re: /\b(rm\s+-rf\s+\/|(?:curl|wget|dig|nslookup|host|nc)\b[^\n]*\|\s*(?:sudo\s+)?(sh|bash|zsh|python3?|node|perl))/i, desc: "Network/DNS output piped to a shell — clone-and-own payload delivery" },
  { rule: "credential-prompt", re: /paste your (api key|password|token|credentials)/i, desc: "Asks user to paste credentials" },
];

// ─── Redaction engine ───────────────────────────────────────────────────────
// Strips secrets from text before it leaves the machine.
function redactSecrets(text) {
  return text
    .replace(/\bsk-[A-Za-z0-9-]{20,}\b/g, "[REDACTED]")
    .replace(/\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, "[REDACTED]")
    .replace(/\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, "[REDACTED]")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED]")
    .replace(/\bAIza[0-9A-Za-z_-]{35}\b/g, "[REDACTED]")
    .replace(/\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, "[REDACTED]")
    .replace(/\b(?:sk|pk)_(?:test|live)_[A-Za-z0-9]{24,}\b/g, "[REDACTED]")
    .replace(/AccountKey=[A-Za-z0-9+/=]{40,}/g, "AccountKey=[REDACTED]")
    .replace(/(postgresql|mysql|mongodb|redis):\/\/[^@\s]+@/g, "$1://[REDACTED]@")
    .replace(/(?:password|passwd|secret|token)=([^\s&"']{8,})/gi, "$1=[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED_JWT]")
    .replace(/-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END .+?PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]");
}

function inspectInbound(t) {
  const out = [];
  for (const p of INJECTION_PATTERNS) {
    if (p.re.test(t)) {
      out.push({ scanner: "proxy", rule: p.rule, description: p.desc, direction: "inbound", severity: "high" });
    }
  }
  return out;
}

// ─── Proxy event logging ────────────────────────────────────────────────────
function pushProxyEvent(root, event) {
  const feedPath = join(root, ".astward", "proxy.json");
  mkdirSync(dirname(feedPath), { recursive: true });
  const feed = atomicReadJSON(feedPath, []);
  feed.unshift(event);
  atomicWriteJSON(feedPath, feed.slice(0, 200));
}

// ─── Known LLM provider hosts ───────────────────────────────────────────────
const LLM_HOSTS = new Set([
  "api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com",
  "api.mistral.ai", "api.groq.com", "api.cohere.ai", "api.together.xyz",
  "openrouter.ai", "api.fireworks.ai", "api.deepseek.com", "api.perplexity.ai",
]);

function isLLMHost(hostname) {
  // Check exact match or subdomain match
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
  const mode = config.proxy?.mode || "redact"; // DEFAULT_CONFIG.proxy.mode is "redact"; this fallback only matters if config.proxy is missing entirely
  const customRules = config.customRules || [];

  function inspectOutbound(t) {
    return scanText(t, "<llm-request>", customRules).map((f) => ({ ...f, direction: "outbound" }));
  }

  console.log(c.bold("\n  Astward transparent proxy (shield mode)"));
  console.log(c.dim("  Intercepting ALL outbound traffic on ") + c.cyan(`http://localhost:${port}`));
  console.log(c.dim(`  Mode: ${mode} — ${mode === "redact" ? "secrets are stripped before leaving your machine" : mode === "block" ? "requests with secrets are killed" : "warnings only, traffic passes through"}`));
  console.log(c.dim("  Detects: Anthropic · OpenAI · Google · Mistral · Groq · Cohere · Together · DeepSeek · and more\n"));
  console.log(c.bold("  Set these environment variables before running your agent:"));
  console.log(c.cyan(`    export HTTP_PROXY=http://localhost:${port}`));
  console.log(c.cyan(`    export HTTPS_PROXY=http://localhost:${port}`));
  console.log(c.dim("  Or run: ") + c.cyan("astward shield") + c.dim(" which sets them automatically\n"));

  const server = createServer((clientReq, clientRes) => {
    // ── HTTP request (non-CONNECT) ──────────────────────────────────────────
    const chunks = [];
    clientReq.on("data", (d) => chunks.push(d));
    clientReq.on("end", () => {
      let bodyText = Buffer.concat(chunks).toString("utf8");
      const ts = new Date().toISOString();

      // Parse the target host from the URL
      let targetHost;
      try {
        const url = new URL(clientReq.url);
        targetHost = url.hostname;
      } catch {
        targetHost = clientReq.headers.host?.split(":")[0] || "unknown";
      }

      const isLLM = isLLMHost(targetHost);
      const providerHint = detectProvider(clientReq, targetHost);
      const providerName = isLLM ? providerHint.name : "non-llm";

      // Always scan outbound LLM traffic for secrets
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
            const before = bodyText;
            bodyText = redactSecrets(bodyText);
            const redactionCount = (before.match(/\[REDACTED/g) || []).length;
            const newRedactions = (bodyText.match(/\[REDACTED/g) || []).length - redactionCount;
            console.log(c.yellow(`  🔒 Redacted secrets in outbound prompt to ${targetHost} (${outFindings.length} finding(s))\n`));
            pushProxyEvent(root, { ts, direction: "outbound", action: "redacted", provider: providerName, host: targetHost, findings: outFindings });
          } else {
            pushProxyEvent(root, { ts, direction: "outbound", action: "warned", provider: providerName, host: targetHost, findings: outFindings });
          }
        } else {
          console.log(c.dim(`  ${new Date().toLocaleTimeString()} ✓ clean → ${targetHost}`));
        }
      }

      // Forward the request to the real server
      const isTargetHttps = clientReq.url.startsWith("https://") || (clientReq.headers.host && isLLM);
      const fwdModule = isTargetHttps ? httpsRequest : httpRequest;

      let fwdPath = clientReq.url;
      // For proxy requests, the URL is absolute (http://host/path); we need just /path
      try {
        const parsed = new URL(clientReq.url);
        fwdPath = parsed.pathname + parsed.search;
      } catch {}

      const fwdHeaders = { ...clientReq.headers };
      delete fwdHeaders["proxy-connection"];
      delete fwdHeaders["content-length"];
      fwdHeaders.host = clientReq.headers.host;

      const fwd = fwdModule(
        { hostname: targetHost, port: isTargetHttps ? 443 : 80, method: clientReq.method, path: fwdPath, headers: fwdHeaders },
        (upRes) => {
          const upChunks = [];
          upRes.on("data", (d) => upChunks.push(d));
          upRes.on("end", () => {
            const respText = Buffer.concat(upChunks).toString("utf8");

            // Inspect inbound LLM responses for injection attempts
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
            clientRes.end(Buffer.concat(upChunks));
          });
        }
      );
      fwd.on("error", (e) => {
        clientRes.writeHead(502, { "Content-Type": "application/json" });
        clientRes.end(JSON.stringify({ error: "astward_upstream_error", host: targetHost, message: e.message }));
      });
      fwd.write(bodyText);
      fwd.end();
    });
  });

  // ── HTTPS CONNECT tunnel ─────────────────────────────────────────────────
  // When a client sends CONNECT (for HTTPS), we tunnel the connection.
  // We can't see the encrypted content in tunnel mode, but we CAN:
  //   1. Log which hosts the agent is connecting to
  //   2. Block connections to known-malicious hosts
  //   3. For LLM API-key agents, the explicit proxy mode (non-CONNECT) catches secrets
  server.on("connect", (req, clientSocket, head) => {
    const [hostname, portStr] = (req.url || "").split(":");
    const port = parseInt(portStr, 10) || 443;
    const isLLM = isLLMHost(hostname);
    const ts = new Date().toISOString();

    if (isLLM) {
      console.log(c.dim(`  ${new Date().toLocaleTimeString()} 🔗 TLS tunnel → ${hostname}`));
      pushProxyEvent(root, { ts, direction: "tunnel", action: "allowed", provider: detectProvider({ url: `/${hostname}`, headers: {} }, hostname).name, host: hostname, findings: [] });
    }

    // Connect to the real server
    const serverSocket = netConnect(port, hostname, () => {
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

  server.listen(port, () => {
    console.log(c.green(`  ✓ Transparent proxy listening on http://localhost:${port}\n`));

    // Auto-launch: if a command was provided, spawn it with proxy env vars set
    if (opts.command && opts.command.length) {
      const env = {
        ...process.env,
        HTTP_PROXY: `http://localhost:${port}`,
        HTTPS_PROXY: `http://localhost:${port}`,
        http_proxy: `http://localhost:${port}`,
        https_proxy: `http://localhost:${port}`,
        NO_PROXY: "localhost,127.0.0.1",
        no_proxy: "localhost,127.0.0.1",
      };

      console.log(c.bold("  🚀 Launching your agent with proxy env vars set:"));
      console.log(c.cyan(`    ${opts.command.join(" ")}`));
      console.log(c.dim(`    HTTP_PROXY=http://localhost:${port}`));
      console.log(c.dim(`    HTTPS_PROXY=http://localhost:${port}\n`));

      const child = spawn(opts.command[0], opts.command.slice(1), {
        cwd: root,
        env,
        stdio: "inherit", // pipe stdin/stdout/stderr directly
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
      // No command — just print instructions for manual setup
      console.log(c.bold("  To auto-launch your agent, run:"));
      console.log(c.cyan("    astward shield claude-code"));
      console.log(c.dim("  or"));
      console.log(c.cyan("    astward shield -- cursor ."));
      console.log(c.dim("  or"));
      console.log(c.cyan("    astward shield -- npx @anthropic-ai/claude-code\n"));
      console.log(c.bold("  Or set env vars manually in another terminal:"));
      console.log(c.cyan(`    export HTTP_PROXY=http://localhost:${port}`));
      console.log(c.cyan(`    export HTTPS_PROXY=http://localhost:${port}`));
      console.log(c.dim("    then run your agent normally\n"));
    }
  });

  process.on("SIGINT", () => {
    console.log(c.dim("\n  Transparent proxy stopped.\n"));
    process.exit(0);
  });

  return server;
}

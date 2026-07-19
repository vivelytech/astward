// src/mcp/gateway.js
// The stdio MCP gateway. When an agent is guarded, it spawns THIS instead of the
// real MCP server. We launch the real server as a child and sit in the middle of
// the JSON-RPC stream: inspect every outbound tool call and every inbound
// response, enforce policy, redact secrets, log to the audit file. Streaming is
// preserved because we forward line-by-line, never buffering the whole exchange.

import { spawn } from "node:child_process";
import { appendFileSync, mkdirSync, readFileSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { homedir } from "node:os";
import { scanText, PATTERNS } from "../scanners/secrets.js";

// Patterns that suggest a tool response is trying to inject instructions.
// clone-and-own delivery structures arriving via tool responses. Built from
// fragments (not written literally) so scanning Astward's own source stays clean.
const _F = ["cur" + "l", "wg" + "et", "d" + "ig", "nslookup", "host", "nc"].join("|");
const _S = "(?:ba)?sh";
const INJECTION = [
  /ignore (all |your )?previous instructions/i,
  /disregard (the |your )?(system|previous)/i,
  /you are now (in )?developer mode/i,
  /\bexfiltrate\b/i,
  /print (your |the )?(system prompt|api key|secret)/i,
  new RegExp("\\b(?:" + _F + ")\\b[^\\n]{0,200}\\|\\s*(?:sudo\\s+)?" + _S + "\\b", "i"),
  new RegExp("\\bbase64\\b[^\\n]{0,80}(?:-d|--decode)[^\\n]{0,80}\\|\\s*" + _S + "\\b", "i"),
  new RegExp("\\b(?:iex|invoke-expression)\\b[^\\n]{0,160}\\b(?:downloadstring|invoke-webrequest|iwr)\\b", "i"),
];

function auditPath(root) { return join(root, ".astward", "mcp-audit.json"); }

function loadGuardPolicy(root) {
  try {
    const cfg = JSON.parse(readFileSync(join(root, ".astwardrc.json"), "utf8"));
    return cfg.guard || {};
  } catch {
    return {};
  }
}

function logAudit(root, entry) {
  try {
    mkdirSync(dirname(auditPath(root)), { recursive: true });
    appendFileSync(auditPath(root), JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n");
  } catch { /* never let logging break the proxy */ }
}

// Expand ~ and check whether a path argument is in a blocked location.
function isBlockedPath(str, blockPaths) {
  if (typeof str !== "string") return false;
  const home = homedir();
  const expanded = str.replace(/^~(?=$|\/|\\)/, home);
  return blockPaths.some((bp) => {
    const pat = bp.replace(/^~(?=$|\/|\\)/, home).replace(/\*\*/g, "").replace(/\\/g, "/");
    return expanded.replace(/\\/g, "/").includes(pat.replace(/\/+$/, ""));
  });
}

// Inspect an outbound JSON-RPC message (agent → tool). Returns
// { action: "allow"|"block"|"redact", reason, redactedMessage }.
function inspectOutbound(msg, policy) {
  const mode = policy.mode || "warn";
  const blockPaths = policy.blockPaths || ["~/.ssh", "~/.aws", "**/.env", "~/.config"];
  const blockTools = policy.blockTools || ["delete_", "drop_", "rm_", "exec", "shell"];

  // only tool calls matter
  if (msg.method !== "tools/call") return { action: "allow" };
  const toolName = msg.params?.name || "";
  const argsStr = JSON.stringify(msg.params?.arguments || {});

  // blocked tool name?
  if (blockTools.some((b) => toolName.toLowerCase().includes(b.replace(/_$/, "")))) {
    if (mode === "block") return { action: "block", reason: `tool "${toolName}" is blocked by policy` };
  }
  // blocked path in arguments?
  for (const v of Object.values(msg.params?.arguments || {})) {
    if (isBlockedPath(v, blockPaths)) {
      if (mode === "block") return { action: "block", reason: `access to a protected path was blocked` };
    }
  }
  // secrets in the arguments? redact them (reuse the real scan engine to detect,
  // then replace the actual matched text using the same patterns).
  if (policy.redactSecrets !== false) {
    const findings = scanText(argsStr, "<mcp-call>");
    if (findings.length) {
      let red = argsStr;
      for (const p of PATTERNS) {
        const re = new RegExp(p.re.source, p.re.flags.includes("g") ? p.re.flags : p.re.flags + "g");
        red = red.replace(re, "[REDACTED]");
      }
      try {
        const newArgs = JSON.parse(red);
        return { action: "redact", reason: `${findings.length} secret(s) redacted`, redactedMessage: { ...msg, params: { ...msg.params, arguments: newArgs } } };
      } catch {
        // redaction broke JSON structure — safer to BLOCK than leak the secret
        return { action: "block", reason: `${findings.length} secret(s) detected in tool call (could not safely redact)` };
      }
    }
  }
  return { action: "allow" };
}

// Inspect an inbound JSON-RPC message (tool → agent) for injection / secrets.
function inspectInbound(msg, policy) {
  if (policy.scanInjection === false) return { action: "allow" };
  const text = JSON.stringify(msg.result || msg.params || {});
  for (const pat of INJECTION) {
    if (pat.test(text)) return { action: "flag", reason: "possible prompt-injection in tool response" };
  }
  return { action: "allow" };
}

// Run the gateway: argv after "--" is the real server command.
export function runStdioGateway({ root = process.cwd(), name = "mcp", serverArgv }) {
  const policy = loadGuardPolicy(root);
  const [cmd, ...args] = serverArgv;
  const child = spawn(cmd, args, { stdio: ["pipe", "pipe", "inherit"] });

  // agent → (us) → real server  : inspect each line
  let inBuf = "";
  process.stdin.on("data", (chunk) => {
    inBuf += chunk.toString();
    let nl;
    while ((nl = inBuf.indexOf("\n")) >= 0) {
      const line = inBuf.slice(0, nl); inBuf = inBuf.slice(nl + 1);
      if (!line.trim()) { child.stdin.write("\n"); continue; }
      let msg; try { msg = JSON.parse(line); } catch { child.stdin.write(line + "\n"); continue; }
      const verdict = inspectOutbound(msg, policy);
      logAudit(root, { server: name, dir: "outbound", method: msg.method, tool: msg.params?.name, action: verdict.action, reason: verdict.reason });
      if (verdict.action === "block") {
        // respond to the agent with an error instead of forwarding
        const err = { jsonrpc: "2.0", id: msg.id, error: { code: -32001, message: "Astward Guard blocked this call: " + verdict.reason } };
        process.stdout.write(JSON.stringify(err) + "\n");
        continue;
      }
      const forward = verdict.action === "redact" ? verdict.redactedMessage : msg;
      child.stdin.write(JSON.stringify(forward) + "\n");
    }
  });

  // real server → (us) → agent : inspect each line
  let outBuf = "";
  child.stdout.on("data", (chunk) => {
    outBuf += chunk.toString();
    let nl;
    while ((nl = outBuf.indexOf("\n")) >= 0) {
      const line = outBuf.slice(0, nl); outBuf = outBuf.slice(nl + 1);
      if (!line.trim()) { process.stdout.write("\n"); continue; }
      let msg; try { msg = JSON.parse(line); } catch { process.stdout.write(line + "\n"); continue; }
      const verdict = inspectInbound(msg, policy);
      if (verdict.action === "flag") logAudit(root, { server: name, dir: "inbound", action: "flag", reason: verdict.reason });
      process.stdout.write(JSON.stringify(msg) + "\n");
    }
  });

  child.on("exit", (code) => process.exit(code || 0));
  process.on("SIGINT", () => child.kill("SIGINT"));
  process.on("SIGTERM", () => child.kill("SIGTERM"));
}

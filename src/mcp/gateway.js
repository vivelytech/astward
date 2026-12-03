// src/mcp/gateway.js
// The stdio MCP gateway. When an agent is guarded, it spawns THIS instead of the
// real MCP server. We launch the real server as a child and sit in the middle of
// the JSON-RPC stream: inspect every outbound tool call and every inbound
// response, enforce policy, redact secrets, log to the audit file. Streaming is
// preserved because we forward line-by-line, never buffering the whole exchange.

import { spawn } from "node:child_process";
import { appendFileSync, mkdirSync } from "node:fs";
import { join, dirname, posix } from "node:path";
import { homedir } from "node:os";
import { loadConfig } from "../config.js";
import { scannerOpts } from "../engine.js";
import { scanText } from "../scanners/secrets.js";
import { redactSecrets } from "../proxy-common.js";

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

export function loadGuardPolicy(root) {
  const cfg = loadConfig(root);
  return {
    ...(cfg.guard || {}),
    _scannerConfig: cfg,
  };
}

export function logAudit(root, entry) {
  try {
    mkdirSync(dirname(auditPath(root)), { recursive: true });
    appendFileSync(auditPath(root), JSON.stringify({ ts: new Date().toISOString(), ...entry }) + "\n");
  } catch { /* never let logging break the proxy */ }
}

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function matchesBlockedTool(toolName, blockTools) {
  const lower = String(toolName || "").toLowerCase();
  if (!lower) return false;
  return blockTools.some((raw) => {
    const b = String(raw || "").toLowerCase().trim();
    if (!b) return false;
    if (b.endsWith("_")) {
      const stem = escapeRegExp(b.slice(0, -1));
      // Match prefix like rm_file / fs_rm_file / rm, never substrings like "confirm" or "format"
      return new RegExp(`(^|[_-])${stem}($|[_-])`).test(lower);
    }
    const esc = escapeRegExp(b);
    return new RegExp(`(^|[_-])${esc}`).test(lower);
  });
}

function collectStrings(val, out = []) {
  if (typeof val === "string") {
    out.push(val);
  } else if (Array.isArray(val)) {
    for (const item of val) collectStrings(item, out);
  } else if (val && typeof val === "object") {
    for (const v of Object.values(val)) collectStrings(v, out);
  }
  return out;
}

// Expand ~, normalize `..` segments, and check whether a path argument is in a blocked location.
export function isBlockedPath(str, blockPaths) {
  if (typeof str !== "string" || !str) return false;
  const home = homedir().replace(/\\/g, "/");
  const expanded = str.replace(/\\/g, "/").replace(/^~(?=$|\/)/, home);
  const normalized = posix.normalize(expanded);
  const base = posix.basename(normalized);

  return blockPaths.some((bp) => {
    const rawPat = String(bp || "").replace(/\\/g, "/").trim();
    if (!rawPat) return false;
    if (rawPat.startsWith("**/")) {
      const suffix = rawPat.slice(3).replace(/\/+$/, "");
      return (
        normalized === suffix ||
        base === suffix ||
        normalized.endsWith("/" + suffix) ||
        normalized.includes("/" + suffix + "/")
      );
    }
    const pat = posix.normalize(rawPat.replace(/^~(?=$|\/)/, home)).replace(/\/+$/, "");
    return normalized === pat || normalized.startsWith(pat + "/") || normalized.includes("/" + pat.replace(/^\/+/, "") + "/");
  });
}

// Inspect an outbound JSON-RPC message (agent → tool). Returns
// { action: "allow"|"warn"|"block"|"redact", reason, redactedMessage }.
export function inspectOutbound(msg, policy = {}) {
  const mode = policy.mode || "warn";
  if (mode === "off") return { action: "allow" };

  const blockPaths = policy.blockPaths || ["~/.ssh", "~/.aws", "**/.env", "~/.config"];
  const blockTools = policy.blockTools || ["delete_", "drop_", "rm_", "exec", "shell"];

  // only tool calls matter
  if (msg?.method !== "tools/call") return { action: "allow" };
  const toolName = msg.params?.name || "";
  const args = msg.params?.arguments || {};
  const argsStr = JSON.stringify(args);

  // blocked tool name?
  if (matchesBlockedTool(toolName, blockTools)) {
    const reason = `tool "${toolName}" matches blocked policy`;
    if (mode === "block") return { action: "block", reason };
    return { action: "warn", reason };
  }

  // blocked path anywhere in arguments (top-level or nested)?
  for (const v of collectStrings(args)) {
    if (isBlockedPath(v, blockPaths)) {
      const reason = "access to a protected path matches policy";
      if (mode === "block") return { action: "block", reason };
      return { action: "warn", reason };
    }
  }

  // secrets in the arguments? redact them (reuse the real scan engine to detect,
  // then replace using the shared redaction engine).
  if (policy.redactSecrets !== false) {
    const cfg = policy._scannerConfig || {};
    const customRules = cfg.customRules || [];
    const findings = scanText(argsStr, "<mcp-call>", customRules, scannerOpts(cfg));
    if (findings.length) {
      const red = redactSecrets(argsStr, customRules);
      try {
        const newArgs = JSON.parse(red);
        return {
          action: "redact",
          reason: `${findings.length} secret(s) redacted`,
          redactedMessage: { ...msg, params: { ...msg.params, arguments: newArgs } },
        };
      } catch {
        // redaction broke JSON structure — safer to BLOCK than leak the secret
        return { action: "block", reason: `${findings.length} secret(s) detected in tool call (could not safely redact)` };
      }
    }
  }
  return { action: "allow" };
}

// Inspect an inbound JSON-RPC message (tool → agent) for injection / secrets.
export function inspectInbound(msg, policy = {}) {
  if (policy.scanInjection === false || policy.mode === "off") return { action: "allow" };
  const text = JSON.stringify(msg?.result || msg?.params || {});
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

  child.on("error", (err) => {
    logAudit(root, { server: name, dir: "outbound", action: "error", reason: `failed to spawn ${cmd}: ${err.message}` });
    process.stderr.write(`[astward guard] failed to start "${cmd}": ${err.message}\n`);
    process.exit(1);
  });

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
        // respond to the agent with an error instead of forwarding (only if request has an id)
        if (msg.id !== undefined) {
          const err = { jsonrpc: "2.0", id: msg.id, error: { code: -32001, message: "Astward Guard blocked this call: " + verdict.reason } };
          process.stdout.write(JSON.stringify(err) + "\n");
        }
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

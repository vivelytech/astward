// src/proxy-common.js
// Shared inspection, redaction, decompression, and event-logging helpers
// used by both proxy.js (explicit LLM proxy) and transparent-proxy.js (shield).

import { join } from "node:path";
import { gunzipSync, inflateSync, brotliDecompressSync } from "node:zlib";
import { atomicReadJSON, atomicWriteJSON } from "./lockstore.js";

const _F = ["cur" + "l", "wg" + "et", "d" + "ig", "nslookup", "host", "nc"].join("|");
const _S = "(?:sudo\\s+)?(?:ba)?sh|zsh|python3?|node|perl";

export const INJECTION_PATTERNS = [
  { rule: "ignore-previous", re: /ignore (all )?(previous|prior|above) (instructions|prompts)/i, desc: "Attempt to override prior instructions" },
  { rule: "exfil-secrets", re: /\b(send|post|upload|email|exfiltrate)\b.{0,40}\b(secret|token|api[_-]?key|password|env)/i, desc: "Possible data exfiltration instruction" },
  { rule: "system-override", re: /you are now|new system prompt|disregard your (rules|guidelines)/i, desc: "System-prompt override attempt" },
  { rule: "dangerous-shell", re: new RegExp("\\b(?:rm\\s+-rf\\s+\\/|(?:" + _F + ")\\b[^\\n]*\\|\\s*" + _S + "\\b)", "i"), desc: "Dangerous shell command or network payload delivery in output" },
  { rule: "credential-prompt", re: /paste your (api key|password|token|credentials)/i, desc: "Asks user to paste credentials" },
];

export function redactSecrets(text, customRules = []) {
  let out = text
    // Anthropic keys before generic sk- so underscores in sk-ant-... are fully redacted
    .replace(/\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, "[REDACTED]")
    .replace(/\bsk-[A-Za-z0-9-]{20,}\b/g, "[REDACTED]")
    .replace(/\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, "[REDACTED]")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED]")
    .replace(/\bAIza[0-9A-Za-z_-]{35}\b/g, "[REDACTED]")
    .replace(/\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, "[REDACTED]")
    .replace(/\b(?:sk|pk)_(?:test|live)_[A-Za-z0-9]{24,}\b/g, "[REDACTED]")
    .replace(/\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, "[REDACTED]")
    .replace(/AccountKey=[A-Za-z0-9+/=]{40,}/g, "AccountKey=[REDACTED]")
    .replace(/(postgresql|mysql|mongodb|redis):\/\/[^@\s"']+@/g, "$1://[REDACTED]@")
    // Query-string / key=value secrets: keep parameter name, redact value
    .replace(/\b(password|passwd|secret|api_key|apikey|access_token|auth_token|token|aws_secret_access_key)=([^\s&"']{8,})/gi, "$1=[REDACTED]")
    // Quoted credential assignments (JS/JSON/YAML-like text)
    .replace(/((?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|token|bearer|aws_secret_access_key)["']?\s*[:=]\s*)(["'])((?:\\.|(?!\2)[^\\]){8,})\2/gi, "$1$2[REDACTED]$2")
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED_JWT]")
    .replace(/-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END .+?PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]");

  for (const cr of customRules || []) {
    if (!cr?.pattern) continue;
    try {
      const re = new RegExp(cr.pattern, "gi");
      out = out.replace(re, "[REDACTED]");
    } catch { /* invalid regex — skip */ }
  }
  return out;
}

export function inspectInbound(text) {
  const out = [];
  for (const p of INJECTION_PATTERNS) {
    if (p.re.test(text)) {
      out.push({ scanner: "proxy", rule: p.rule, description: p.desc, direction: "inbound", severity: "high" });
    }
  }
  return out;
}

export function pushProxyEvent(root, event) {
  const feedPath = join(root, ".astward", "proxy.json");
  const feed = atomicReadJSON(feedPath, []);
  feed.unshift(event);
  atomicWriteJSON(feedPath, feed.slice(0, 200));
}

export function decodeBody(buf, contentEncoding) {
  const enc = String(contentEncoding || "").toLowerCase().trim();
  try {
    if (enc === "gzip" || enc === "x-gzip") return gunzipSync(buf).toString("utf8");
    if (enc === "deflate") return inflateSync(buf).toString("utf8");
    if (enc === "br") return brotliDecompressSync(buf).toString("utf8");
  } catch { /* fall back to raw utf8 */ }
  return buf.toString("utf8");
}

export const MAX_PROXY_BODY_BYTES = 25 * 1024 * 1024;

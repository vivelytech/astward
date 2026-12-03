// src/config.js
// Loads .astwardrc.json from the project root and merges with defaults.
// Everything here is user-overridable — this is the "any dev can disable a rule" promise.

import { readFileSync, existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { validateConfig } from "./schema.js";

export const DEFAULT_CONFIG = {
  // off | warn | block  — global ceiling. A scanner can be stricter than this only up to this cap.
  mode: "warn",

  scanners: {
    // built-in regex secret scanner is always available (no external deps)
    secrets: "block", // the one unrecoverable mistake -> hard block by default
    // dangerous execution patterns (fetch|shell, DNS-TXT payloads, IEX, …) —
    // the 0DIN "clone-and-own" attack class. Block: an agent running one of
    // these can hand your machine to an attacker.
    exec: "block",
    // these light up only if the underlying tool is installed; otherwise they skip gracefully
    vulns: "warn", // npm audit / pip-audit style
    code: "warn", // semgrep style
    // minimum confidence (0-1) for a finding to be reported. Low-confidence rules
    // (UUIDs, base64, generic assignments) score below the default of 0.3 and are
    // silently dropped. Raise to 0.5 for quieter output, lower to 0 to see everything.
    minConfidence: 0.3,
  },

  // rules or paths to ignore. Devs keep their own flow; Astward respects this.
  ignore: [
    // { rule: "generic-api-key", path: "tests/**" }
  ],

  // Allow-list: literal strings or { pattern, flags? } regexes. Any finding whose
  // matched value contains an allow-listed entry is dropped silently. Use this for
  // test fixtures, example keys (e.g. "AKIAIOSFODNN7EXAMPLE"), and known-safe values.
  allow: [
    // "AKIAIOSFODNN7EXAMPLE"
    // "example.com"
    // { "pattern": "^test-", "flags": "i" }
  ],

  // Per-rule overrides. Adjust severity, confidence, or disable any built-in or
  // custom rule by name. e.g.
  //   { "heroku-key": { "enabled": false } }           // disable UUID rule
  //   { "jwt": { "confidence": 0.4 } }                  // make JWTs quieter
  //   { "generic-secret-assignment": { "severity": "medium" } }
  ruleOverrides: {
    // "heroku-key": { "enabled": false }
  },

  // Custom regex rules — extend the secret scanner with your own patterns.
  // Each rule needs: name (string), pattern (regex string), description (string).
  // Optional: severity (critical|high|medium|low), confidence (0-1), fix (string).
  // Test them with: astward test-rules path/to/fixtures/
  customRules: [
    // { name: "company-api-key", pattern: "COMPANY-KEY-[A-Za-z0-9]{20}", description: "Internal Company API key", confidence: 0.9 }
  ],

  dashboard: {
    enabled: true,
    port: 7070,
    // Auth is on by default. The dashboard serves scan findings (which may include
    // redacted snippets + file paths) — any local process could otherwise read them.
    // Set to "off" ONLY if you understand the risk on this machine.
    auth: "token", // "token" (recommended, default) · "off" = no token, anyone on this machine can view
    token: "",     // auto-filled and kept the same once generated; you can set your own
  },

  proxy: {
    enabled: false,
    port: 8788,
    upstream: "https://api.anthropic.com",
    mode: "redact", // off | warn | block | redact — shield/proxy are opt-in, so default to actually protecting, not just warning
  },

  alerts: {
    enabled: false,
    webhook: "", // Slack/Discord/generic incoming webhook URL
    allowLocal: false, // set true only to allow localhost / private LAN webhook destinations
    on: ["block"], // which actions trigger an alert: ["block"] or ["block","warn"]
  },


  // MCP Guard — local firewall for AI tool-use. Inspects every MCP tool call.
  guard: {
    mode: 'warn',  // off | warn | block
    blockPaths: ['~/.ssh', '~/.aws', '**/.env', '~/.config'],
    blockTools: ['delete_', 'drop_', 'rm_', 'exec', 'shell'],
    redactSecrets: true,
    scanInjection: true,
  },

  // which tools are turned on. Toggle with `astward enable/disable <tool>`.
  // how the user prefers to run watcher+dashboard: "background" or "terminal"
  runMode: "background",

  // optional custom command alias the user prefers (e.g. "aw"). Empty = none.
  alias: "",

  features: {
    scan: true,
    watch: true,
    hooks: true,
    proxy: false,
    dashboard: true,
    alerts: false,
  },

  // where the JSON audit log is written
  logFile: ".astward/findings.json",
};

export function loadConfig(root = process.cwd()) {
  const path = join(root, ".astwardrc.json");
  if (!existsSync(path)) return { ...DEFAULT_CONFIG, _source: "defaults" };
  try {
    const user = JSON.parse(readFileSync(path, "utf8"));
    const merged = deepMerge(DEFAULT_CONFIG, user, { _source: path });
    // Validate and report issues (but don't crash — just warn)
    const errors = validateConfig(merged);
    if (errors.length) {
      console.error(`[astward] config validation issues in ${path}:`);
      for (const e of errors) console.error(`  · ${e}`);
      console.error('[astward] using config anyway — fix these for best results');
    }
    return merged;
  } catch (e) {
    console.error(`[astward] could not parse .astwardrc.json (${e.message}); using defaults`);
    return { ...DEFAULT_CONFIG, _source: "defaults(parse-error)" };
  }
}

// Generates and persists the dashboard auth token if one isn't set yet.
// Called eagerly wherever a dashboard URL might be printed (start/go), so the
// very first run shows a working ?token= link instead of a bare URL that only
// becomes correct once something else happens to generate the token later.
export function ensureDashboardToken(root = process.cwd()) {
  const cfg = loadConfig(root);
  if (cfg.dashboard?.auth === "off" || cfg.dashboard?.token) return cfg;
  const token = randomBytes(16).toString("hex");
  const path = join(root, ".astwardrc.json");
  try {
    const onDisk = existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : { ...DEFAULT_CONFIG };
    onDisk.dashboard = { ...(onDisk.dashboard || {}), token };
    writeFileSync(path, JSON.stringify(onDisk, null, 2));
  } catch { /* non-fatal */ }
  return loadConfig(root);
}

function deepMerge(base, override, extra = {}) {
  const out = { ...base, ...extra };
  for (const k of Object.keys(override)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    if (
      override[k] &&
      typeof override[k] === "object" &&
      !Array.isArray(override[k]) &&
      base[k] &&
      typeof base[k] === "object" &&
      !Array.isArray(base[k])
    ) {
      out[k] = deepMerge(base[k], override[k]);
    } else if (Array.isArray(base[k]) && !Array.isArray(override[k])) {
      out[k] = base[k];
    } else {
      out[k] = override[k];
    }
  }
  return out;
}

// Decide the effective action for a finding.
// The per-scanner level is authoritative (so secrets:block always blocks).
// Global mode only RAISES strictness (a floor), it never silently weakens a
// scanner the user explicitly set. mode:"off" is the one kill switch.
export function effectiveAction(configuredLevel, globalMode) {
  const rank = { off: 0, warn: 1, block: 2 };
  if (globalMode === "off") return "off";
  const level = Math.max(rank[configuredLevel] ?? 1, globalMode === "block" ? 2 : 0);
  return ["off", "warn", "block"][Math.min(level, 2)];
}

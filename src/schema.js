// src/schema.js
// Validates .astwardrc.json against a schema. Gives actionable error messages
// instead of silent fallback to defaults.

const VALID_MODES = ["off", "warn", "block"];
const VALID_SCANNERS = ["secrets", "exec", "vulns", "code"];
const VALID_FEATURES = ["scan", "watch", "hooks", "proxy", "dashboard", "alerts"];
const VALID_AUTH = ["token", "off"];
const VALID_PROXY_MODES = ["off", "warn", "block", "redact"];

export function validateConfig(cfg) {
  const errors = [];

  if (cfg.mode && !VALID_MODES.includes(cfg.mode)) {
    errors.push(`mode: expected "off" | "warn" | "block", got "${cfg.mode}"`);
  }

  if (cfg.scanners && typeof cfg.scanners === "object") {
    for (const [key, val] of Object.entries(cfg.scanners)) {
      if (key === "minConfidence") {
        if (typeof val !== "number" || val < 0 || val > 1) {
          errors.push(`scanners.minConfidence: expected number 0-1, got ${val}`);
        }
        continue;
      }
      if (!VALID_SCANNERS.includes(key)) {
        errors.push(`scanners.${key}: unknown scanner (valid: ${VALID_SCANNERS.join(", ")} + minConfidence)`);
      }
      if (!VALID_MODES.includes(val)) {
        errors.push(`scanners.${key}: expected "off" | "warn" | "block", got "${val}"`);
      }
    }
  }

  if (cfg.ignore && Array.isArray(cfg.ignore)) {
    for (let i = 0; i < cfg.ignore.length; i++) {
      const ig = cfg.ignore[i];
      if (typeof ig !== "object" || (!ig.rule && !ig.path)) {
        errors.push(`ignore[${i}]: must have "rule" and/or "path"`);
      }
    }
  }

  // allow-list: each entry is either a string literal or { pattern, flags? }
  if (cfg.allow && Array.isArray(cfg.allow)) {
    for (let i = 0; i < cfg.allow.length; i++) {
      const a = cfg.allow[i];
      if (typeof a === "string") continue;
      if (typeof a === "object" && a.pattern) {
        try { new RegExp(a.pattern, a.flags || ""); } catch (e) {
          errors.push(`allow[${i}]: invalid regex "${a.pattern}" — ${e.message}`);
        }
        continue;
      }
      errors.push(`allow[${i}]: must be a string or { pattern, flags? }`);
    }
  }

  // ruleOverrides: { "rule-name": { enabled?, severity?, confidence?, description? } }
  if (cfg.ruleOverrides && typeof cfg.ruleOverrides === "object") {
    for (const [rule, ov] of Object.entries(cfg.ruleOverrides)) {
      if (typeof ov !== "object") {
        errors.push(`ruleOverrides.${rule}: must be an object`);
        continue;
      }
      if (ov.enabled !== undefined && typeof ov.enabled !== "boolean") {
        errors.push(`ruleOverrides.${rule}.enabled: expected boolean, got ${ov.enabled}`);
      }
      if (ov.severity && !["critical", "high", "medium", "low"].includes(ov.severity)) {
        errors.push(`ruleOverrides.${rule}.severity: expected critical|high|medium|low, got "${ov.severity}"`);
      }
      if (ov.confidence !== undefined && (typeof ov.confidence !== "number" || ov.confidence < 0 || ov.confidence > 1)) {
        errors.push(`ruleOverrides.${rule}.confidence: expected number 0-1, got ${ov.confidence}`);
      }
    }
  }

  if (cfg.customRules && Array.isArray(cfg.customRules)) {
    for (let i = 0; i < cfg.customRules.length; i++) {
      const cr = cfg.customRules[i];
      if (!cr.name) errors.push(`customRules[${i}]: missing "name"`);
      if (!cr.pattern) errors.push(`customRules[${i}]: missing "pattern"`);
      if (cr.pattern) {
        try { new RegExp(cr.pattern); } catch (e) {
          errors.push(`customRules[${i}]: invalid regex "${cr.pattern}" — ${e.message}`);
        }
      }
      if (cr.confidence !== undefined && (typeof cr.confidence !== "number" || cr.confidence < 0 || cr.confidence > 1)) {
        errors.push(`customRules[${i}].confidence: expected number 0-1, got ${cr.confidence}`);
      }
      if (cr.severity && !["critical", "high", "medium", "low"].includes(cr.severity)) {
        errors.push(`customRules[${i}].severity: expected critical|high|medium|low, got "${cr.severity}"`);
      }
    }
  }

  if (cfg.dashboard) {
    if (cfg.dashboard.port && (typeof cfg.dashboard.port !== "number" || cfg.dashboard.port < 1 || cfg.dashboard.port > 65535)) {
      errors.push(`dashboard.port: expected number 1-65535, got ${cfg.dashboard.port}`);
    }
    if (cfg.dashboard.auth && !VALID_AUTH.includes(cfg.dashboard.auth)) {
      errors.push(`dashboard.auth: expected "token" | "off", got "${cfg.dashboard.auth}". Default is "token" — set "off" explicitly to disable auth.`);
    }
  }

  if (cfg.proxy) {
    if (cfg.proxy.port && (typeof cfg.proxy.port !== "number" || cfg.proxy.port < 1 || cfg.proxy.port > 65535)) {
      errors.push(`proxy.port: expected number 1-65535, got ${cfg.proxy.port}`);
    }
    if (cfg.proxy.mode && !VALID_PROXY_MODES.includes(cfg.proxy.mode)) {
      errors.push(`proxy.mode: expected "off" | "warn" | "block" | "redact", got "${cfg.proxy.mode}"`);
    }
  }

  return errors;
}

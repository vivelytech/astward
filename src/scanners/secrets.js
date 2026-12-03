// src/scanners/secrets.js
// Built-in, dependency-free secret scanner. Works on ANY text file in ANY language.
// This is the always-available baseline so Astward does something useful even with
// nothing else installed.
//
// ── Confidence scoring ──────────────────────────────────────────────────────
// Each finding gets a `confidence` in [0,1]. High-confidence patterns (AWS keys,
// GitHub tokens, private key blocks) score 0.9+. Heuristic patterns that false-
// positive often (UUIDs, base64 blobs, generic assignments) score lower and can
// be filtered via `minConfidence` in config.
//
// ── Allow-list ──────────────────────────────────────────────────────────────
// `config.allow` is a list of literal strings or /regex/ patterns. Any finding
// whose matched value appears in the allow-list is dropped silently. Use this
// for test fixtures, example keys, and known-safe values like example.com URLs.
//
// ── Per-rule severity & confidence overrides ────────────────────────────────
// `config.ruleOverrides` can adjust the severity, confidence, or disable any
// built-in or custom rule by name. e.g.
//   { "heroku-key": { "enabled": false } }
//   { "jwt": { "confidence": 0.4 } }

// Built-in patterns. `confidence` reflects how reliably this regex matches a real
// secret vs. an innocuous string. Low-confidence rules should set `severity: "low"`.
const PATTERNS = [
  { rule: "aws-access-key", re: /\bAKIA[0-9A-Z]{16}\b/, desc: "AWS access key ID", severity: "critical", confidence: 0.97, fix: "Move to environment variable: process.env.AWS_ACCESS_KEY_ID" },
  { rule: "aws-secret-key", re: /\baws_secret_access_key\s*[=:]\s*['"]?[A-Za-z0-9/+=]{40}['"]?/i, desc: "AWS secret access key", severity: "critical", confidence: 0.95, fix: "Move to environment variable: process.env.AWS_SECRET_ACCESS_KEY" },
  { rule: "github-token", re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/, desc: "GitHub token", severity: "critical", confidence: 0.98, fix: "Move to environment variable: process.env.GITHUB_TOKEN" },
  { rule: "openai-key", re: /\bsk-[A-Za-z0-9]{20,}\b/, desc: "OpenAI-style API key", severity: "high", confidence: 0.85, fix: "Move to environment variable: process.env.OPENAI_API_KEY" },
  { rule: "anthropic-key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/, desc: "Anthropic API key", severity: "high", confidence: 0.92, fix: "Move to environment variable: process.env.ANTHROPIC_API_KEY" },
  { rule: "google-api-key", re: /\bAIza[0-9A-Za-z_-]{35}\b/, desc: "Google API key", severity: "high", confidence: 0.93, fix: "Move to environment variable: process.env.GOOGLE_API_KEY" },
  { rule: "slack-token", re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/, desc: "Slack token", severity: "medium", confidence: 0.9, fix: "Move to environment variable: process.env.SLACK_TOKEN" },
  { rule: "private-key-block", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/, desc: "Private key block", severity: "critical", confidence: 0.99, fix: "Store in a secrets manager or ~/.ssh/ with restricted permissions" },
  // generic-secret-assignment: confidence is contextual — boosted when the variable
  // name itself signals a credential (password/secret/token/api_key), lowered when
  // it's a generic word like "value" or "data".
  { rule: "generic-secret-assignment", re: /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token|bearer|client[_-]?secret)\s*[=:]\s*['"][^'"]{8,}['"]/i, desc: "Hardcoded credential assignment", severity: "high", confidence: 0.75, fix: "Move to environment variable or secrets manager" },
  { rule: "jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, desc: "JSON Web Token", severity: "medium", confidence: 0.7, fix: "Avoid hardcoding tokens; load from environment or config" },
  { rule: "stripe-key", re: /\b(?:sk|pk)_(?:test|live)_[A-Za-z0-9]{24,}\b/, desc: "Stripe API key", severity: "high", confidence: 0.95, fix: "Move to environment variable: process.env.STRIPE_SECRET_KEY" },
  { rule: "azure-connection-string", re: /AccountKey=[A-Za-z0-9+/=]{40,}/, desc: "Azure storage account key", severity: "high", confidence: 0.9, fix: "Use Azure Key Vault or environment variable for the connection string" },
  { rule: "database-url", re: /\b(postgresql|mysql|mongodb|redis):\/\/[^\s@]+:[^\s@]+@[^\s"']+/, desc: "Database URL with credentials", severity: "high", confidence: 0.85, fix: "Move to environment variable: process.env.DATABASE_URL" },
  // ⚠ High false-positive rate — matches any UUID. Default confidence is low;
  // disable via config.ruleOverrides["heroku-key"].enabled = false if too noisy.
  { rule: "heroku-key", re: /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i, desc: "Heroku-style API key (UUID)", severity: "low", confidence: 0.25, fix: "If this is an API key, move to environment variable" },
  { rule: "sendgrid-key", re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/, desc: "SendGrid API key", severity: "high", confidence: 0.95, fix: "Move to environment variable: process.env.SENDGRID_API_KEY" },
];

// Default minimum confidence to be reported. Tune via config.scanners.minConfidence.
const DEFAULT_MIN_CONFIDENCE = 0.3;

const PLACEHOLDER_RE = /(?:changeme|placeholder|replace[_-]?me|your[_-]?(?:api[_-]?)?(?:key|token|secret|password)|dummy|sample|fake|example[_-]?(?:key|token|secret)|^\$\{.+\}$|^<[^>]+>$|^([a-z0-9])\1{7,}$|^12345678)/i;
const TEST_FILE_RE = /(?:^|\/)(?:test|tests|__tests__|fixtures)\/|\.(?:test|spec)\.[^./]+$/i;

export function shannonEntropy(str) {
  if (!str || !str.length) return 0;
  const counts = Object.create(null);
  for (const ch of str) counts[ch] = (counts[ch] || 0) + 1;
  let ent = 0;
  for (const k of Object.keys(counts)) {
    const p = counts[k] / str.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function isPlaceholderValue(matched) {
  // Extract the RHS value inside quotes if assignment-like
  const rhs = matched.match(/[=:]\s*['"]?([^'"]+)['"]?$/);
  const val = (rhs ? rhs[1] : matched).trim();
  return PLACEHOLDER_RE.test(val);
}

const HIGH_ENTROPY_ASSIGN_RE = /\b[A-Za-z_][A-Za-z0-9_]{2,}\s*[=:]\s*['"]([A-Za-z0-9+/=_-]{24,})['"]/g;

// Extract the actual matched secret value from a line, for allow-list comparison.
// Falls back to the full line if extraction fails.
function extractMatch(line, re) {
  const m = line.match(re);
  if (!m) return line;
  return m[0];
}

// Check whether a value is allow-listed. Supports both literal strings and /pattern/ flags.
function isAllowed(value, allowList) {
  if (!allowList || !allowList.length) return false;
  for (const entry of allowList) {
    if (typeof entry === "string") {
      // literal substring match
      if (value.includes(entry)) return true;
    } else if (entry && entry.pattern) {
      // { pattern: "regex", flags: "i" }
      try {
        const re = new RegExp(entry.pattern, entry.flags || "i");
        if (re.test(value)) return true;
      } catch { /* invalid regex — skip */ }
    }
  }
  return false;
}

// Check whether a line has at least one match that is NOT allow-listed.
function hasUnallowedMatch(line, re, allowList) {
  const gRe = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
  let matchedAny = false;
  let m;
  while ((m = gRe.exec(line)) !== null) {
    matchedAny = true;
    if (!isAllowed(m[0], allowList)) return true;
    if (m[0].length === 0) gRe.lastIndex++;
  }
  return false;
}

// Apply per-rule overrides from config.ruleOverrides[ruleName].
// Returns null if the rule is disabled, otherwise the (possibly mutated) pattern.
export function applyOverride(p, overrides) {
  if (!overrides) return p;
  const ov = overrides[p.rule];
  if (!ov) return p;
  if (ov.enabled === false) return null;
  return {
    ...p,
    severity: ov.severity || p.severity,
    confidence: typeof ov.confidence === "number" ? ov.confidence : p.confidence,
    desc: ov.description || p.desc,
  };
}

// scan a single string; returns array of findings with line numbers.
// options: { customRules, allow, ruleOverrides, minConfidence }
export function scanText(content, filename = "<input>", customRules = [], opts = {}) {
  const allowList = opts.allow || [];
  const ruleOverrides = opts.ruleOverrides || {};
  const minConfidence = typeof opts.minConfidence === "number" ? opts.minConfidence : DEFAULT_MIN_CONFIDENCE;

  const findings = [];
  const lines = content.split(/\r?\n/);

  // ── Built-in patterns ────────────────────────────────────────────────────
  for (const p of PATTERNS) {
    const effective = applyOverride(p, ruleOverrides);
    if (!effective) continue;

    lines.forEach((line, i) => {
      // Inline suppression: astward:ignore or astward:ignore <rule>
      if (/\bastward:ignore\b/.test(line)) {
        const m = line.match(/\bastward:ignore\s+([a-z0-9][a-z0-9_-]*)/i);
        if (!m || m[1] === effective.rule) return; // suppressed
      }
      if (!effective.re.test(line)) return;
      if (!hasUnallowedMatch(line, effective.re, allowList)) return;

      const matched = extractMatch(line, effective.re);
      let confidence = effective.confidence ?? 0.7;
      if (effective.rule === "generic-secret-assignment") {
        if (isPlaceholderValue(matched)) confidence = Math.min(confidence, 0.15);
        else if (TEST_FILE_RE.test(filename)) confidence = Math.min(confidence, 0.25);
      }
      if (confidence < minConfidence) return;

      findings.push({
        scanner: "secrets",
        rule: effective.rule,
        description: effective.desc,
        file: filename,
        line: i + 1,
        // never store the raw secret in the log — redact it
        snippet: redact(line.trim()),
        severity: effective.severity || "high",
        confidence,
        fix: effective.fix || null,
      });
    });
  }

  // ── High-entropy credential assignment (catches proprietary keys) ────────
  const entropyRule = applyOverride(
    {
      rule: "high-entropy-secret",
      desc: "High-entropy string assigned to variable (possible secret)",
      severity: "medium",
      confidence: 0.65,
      fix: "If this is a credential or signing secret, move it to an environment variable",
    },
    ruleOverrides
  );
  if (entropyRule) {
    lines.forEach((line, i) => {
      if (/\bastward:ignore\b/.test(line)) {
        const m = line.match(/\bastward:ignore\s+([a-z0-9][a-z0-9_-]*)/i);
        if (!m || m[1] === entropyRule.rule) return;
      }
      HIGH_ENTROPY_ASSIGN_RE.lastIndex = 0;
      let m;
      while ((m = HIGH_ENTROPY_ASSIGN_RE.exec(line)) !== null) {
        const val = m[1];
        // Skip paths/URLs/UUIDs/hex digests and lines already caught by a higher-confidence rule
        if (val.includes("/") && !val.includes("+") && !val.includes("=")) continue;
        if (/^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(val)) continue;
        if (/^[0-9a-f]{24,}$/i.test(val)) continue;
        if (isAllowed(val, allowList) || isPlaceholderValue(val)) continue;
        if (shannonEntropy(val) < 3.8) continue;
        if (findings.some((f) => f.line === i + 1 && f.confidence >= 0.7)) break;

        const confidence = TEST_FILE_RE.test(filename) ? Math.min(entropyRule.confidence, 0.25) : entropyRule.confidence;
        if (confidence < minConfidence) continue;

        findings.push({
          scanner: "secrets",
          rule: entropyRule.rule,
          description: entropyRule.desc,
          file: filename,
          line: i + 1,
          snippet: redact(line.trim()),
          severity: entropyRule.severity,
          confidence,
          fix: entropyRule.fix,
        });
        break;
      }
    });
  }

  // ── Custom rules from config ─────────────────────────────────────────────
  for (const cr of customRules || []) {
    const effective = applyOverride(
      {
        rule: cr.name,
        re: null, // compiled below
        desc: cr.description || cr.name,
        severity: cr.severity || "high",
        confidence: typeof cr.confidence === "number" ? cr.confidence : 0.8,
        fix: cr.fix || null,
      },
      ruleOverrides
    );
    if (!effective) continue;

    let re;
    try { re = new RegExp(cr.pattern, "i"); } catch { continue; /* invalid regex — skip */ }

    lines.forEach((line, i) => {
      if (/\bastward:ignore\b/.test(line)) {
        const m = line.match(/\bastward:ignore\s+([a-z0-9][a-z0-9_-]*)/i);
        if (!m || m[1] === effective.rule) return;
      }
      if (!re.test(line)) return;
      if (!hasUnallowedMatch(line, re, allowList)) return;

      const confidence = effective.confidence ?? 0.8;
      if (confidence < minConfidence) return;

      findings.push({
        scanner: "secrets",
        rule: effective.rule,
        description: effective.desc,
        file: filename,
        line: i + 1,
        snippet: redact(line.trim()),
        severity: effective.severity || "high",
        confidence,
        fix: effective.fix || null,
      });
    });
  }

  return findings;
}

function redact(line) {
  if (line.length <= 12) return "****";
  return line.slice(0, 6) + "…[redacted]…" + line.slice(-4);
}

// Exposed for `astward test-rules` and the dashboard.
export { PATTERNS, DEFAULT_MIN_CONFIDENCE, isAllowed, extractMatch };

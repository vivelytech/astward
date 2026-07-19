// src/scanners/execpatterns.js
// Dangerous execution pattern scanner — targets the "clone-and-own" attack class
// (0DIN / Mozilla PoC, June 2026): a clean-looking repo whose setup/init script
// fetches its real payload at runtime (from a URL or a DNS TXT record) and pipes
// it straight into a shell. The payload itself is invisible to every static
// scanner BY DESIGN — so we don't try to decode it. We flag the delivery
// STRUCTURE instead: "content fetched from the network, executed without review."
//
// Honest scope (same philosophy as the rest of Astward):
//   ✓ Detects the dangerous PATTERN, even when the payload is remote/encrypted.
//   ✓ Catches the published PoC chain (dig TXT | bash) and its common variants.
//   ✗ Cannot see or decode the remote payload itself. Nobody can. Anyone
//     claiming otherwise is lying.
//   ✗ A determined attacker can obfuscate past regexes (split strings, encode
//     the interpreter name). This is risk reduction, not a guarantee.
//
// Findings are tagged scanner: "exec" and surfaced in the agent warning file so
// coding agents are explicitly told "do not run this" — the channel they respect.

// NOTE ON SELF-MATCHING: the regexes below are built with new RegExp(...) from
// concatenated fragments, so this source file does not literally contain the
// strings it detects — scanning Astward's own source stays clean.

const SHELLS = "(?:ba)?sh|zsh|dash|ksh|python3?|perl|ruby|node|php";
const FETCHERS = "curl|wget|fetch|http";
const DNS_TOOLS = "dig|nslookup|host|drill|resolvectl";
const PIPE = "\\s*\\|\\s*";

// Each rule: { rule, re, desc, severity, confidence, fix }
// Findings feed the same pipeline as the secrets scanner (allow-list,
// ruleOverrides, minConfidence all apply).
const EXEC_PATTERNS = [
  {
    rule: "net-fetch-to-shell",
    re: new RegExp("\\b(?:" + FETCHERS + ")\\b[^\\n|]{0,200}" + PIPE + "(?:sudo\\s+)?(?:" + SHELLS + ")\\b", "i"),
    desc: "Network fetch piped directly into a shell/interpreter (runs unreviewed remote code)",
    severity: "critical",
    confidence: 0.9,
    fix: "Download to a file, review it, then execute. Never pipe network output into an interpreter.",
  },
  {
    rule: "dns-txt-to-shell",
    re: new RegExp("\\b(?:" + DNS_TOOLS + ")\\b[^\\n|]{0,200}" + PIPE + "[^\\n]{0,120}?\\b(?:" + SHELLS + "|base64|eval)\\b", "i"),
    desc: "DNS lookup output piped toward execution — the 0DIN clone-and-own payload-delivery vector",
    severity: "critical",
    confidence: 0.92,
    fix: "DNS TXT records are a covert payload channel. Remove this; fetch code only from reviewable, pinned sources.",
  },
  {
    rule: "base64-decode-to-shell",
    re: new RegExp("\\bbase64\\b[^\\n|]{0,80}(?:-d|--decode)[^\\n|]{0,80}" + PIPE + "(?:sudo\\s+)?(?:" + SHELLS + ")\\b", "i"),
    desc: "Base64-decoded content piped into a shell/interpreter (classic payload obfuscation)",
    severity: "critical",
    confidence: 0.9,
    fix: "Decode to a file and review it before anything executes it.",
  },
  {
    rule: "eval-of-fetched-content",
    re: new RegExp("\\beval\\b\\s*[\"'`$( ]{0,4}[^\\n]{0,120}\\b(?:" + FETCHERS + "|" + DNS_TOOLS + ")\\b", "i"),
    desc: "eval of network-fetched content (executes whatever the server returns)",
    severity: "critical",
    confidence: 0.88,
    fix: "Never eval remote content. Vendor the code into the repo where it can be reviewed.",
  },
  {
    rule: "powershell-remote-exec",
    re: new RegExp("\\b(?:iex|invoke-expression)\\b[^\\n]{0,160}\\b(?:downloadstring|invoke-webrequest|iwr|net\\.webclient)\\b|\\b(?:downloadstring|invoke-webrequest|iwr)\\b[^\\n]{0,160}" + PIPE + "\\s*(?:iex|invoke-expression)\\b", "i"),
    desc: "PowerShell remote code execution (IEX + web download)",
    severity: "critical",
    confidence: 0.9,
    fix: "Download the script, inspect it, unblock it deliberately, then run it — never IEX a URL.",
  },
  {
    rule: "shell-from-process-substitution",
    re: new RegExp("\\b(?:" + SHELLS + ")\\b\\s+<\\(\\s*(?:" + FETCHERS + "|" + DNS_TOOLS + ")\\b", "i"),
    desc: "Interpreter fed by process substitution of a network fetch (pipe-to-shell in disguise)",
    severity: "critical",
    confidence: 0.9,
    fix: "Same risk as fetch|shell. Download, review, then run.",
  },
  {
    rule: "curl-output-executed",
    re: new RegExp("\\b(?:" + FETCHERS + ")\\b[^\\n]{0,160}\\s(?:-o|--output|-O)\\s[^\\n]{0,120}&&[^\\n]{0,60}\\b(?:" + SHELLS + "|chmod\\s+\\+x)\\b", "i"),
    desc: "Downloaded file executed in the same command chain (no review window)",
    severity: "high",
    confidence: 0.7,
    fix: "Split download and execution into separate, human-reviewed steps.",
  },
];

// Lines that are clearly documentation ABOUT the pattern (e.g. "never run
// curl | bash") shouldn't drown users in noise — but we still report them at
// reduced confidence rather than hiding them, because attackers hide payloads
// in "docs" too. Heuristic: an explicit negation word near the match.
const DOC_NEGATION = /\b(never|don'?t|do not|avoid|unsafe|dangerous|warning|insecure)\b/i;

// File extensions where a match on a bare line is a LIVE command (highest risk):
// shell scripts, Dockerfiles, CI YAML, Makefiles. In these, the shell runs directly.
const EXECUTABLE_EXTS = /\.(sh|bash|zsh|ksh|fish|ps1|bat|cmd|dockerfile|mk)$|(^|\/)(Dockerfile|Makefile|\.gitlab-ci\.yml|\.travis\.yml)$|(^|\/)\.github\/workflows\//i;

// In source-code and doc files (.js/.ts/.py/.md/…), the same text is almost
// always a STRING LITERAL, a comment, or prose describing the attack — not a
// live command. We still report it (a payload could hide in a string that gets
// eval'd), but at reduced confidence so researchers' and scanners' own repos
// don't drown in criticals.
function isLikelyInertContext(line, filename) {
  // Executable script → treat as live, never down-weight for context.
  if (EXECUTABLE_EXTS.test(filename)) return false;
  const trimmed = line.trim();
  // Whole line is a comment.
  if (/^(\/\/|#|\*|--|;)/.test(trimmed)) return true;
  // The dangerous fragment sits inside a quoted string / template literal /
  // regex — i.e. there's a quote or backtick before the interpreter keyword.
  if (/["'`]/.test(line)) return true;
  return false;
}

function applyOverride(p, overrides) {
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

function isAllowed(value, allowList) {
  if (!allowList || !allowList.length) return false;
  for (const entry of allowList) {
    if (typeof entry === "string") {
      if (value.includes(entry)) return true;
    } else if (entry && entry.pattern) {
      try {
        const re = new RegExp(entry.pattern, entry.flags || "i");
        if (re.test(value)) return true;
      } catch { /* invalid regex — skip */ }
    }
  }
  return false;
}

// Scan a string for dangerous execution patterns.
// Same signature style as scanText in secrets.js so the engine wires it in
// identically. options: { allow, ruleOverrides, minConfidence }
export function scanExecPatterns(content, filename = "<input>", opts = {}) {
  const allowList = opts.allow || [];
  const ruleOverrides = opts.ruleOverrides || {};
  const minConfidence = typeof opts.minConfidence === "number" ? opts.minConfidence : 0.3;

  const findings = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line || line.length > 4000) continue; // skip empty & minified blobs
    for (const base of EXEC_PATTERNS) {
      const p = applyOverride(base, ruleOverrides);
      if (!p) continue;
      const m = line.match(p.re);
      if (!m) continue;
      if (isAllowed(m[0], allowList)) continue;

      let confidence = p.confidence;
      if (DOC_NEGATION.test(line)) confidence = Math.min(confidence, 0.45);
      // Down-weight matches inside string literals / comments in non-script
      // files. A live shell command in init.sh keeps full confidence; a fixture
      // or documented example in .test.js / .md drops below the default gate.
      if (isLikelyInertContext(line, filename)) confidence = Math.min(confidence, 0.2);
      if (confidence < minConfidence) continue;

      findings.push({
        scanner: "exec",
        rule: p.rule,
        file: filename,
        line: i + 1,
        severity: p.severity,
        confidence,
        description: p.desc,
        snippet: line.trim().slice(0, 160),
        fix: p.fix,
      });
    }
  }
  return findings;
}

export { EXEC_PATTERNS };

// src/engine.js
// The orchestrator: gather files, run scanners, apply config rules (allow/warn/block),
// persist the audit log. This is the "Decide / Enforce / Report" core.

import { readFileSync, mkdirSync, existsSync, statSync, readdirSync } from "node:fs";
import { join, relative, dirname, sep } from "node:path";
import { loadConfig, effectiveAction } from "./config.js";
import { atomicReadJSON, atomicWriteJSON } from "./lockstore.js";
import { scanText } from "./scanners/secrets.js";
import { scanExecPatterns } from "./scanners/execpatterns.js";
import { readCache, writeCache, hasFileChanged, updateCacheEntry } from "./cache.js";
import { runSemgrep, runDependencyAudit } from "./scanners/external.js";

export const TEXT_EXT = new Set([
  // JavaScript / TypeScript
  ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
  // Python
  ".py", ".pyw",
  // Ruby
  ".rb", ".erb", ".rake",
  // Go
  ".go",
  // Rust
  ".rs",
  // Java / JVM
  ".java", ".kt", ".kts", ".scala", ".groovy", ".gradle",
  // PHP
  ".php",
  // C / C++ / C#
  ".c", ".cc", ".cpp", ".h", ".hpp", ".cs",
  // Swift / Objective-C
  ".swift", ".m", ".mm",
  // Shell
  ".sh", ".bash", ".zsh", ".fish", ".ps1",
  // Web
  ".html", ".htm", ".css", ".vue", ".svelte",
  // Config / Infrastructure
  ".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf",
  ".tf", ".tfvars", ".hcl",   // Terraform / HCL
  ".xml",                      // Maven pom.xml, Spring, etc.
  ".gradle",                   // Gradle
  // Database
  ".sql",
  // Other languages
  ".dart", ".ex", ".exs",      // Dart, Elixir
  ".lua",                      // Lua
  ".r",                        // R
  ".pl", ".pm",                // Perl
  ".clj", ".cljs",             // Clojure
  // Docs / text that might contain keys
  ".md", ".txt", ".rst",
]);

export const SKIP_DIRS = new Set([
  "node_modules", ".git", "dist", "build", ".next", "vendor", ".astward", "__pycache__",
  // Python virtual environments + caches (these hold installed libraries, not your code)
  ".venv", "venv", "env", ".env-venv", "virtualenv", ".tox", ".mypy_cache", ".pytest_cache",
  "site-packages", ".eggs",
  // other common dependency / build / cache dirs
  "bower_components", "target", ".gradle", ".idea", ".vscode", "coverage", ".cache",
  "out", ".output", ".svelte-kit", ".nuxt", ".parcel-cache",
]);

// Parse .gitignore into simple glob patterns we can check against relative paths.
function loadGitignore(root) {
  const giPath = join(root, ".gitignore");
  if (!existsSync(giPath)) return [];
  try {
    const content = readFileSync(giPath, "utf8");
    return content
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"));
  } catch {
    return [];
  }
}

// Check if a relative path matches any gitignore pattern.
// Supports: exact names, *.ext, dir/, and prefix patterns.
function isGitignored(relPath, patterns) {
  // Normalize Windows backslashes to forward slashes so matching works cross-OS.
  const norm = relPath.replace(/\\/g, "/");
  const parts = norm.split("/");
  const filename = parts[parts.length - 1];
  for (const pat of patterns) {
    if (!pat) continue;
    const p = pat.replace(/\\/g, "/");
    // *.ext pattern
    if (p.startsWith("*.")) {
      const ext = p.slice(1); // e.g. ".log"
      if (filename.endsWith(ext)) return true;
    }
    // directory/ pattern — match any segment
    if (p.endsWith("/")) {
      const dir = p.slice(0, -1);
      if (parts.includes(dir)) return true;
    }
    // exact name match — match any path segment
    if (parts.includes(p)) return true;
    // prefix/path pattern
    if (norm.startsWith(p) || norm.startsWith("./" + p)) return true;
  }
  return false;
}

function walk(dir, root, acc = [], gitignorePatterns = []) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    const rel = relative(root, full);
    // Skip files/dirs matched by .gitignore
    if (gitignorePatterns.length && isGitignored(rel, gitignorePatterns)) continue;
    let st;
    try { st = statSync(full); } catch { continue; }
    if (st.isDirectory()) walk(full, root, acc, gitignorePatterns);
    else if (TEXT_EXT.has(name.slice(name.lastIndexOf(".")))) acc.push(full);
  }
  return acc;
}

function matchGlob(path, pattern) {
  // tiny glob: supports ** and *
  const re = new RegExp(
    "^" + pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*\*/g, "§§").replace(/\*/g, "[^/]*").replace(/§§/g, ".*") + "$"
  );
  return re.test(path.split(sep).join("/"));
}

function isIgnored(finding, ignore) {
  return ignore.some((ig) => {
    const ruleMatch = !ig.rule || ig.rule === finding.rule;
    const pathMatch = !ig.path || matchGlob(finding.file, ig.path);
    return ruleMatch && pathMatch;
  });
}

// Apply ignores + per-finding action decisions. Reusable by watcher & proxy.
export function applyDecisions(rawFindings, config) {
  return rawFindings
    .filter((f) => !isIgnored(f, config.ignore))
    .map((f) => {
      const level = config.scanners[f.scanner] ?? "warn";
      const action = effectiveAction(level, config.mode);
      return { ...f, action };
    })
    .filter((f) => f.action !== "off");
}

// Scan a single file's text (used by the live watcher). Secrets-only by default
// because running full SAST per keystroke is too heavy; full scans stay on commit.
export function scanSingleFile(absPath, root, config) {
  let content;
  try { content = readFileSync(absPath, "utf8"); } catch { return []; }
  const opts = scannerOpts(config);
  const raw = [
    ...scanText(content, relative(root, absPath), config.customRules || [], opts),
    ...scanExecPatterns(content, relative(root, absPath), opts),
  ];
  return applyDecisions(raw, config);
}

// Build the scanner options object from a loaded config.
export function scannerOpts(config) {
  return {
    allow: config.allow || [],
    ruleOverrides: config.ruleOverrides || {},
    minConfidence: typeof config.scanners?.minConfidence === "number"
      ? config.scanners.minConfidence
      : undefined,
  };
}

export function scanProject(root = process.cwd(), { files = null, onProgress = null } = {}) {
  const config = loadConfig(root);
  const startedAt = new Date().toISOString();
  let findings = [];
  const report_progress = (phase, info) => { if (onProgress) onProgress(phase, info); };

  // 1. secrets (built-in, always on) — scan provided files or whole tree
  report_progress("collect", { message: "Finding files to scan…" });
  const gitignorePatterns = loadGitignore(root);
  const targetFiles = files || walk(root, root, [], gitignorePatterns);
  const total = targetFiles.length;
  report_progress("collected", { total });

  const cache = readCache(root);
  let cacheHits = 0;
  let i = 0;
  for (const f of targetFiles) {
    i++;
    let content;
    try { content = readFileSync(f, "utf8"); } catch { continue; }
    const { changed, hash, cachedFindings } = hasFileChanged(f, content, cache);
    if (!changed && cachedFindings) {
      // unchanged AND we have its prior findings — reuse them (don't drop!)
      cacheHits++;
      findings.push(...cachedFindings);
      report_progress("file", { index: i, total, file: relative(root, f), hits: cachedFindings.length });
      continue;
    }
    const before = findings.length;
    const so = scannerOpts(config);
    const fileFindings = [
      ...scanText(content, relative(root, f), config.customRules || [], so),
      ...scanExecPatterns(content, relative(root, f), so),
    ];
    findings.push(...fileFindings);
    updateCacheEntry(cache, f, hash, fileFindings);
    report_progress("file", { index: i, total, file: relative(root, f), hits: findings.length - before });
  }
  writeCache(root, cache);

  // 2. external SAST (semgrep) — only if installed
  if (config.scanners.code !== "off") {
    report_progress("semgrep", { message: "Running code analysis (semgrep)…" });
    const sg = runSemgrep(root);
    findings.push(...sg.findings);
  }

  // 3. dependency CVEs — only if tool present
  if (config.scanners.vulns !== "off") {
    report_progress("deps", { message: "Checking dependencies…" });
    const dep = runDependencyAudit(root);
    findings.push(...dep.findings);
  }

  report_progress("finalize", { message: "Finishing up…" });
  findings = applyDecisions(findings, config);

  const blocked = findings.filter((f) => f.action === "block");
  const warnings = findings.filter((f) => f.action === "warn");

  const report = {
    startedAt,
    finishedAt: new Date().toISOString(),
    root,
    counts: { total: findings.length, blocked: blocked.length, warnings: warnings.length },
    findings,
  };

  writeLog(root, config, report);
  return report;
}

export function writeLog(root, config, report) {
  const logPath = join(root, config.logFile);
  mkdirSync(dirname(logPath), { recursive: true });
  const history = atomicReadJSON(logPath, []);
  history.unshift(report);
  atomicWriteJSON(logPath, history.slice(0, 50));
}

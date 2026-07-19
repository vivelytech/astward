// src/scanners/external.js
// Adapters for industry-standard scanners. The whole point: don't reinvent detection,
// orchestrate proven engines. If a tool isn't installed, we SKIP gracefully (never crash).
// This is how Astward covers "any language" — semgrep & friends are already multi-language.

import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

function has(cmd) {
  try {
    execFileSync(process.platform === "win32" ? "where" : "which", [cmd], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

// SAST via semgrep (multi-language). Returns normalized findings or [] if unavailable.
export function runSemgrep(root) {
  if (!has("semgrep")) return { available: false, findings: [] };
  try {
    const out = execFileSync(
      "semgrep",
      ["--config", "auto", "--json", "--quiet", "--exclude", ".venv", "--exclude", "venv", "--exclude", "env", "--exclude", "node_modules", "--exclude", "site-packages", "--exclude", "dist", "--exclude", "build", root],
      { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }
    );
    const data = JSON.parse(out);
    const findings = (data.results || []).map((r) => ({
      scanner: "code",
      rule: r.check_id,
      description: r.extra?.message || r.check_id,
      file: r.path,
      line: r.start?.line ?? 0,
      severity: (r.extra?.severity || "warning").toLowerCase(),
    }));
    return { available: true, findings };
  } catch (e) {
    // semgrep exits non-zero when it finds things; still try to parse stdout
    try {
      const data = JSON.parse(e.stdout || "{}");
      const findings = (data.results || []).map((r) => ({
        scanner: "code",
        rule: r.check_id,
        description: r.extra?.message || r.check_id,
        file: r.path,
        line: r.start?.line ?? 0,
        severity: (r.extra?.severity || "warning").toLowerCase(),
      }));
      return { available: true, findings };
    } catch {
      return { available: true, findings: [], error: e.message };
    }
  }
}

// Dependency CVE scan. Auto-detects ecosystem by lockfile presence.
// Supports: Node.js, Python, Go, Rust, Ruby, PHP.
// Every adapter skips gracefully if the tool is not installed — never crashes.
export function runDependencyAudit(root) {
  const findings = [];
  // Node
  if (has("npm") && existsSync(join(root, "package-lock.json"))) {
    try {
      const out = execFileSync("npm", ["audit", "--json"], { cwd: root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });
      const data = JSON.parse(out);
      const vulns = data.vulnerabilities || {};
      for (const [name, v] of Object.entries(vulns)) {
        findings.push({
          scanner: "vulns",
          rule: `npm:${name}`,
          description: `${v.severity} severity vulnerability in dependency "${name}"`,
          file: "package.json",
          line: 0,
          severity: v.severity || "moderate",
        });
      }
    } catch (e) {
      try {
        const data = JSON.parse(e.stdout || "{}");
        const vulns = data.vulnerabilities || {};
        for (const [name, v] of Object.entries(vulns)) {
          findings.push({
            scanner: "vulns",
            rule: `npm:${name}`,
            description: `${v.severity} severity vulnerability in dependency "${name}"`,
            file: "package.json",
            line: 0,
            severity: v.severity || "moderate",
          });
        }
      } catch {
        /* ignore */
      }
    }
  }
  // Python
  if (has("pip-audit") && (existsSync(join(root, "requirements.txt")) || existsSync(join(root, "pyproject.toml")) || existsSync(join(root, "Pipfile")))) {
    const pip = runPipAudit(root);
    findings.push(...pip.findings);
  }

  // Go
  if (existsSync(join(root, "go.mod"))) {
    const go = runGovulncheck(root);
    findings.push(...go.findings);
  }

  // Rust
  if (existsSync(join(root, "Cargo.lock"))) {
    const rust = runCargoAudit(root);
    findings.push(...rust.findings);
  }

  // Ruby
  if (existsSync(join(root, "Gemfile.lock"))) {
    const ruby = runBundlerAudit(root);
    findings.push(...ruby.findings);
  }

  // PHP
  if (existsSync(join(root, "composer.lock"))) {
    const php = runComposerAudit(root);
    findings.push(...php.findings);
  }

  return { available: true, findings };
}

// ── Go: govulncheck ───────────────────────────────────────────────────────
// Install: go install golang.org/x/vuln/cmd/govulncheck@latest
function runGovulncheck(root) {
  if (!has("govulncheck")) return { available: false, findings: [] };
  try {
    // govulncheck exits non-zero when vulns are found; capture stdout either way
    let out = "";
    try {
      out = execFileSync("govulncheck", ["-json", "./..."], {
        cwd: root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024,
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (e) { out = e.stdout || ""; }

    const findings = [];
    const seen = new Set();
    for (const line of out.split("\n")) {
      if (!line.trim()) continue;
      try {
        const obj = JSON.parse(line);
        const finding = obj.message?.finding;
        if (finding?.osv && !seen.has(finding.osv)) {
          seen.add(finding.osv);
          const mod = finding.trace?.[0]?.module || "unknown";
          findings.push({
            scanner: "vulns",
            rule: `go:${finding.osv}`,
            description: `Go vulnerability ${finding.osv} in module "${mod}"`,
            file: "go.mod",
            line: 0,
            severity: "high",
          });
        }
      } catch { /* skip non-JSON lines */ }
    }
    return { available: true, findings };
  } catch {
    return { available: true, findings: [] };
  }
}

// ── Rust: cargo audit ────────────────────────────────────────────────────
// Install: cargo install cargo-audit
function runCargoAudit(root) {
  if (!has("cargo")) return { available: false, findings: [] };
  let out = "";
  try {
    out = execFileSync("cargo", ["audit", "--json"], {
      cwd: root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (e) { out = e.stdout || ""; }
  try {
    const data = JSON.parse(out);
    const list = data.vulnerabilities?.list || [];
    return {
      available: true,
      findings: list.map((v) => ({
        scanner: "vulns",
        rule: `cargo:${v.advisory?.id || "unknown"}`,
        description: `${v.advisory?.severity || "moderate"} vulnerability in Rust crate "${v.advisory?.package || "unknown"}" — ${v.advisory?.title || "see cargo audit"}`,
        file: "Cargo.lock",
        line: 0,
        severity: (v.advisory?.severity || "moderate").toLowerCase(),
      })),
    };
  } catch {
    return { available: true, findings: [] };
  }
}

// ── Ruby: bundler-audit ──────────────────────────────────────────────────
// Install: gem install bundler-audit
function runBundlerAudit(root) {
  const cmd = has("bundle-audit") ? "bundle-audit" : has("bundler-audit") ? "bundler-audit" : null;
  if (!cmd) return { available: false, findings: [] };
  let out = "";
  try {
    // exit 0 = no vulnerabilities found
    execFileSync(cmd, ["check", "--update"], {
      cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
    });
    return { available: true, findings: [] };
  } catch (e) {
    out = e.stdout || "";
  }
  const findings = [];
  // Text output has blocks separated by blank lines; each block has Name/CVE/Title
  const blocks = out.split(/\n(?=Name:)/);
  for (const block of blocks) {
    const name  = (block.match(/^Name:\s*(.+)$/m)  || [])[1]?.trim();
    const cve   = (block.match(/^CVE:\s*(.+)$/m)   || [])[1]?.trim()
               || (block.match(/^GHSA:\s*(.+)$/m)  || [])[1]?.trim()
               || "unknown";
    const title = (block.match(/^Title:\s*(.+)$/m) || [])[1]?.trim() || "";
    if (name) {
      findings.push({
        scanner: "vulns",
        rule: `ruby:${cve}`,
        description: `Vulnerability ${cve} in Ruby gem "${name}"${title ? " — " + title : ""}`,
        file: "Gemfile.lock",
        line: 0,
        severity: "high",
      });
    }
  }
  return { available: true, findings };
}

// ── PHP: composer audit ──────────────────────────────────────────────────
// Available in Composer >= 2.4 (no extra install needed)
function runComposerAudit(root) {
  if (!has("composer")) return { available: false, findings: [] };
  let out = "";
  try {
    out = execFileSync("composer", ["audit", "--format=json", "--no-interaction"], {
      cwd: root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (e) { out = e.stdout || ""; }
  try {
    const data = JSON.parse(out);
    const findings = [];
    for (const [pkg, advisories] of Object.entries(data.advisories || {})) {
      for (const adv of (Array.isArray(advisories) ? advisories : [])) {
        findings.push({
          scanner: "vulns",
          rule: `php:${adv.advisoryId || adv.cve || "unknown"}`,
          description: `${adv.severity || "moderate"} vulnerability in PHP package "${pkg}" — ${adv.title || ""}`,
          file: "composer.lock",
          line: 0,
          severity: (adv.severity || "moderate").toLowerCase(),
        });
      }
    }
    return { available: true, findings };
  } catch {
    return { available: true, findings: [] };
  }
}

// Python dependency CVE scan via pip-audit.
function runPipAudit(root) {
  if (!has("pip-audit")) return { available: false, findings: [] };
  try {
    const out = execFileSync("pip-audit", ["--format", "json"], {
      cwd: root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024,
      stdio: ["ignore", "pipe", "ignore"],
    });
    const data = JSON.parse(out);
    const findings = (data.dependencies || []).flatMap((dep) =>
      (dep.vulns || []).map((v) => ({
        scanner: "vulns",
        rule: `pip:${dep.name}`,
        description: `${v.severity || "moderate"} severity vulnerability in Python dependency "${dep.name}" (${v.id || "unknown"})`,
        file: "requirements.txt",
        line: 0,
        severity: v.severity || "moderate",
      }))
    );
    return { available: true, findings };
  } catch (e) {
    try {
      const data = JSON.parse(e.stdout || "{}");
      const findings = (data.dependencies || []).flatMap((dep) =>
        (dep.vulns || []).map((v) => ({
          scanner: "vulns",
          rule: `pip:${dep.name}`,
          description: `${v.severity || "moderate"} severity vulnerability in Python dependency "${dep.name}" (${v.id || "unknown"})`,
          file: "requirements.txt",
          line: 0,
          severity: v.severity || "moderate",
        }))
      );
      return { available: true, findings };
    } catch {
      return { available: true, findings: [], error: e.message };
    }
  }
}

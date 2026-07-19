// src/test-rules.js
// `astward test-rules <fixtures-dir>` — run your custom rules + built-in patterns
// against fixture files and report which rules fire on which lines, with confidence.
// Designed for safe testing: you write fixture files that contain example keys (real
// or fake), and test-rules tells you whether your config actually catches them.
//
// Fixture format: any text file. Lines starting with `# expect:` declare which
// rules SHOULD fire on the next non-comment line. Test-rules checks that those
// expectations are met.
//
// Example fixture (fixtures/company-keys.txt):
//   # expect: company-api-key
//   api_key = "COMPANY-KEY-abcdefghij1234567890"
//   # expect: aws-access-key
//   AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # safe — example value
//   # no expect — this line should NOT fire
//   user_id = "550e8400-e29b-41d4-a716-446655440000"

import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, relative, extname } from "node:path";
import { scanText, PATTERNS } from "./scanners/secrets.js";
import { loadConfig } from "./config.js";
import c from "./colors.js";

const TEXT_EXT = new Set([
  ".txt", ".js", ".ts", ".py", ".rb", ".go", ".rs", ".java",
  ".json", ".yml", ".yaml", ".env", ".md", ".sh", ".config",
]);

function walkFixtures(dir, acc = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    let st;
    try { st = statSync(full); } catch { continue; }
    if (st.isDirectory()) walkFixtures(full, acc);
    else if (TEXT_EXT.has(extname(name))) acc.push(full);
  }
  return acc;
}

// Parse a fixture file: returns { lines, expectations: [{ lineNum, rules: [...] }] }
function parseFixture(content) {
  const lines = content.split(/\r?\n/);
  const expectations = []; // { lineNum, rules: ["rule-name", ...] }
  let pending = null;

  lines.forEach((line, i) => {
    const expectMatch = line.match(/^\s*#\s*expect\s*:\s*(.*)$/i);
    if (expectMatch) {
      const rules = expectMatch[1].split(",").map(s => s.trim()).filter(Boolean);
      pending = rules;
      return;
    }
    const noExpectMatch = line.match(/^\s*#\s*no\s+expect\b/i);
    if (noExpectMatch) {
      pending = "none"; // special: this line should NOT fire any rule
      return;
    }
    if (pending) {
      expectations.push({
        lineNum: i + 1,
        rules: pending === "none" ? [] : pending,
        negative: pending === "none",
      });
      pending = null;
    }
  });

  return { lines, expectations };
}

export function runTestRules(root, fixturesDir) {
  const config = loadConfig(root);
  const absDir = join(root, fixturesDir);

  if (!existsSync(absDir)) {
    return { ok: false, error: `Fixtures directory not found: ${fixturesDir}` };
  }
  const st = statSync(absDir);
  if (!st.isDirectory()) {
    return { ok: false, error: `Not a directory: ${fixturesDir}` };
  }

  const files = walkFixtures(absDir);
  if (!files.length) {
    return { ok: false, error: `No fixture files found in ${fixturesDir} (supported: ${[...TEXT_EXT].join(", ")})` };
  }

  const results = [];
  let totalExpectations = 0;
  let passed = 0;
  let failed = 0;

  for (const file of files) {
    let content;
    try { content = readFileSync(file, "utf8"); } catch { continue; }
    const relFile = relative(root, file);
    const { expectations } = parseFixture(content);

    // Run the scanner over the file
    const findings = scanText(
      content,
      relFile,
      config.customRules || [],
      {
        allow: [],          // ignore allow-list for test-rules — we want to see everything
        ruleOverrides: config.ruleOverrides || {},
        minConfidence: 0,   // report all findings regardless of confidence
      }
    );

    // Group findings by line number
    const findingsByLine = {};
    for (const f of findings) {
      findingsByLine[f.line] = findingsByLine[f.line] || [];
      findingsByLine[f.line].push(f);
    }

    const fileResults = {
      file: relFile,
      expectations: [],
      unexpected: [],
    };

    for (const exp of expectations) {
      totalExpectations++;
      const fired = (findingsByLine[exp.lineNum] || []).map(f => f.rule);

      if (exp.negative) {
        // "no expect" — no rules should fire on this line
        if (fired.length === 0) {
          passed++;
          fileResults.expectations.push({ ...exp, fired: [], pass: true });
        } else {
          failed++;
          fileResults.expectations.push({
            ...exp,
            fired,
            pass: false,
            message: `Expected NO findings, but got: ${fired.join(", ")}`,
          });
        }
        continue;
      }

      // Check each expected rule fired
      const missing = exp.rules.filter(r => !fired.includes(r));
      const extra = fired.filter(r => !exp.rules.includes(r));

      if (missing.length === 0) {
        passed++;
        fileResults.expectations.push({
          ...exp,
          fired,
          pass: true,
          confidence: (findingsByLine[exp.lineNum] || []).map(f => f.confidence),
        });
      } else {
        failed++;
        fileResults.expectations.push({
          ...exp,
          fired,
          pass: false,
          message: `Expected: ${exp.rules.join(", ")}. Got: ${fired.length ? fired.join(", ") : "(none)"}. Missing: ${missing.join(", ")}`,
        });
      }

      // Note extra findings (informational, not a failure)
      if (extra.length) {
        fileResults.unexpected.push({
          lineNum: exp.lineNum,
          rules: extra,
        });
      }
    }

    // Also report findings on lines that had NO expectation (informational)
    const expectedLines = new Set(expectations.map(e => e.lineNum));
    for (const [lineNum, fs] of Object.entries(findingsByLine)) {
      if (!expectedLines.has(Number(lineNum))) {
        fileResults.unexpected.push({
          lineNum: Number(lineNum),
          rules: fs.map(f => f.rule),
        });
      }
    }

    results.push(fileResults);
  }

  return {
    ok: true,
    files: results,
    total: totalExpectations,
    passed,
    failed,
    customRulesCount: (config.customRules || []).length,
    overriddenRulesCount: Object.keys(config.ruleOverrides || {}).length,
    minConfidence: config.scanners?.minConfidence ?? 0.3,
  };
}

// Pretty-print the test-rules result for the CLI.
export function formatTestRulesResult(r) {
  if (!r.ok) {
    return `${c.yellow("  ⚠ " + r.error)}\n`;
  }

  const lines = [];
  lines.push(c.bold(`\n  Astward test-rules — ${r.files.length} fixture file(s)\n`));
  lines.push(c.dim(`  Config: ${r.customRulesCount} custom rule(s), ${r.overriddenRulesCount} override(s), minConfidence=${r.minConfidence}\n`));

  for (const file of r.files) {
    lines.push(`  ${c.bold(file.file)}`);
    for (const exp of file.expectations) {
      const icon = exp.pass ? c.green("✓") : c.red("✗");
      const ruleList = exp.negative ? "(no findings)" : exp.rules.join(", ");
      const firedList = exp.fired.length ? exp.fired.join(", ") : "—";
      lines.push(`    ${icon}  line ${exp.lineNum}  expected: ${ruleList}  fired: ${firedList}`);
      if (!exp.pass && exp.message) {
        lines.push(c.dim(`       ${exp.message}`));
      }
    }
    if (file.unexpected.length) {
      lines.push(c.dim(`    ${c.yellow("ℹ")}  ${file.unexpected.length} additional finding(s) on lines without expectations:`));
      for (const u of file.unexpected) {
        lines.push(c.dim(`       line ${u.lineNum}: ${u.rules.join(", ")}`));
      }
    }
    lines.push("");
  }

  const summary = r.failed === 0
    ? c.green(`  ✓ ${r.passed}/${r.total} expectations passed`)
    : c.red(`  ✗ ${r.passed}/${r.total} expectations passed, ${r.failed} failed`);
  lines.push(`  ${summary}\n`);

  return lines.join("\n");
}

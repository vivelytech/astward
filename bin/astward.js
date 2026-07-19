#!/usr/bin/env node
// bin/astward.js — the CLI. Commands: init, scan, dashboard, hook, install-hooks.

import { writeFileSync, readFileSync, existsSync, mkdirSync, chmodSync, rmSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { connect } from "node:net";
import { fileURLToPath } from "node:url";
import { scanProject } from "../src/engine.js";
import { startDashboard } from "../src/dashboard/server.js";
import { startWatcher } from "../src/watcher.js";
import { startProxy } from "../src/proxy.js";
import { startTransparentProxy } from "../src/transparent-proxy.js";
import { loadConfig, DEFAULT_CONFIG } from "../src/config.js";
import { alertOnReport } from "../src/alerts.js";
import { FEATURES, isEnabled } from "../src/features.js";
import { runOnboarding } from "../src/onboard.js";
import { exportReport, buildReport } from "../src/report.js";
import { run, startBg, stopBg, statusBg, isBgAlive } from "../src/runner.js";
import { detectPlatform, getTemplate, writeTemplate, PLATFORM_KEYS, PLATFORM_NAMES } from "../src/ci.js";
import { writeAgentWarning, quarantineSecrets, formatQuarantineDiff } from "../src/protect.js";
import { runTestRules, formatTestRulesResult } from "../src/test-rules.js";
import c from "../src/colors.js";
import { discoverMcpServers, flattenServers } from "../src/mcp/discover.js";
import { backupConfig, rewriteClaudeConfig, restoreAll, guardedList } from "../src/mcp/rewrite.js";
import { runStdioGateway } from "../src/mcp/gateway.js";

// Single source of truth for the version — always read from package.json so
// SARIF output, --version, and npm never drift apart.
const PKG_VERSION = (() => {
  try {
    const pkgPath = join(fileURLToPath(new URL("../package.json", import.meta.url)));
    return JSON.parse(readFileSync(pkgPath, "utf8")).version || "0.0.0";
  } catch {
    return "0.0.0";
  }
})();

// Check if something is listening on a port (i.e. the dashboard is up).
function isPortOpen(port, timeout = 300) {
  return new Promise((resolve) => {
    const sock = connect(port, "127.0.0.1");
    const done = (v) => { try { sock.destroy(); } catch {} resolve(v); };
    sock.setTimeout(timeout);
    sock.once("connect", () => done(true));
    sock.once("timeout", () => done(false));
    sock.once("error", () => done(false));
  });
}

const args = process.argv.slice(2);
const cmd = args[0];
const root = process.cwd();

// `astward --version` / `-v` — every CLI needs this for bug reports.
if (cmd === "--version" || cmd === "-v" || cmd === "version") {
  console.log(PKG_VERSION);
  process.exit(0);
}

function printReport(report) {
  console.log("");
  console.log(c.bold("  Astward scan complete"));
  console.log(c.dim(`  ${report.counts.total} findings · ${report.counts.blocked} blocked · ${report.counts.warnings} warnings`));
  console.log("");
  for (const f of report.findings) {
    const tag = f.action === "block" ? c.red("BLOCK") : c.yellow("WARN ");
    const sev = f.severity === "critical" ? c.red("[CRITICAL]") : f.severity === "high" ? c.yellow("[HIGH]") : f.severity === "medium" ? c.dim("[MEDIUM]") : c.dim("[LOW]");
    console.log(`  ${tag} ${sev} ${c.dim(`[${f.scanner}]`)} ${f.file}:${f.line || "-"}  ${f.description}`);
    if (f.snippet) console.log(c.dim(`        ${f.snippet}`));
    if (f.fix) console.log(c.cyan(`        → Fix: ${f.fix}`));
  }
  if (!report.findings.length) console.log(c.green("  ✓ No issues found."));
  console.log("");
}

// Bare `astward` with no command: be helpful, not just a help dump.
if (!cmd) {
  const cfg = loadConfig(root);
  const port = cfg.dashboard?.port || 7070;
  const initialized = existsSync(join(root, ".astwardrc.json"));
  const up = await isPortOpen(port);
  if (up) {
    console.log(c.green(`\n  ✓ Astward dashboard is running → `) + c.cyan(`http://localhost:${port}`) + "\n");
  } else if (initialized) {
    console.log(c.bold("\n  Astward is set up here but the dashboard isn't running."));
    console.log("  Start it with: " + c.cyan("astward go") + c.dim(`  (then open http://localhost:${port})`));
    console.log("  Or stop background: " + c.cyan("astward stop") + "\n");
  } else {
    console.log(c.bold("\n  Astward isn't set up in this folder yet."));
    console.log("  Run the quick setup wizard: " + c.cyan("astward start") + "\n");
  }
  process.exit(0);
}

switch (cmd) {
  case "start": {
    // If already set up, don't force the full wizard again — just tell the user
    // how to run it (unless they explicitly pass --reconfigure to redo setup).
    const startCfgPath = join(root, ".astwardrc.json");
    if (existsSync(startCfgPath) && !args.includes("--reconfigure")) {
      const existingCfg = loadConfig(root);
      const mode = existingCfg.runMode || "background";
      console.log(c.green("\n  ✓ Astward is already set up in this folder."));
      console.log(c.dim("  Start it with: ") + c.cyan("astward go") + c.dim(`   (runs in ${mode} mode)`));
      console.log(c.dim("  Review tools: ") + c.cyan("astward setup") + c.dim("   ·   Redo setup: ") + c.cyan("astward start --reconfigure") + "\n");
      break;
    }
    // No human at the keyboard (CI, scripts, piped shells)? Create safe defaults
    // silently instead of blocking on the interactive wizard.
    if (!process.stdin.isTTY) {
      writeFileSync(startCfgPath, JSON.stringify(DEFAULT_CONFIG, null, 2));
      mkdirSync(join(root, ".astward"), { recursive: true });
      console.log(c.green("  ✓ Astward set up with safe defaults."));
      console.log(c.dim("  (non-interactive mode — run `astward setup` to review tools, or `astward go` to start.)"));
      break;
    }
    const onboardResult = await runOnboarding(root);
    if (onboardResult?.wantsHooks) {
      const gitHooks = join(root, ".git", "hooks");
      if (existsSync(gitHooks)) {
        const hookPath = join(gitHooks, "pre-commit");
        const astwardBlock = `\n# --- astward start ---\nif command -v astward >/dev/null 2>&1; then\n  astward scan || {\n    echo "\\n[astward] commit blocked — fix the BLOCK findings above or adjust .astwardrc.json";\n    exit 1;\n  }\nfi\n# --- astward end ---\n`;
        if (existsSync(hookPath)) {
          const existing = readFileSync(hookPath, "utf8");
          if (!existing.includes("astward")) {
            writeFileSync(hookPath, existing.endsWith("\n") ? existing + astwardBlock : existing + "\n" + astwardBlock);
          }
        } else {
          writeFileSync(hookPath, `#!/bin/sh${astwardBlock}`);
          chmodSync(hookPath, 0o755);
        }
        console.log(c.green("  ✓ Git commit guard installed — secrets will be blocked at commit time.\n"));
      }
    }
    if (onboardResult?.wantsStart) {
      const mode = onboardResult?.cfg?.runMode || "background";
      console.log("");
      if (mode === "background") startBg(root);
      else run(root);
    }
    break;
  }

  case "init": {
    // `init` is kept as a quiet alias so scripts that call it still work, but the
    // one command users need is `astward start`. This just creates safe defaults.
    const cfgPath = join(root, ".astwardrc.json");
    if (existsSync(cfgPath)) {
      console.log(c.dim("  Already set up. Run ") + c.cyan("astward go") + c.dim(" to start, or ") + c.cyan("astward setup") + c.dim(" to review tools."));
    } else {
      writeFileSync(cfgPath, JSON.stringify(DEFAULT_CONFIG, null, 2));
      mkdirSync(join(root, ".astward"), { recursive: true });
      console.log(c.green("  ✓ Astward set up with safe defaults."));
      console.log(c.dim("  Tip: most people just run ") + c.cyan("astward start") + c.dim(" (guided) then ") + c.cyan("astward go") + c.dim("."));
    }
    break;
  }

  case "setup": {
    const cfgPath = join(root, ".astwardrc.json");
    let cfg = loadConfig(root);
    console.log(c.bold("\n  Astward tools\n"));
    const toggleable = [];
    for (const [name, f] of Object.entries(FEATURES)) {
      const on = isEnabled(cfg, name);
      const state = f.core ? c.dim("always on") : on ? c.green("ENABLED ") : c.dim("disabled");
      console.log(`  ${state}  ${c.bold(name.padEnd(10))} ${c.dim(f.desc)}`);
      if (!f.core) toggleable.push(name);
    }

    if (process.stdin.isTTY) {
      console.log(c.dim(`\n  Toggleable tools: ${toggleable.join(", ")}`));
      const { createInterface: ciSetup } = await import("node:readline");
      const rlSetup = ciSetup({ input: process.stdin, output: process.stdout });
      const toggleAns = await new Promise(res =>
        rlSetup.question(c.dim("  Type a tool name to toggle it, or press Enter to skip: "), a => { rlSetup.close(); res(a.trim().toLowerCase()); })
      );
      if (toggleAns && toggleable.includes(toggleAns)) {
        const currentlyOn = isEnabled(cfg, toggleAns);
        const newState = !currentlyOn;
        if (toggleAns === "hooks" && !newState) {
          console.log(c.yellow("  ⚠ Disabling hooks means git commits won't be automatically scanned for secrets."));
        }
        let rawCfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : { ...DEFAULT_CONFIG };
        rawCfg.features = rawCfg.features || {};
        rawCfg.features[toggleAns] = newState;
        writeFileSync(cfgPath, JSON.stringify(rawCfg, null, 2));
        console.log(c.green(`  ✓ ${toggleAns} is now ${newState ? "ENABLED" : "disabled"}\n`));
      } else if (toggleAns) {
        console.log(c.yellow(`  Unknown tool "${toggleAns}". Available: ${toggleable.join(", ")}\n`));
      } else {
        console.log(c.dim("  No changes made.\n"));
      }
    } else {
      console.log(c.dim("\n  Toggle with:  astward enable <tool>   |   astward disable <tool>\n"));
    }
    break;
  }

  case "enable":
  case "disable": {
    const name = args[1];
    if (!name || !FEATURES[name]) {
      console.log(`  Unknown tool. Available: ${Object.keys(FEATURES).join(", ")}`);
      process.exit(1);
    }
    if (FEATURES[name].core) {
      console.log(`  "${name}" is a core tool and can't be turned off.`);
      process.exit(0);
    }
    // Warn when disabling security-critical tools
    if (cmd === "disable") {
      if (name === "hooks") {
        console.log(c.yellow("  ⚠ Disabling hooks means git commits won't be automatically scanned for secrets."));
        console.log(c.dim("    You can still run `astward scan` manually before committing."));
      } else if (name === "watch") {
        console.log(c.yellow("  ⚠ Disabling the watcher means files won't be checked as you type."));
        console.log(c.dim("    Scans will still run on demand with `astward scan`."));
      }
    }
    const cfgPath = join(root, ".astwardrc.json");
    let cfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : { ...DEFAULT_CONFIG };
    cfg.features = cfg.features || {};
    cfg.features[name] = cmd === "enable";
    writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
    console.log(c.green(`  ✓ ${name} ${cmd}d`));
    break;
  }

  case "scan": {
    // Parse flags
    const flags = args.slice(1).filter(a => a.startsWith("--"));
    const ciMode = flags.includes("--ci") || flags.includes("--json");
    const sarifMode = flags.includes("--sarif");
    const diffMode = flags.includes("--diff");
    // --strict: fail (exit 1) on ANY finding, including warnings — tightest CI gate
    const strictMode = flags.includes("--strict");

    // live progress so the terminal shows activity instead of freezing
    const isTTY = process.stdout.isTTY && !ciMode && !sarifMode;
    let lastDraw = 0;
    const onProgress = (phase, info) => {
      if (ciMode || sarifMode) return; // no progress in CI mode
      const now = Date.now();
      if (phase === "collect") {
        if (isTTY) process.stdout.write("\r" + c.dim("  Finding files to scan…"));
        else process.stdout.write(c.dim("  Finding files to scan…\n"));
      } else if (phase === "collected") {
        if (isTTY) process.stdout.write("\r" + c.dim(`  Scanning ${info.total} files…`));
        else process.stdout.write(c.dim(`  Scanning ${info.total} files…\n`));
      } else if (phase === "file") {
        if (isTTY && (now - lastDraw > 60 || info.index === info.total)) {
          lastDraw = now;
          const pct = Math.round((info.index / info.total) * 100);
          const barLen = 24;
          const filled = Math.round((pct / 100) * barLen);
          const bar = "█".repeat(filled) + "░".repeat(barLen - filled);
          const shortFile = info.file.length > 42 ? "…" + info.file.slice(-41) : info.file;
          process.stdout.write("\r  " + c.cyan(bar) + ` ${pct}%  ${c.dim(shortFile.padEnd(44).slice(0, 44))}`);
        }
      } else if (phase === "semgrep" || phase === "deps" || phase === "finalize") {
        if (isTTY) process.stdout.write("\r" + " ".repeat(80) + "\r");
        process.stdout.write(c.dim("  " + (info.message || "") + "\n"));
      }
    };

    // Diff-aware mode: only scan git-changed files
    let diffFiles = null;
    if (diffMode) {
      try {
        const { execFileSync } = await import("node:child_process");
        const diffOutput = execFileSync("git", ["diff", "--name-only", "--diff-filter=ACMRT", "HEAD"], {
          cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
        });
        diffFiles = diffOutput.trim().split("\n").filter(Boolean).map(f => join(root, f));
        if (!diffFiles.length) {
          if (ciMode || sarifMode) {
            console.log(JSON.stringify({ counts: { total: 0, blocked: 0, warnings: 0 }, findings: [] }, null, 2));
          } else {
            console.log(c.green("  ✓ No changed files to scan."));
          }
          process.exit(0);
        }
        if (!ciMode && !sarifMode) {
          process.stdout.write(c.dim(`  Scanning ${diffFiles.length} changed file(s)…\n`));
        }
      } catch (e) {
        if (!ciMode && !sarifMode) console.log(c.yellow("  --diff requires a git repo. Scanning all files instead."));
      }
    }

    const report = scanProject(root, { files: diffFiles, onProgress });
    if (isTTY) process.stdout.write("\r" + " ".repeat(80) + "\r");

    // Decide pass/fail: --strict fails on any finding; default fails only on blocked
    const failed = strictMode ? report.counts.total > 0 : report.counts.blocked > 0;
    const ciResult = failed ? "FAILED" : "PASSED";

    if (sarifMode) {
      const sarif = {
        $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        version: "2.1.0",
        runs: [{
          tool: { driver: { name: "Astward", version: PKG_VERSION, informationUri: "https://github.com/vivelytech/astward" } },
          results: report.findings.map((f) => ({
            ruleId: f.rule,
            level: f.action === "block" ? "error" : "warning",
            message: { text: f.description },
            locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line || 1 } } }],
          })),
        }],
      };
      console.log(JSON.stringify(sarif, null, 2));
    } else if (ciMode) {
      // Include result + strict flag in JSON so CI scripts can read them directly
      console.log(JSON.stringify({
        result: ciResult,
        strict: strictMode,
        ...report,
      }, null, 2));
    } else {
      printReport(report);
      // Human-readable pass/fail banner (makes CI logs easier to read too)
      if (failed) {
        const reason = strictMode && report.counts.warnings > 0 && report.counts.blocked === 0
          ? `${report.counts.warnings} warning(s) — use --strict to enforce warnings as failures`
          : `${report.counts.blocked} finding(s) blocked`;
        console.log(c.red(`  ✗ FAILED — ${reason}\n`));
      } else {
        console.log(c.green(`  ✓ PASSED — no blocked findings${strictMode ? ", no warnings" : ""}\n`));
      }
    }

    alertOnReport(loadConfig(root), report, "scan");

    // Pre-emptive protection: drop an agent-readable warning so AI tools know
    // which files hold real secrets and refuse to read/transmit them.
    try {
      const w = writeAgentWarning(root, report.findings);
      if (!ciMode && !sarifMode && w.count > 0) {
        console.log(c.yellow(`  ⚠ Wrote ASTWARD-SECRETS.md — warns AI agents away from ${w.count} secret(s).`));
      }
    } catch { /* never fail the scan over the warning file */ }

    // TTY + secrets found → offer to quarantine right now instead of printing a hint
    if (isTTY && report.counts.total > 0) {
      const secretFindings = report.findings.filter(f => f.scanner === "secrets");
      if (secretFindings.length > 0) {
        const q = quarantineSecrets(root, report.findings, { apply: false });
        if (q.changes.length > 0) {
          const { createInterface: ciScan } = await import("node:readline");
          const rlScan = ciScan({ input: process.stdin, output: process.stdout });
          const qAns = await new Promise(res =>
            rlScan.question(
              c.dim(`\n  ${q.changes.length} secret(s) can be auto-moved to .env. Run quarantine now? (y/N) `),
              a => { rlScan.close(); res(a.trim().toLowerCase()); }
            )
          );
          if (qAns === "y" || qAns === "yes") {
            quarantineSecrets(root, report.findings, { apply: true });
            console.log(c.green(`  ✓ Moved ${q.changes.length} secret(s) into .env and replaced with env refs.`));
            console.log(c.yellow("  ⚠ Open .env and paste the real values back in (they were NOT copied, for safety).\n"));
          } else {
            console.log(c.dim("  Run `astward quarantine` anytime to do this later.\n"));
          }
        }
      }
    }

    process.exit(failed ? 1 : 0);
  }

  case "quarantine": {
    // Safety: dry-run by default. Requires --apply to write anything.
    // --dry-run is accepted explicitly for clarity (e.g. in scripts).
    const forceApply = args.includes("--apply") || args.includes("-y");
    const explicitDryRun = args.includes("--dry-run");
    const rep = scanProject(root);
    // Always preview first (apply: false) so we can show a list + diff before touching files
    const q = quarantineSecrets(root, rep.findings, { apply: false });

    // Findings the regex can't safely auto-fix still get surfaced — never drop
    // a HIGH/CRITICAL secret silently just because it's not a simple assignment.
    const notableSkipped = q.skipped.filter((s) => s.severity === "high" || s.severity === "critical");
    const printSkipped = () => {
      if (!notableSkipped.length) return;
      console.log(c.bold(`\n  ${notableSkipped.length} secret(s) found but not auto-fixable:\n`));
      for (const s of notableSkipped) {
        console.log(`  ${c.yellow(s.file + ":" + s.line)}  ${c.dim("(" + s.severity + ") " + s.reason)}`);
      }
    };

    if (q.changes.length === 0) {
      if (notableSkipped.length) {
        printSkipped();
        console.log(c.dim("\n  Move these to .env by hand — Astward couldn't auto-rewrite the line.\n"));
      } else {
        console.log(c.green("\n  ✓ No quarantinable hardcoded secrets found.\n"));
      }
      break;
    }

    // Always show the preview list
    console.log(c.bold(`\n  Found ${q.changes.length} secret(s) that can be safely moved to .env:\n`));
    for (const ch of q.changes) {
      console.log(`  ${c.yellow(ch.file + ":" + ch.line)}  ${c.bold(ch.name)} → ${c.cyan(ch.ref)}  ${c.dim("(added to .env as " + ch.envKey + ")")}`);
    }
    printSkipped();

    // Show the diff so the user can review before approving
    console.log(c.dim("\n  ─── preview diff ─────────────────────────────────────────"));
    for (const line of formatQuarantineDiff(q).split("\n")) {
      if (line.startsWith("---") || line.startsWith("+++")) console.log(c.dim("  " + line));
      else if (line.startsWith("-")) console.log(c.red("  " + line));
      else if (line.startsWith("+")) console.log(c.green("  " + line));
      else console.log(c.dim("  " + line));
    }
    console.log(c.dim("  ──────────────────────────────────────────────────────────"));

    // Explicit --dry-run → never apply, even with --apply
    if (explicitDryRun) {
      console.log(c.dim("\n  --dry-run set — no files changed. Run `astward quarantine --apply` to write.\n"));
      break;
    }

    let doApply = forceApply;

    // Non-TTY (CI / scripts) MUST pass --apply explicitly — never auto-apply
    if (!doApply && !process.stdin.isTTY) {
      console.log(c.dim("\n  Preview only (non-interactive). To apply, run: ") + c.cyan("astward quarantine --apply") + "\n");
      break;
    }

    // In an interactive terminal and no --apply flag: ask the user
    if (!doApply && process.stdin.isTTY) {
      const { createInterface } = await import("node:readline");
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      const ans = await new Promise((res) =>
        rl.question(c.yellow("\n  Apply these changes? Writes new .env entries and replaces source lines. (y/N) "), (a) => {
          rl.close();
          res(a.trim().toLowerCase());
        })
      );
      doApply = ans === "y" || ans === "yes";
      if (!doApply) {
        console.log(c.dim("\n  No changes made. Run `astward quarantine --apply` anytime to apply.\n"));
        break;
      }
    }

    if (doApply) {
      quarantineSecrets(root, rep.findings, { apply: true });
      console.log(c.green(`\n  ✓ Done — moved ${q.changes.length} secret(s) into .env and replaced them with env references.`));
      for (const ch of q.changes) console.log(c.dim(`    ${ch.file}:${ch.line}  ${ch.name} → ${ch.ref}`));
      console.log(c.yellow("\n  ⚠ Open .env and paste the real values back in (they were NOT copied, for safety).\n"));
    }
    break;
  }

  case "alias": {
    // create a custom shortcut command, e.g. `astward alias aw`
    const name = args[1];
    if (!name || !/^[a-zA-Z][a-zA-Z0-9_-]{0,20}$/.test(name)) {
      console.log("  Usage: astward alias <name>   (letters/numbers, e.g. aw)");
      process.exit(1);
    }
    const isWin = process.platform === "win32";
    try {
      // find where the global npm bin is, place the shim alongside `astward`
      const { execSync } = await import("node:child_process");
      // npm bin -g was removed in npm 9+; derive from npm prefix instead
      let npmBin;
      try {
        npmBin = execSync("npm bin -g", { encoding: "utf8", stdio: ["ignore","pipe","ignore"] }).trim();
      } catch {
        const prefix = execSync("npm prefix -g", { encoding: "utf8" }).trim();
        npmBin = process.platform === "win32" ? prefix : join(prefix, "bin");
      }
      if (isWin) {
        const shimPath = join(npmBin, `${name}.cmd`);
        writeFileSync(shimPath, `@echo off\r\nastward %*\r\n`);
        console.log(c.green(`  ✓ Alias created: you can now use "${name}" instead of "astward"`));
        console.log(c.dim(`    (${shimPath})`));
      } else {
        const shimPath = join(npmBin, name);
        writeFileSync(shimPath, `#!/bin/sh\nexec astward "$@"\n`);
        chmodSync(shimPath, 0o755);
        console.log(c.green(`  ✓ Alias created: you can now use "${name}" instead of "astward"`));
      }
      // remember the preference
      const cfgPath = join(root, ".astwardrc.json");
      if (existsSync(cfgPath)) {
        const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));
        cfg.alias = name; writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
      }
    } catch (e) {
      console.log(c.yellow(`  Couldn't create the alias automatically (${e.message}).`));
      console.log(c.dim(isWin
        ? `  Manual: add a file ${name}.cmd containing:  @echo off & astward %*`
        : `  Manual: add to your shell rc:  alias ${name}='astward'`));
    }
    break;
  }

  case "go": {
    // smart launcher: respects the user's saved preference (background vs terminal)
    if (!existsSync(join(root, ".astwardrc.json"))) {
      console.log(c.yellow("\n  Astward isn't set up in this folder yet."));
      if (process.stdin.isTTY) {
        const { createInterface: ciGo } = await import("node:readline");
        const rlGo = ciGo({ input: process.stdin, output: process.stdout });
        const goAns = await new Promise(res =>
          rlGo.question(c.dim("  Run setup wizard first? (Y/n) "), a => { rlGo.close(); res(a.trim().toLowerCase()); })
        );
        if (goAns === "" || goAns === "y" || goAns === "yes") {
          const onboardResult = await runOnboarding(root);
          if (onboardResult?.wantsStart) {
            const goMode = onboardResult?.cfg?.runMode || "background";
            if (goMode === "background") startBg(root);
            else run(root);
          }
          break;
        }
        console.log(c.dim("  Starting anyway with default settings.\n"));
      } else {
        console.log(c.dim("  Starting with default settings. Run `astward start` to configure.\n"));
      }
    }
    const mode = loadConfig(root).runMode || "background";
    if (mode === "background") startBg(root);
    else run(root);
    break;
  }

  case "run": {
    // explicit: both in this terminal
    run(root);
    break;
  }

  case "start-bg":
  case "bg": {
    startBg(root);
    break;
  }

  case "stop": {
    stopBg(root);
    break;
  }

  case "status": {
    statusBg(root);
    break;
  }

  case "dashboard": {
    const port = args[1] ? Number(args[1]) : undefined;
    if (port !== undefined && (isNaN(port) || port < 1 || port > 65535)) {
      console.log(c.yellow("  Invalid port. Must be a number between 1 and 65535."));
      process.exit(1);
    }
    startDashboard(root, port);
    break;
  }

  case "watch": {
    if (!isEnabled(loadConfig(root), "watch")) {
      console.log("  Watcher is disabled. Enable it: astward enable watch");
      process.exit(0);
    }
    // Skip the conflict guard when we ARE the background instance's own watch
    // child (spawned by `startBg`) — otherwise it always self-conflicts with
    // the daemon.json entry that startBg just wrote for this same process.
    if (!process.env.ASTWARD_INTERNAL_CHILD && isBgAlive(root)) {
      console.log("  Astward is already running in the background (astward status). Stop it first with: astward stop");
      process.exit(1);
    }
    startWatcher(root);
    break;
  }

  case "proxy": {
    if (!isEnabled(loadConfig(root), "proxy")) {
      console.log("  Proxy is disabled. Enable it: astward enable proxy");
      process.exit(0);
    }
    const port = args[1] ? Number(args[1]) : undefined;
    const upstream = args[2] || undefined;
    if (port !== undefined && (isNaN(port) || port < 1 || port > 65535)) {
      console.log(c.yellow("  Invalid port. Must be a number between 1 and 65535."));
      process.exit(1);
    }
    startProxy(root, { port, upstream });
    break;
  }

  case "shield": {
    // Transparent proxy mode: intercepts ALL agent traffic automatically
    // Usage:
    //   astward shield                    → proxy only (prints export instructions)
    //   astward shield claude-code        → proxy + auto-launch claude-code
    //   astward shield -- cursor .        → proxy + auto-launch any command (after --)
    //   astward shield [port] claude-code → custom port + auto-launch
    const rest = args.slice(1);
    let proxyPort = undefined;
    let command = [];

    // Parse: first numeric arg is port, "--" separates port from command,
    // everything else is the command to run
    if (rest.length > 0) {
      const dashIdx = rest.indexOf("--");
      if (dashIdx !== -1) {
        // astward shield [--port] -- command args...
        if (dashIdx > 0) {
          const maybePort = Number(rest[0]);
          if (!isNaN(maybePort) && maybePort >= 1 && maybePort <= 65535) {
            proxyPort = maybePort;
          } else {
            command = rest.slice(0, dashIdx);
          }
        }
        command = command.length ? command : rest.slice(dashIdx + 1);
      } else {
        // No "--" separator: check if first arg is a port number
        const maybePort = Number(rest[0]);
        if (!isNaN(maybePort) && rest.length > 1 && maybePort >= 1 && maybePort <= 65535) {
          // astward shield 8788 claude-code
          proxyPort = maybePort;
          command = rest.slice(1);
        } else if (!isNaN(maybePort) && maybePort >= 1 && maybePort <= 65535 && rest.length === 1) {
          // astward shield 8788 (just a port, no command)
          proxyPort = maybePort;
        } else {
          // astward shield claude-code (command, no port)
          command = rest;
        }
      }
    }

    if (proxyPort !== undefined && (isNaN(proxyPort) || proxyPort < 1 || proxyPort > 65535)) {
      console.log(c.yellow("  Invalid port. Must be a number between 1 and 65535."));
      process.exit(1);
    }

    startTransparentProxy(root, { port: proxyPort, command: command.length ? command : null });
    break;
  }


  case "install-hooks": {
    const gitHooks = join(root, ".git", "hooks");
    if (!existsSync(gitHooks)) {
      console.log(c.yellow("  No .git/hooks found. Run this inside a git repo (git init first)."));
      process.exit(1);
    }
    const hookPath = join(gitHooks, "pre-commit");
    const astwardBlock = `\n# --- astward start ---\nif command -v astward >/dev/null 2>&1; then\n  astward scan || {\n    echo "\\n[astward] commit blocked — fix the BLOCK findings above or adjust .astwardrc.json";\n    exit 1;\n  }\nfi\n# --- astward end ---\n`;

    if (existsSync(hookPath)) {
      const existing = readFileSync(hookPath, "utf8");
      if (existing.includes("astward")) {
        console.log(c.green("  ✓ Astward pre-commit hook already installed."));
      } else {
        // Existing hook from another tool — show preview and ask before appending
        console.log(c.yellow("\n  An existing pre-commit hook was found (probably from husky or lint-staged)."));
        console.log(c.dim("  Astward will add its check to the end of it. Preview:\n"));
        console.log(c.dim("  ─────────────────────────────────────────────"));
        for (const line of astwardBlock.trim().split("\n")) console.log(c.dim("  " + line));
        console.log(c.dim("  ─────────────────────────────────────────────\n"));

        let doAppend = true;
        if (process.stdin.isTTY) {
          const { createInterface: ciHooks } = await import("node:readline");
          const rlHooks = ciHooks({ input: process.stdin, output: process.stdout });
          const hookAns = await new Promise(res =>
            rlHooks.question(c.dim("  Append to existing hook? (Y/n) "), a => { rlHooks.close(); res(a.trim().toLowerCase()); })
          );
          doAppend = hookAns === "" || hookAns === "y" || hookAns === "yes";
        }

        if (doAppend) {
          writeFileSync(hookPath, existing.endsWith("\n") ? existing + astwardBlock : existing + "\n" + astwardBlock);
          console.log(c.green("  ✓ Appended Astward check to existing pre-commit hook."));
        } else {
          console.log(c.dim("  No changes made to the existing hook.\n"));
        }
      }
    } else {
      console.log(c.dim("\n  Creating pre-commit hook that blocks commits containing secrets.\n"));
      const script = `#!/bin/sh${astwardBlock}`;
      writeFileSync(hookPath, script);
      chmodSync(hookPath, 0o755);
      console.log(c.green("  ✓ Installed pre-commit hook. Astward now runs on every commit."));
    }
    break;
  }

  case "hook": {
    // generic entry an agent/IDE can call: `astward hook <file1> <file2>`
    const files = args.slice(1);
    const report = scanProject(root, { files: files.length ? files : null });
    printReport(report);
    process.exit(report.counts.blocked > 0 ? 1 : 0);
  }

  case "export": {
    const out = exportReport(root, args[1]);
    console.log(c.green(`  ✓ Audit report exported → ${out}`));
    console.log(c.dim("  Open it in any browser, or share the HTML file."));
    break;
  }

  case "generate-ci":
  case "ci-config": {
    // astward generate-ci [platform] [--strict] [--cd] [--docker] [--image=X] [--deploy=CMD]
    // All options can be answered interactively — nothing requires manual YAML editing afterwards.

    const ciRawArgs = args.slice(1);
    const ciFlags   = ciRawArgs.filter(a => a.startsWith("--"));
    const ciArgRaw  = ciRawArgs.find(a => !a.startsWith("--"));

    // Parse --flag and --flag=value forms
    const getFlag = (name) => {
      const hit = ciFlags.find(f => f === `--${name}` || f.startsWith(`--${name}=`));
      if (!hit) return null;
      const eq = hit.indexOf("=");
      return eq === -1 ? true : hit.slice(eq + 1);
    };

    // Start with whatever was passed as flags
    let ciOpts = {
      strict:        !!getFlag("strict"),
      cdMode:        !!getFlag("cd"),
      useDocker:     !!getFlag("docker"),
      deployCommand: getFlag("deploy") || "",
      imageName:     getFlag("image")  || "",
    };

    // ── Step 1: detect / select platform ──────────────────────────────────
    let platform = ciArgRaw ? ciArgRaw.toLowerCase() : null;

    if (platform && !PLATFORM_KEYS.includes(platform)) {
      console.log(c.yellow(`\n  Unknown platform "${platform}". Available:\n`));
      for (const [k, n] of Object.entries(PLATFORM_NAMES)) console.log(`    ${c.bold(k.padEnd(12))} ${c.dim(n)}`);
      console.log("");
      process.exit(1);
    }

    if (!platform) {
      const detected = detectPlatform(root);
      if (detected.length === 1) {
        platform = detected[0];
        console.log(c.dim(`\n  Auto-detected: ${PLATFORM_NAMES[platform]}\n`));
      } else {
        const list = detected.length > 1 ? detected : PLATFORM_KEYS;
        const label = detected.length > 1
          ? "  Multiple CI systems detected. Choose one:\n"
          : "  No CI/CD config found here. Which platform do you use?\n";
        console.log(c.bold("\n" + label));
        list.forEach((k, i) => console.log(`    ${c.bold(String(i + 1))}  ${PLATFORM_NAMES[k]}  ${c.dim("(" + k + ")")}`));
        console.log("");
        if (process.stdin.isTTY) {
          const { createInterface: ci1 } = await import("node:readline");
          const rl1 = ci1({ input: process.stdin, output: process.stdout });
          const a1 = await new Promise(res => rl1.question("  Enter number or platform name: ", a => { rl1.close(); res(a.trim()); }));
          const idx = parseInt(a1, 10);
          platform = (!isNaN(idx) && idx >= 1 && idx <= list.length) ? list[idx - 1] : a1.toLowerCase();
        } else {
          if (!detected.length) {
            console.log(c.dim("  Pass a platform: astward generate-ci <platform>"));
            console.log(c.dim("  Platforms: " + PLATFORM_KEYS.join(", ") + "\n"));
            process.exit(1);
          }
          platform = detected[0];
        }
      }
    }

    if (!PLATFORM_KEYS.includes(platform)) {
      console.log(c.yellow(`\n  Unknown platform "${platform}".\n`));
      process.exit(1);
    }

    // ── Step 2: interactive questions (TTY only, skip anything set via flags) ──
    if (process.stdin.isTTY) {
      const { createInterface: ci2 } = await import("node:readline");
      const rl2 = ci2({ input: process.stdin, output: process.stdout });
      const ask = (q) => new Promise(res => rl2.question(q, a => res(a.trim())));

      console.log(c.bold(`\n  Setting up Astward for ${PLATFORM_NAMES[platform]}\n`));
      console.log(c.dim("  Answer a few questions and we'll generate a ready-to-use config.\n"));

      // Q1: CI only or CI + CD?
      if (!ciOpts.cdMode) {
        console.log(`  ${c.bold("1.")} What do you want this pipeline to do?`);
        console.log(`     ${c.bold("1")}  CI gate only  ${c.dim("— scans code on every push/PR, blocks merge on findings")}`);
        console.log(`     ${c.bold("2")}  CI + CD       ${c.dim("— scan passes → auto-deploy to green; scan fails → blue stays live")}`);
        const a = await ask("  Choose 1 or 2 [1]: ");
        ciOpts.cdMode = a === "2";
        console.log("");
      }

      if (ciOpts.cdMode) {
        // Q2: deploy command
        if (!ciOpts.deployCommand) {
          console.log(`  ${c.bold("2.")} What command deploys your app to the green environment?`);
          console.log(c.dim("     Examples:  kubectl apply -f k8s/  ·  helm upgrade myapp ./chart  ·  scp dist/ server:/var/www"));
          console.log(c.dim("     Leave blank to use a placeholder you can fill in later."));
          ciOpts.deployCommand = await ask("  Deploy command: ");
          console.log("");
        }

        // Q3: Docker?
        if (!ciOpts.useDocker) {
          console.log(`  ${c.bold("3.")} Do you build a Docker / container image as part of this deploy? ${c.dim("(y/N)")}`);
          console.log(c.dim("     Yes adds a Trivy container scan between build and deploy — catches OS-layer CVEs."));
          const a = (await ask("  ")).toLowerCase();
          ciOpts.useDocker = a === "y" || a === "yes";
          console.log("");
        }

        // Q4: image name
        if (ciOpts.useDocker && !ciOpts.imageName) {
          console.log(`  ${c.bold("4.")} Docker image name? ${c.dim("(e.g. myapp,  ghcr.io/myorg/myapp)")}  ${c.dim("[myapp]")}`);
          const a = await ask("  Image name: ");
          ciOpts.imageName = a || "myapp";
          console.log("");
        }
      }

      // Q last: strict mode?
      if (!ciOpts.strict) {
        const qNum = ciOpts.cdMode ? (ciOpts.useDocker ? "5" : "4") : "2";
        console.log(`  ${c.bold(qNum + ".")} Fail the pipeline on ${c.bold("warnings")} too, not just blocked secrets? ${c.dim("(y/N)")}`);
        console.log(c.dim("     Default: only hard-blocked secrets fail CI. Strict = any warning also fails."));
        const a = (await ask("  ")).toLowerCase();
        ciOpts.strict = a === "y" || a === "yes";
        console.log("");
      }

      rl2.close();
    }

    // ── Step 3: build and display the config ──────────────────────────────
    const tpl = getTemplate(platform, ciOpts);
    if (!tpl) {
      console.log(c.yellow(`\n  Unknown platform "${platform}".\n`));
      process.exit(1);
    }

    const modeLabel = [
      ciOpts.cdMode    ? "CI + CD"       : "CI only",
      ciOpts.strict    ? "--strict"       : "",
      ciOpts.useDocker ? "Docker + Trivy" : "",
    ].filter(Boolean).join("  ·  ");

    console.log(c.bold(`\n  ${tpl.name}  ${c.dim("— " + modeLabel)}\n`));
    console.log(c.dim("  " + tpl.note + "\n"));
    console.log(c.dim("  ─────────────────────────────────────────────"));
    for (const line of tpl.content.split("\n")) console.log("  " + line);
    console.log(c.dim("  ─────────────────────────────────────────────\n"));

    // ── Step 4: offer to write the file ───────────────────────────────────
    const { existsSync: ex2 } = await import("node:fs");
    const outFile = join(root, tpl.outputFile);
    const alreadyExists = ex2(outFile);

    if (process.stdin.isTTY) {
      const { createInterface: ci3 } = await import("node:readline");
      const rl3 = ci3({ input: process.stdin, output: process.stdout });
      const writePrompt = alreadyExists
        ? c.yellow(`  ${tpl.outputFile} already exists. Overwrite? (y/N) `)
        : c.dim(`  Write to ${tpl.outputFile}? (Y/n) `);
      const wa = await new Promise(res => rl3.question(writePrompt, a => { rl3.close(); res(a.trim().toLowerCase()); }));
      const defaultYes = !alreadyExists;
      const doWrite = defaultYes ? (wa === "" || wa === "y" || wa === "yes") : (wa === "y" || wa === "yes");
      if (doWrite) {
        const written = writeTemplate(root, platform, ciOpts);
        console.log(c.green(`\n  ✓ Written to ${written}`));
        if (ciOpts.cdMode && !ciOpts.deployCommand) {
          console.log(c.yellow(`  ! Open the file and replace the placeholder deploy command with your real one.`));
        }
        console.log("");
      } else {
        console.log(c.dim("\n  Not written — copy the config above manually.\n"));
      }
    } else {
      console.log(c.dim(`  (Run interactively to write this to ${tpl.outputFile})\n`));
    }
    break;
  }

  case "test-rules": {
    // astward test-rules <fixtures-dir>
    // Run your custom rules + built-in patterns against fixture files and verify
    // they catch what you expect — without leaking real secrets to test against.
    const fixturesDir = args[1];
    if (!fixturesDir) {
      console.log(c.yellow("  Usage: astward test-rules <fixtures-dir>"));
      console.log(c.dim("\n  Create a fixtures file like:\n"));
      console.log(c.dim("    # expect: aws-access-key"));
      console.log(c.dim("    AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\""));
      console.log(c.dim("    # no expect"));
      console.log(c.dim("    user_id = \"550e8400-e29b-41d4-a716-446655440000\"  # UUID, should not fire\n"));
      process.exit(1);
    }
    const result = runTestRules(root, fixturesDir);
    console.log(formatTestRulesResult(result));
    process.exit(result.ok && result.failed === 0 ? 0 : 1);
  }

  case "guard": {
    const cliPath = fileURLToPath(import.meta.url);
    const port = loadConfig(root).dashboard?.port || 7070;
    // --list: just show what's discovered, change nothing
    const listOnly = args.includes("--list");
    const discovered = discoverMcpServers(root);
    const servers = flattenServers(discovered);
    if (!servers.length) {
      console.log(c.yellow("\n  No MCP servers found.") + c.dim(" Checked Claude Desktop, Claude Code, Cursor, Windsurf, Codex."));
      console.log(c.dim("  If you use one, make sure the agent is installed and has at least one MCP server configured.\n"));
      break;
    }
    console.log(c.bold(`\n  🔍 Found ${servers.length} MCP server${servers.length === 1 ? "" : "s"}:`));
    for (const s of servers) console.log("    • " + c.cyan(s.name) + c.dim(`  (${s.foundIn.join(", ")}, ${s.transport})`));
    if (listOnly) { console.log(""); break; }

    // optional single-server target: `astward guard <name>`
    const only = args[1] && !args[1].startsWith("-") ? args[1] : null;
    let guarded = 0;
    for (const d of discovered) {
      for (const s of d.servers) {
        if (only && s.name !== only) continue;
        try {
          backupConfig(root, d.path);
          if (rewriteClaudeConfig(root, d.path, s.name, port, cliPath)) guarded++;
        } catch (e) { console.log(c.dim(`    (skipped ${s.name}: ${e.message})`)); }
      }
    }
    if (guarded > 0) {
      console.log(c.green(`\n  ✓ Guarding ${guarded} MCP server${guarded === 1 ? "" : "s"}.`) + c.dim(" Original configs backed up."));
      console.log(c.dim("  Restart your AI agent to apply. Every tool call is now inspected."));
      console.log(c.dim("  Dashboard: ") + c.cyan(`http://localhost:${port}`) + c.dim("   ·   Undo: ") + c.cyan("astward unguard") + "\n");
    } else {
      console.log(c.dim("\n  Nothing to guard (already guarded, or no match).\n"));
    }
    break;
  }

  case "unguard": {
    const restored = restoreAll(root);
    if (restored > 0) console.log(c.green(`\n  ✓ Restored ${restored} MCP server config${restored === 1 ? "" : "s"} to original.`) + c.dim(" Restart your agent.\n"));
    else console.log(c.dim("\n  Nothing was guarded.\n"));
    break;
  }

  case "guard-status": {
    const list = guardedList(root);
    if (!list.length) { console.log(c.dim("\n  No MCP servers are currently guarded.\n")); break; }
    console.log(c.bold("\n  Guarded MCP servers:"));
    for (const g of list) console.log("    • " + c.cyan(g.serverName) + c.dim(`  (${g.transport})`));
    console.log("");
    break;
  }

  // Hidden: invoked by the agent (not the user) when a stdio server is guarded.
  case "guard-stdio": {
    const nameIdx = args.indexOf("--name");
    const name = nameIdx >= 0 ? args[nameIdx + 1] : "mcp";
    const sep = args.indexOf("--");
    const serverArgv = sep >= 0 ? args.slice(sep + 1) : [];
    if (!serverArgv.length) { process.exit(1); }
    runStdioGateway({ root, name, serverArgv });
    break; // gateway keeps the process alive
  }

  case "uninstall": {
    // Show what will be deleted and ask for confirmation before touching anything.
    const hasConfig  = existsSync(join(root, ".astwardrc.json"));
    const hasData    = existsSync(join(root, ".astward"));
    const hookPath   = join(root, ".git", "hooks", "pre-commit");
    const hasHook    = existsSync(hookPath) && (() => { try { return readFileSync(hookPath, "utf8").includes("astward"); } catch { return false; } })();

    console.log(c.bold("\n  Uninstall Astward from this project\n"));
    console.log("  The following will be permanently deleted:");
    if (hasConfig) console.log(c.dim("    · .astwardrc.json     (your config)"));
    if (hasData)   console.log(c.dim("    · .astward/           (scan history, cache, logs)"));
    if (hasHook)   console.log(c.dim("    · .git/hooks/pre-commit (the commit guard)"));
    if (!hasConfig && !hasData && !hasHook) {
      console.log(c.dim("  (nothing to remove — Astward is not installed in this folder)"));
      break;
    }
    console.log(c.dim("\n  A final HTML report will be saved first so you keep a copy.\n"));

    // Always require confirmation — this is irreversible
    if (process.stdin.isTTY) {
      const { createInterface: ciUn } = await import("node:readline");
      const rlUn = ciUn({ input: process.stdin, output: process.stdout });
      const unAns = await new Promise(res =>
        rlUn.question(c.yellow(`  Type "yes" to confirm: `), a => { rlUn.close(); res(a.trim().toLowerCase()); })
      );
      if (unAns !== "yes") {
        console.log(c.dim("\n  Cancelled — nothing was changed.\n"));
        break;
      }
    } else {
      // Non-TTY (scripted): require --force flag to prevent accidental deletion
      if (!args.includes("--force")) {
        console.log(c.yellow("  Non-interactive mode: pass --force to confirm uninstall.\n"));
        process.exit(1);
      }
    }

    // Save final report before deleting anything
    try {
      const { latest, runsCount } = buildReport(root);
      console.log(c.dim(`\n  ${latest.counts.total} findings · ${latest.counts.blocked} blocked · ${runsCount} scans on record`));
      const saved = exportReport(root, join(root, "astward-final-report.html"));
      console.log(c.green(`  ✓ Saved final report → ${saved}\n`));
    } catch { /* no history yet — fine */ }

    // Now delete
    try { if (hasConfig) unlinkSync(join(root, ".astwardrc.json")); } catch {}
    try { if (hasData) rmSync(join(root, ".astward"), { recursive: true, force: true }); } catch {}
    try { if (hasHook) unlinkSync(hookPath); } catch {}

    console.log(c.green("  ✓ Astward removed from this project."));
    console.log(c.dim("  To remove the global command too:  npm uninstall -g @vivelytech/astward\n"));
    break;
  }

  default:
    console.log(`
  ${c.bold("Astward")} — catches secrets, leaks and risky code before they ship

  ${c.dim("── FIRST TIME? ─────────────────────────────────────────────────────────")}
  cd into your project folder, then run:
    ${c.cyan("astward start")}     asks you a few questions and sets everything up
    ${c.cyan("astward go")}        starts the watcher + dashboard (run this after setup)

  ${c.dim("── SETUP ───────────────────────────────────────────────────────────────")}
    ${c.bold("start")}               set up Astward here (asks a few questions; auto-defaults in CI)
    ${c.bold("setup")}               shows a list of which tools are ON or OFF right now
    ${c.bold("enable")}  <tool>      turns a tool ON   (e.g. astward enable alerts)
    ${c.bold("disable")} <tool>      turns a tool OFF  (e.g. astward disable proxy)
    Tools: ${c.dim("watch · proxy · dashboard · alerts · hooks")}

  ${c.dim("── DAILY USE ───────────────────────────────────────────────────────────")}
    ${c.bold("go")}                  start the watcher + dashboard (quiet background mode)
    ${c.bold("stop")}                stop the background watcher + dashboard
    ${c.bold("status")}              check if it's running and show the dashboard link
    ${c.bold("scan")}                scan every file in this project for secrets & issues
    ${c.bold("scan --diff")}         scan only files changed since your last git commit
    ${c.bold("scan --ci")}           scan + print JSON result (for CI pipelines) — exits 1 if blocked
    ${c.bold("scan --strict")}       like --ci but also fails on warnings, not just blocked findings
    ${c.bold("scan --strict --ci")}  strict mode with JSON output — the tightest CI gate

  ${c.dim("── DASHBOARD ───────────────────────────────────────────────────────────")}
    ${c.bold("dashboard")} [port]    open the live web dashboard (port default: 7070)
    ${c.bold("export")} [path]       save a full audit report as a standalone HTML file

  ${c.dim("── CI / CD PIPELINE ────────────────────────────────────────────────────")}
    ${c.bold("generate-ci")}              asks a few questions, writes a ready-to-use config file
    ${c.bold("generate-ci")} github       skip detection, use a specific platform directly
    ${c.dim("    Platforms: github · gitlab · circle · azure · bitbucket · jenkins · generic")}
    ${c.dim("    Questions asked: CI-only or CI+CD? · deploy command · Docker? · strict mode?")}
    ${c.dim("    Flags (skip interactive): --cd  --deploy='cmd'  --docker  --image=name  --strict")}

  ${c.dim("── AI AGENT PROTECTION ─────────────────────────────────────────────────")}
    ${c.bold("guard")}               find your MCP servers and protect them (auto-discovers, asks first)
    ${c.bold("guard --list")}        just show which MCP servers were found, change nothing
    ${c.bold("guard")} <name>        protect only one named MCP server
    ${c.bold("unguard")}             restore all MCP server configs to original
    ${c.bold("guard-status")}        show which MCP servers are currently guarded
    ${c.bold("proxy")} [port]        start a local proxy that scans prompts sent to the AI
    ${c.bold("shield")} [agent]      start proxy AND launch your AI agent (e.g. shield claude-code)

  ${c.dim("── SECRET CLEANUP ──────────────────────────────────────────────────────")}
    ${c.bold("quarantine")}          shows which hardcoded secrets can be moved to .env (dry-run by default)
    ${c.bold("quarantine --apply")}  applies the changes — also shows a diff and asks for confirmation first
    ${c.bold("install-hooks")}       blocks a git commit automatically if secrets are found
    ${c.bold("test-rules")} <dir>    test your custom rules + overrides against fixture files (see README)

  ${c.dim("── OTHER ───────────────────────────────────────────────────────────────")}
    ${c.bold("hook")} <files...>     scan specific files only (used by editors / git hooks)
    ${c.bold("alias")} <name>        make a short alias, e.g. ${c.dim("astward alias aw")} → use ${c.dim("aw")} instead
    ${c.bold("uninstall")}           remove Astward from THIS project (deletes config + .astward/)
                         does NOT uninstall the global command — for that: npm uninstall -g @vivelytech/astward

  ${c.dim("Astward is built by Vively Technology Solutions — https://vivelytech.com")}
`);
}

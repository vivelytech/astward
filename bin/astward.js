#!/usr/bin/env node
// bin/astward.js — Astward CLI.
// Core commands: init, up/down/status, scan, shield, guard, ci, config.
// Legacy commands (start, go, stop, proxy, unguard, quarantine, hook, export,
// generate-ci, setup, enable, disable, alias, install-hooks, uninstall) remain as aliases.

import { writeFileSync, readFileSync, existsSync, mkdirSync, chmodSync, rmSync, unlinkSync } from "node:fs";
import { join, isAbsolute } from "node:path";
import { connect } from "node:net";
import { fileURLToPath } from "node:url";
import { execFileSync, execSync } from "node:child_process";
import { scanProject, scanStaged, scanHistory } from "../src/engine.js";
import { startDashboard } from "../src/dashboard/server.js";
import { startWatcher } from "../src/watcher.js";
import { startProxy } from "../src/proxy.js";
import { startTransparentProxy } from "../src/transparent-proxy.js";
import { loadConfig, DEFAULT_CONFIG, ensureDashboardToken } from "../src/config.js";
import { alertOnReport } from "../src/alerts.js";
import { FEATURES, isEnabled } from "../src/features.js";
import { runOnboarding } from "../src/onboard.js";
import { exportReport, buildReport } from "../src/report.js";
import { run, startBg, stopBg, statusBg, isBgAlive, buildDashUrl } from "../src/runner.js";
import { detectPlatform, getTemplate, writeTemplate, PLATFORM_KEYS, PLATFORM_NAMES } from "../src/ci.js";
import { writeAgentWarning, quarantineSecrets, formatQuarantineDiff } from "../src/protect.js";
import { runTestRules, formatTestRulesResult } from "../src/test-rules.js";
import c from "../src/colors.js";
import { discoverMcpServers, flattenServers } from "../src/mcp/discover.js";
import { backupConfig, rewriteClaudeConfig, restoreAll, guardedList } from "../src/mcp/rewrite.js";
import { runStdioGateway } from "../src/mcp/gateway.js";

const PKG_VERSION = (() => {
  try {
    const pkgPath = join(fileURLToPath(new URL("../package.json", import.meta.url)));
    return JSON.parse(readFileSync(pkgPath, "utf8")).version || "0.0.0";
  } catch {
    return "0.0.0";
  }
})();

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

async function promptLine(question) {
  const { createInterface } = await import("node:readline");
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((res) => rl.question(question, (a) => { rl.close(); res(a.trim()); }));
}

function parsePort(val) {
  const n = Number(val);
  if (isNaN(n) || n < 1 || n > 65535) {
    console.log(c.yellow("  Invalid port. Must be a number between 1 and 65535."));
    process.exit(1);
  }
  return n;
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

async function installGitHook(root, { confirmAppend = false } = {}) {
  const gitHooks = join(root, ".git", "hooks");
  if (!existsSync(gitHooks)) return false;
  const hookPath = join(gitHooks, "pre-commit");
  const astwardBlock = `\n# --- astward start ---\nif command -v astward >/dev/null 2>&1; then\n  astward scan --staged || {\n    echo "\\n[astward] commit blocked — fix the BLOCK findings above or adjust .astwardrc.json";\n    exit 1;\n  }\nfi\n# --- astward end ---\n`;

  if (existsSync(hookPath)) {
    const existing = readFileSync(hookPath, "utf8");
    if (existing.includes("astward")) {
      console.log(c.green("  ✓ Astward pre-commit hook already installed."));
      return true;
    }
    let doAppend = true;
    if (confirmAppend) {
      console.log(c.yellow("\n  An existing pre-commit hook was found (probably from husky or lint-staged)."));
      console.log(c.dim("  Astward will add its check to the end of it. Preview:\n"));
      console.log(c.dim("  ─────────────────────────────────────────────"));
      for (const line of astwardBlock.trim().split("\n")) console.log(c.dim("  " + line));
      console.log(c.dim("  ─────────────────────────────────────────────\n"));
      if (process.stdin.isTTY) {
        const ans = (await promptLine(c.dim("  Append to existing hook? (Y/n) "))).toLowerCase();
        doAppend = ans === "" || ans === "y" || ans === "yes";
      }
    }
    if (doAppend) {
      writeFileSync(hookPath, existing.endsWith("\n") ? existing + astwardBlock : existing + "\n" + astwardBlock);
      console.log(c.green("  ✓ Appended Astward check to existing pre-commit hook."));
    } else {
      console.log(c.dim("  No changes made to the existing hook.\n"));
    }
  } else {
    writeFileSync(hookPath, `#!/bin/sh${astwardBlock}`);
    chmodSync(hookPath, 0o755);
    console.log(c.green("  ✓ Installed pre-commit hook (scans staged changes on every commit)."));
  }
  return true;
}

async function runUninstall(root, restArgs) {
  const hasConfig = existsSync(join(root, ".astwardrc.json"));
  const hasData = existsSync(join(root, ".astward"));
  const hookPath = join(root, ".git", "hooks", "pre-commit");
  const hasHook = existsSync(hookPath) && (() => { try { return readFileSync(hookPath, "utf8").includes("astward"); } catch { return false; } })();

  console.log(c.bold("\n  Uninstall Astward from this project\n"));
  console.log("  The following will be removed:");
  if (hasConfig) console.log(c.dim("    · .astwardrc.json"));
  if (hasData) console.log(c.dim("    · .astward/"));
  if (hasHook) console.log(c.dim("    · Astward block in .git/hooks/pre-commit"));
  if (!hasConfig && !hasData && !hasHook) {
    console.log(c.dim("  (nothing to remove — Astward is not installed in this folder)"));
    return;
  }

  if (process.stdin.isTTY) {
    const ans = (await promptLine(c.yellow(`\n  Type "yes" to confirm: `))).toLowerCase();
    if (ans !== "yes") {
      console.log(c.dim("\n  Cancelled — nothing was changed.\n"));
      return;
    }
  } else if (!restArgs.includes("--force")) {
    console.log(c.yellow("  Non-interactive mode: pass --force to confirm uninstall.\n"));
    process.exit(1);
  }

  try {
    const { latest, runsCount } = buildReport(root);
    console.log(c.dim(`\n  ${latest.counts.total} findings · ${latest.counts.blocked} blocked · ${runsCount} scans on record`));
    const saved = exportReport(root, join(root, "astward-final-report.html"));
    console.log(c.green(`  ✓ Saved final report → ${saved}\n`));
  } catch {}

  try { if (hasConfig) unlinkSync(join(root, ".astwardrc.json")); } catch {}
  try { if (hasData) rmSync(join(root, ".astward"), { recursive: true, force: true }); } catch {}
  try {
    if (hasHook) {
      const rawHook = readFileSync(hookPath, "utf8");
      const stripped = rawHook.replace(/\n?# --- astward start ---[\s\S]*?# --- astward end ---\n?/g, "\n").trim();
      if (!stripped || stripped === "#!/bin/sh" || stripped === "#!/usr/bin/env sh") {
        unlinkSync(hookPath);
      } else {
        writeFileSync(hookPath, stripped + "\n");
      }
    }
  } catch {}

  console.log(c.green("  ✓ Astward removed from this project."));
  console.log(c.dim("  To remove the global command too:  npm uninstall -g @vivelytech/astward\n"));
}

async function runQuarantineCmd(root, restArgs) {
  const forceApply = restArgs.includes("--apply") || restArgs.includes("-y");
  const explicitDryRun = restArgs.includes("--dry-run");
  const rep = scanProject(root);
  const q = quarantineSecrets(root, rep.findings, { apply: false });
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
    return;
  }

  console.log(c.bold(`\n  Found ${q.changes.length} secret(s) that can be safely moved to .env:\n`));
  for (const ch of q.changes) {
    console.log(`  ${c.yellow(ch.file + ":" + ch.line)}  ${c.bold(ch.name)} → ${c.cyan(ch.ref)}  ${c.dim("(added to .env as " + ch.envKey + ")")}`);
  }
  printSkipped();

  console.log(c.dim("\n  ─── preview diff ─────────────────────────────────────────"));
  for (const line of formatQuarantineDiff(q).split("\n")) {
    if (line.startsWith("---") || line.startsWith("+++")) console.log(c.dim("  " + line));
    else if (line.startsWith("-")) console.log(c.red("  " + line));
    else if (line.startsWith("+")) console.log(c.green("  " + line));
    else console.log(c.dim("  " + line));
  }
  console.log(c.dim("  ──────────────────────────────────────────────────────────"));

  if (explicitDryRun) {
    console.log(c.dim("\n  --dry-run set — no files changed. Run `astward scan --fix --apply` to write.\n"));
    return;
  }

  let doApply = forceApply;
  if (!doApply && !process.stdin.isTTY) {
    console.log(c.dim("\n  Preview only (non-interactive). To apply, run: ") + c.cyan("astward scan --fix --apply") + "\n");
    return;
  }
  if (!doApply && process.stdin.isTTY) {
    const ans = (await promptLine(c.yellow("\n  Apply these changes? Writes new .env entries and replaces source lines. (y/N) "))).toLowerCase();
    doApply = ans === "y" || ans === "yes";
    if (!doApply) {
      console.log(c.dim("\n  No changes made.\n"));
      return;
    }
  }
  if (doApply) {
    quarantineSecrets(root, rep.findings, { apply: true });
    console.log(c.green(`\n  ✓ Done — moved ${q.changes.length} secret(s) into .env and replaced them with env references.`));
    for (const ch of q.changes) console.log(c.dim(`    ${ch.file}:${ch.line}  ${ch.name} → ${ch.ref}`));
    console.log(c.yellow("\n  ⚠ Open .env and paste the real values back in (they were NOT copied, for safety).\n"));
  }
}

function setFeature(root, name, enable) {
  if (!name || !FEATURES[name]) {
    console.log(`  Unknown tool. Available: ${Object.keys(FEATURES).join(", ")}`);
    process.exit(1);
  }
  if (FEATURES[name].core) {
    console.log(`  "${name}" is a core tool and can't be turned off.`);
    process.exit(0);
  }
  if (!enable) {
    if (name === "hooks") console.log(c.yellow("  ⚠ Disabling hooks means git commits won't be automatically scanned for secrets."));
    else if (name === "watch") console.log(c.yellow("  ⚠ Disabling the watcher means files won't be checked on save."));
  }
  const cfgPath = join(root, ".astwardrc.json");
  const cfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : { ...DEFAULT_CONFIG };
  cfg.features = cfg.features || {};
  cfg.features[name] = enable;
  writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
  console.log(c.green(`  ✓ ${name} ${enable ? "enabled" : "disabled"}`));
}

function createAlias(root, name) {
  if (!name || !/^[a-zA-Z][a-zA-Z0-9_-]{0,20}$/.test(name)) {
    console.log("  Usage: astward config alias <name>   (letters/numbers, e.g. aw)");
    process.exit(1);
  }
  const isWin = process.platform === "win32";
  try {
    let npmBin;
    try {
      npmBin = execSync("npm bin -g", { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    } catch {
      const prefix = execSync("npm prefix -g", { encoding: "utf8" }).trim();
      npmBin = isWin ? prefix : join(prefix, "bin");
    }
    const shimPath = join(npmBin, isWin ? `${name}.cmd` : name);
    if (existsSync(shimPath) && !readFileSync(shimPath, "utf8").includes("astward")) {
      console.log(c.yellow(`  Refusing to overwrite existing command "${name}" at ${shimPath}.`));
      process.exit(1);
    }
    if (isWin) {
      writeFileSync(shimPath, `@echo off\r\nastward %*\r\n`);
    } else {
      writeFileSync(shimPath, `#!/bin/sh\nexec astward "$@"\n`);
      chmodSync(shimPath, 0o755);
    }
    console.log(c.green(`  ✓ Alias created: you can now use "${name}" instead of "astward"`));
    const cfgPath = join(root, ".astwardrc.json");
    if (existsSync(cfgPath)) {
      const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));
      cfg.alias = name;
      writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
    }
  } catch (e) {
    console.log(c.yellow(`  Couldn't create the alias automatically (${e.message}).`));
  }
}

async function runCiCmd(root, restArgs) {
  const ciFlags = restArgs.filter((a) => a.startsWith("--"));
  const ciArgRaw = restArgs.find((a) => !a.startsWith("--"));
  const getFlag = (name) => {
    const hit = ciFlags.find((f) => f === `--${name}` || f.startsWith(`--${name}=`));
    if (!hit) return null;
    const eq = hit.indexOf("=");
    return eq === -1 ? true : hit.slice(eq + 1);
  };

  const ciOpts = {
    strict: !!getFlag("strict"),
    cdMode: !!(getFlag("cd") || getFlag("deploy") || getFlag("docker") || getFlag("image")),
    useDocker: !!getFlag("docker"),
    deployCommand: getFlag("deploy") || "",
    imageName: getFlag("image") || "",
  };

  let platform = ciArgRaw ? ciArgRaw.toLowerCase() : null;
  if (platform && !PLATFORM_KEYS.includes(platform)) {
    console.log(c.yellow(`\n  Unknown platform "${platform}". Available: ${PLATFORM_KEYS.join(", ")}\n`));
    process.exit(1);
  }
  if (!platform) {
    const detected = detectPlatform(root);
    if (detected.length === 1) {
      platform = detected[0];
      console.log(c.dim(`\n  Auto-detected: ${PLATFORM_NAMES[platform]}\n`));
    } else {
      const list = detected.length > 1 ? detected : PLATFORM_KEYS;
      console.log(c.bold("\n  Which CI/CD platform do you use?\n"));
      list.forEach((k, i) => console.log(`    ${c.bold(String(i + 1))}  ${PLATFORM_NAMES[k]}  ${c.dim("(" + k + ")")}`));
      console.log("");
      if (process.stdin.isTTY) {
        const a1 = await promptLine("  Enter number or platform name: ");
        const idx = parseInt(a1, 10);
        platform = !isNaN(idx) && idx >= 1 && idx <= list.length ? list[idx - 1] : a1.toLowerCase();
      } else if (detected.length) {
        platform = detected[0];
      } else {
        console.log(c.dim("  Pass a platform: astward ci <platform> (" + PLATFORM_KEYS.join(", ") + ")\n"));
        process.exit(1);
      }
    }
  }
  if (!PLATFORM_KEYS.includes(platform)) {
    console.log(c.yellow(`\n  Unknown platform "${platform}".\n`));
    process.exit(1);
  }

  if (process.stdin.isTTY) {
    console.log(c.bold(`\n  Setting up Astward for ${PLATFORM_NAMES[platform]}\n`));
    if (!ciOpts.cdMode) {
      const a = await promptLine("  1. Pipeline mode — (1) CI gate only, (2) CI + CD [1]: ");
      ciOpts.cdMode = a === "2";
    }
    if (ciOpts.cdMode) {
      if (!ciOpts.deployCommand) ciOpts.deployCommand = await promptLine("  2. Deploy command (blank for placeholder): ");
      if (!ciOpts.useDocker) {
        const dAns = (await promptLine("  3. Build Docker image + Trivy scan? (y/N): ")).toLowerCase();
        ciOpts.useDocker = dAns === "y" || dAns === "yes";
      }
      if (ciOpts.useDocker && !ciOpts.imageName) ciOpts.imageName = (await promptLine("  4. Docker image name [myapp]: ")) || "myapp";
    }
    if (!ciOpts.strict) {
      const sAns = (await promptLine("  Fail CI on warnings too (--strict)? (y/N): ")).toLowerCase();
      ciOpts.strict = sAns === "y" || sAns === "yes";
    }
  }

  const tpl = getTemplate(platform, ciOpts);
  console.log(c.bold(`\n  ${tpl.name}\n`));
  console.log(c.dim("  ─────────────────────────────────────────────"));
  for (const line of tpl.content.split("\n")) console.log("  " + line);
  console.log(c.dim("  ─────────────────────────────────────────────\n"));

  const alreadyExists = existsSync(join(root, tpl.outputFile));
  if (process.stdin.isTTY) {
    const wa = (await promptLine(alreadyExists ? c.yellow(`  ${tpl.outputFile} already exists. Overwrite? (y/N) `) : c.dim(`  Write to ${tpl.outputFile}? (Y/n) `))).toLowerCase();
    const doWrite = alreadyExists ? (wa === "y" || wa === "yes") : (wa === "" || wa === "y" || wa === "yes");
    if (doWrite) {
      const written = writeTemplate(root, platform, ciOpts);
      console.log(c.green(`\n  ✓ Written to ${written}\n`));
    } else {
      console.log(c.dim("\n  Not written.\n"));
    }
  } else if (!alreadyExists || getFlag("force")) {
    const written = writeTemplate(root, platform, ciOpts);
    console.log(c.green(`  ✓ Written to ${written}\n`));
  } else {
    console.log(c.dim(`  ${tpl.outputFile} already exists (pass --force to overwrite).\n`));
  }
}

async function runScanCmd(root, restArgs, { hookMode = false } = {}) {
  const flags = restArgs.filter((a) => a.startsWith("--"));
  const posArgs = restArgs.filter((a) => !a.startsWith("--") && !a.startsWith("-"));

  // `astward scan --test <dir>`
  if (flags.includes("--test")) {
    const dir = posArgs[0];
    if (!dir) {
      console.log(c.yellow("  Usage: astward scan --test <fixtures-dir>"));
      process.exit(1);
    }
    const result = runTestRules(root, dir);
    console.log(formatTestRulesResult(result));
    process.exit(result.ok && result.failed === 0 ? 0 : 1);
  }

  // `astward scan --export [outPath]`
  if (flags.includes("--export")) {
    const out = exportReport(root, posArgs[0]);
    console.log(c.green(`  ✓ Audit report exported → ${out}`));
    return;
  }

  // `astward scan --fix`
  if (flags.includes("--fix")) {
    await runQuarantineCmd(root, restArgs);
    return;
  }

  const ciMode = flags.includes("--ci") || flags.includes("--json");
  const sarifMode = flags.includes("--sarif");
  const diffMode = flags.includes("--diff");
  const stagedMode = flags.includes("--staged");
  const historyFlag = flags.find((f) => f === "--history" || f.startsWith("--history="));
  const strictMode = flags.includes("--strict");
  const isTTY = process.stdout.isTTY && !ciMode && !sarifMode;

  let report;
  if (historyFlag) {
    const eq = historyFlag.indexOf("=");
    const limit = eq >= 0 ? Number(historyFlag.slice(eq + 1)) : 20;
    try {
      report = scanHistory(root, { limit });
    } catch {
      if (!ciMode && !sarifMode) console.log(c.yellow("  --history requires a git repo with commits. Scanning working tree instead."));
      report = scanProject(root);
    }
  } else if (stagedMode) {
    try {
      report = scanStaged(root);
    } catch {
      if (!ciMode && !sarifMode) console.log(c.yellow("  --staged requires a git repo. Scanning all files instead."));
      report = scanProject(root);
    }
  } else {
    let explicitFiles = posArgs.length ? posArgs.map((p) => (isAbsolute(p) ? p : join(root, p))) : null;
    if (diffMode && !explicitFiles) {
      try {
        let diffOutput = "";
        try {
          diffOutput = execFileSync("git", ["diff", "--name-only", "--diff-filter=ACMRT", "HEAD"], {
            cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
          });
        } catch {
          diffOutput = execFileSync("git", ["diff", "--cached", "--name-only", "--diff-filter=ACMRT"], {
            cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
          });
        }
        const untrackedOutput = execFileSync("git", ["ls-files", "--others", "--exclude-standard"], {
          cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"],
        });
        const uniqueRel = new Set([
          ...diffOutput.trim().split("\n").filter(Boolean),
          ...untrackedOutput.trim().split("\n").filter(Boolean),
        ]);
        explicitFiles = [...uniqueRel].map((f) => join(root, f));
        if (!explicitFiles.length) {
          if (ciMode || sarifMode) console.log(JSON.stringify({ counts: { total: 0, blocked: 0, warnings: 0 }, findings: [] }, null, 2));
          else console.log(c.green("  ✓ No changed files to scan."));
          process.exit(0);
        }
      } catch {
        if (!ciMode && !sarifMode) console.log(c.yellow("  --diff requires a git repo. Scanning all files instead."));
      }
    }

    let lastDraw = 0;
    const onProgress = (phase, info) => {
      if (ciMode || sarifMode || !isTTY) return;
      const now = Date.now();
      if (phase === "collect") process.stdout.write("\r" + c.dim("  Finding files to scan…"));
      else if (phase === "collected") process.stdout.write("\r" + c.dim(`  Scanning ${info.total} files…`));
      else if (phase === "file" && (now - lastDraw > 60 || info.index === info.total)) {
        lastDraw = now;
        const pct = Math.round((info.index / Math.max(1, info.total)) * 100);
        const filled = Math.round((pct / 100) * 24);
        const bar = "█".repeat(filled) + "░".repeat(24 - filled);
        const shortFile = info.file.length > 42 ? "…" + info.file.slice(-41) : info.file;
        process.stdout.write("\r  " + c.cyan(bar) + ` ${pct}%  ${c.dim(shortFile.padEnd(44).slice(0, 44))}`);
      } else if (phase === "semgrep" || phase === "deps" || phase === "finalize") {
        process.stdout.write("\r" + " ".repeat(80) + "\r");
        process.stdout.write(c.dim("  " + (info.message || "") + "\n"));
      }
    };

    report = scanProject(root, { files: explicitFiles, onProgress });
    if (isTTY) process.stdout.write("\r" + " ".repeat(80) + "\r");
  }

  let failed = strictMode ? report.counts.total > 0 : report.counts.blocked > 0;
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
    console.log(JSON.stringify({ result: ciResult, strict: strictMode, ...report }, null, 2));
  } else {
    printReport(report);
    if (failed) {
      const reason = strictMode && report.counts.warnings > 0 && report.counts.blocked === 0
        ? `${report.counts.warnings} warning(s) — strict mode`
        : `${report.counts.blocked} finding(s) blocked`;
      console.log(c.red(`  ✗ FAILED — ${reason}\n`));
    } else {
      console.log(c.green(`  ✓ PASSED — no blocked findings${strictMode ? ", no warnings" : ""}\n`));
    }
  }

  if (!hookMode) {
    alertOnReport(loadConfig(root), report, "scan");
    try {
      const w = writeAgentWarning(root, report.findings);
      if (!ciMode && !sarifMode && w.count > 0) {
        console.log(c.yellow(`  ⚠ Wrote ASTWARD-SECRETS.md — warns AI agents away from ${w.count} secret(s).`));
      }
    } catch {}
  }

  if (!hookMode && !stagedMode && !historyFlag && isTTY && process.stdin.isTTY && report.counts.total > 0) {
    const secretFindings = report.findings.filter((f) => f.scanner === "secrets");
    if (secretFindings.length > 0) {
      const q = quarantineSecrets(root, report.findings, { apply: false });
      if (q.changes.length > 0) {
        const ans = (await promptLine(c.dim(`\n  ${q.changes.length} secret(s) can be moved to .env. Run quarantine now? (y/N) `))).toLowerCase();
        if (ans === "y" || ans === "yes") {
          quarantineSecrets(root, report.findings, { apply: true });
          console.log(c.green(`  ✓ Moved ${q.changes.length} secret(s) into .env and replaced with env refs.`));
          console.log(c.yellow("  ⚠ Open .env and paste the real values back in.\n"));
          const recheck = scanProject(root);
          failed = strictMode ? recheck.counts.total > 0 : recheck.counts.blocked > 0;
        }
      }
    }
  }

  process.exit(failed ? 1 : 0);
}

const args = process.argv.slice(2);
const cmd = args[0];
const root = process.cwd();

if (cmd === "--version" || cmd === "-v" || cmd === "version") {
  console.log(PKG_VERSION);
  process.exit(0);
}

if (!cmd) {
  const cfg = loadConfig(root);
  const port = cfg.dashboard?.port || 7070;
  const initialized = existsSync(join(root, ".astwardrc.json"));
  const up = await isPortOpen(port);
  if (up) {
    const dashUrl = buildDashUrl(port, ensureDashboardToken(root));
    console.log(c.green(`\n  ✓ Astward console is running → `) + c.cyan(dashUrl) + "\n");
  } else if (initialized) {
    console.log(c.bold("\n  Astward is set up here but not running."));
    console.log("  Start it with: " + c.cyan("astward up") + c.dim(`  (dashboard on http://localhost:${port})\n`));
  } else {
    console.log(c.bold("\n  Astward isn't set up in this folder yet."));
    console.log("  Run: " + c.cyan("astward init") + "\n");
  }
  process.exit(0);
}

switch (cmd) {
  // ── 1. init (aliases: start, install-hooks, uninstall) ────────────────────
  case "init":
  case "start":
  case "install-hooks":
  case "uninstall": {
    const rest = args.slice(1);
    if (cmd === "uninstall" || rest.includes("--uninstall")) {
      await runUninstall(root, rest);
      break;
    }
    if (cmd === "install-hooks" || rest.includes("--hooks")) {
      if (!existsSync(join(root, ".git", "hooks"))) {
        console.log(c.yellow("  No .git/hooks found. Run inside a git repo."));
        process.exit(1);
      }
      await installGitHook(root, { confirmAppend: true });
      break;
    }
    const cfgPath = join(root, ".astwardrc.json");
    if (cmd === "init" && !rest.includes("--yes") && !rest.includes("--reconfigure") && !process.stdin.isTTY) {
      if (!existsSync(cfgPath)) writeFileSync(cfgPath, JSON.stringify(DEFAULT_CONFIG, null, 2));
      mkdirSync(join(root, ".astward"), { recursive: true });
      console.log(c.green("  ✓ Astward initialized with safe defaults."));
      break;
    }
    if (existsSync(cfgPath) && !rest.includes("--reconfigure")) {
      const mode = loadConfig(root).runMode || "background";
      console.log(c.green("\n  ✓ Astward is already set up here."));
      console.log(c.dim("  Start: ") + c.cyan("astward up") + c.dim(` (${mode})  ·  Redo: `) + c.cyan("astward init --reconfigure\n"));
      break;
    }
    if (!process.stdin.isTTY || rest.includes("--yes")) {
      writeFileSync(cfgPath, JSON.stringify(DEFAULT_CONFIG, null, 2));
      mkdirSync(join(root, ".astward"), { recursive: true });
      console.log(c.green("  ✓ Astward set up with safe defaults."));
      break;
    }
    const onboardResult = await runOnboarding(root);
    if (onboardResult?.wantsHooks) await installGitHook(root);
    if (onboardResult?.wantsStart) {
      const mode = onboardResult?.cfg?.runMode || "background";
      console.log("");
      if (mode === "background") startBg(root);
      else run(root);
    }
    break;
  }

  // ── 2. up / down / status (aliases: go, run, start-bg, bg, stop, watch, dashboard)
  case "up":
  case "go": {
    const rest = args.slice(1);
    if (rest.includes("--watch")) {
      if (!isEnabled(loadConfig(root), "watch")) {
        console.log("  Watcher is disabled. Enable it: astward config enable watch");
        process.exit(0);
      }
      startWatcher(root);
      break;
    }
    if (rest.includes("--dash")) {
      const pArg = rest.find((a) => !a.startsWith("-"));
      startDashboard(root, pArg ? parsePort(pArg) : undefined);
      break;
    }
    if (!existsSync(join(root, ".astwardrc.json")) && process.stdin.isTTY && cmd === "go") {
      const ans = (await promptLine(c.dim("  Not initialized yet. Run setup wizard first? (Y/n) "))).toLowerCase();
      if (ans === "" || ans === "y" || ans === "yes") {
        const res = await runOnboarding(root);
        if (res?.wantsStart) {
          if ((res?.cfg?.runMode || "background") === "background") startBg(root);
          else run(root);
        }
        break;
      }
    }
    const fg = rest.includes("--fg") || (loadConfig(root).runMode === "terminal" && !rest.includes("--bg"));
    if (fg) run(root);
    else startBg(root);
    break;
  }
  case "run":
    run(root);
    break;
  case "start-bg":
  case "bg":
    startBg(root);
    break;
  case "down":
  case "stop":
    stopBg(root);
    break;
  case "status": {
    statusBg(root);
    const guarded = guardedList(root);
    const hasHook = existsSync(join(root, ".git", "hooks", "pre-commit"));
    console.log(c.dim(`  Git pre-commit hook: ${hasHook ? "present" : "not installed"} · Guarded MCP servers: ${guarded.length}\n`));
    break;
  }
  case "dashboard":
    startDashboard(root, args[1] ? parsePort(args[1]) : undefined);
    break;
  case "watch":
    if (!isEnabled(loadConfig(root), "watch")) {
      console.log("  Watcher is disabled. Enable it: astward config enable watch");
      process.exit(0);
    }
    if (!process.env.ASTWARD_INTERNAL_CHILD && isBgAlive(root)) {
      console.log("  Astward is already running in the background (astward status). Stop it first with: astward down");
      process.exit(1);
    }
    startWatcher(root);
    break;

  // ── 3. scan (aliases: hook, quarantine, test-rules, export) ───────────────
  case "scan":
    await runScanCmd(root, args.slice(1));
    break;
  case "hook":
    await runScanCmd(root, args.slice(1), { hookMode: true });
    break;
  case "quarantine":
    await runQuarantineCmd(root, args.slice(1));
    break;
  case "test-rules":
    await runScanCmd(root, ["--test", ...args.slice(1)]);
    break;
  case "export":
    await runScanCmd(root, ["--export", ...args.slice(1)]);
    break;

  // ── 4. shield (alias: proxy) ─────────────────────────────────────────────
  case "shield":
  case "proxy": {
    const rest = args.slice(1);
    const dashIdx = rest.indexOf("--");
    const preDash = dashIdx === -1 ? rest : rest.slice(0, dashIdx);
    const postDash = dashIdx === -1 ? [] : rest.slice(dashIdx + 1);

    let explicit = cmd === "proxy";
    let modeArg;
    const cleanPre = [];
    for (let i = 0; i < preDash.length; i++) {
      const a = preDash[i];
      if (a === "--explicit") { explicit = true; continue; }
      if (a === "--mode" && i + 1 < preDash.length) { modeArg = preDash[++i]; continue; }
      if (a.startsWith("--mode=")) { modeArg = a.slice(7); continue; }
      cleanPre.push(a);
    }

    if (explicit) {
      if (cmd === "proxy" && !isEnabled(loadConfig(root), "proxy")) {
        console.log("  Proxy is disabled. Enable it: astward config enable proxy");
        process.exit(0);
      }
      const port = cleanPre[0] ? parsePort(cleanPre[0]) : undefined;
      const upstream = cleanPre[1] || undefined;
      startProxy(root, { port, upstream, mode: modeArg });
      break;
    }

    let proxyPort;
    let command = [];
    if (dashIdx !== -1) {
      if (cleanPre.length > 0) {
        const p = Number(cleanPre[0]);
        if (!isNaN(p) && p >= 1 && p <= 65535) proxyPort = p;
        else command = cleanPre;
      }
      command = command.length ? command : postDash;
    } else if (cleanPre.length > 0) {
      const p = Number(cleanPre[0]);
      if (!isNaN(p) && p >= 1 && p <= 65535) {
        proxyPort = p;
        command = cleanPre.slice(1);
      } else {
        command = cleanPre;
      }
    }
    if (proxyPort !== undefined) parsePort(proxyPort);
    startTransparentProxy(root, { port: proxyPort, mode: modeArg, command: command.length ? command : null });
    break;
  }

  // ── 5. guard (aliases: unguard, guard-status, guard-stdio) ───────────────
  case "unguard": {
    const restored = restoreAll(root);
    if (restored > 0) console.log(c.green(`\n  ✓ Restored ${restored} MCP server config(s) to original.`) + c.dim(" Restart your agent.\n"));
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
  case "guard-stdio": {
    const nameIdx = args.indexOf("--name");
    const name = nameIdx >= 0 ? args[nameIdx + 1] : "mcp";
    const sep = args.indexOf("--");
    const serverArgv = sep >= 0 ? args.slice(sep + 1) : [];
    if (!serverArgv.length) process.exit(1);
    runStdioGateway({ root, name, serverArgv });
    break;
  }
  case "guard": {
    const sub = args[1];
    if (sub === "off") {
      const restored = restoreAll(root);
      if (restored > 0) console.log(c.green(`\n  ✓ Restored ${restored} MCP server config(s) to original.`) + c.dim(" Restart your agent.\n"));
      else console.log(c.dim("\n  Nothing was guarded.\n"));
      break;
    }
    if (sub === "status") {
      const list = guardedList(root);
      if (!list.length) { console.log(c.dim("\n  No MCP servers are currently guarded.\n")); break; }
      console.log(c.bold("\n  Guarded MCP servers:"));
      for (const g of list) console.log("    • " + c.cyan(g.serverName) + c.dim(`  (${g.transport})`));
      console.log("");
      break;
    }
    const cliPath = fileURLToPath(import.meta.url);
    const port = loadConfig(root).dashboard?.port || 7070;
    const listOnly = args.includes("--list");
    const discovered = discoverMcpServers(root);
    const servers = flattenServers(discovered);
    if (!servers.length) {
      console.log(c.yellow("\n  No MCP servers found.") + c.dim(" Checked Claude Desktop, Claude Code, Cursor, Windsurf, Codex.\n"));
      break;
    }
    console.log(c.bold(`\n  🔍 Found ${servers.length} MCP server${servers.length === 1 ? "" : "s"}:`));
    for (const s of servers) console.log("    • " + c.cyan(s.name) + c.dim(`  (${s.foundIn.join(", ")}, ${s.transport})`));
    if (listOnly) { console.log(""); break; }

    const only = sub && !sub.startsWith("-") ? sub : null;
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
      console.log(c.green(`\n  ✓ Guarding ${guarded} MCP server(s).`) + c.dim(" Restart your AI agent to apply."));
      console.log(c.dim("  Undo anytime: ") + c.cyan("astward guard off\n"));
    } else {
      console.log(c.dim("\n  Nothing to guard (already guarded, or no match).\n"));
    }
    break;
  }

  // ── 6. ci (aliases: generate-ci, ci-config) ──────────────────────────────
  case "ci":
  case "generate-ci":
  case "ci-config":
    await runCiCmd(root, args.slice(1));
    break;

  // ── 7. config (aliases: setup, enable, disable, alias) ───────────────────
  case "enable":
    setFeature(root, args[1], true);
    break;
  case "disable":
    setFeature(root, args[1], false);
    break;
  case "alias":
    createAlias(root, args[1]);
    break;
  case "setup":
  case "config": {
    const sub = args[1];
    if (sub === "enable") { setFeature(root, args[2], true); break; }
    if (sub === "disable") { setFeature(root, args[2], false); break; }
    if (sub === "alias") { createAlias(root, args[2]); break; }

    const cfg = loadConfig(root);
    console.log(c.bold("\n  Astward tools\n"));
    const toggleable = [];
    for (const [name, f] of Object.entries(FEATURES)) {
      const on = isEnabled(cfg, name);
      const state = f.core ? c.dim("always on") : on ? c.green("ENABLED ") : c.dim("disabled");
      console.log(`  ${state}  ${c.bold(name.padEnd(10))} ${c.dim(f.desc)}`);
      if (!f.core) toggleable.push(name);
    }
    if (process.stdin.isTTY) {
      const ans = (await promptLine(c.dim(`\n  Type a tool name to toggle (${toggleable.join(", ")}), or Enter to skip: `))).toLowerCase();
      if (ans && toggleable.includes(ans)) setFeature(root, ans, !isEnabled(cfg, ans));
      else console.log(c.dim("  No changes made.\n"));
    } else {
      console.log(c.dim("\n  Toggle with: astward config enable|disable <tool>\n"));
    }
    break;
  }

  default:
    console.log(`
  ${c.bold("Astward")} v${PKG_VERSION} — local security sidecar for AI coding

  ${c.bold("7 core commands:")}
    ${c.cyan("init")}                  Set up Astward, git hooks, or --uninstall
    ${c.cyan("up")} / ${c.cyan("down")}             Start or stop watcher + web console (--fg for foreground)
    ${c.cyan("status")}                Show watcher, console URL, git hook & MCP guard state
    ${c.cyan("scan")} [paths...]       Scan repo or files (--staged, --diff, --history, --ci, --sarif)
                          Also: --fix (quarantine to .env), --test <dir>, --export [html]
    ${c.cyan("shield")} [agent...]     Proxy & redact/block agent traffic (--explicit, --mode)
    ${c.cyan("guard")} [off|status]    Discover & protect MCP servers (--list, or server name)
    ${c.cyan("ci")} [platform]         Generate CI/CD pipeline (github, gitlab, circle, azure, ...)
    ${c.cyan("config")}                Toggle tools (config enable|disable <tool>, config alias <aw>)

  ${c.dim("Legacy aliases (start, go, stop, proxy, unguard, quarantine, hook, export, setup) still work.")}
`);
}

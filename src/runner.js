// src/runner.js
// Starts the watcher + dashboard together. Two modes:
//   run()       -> both in THIS terminal (one window, live output)
//   startBg()   -> both as detached background processes (no terminal needed)
//   stopBg()    -> stops whatever startBg launched
// Background PIDs are tracked in .astward/daemon.json so stop works later.

import { spawn } from "node:child_process";
import { writeFileSync, readFileSync, existsSync, mkdirSync, openSync, closeSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig, ensureDashboardToken } from "./config.js";
import { isEnabled } from "./features.js";
import { startWatcher } from "./watcher.js";
import { startDashboard } from "./dashboard/server.js";

import c from "./colors.js";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "bin", "astward.js");

function daemonFile(root) { return join(root, ".astward", "daemon.json"); }

// Build a clickable dashboard URL. Includes ?token= when auth is on and a token exists.
export function buildDashUrl(port, cfg) {
  const token = cfg.dashboard?.auth !== "off" ? cfg.dashboard?.token : null;
  return token ? `http://localhost:${port}/?token=${token}` : `http://localhost:${port}`;
}

function isAstwardPid(pid) {
  if (!isAlive(pid)) return false;
  // On Linux, guard against PID reuse after a reboot/crash before killing.
  const cmdlinePath = `/proc/${pid}/cmdline`;
  if (existsSync(cmdlinePath)) {
    try {
      const cmd = readFileSync(cmdlinePath, "utf8").replace(/\0/g, " ");
      return cmd.includes("astward");
    } catch { /* fall through */ }
  }
  return true;
}

// FOREGROUND: run watcher + dashboard in one terminal.
export function run(root = process.cwd()) {
  const cfg = ensureDashboardToken(root);
  const port = cfg.dashboard?.port || 7070;
  const wantDash = isEnabled(cfg, "dashboard") && cfg.dashboard?.enabled !== false;
  const wantWatch = isEnabled(cfg, "watch");

  if (!wantDash && !wantWatch) {
    console.log(c.yellow("\n  Both watcher and dashboard are disabled in .astwardrc.json.\n"));
    return;
  }

  console.log(c.bold("\n  Astward is running") + c.dim(" — in this window. Ctrl+C to stop.\n"));
  if (wantDash) startDashboard(root, port);
  if (wantWatch) startWatcher(root);
}

// BACKGROUND: spawn detached child processes, save their PIDs.
export function startBg(root = process.cwd()) {
  const cfg = loadConfig(root);
  const port = cfg.dashboard?.port || 7070;
  const wantDash = isEnabled(cfg, "dashboard") && cfg.dashboard?.enabled !== false;
  const wantWatch = isEnabled(cfg, "watch");

  if (!wantDash && !wantWatch) {
    console.log(c.yellow("\n  Both watcher and dashboard are disabled in .astwardrc.json.\n"));
    return;
  }

  // already running?
  const existing = readDaemon(root);
  if (existing && existing.pids?.some(isAstwardPid)) {
    const freshCfg = loadConfig(root);
    const dashUrl = buildDashUrl(existing.port || port, freshCfg);
    console.log(c.yellow("\n  Astward is already running in the background."));
    if (wantDash) console.log(c.dim(`  Dashboard: `) + c.cyan(dashUrl) + c.dim("   Stop it: ") + c.cyan("astward stop") + "\n");
    else console.log(c.dim("  Stop it: ") + c.cyan("astward stop") + "\n");
    return;
  }

  mkdirSync(join(root, ".astward"), { recursive: true });
  const logPath = join(root, ".astward", "daemon.log");
  const out = openSync(logPath, "a");
  const err = openSync(logPath, "a");

  const spawnDetached = (args, extraEnv = {}) => {
    const child = spawn(process.execPath, [CLI, ...args], {
      cwd: root, detached: true, stdio: ["ignore", out, err],
      env: { ...process.env, ...extraEnv },
    });
    child.unref();
    return child.pid;
  };

  // Generate + persist the token BEFORE spawning, so the URL we print below is
  // correct on the very first run — the dashboard child just reads it back.
  const freshCfg = ensureDashboardToken(root);
  const pids = [];

  if (wantWatch) {
    pids.push(spawnDetached(["watch"], { ASTWARD_INTERNAL_CHILD: "1" }));
  }
  if (wantDash) {
    pids.push(spawnDetached(["dashboard", String(port)]));
  }

  // Close parent's FDs now that children inherited them.
  try { closeSync(out); } catch {}
  try { closeSync(err); } catch {}

  writeFileSync(daemonFile(root), JSON.stringify({ pids, port, started: new Date().toISOString() }, null, 2));

  const dashUrl = buildDashUrl(port, freshCfg);

  console.log(c.green("\n  ✓ Astward started in the background.") + c.dim(" (no terminal needed)"));
  if (wantDash) console.log(c.dim("  Dashboard: ") + c.cyan(dashUrl));
  console.log(c.dim("  Stop it anytime: ") + c.cyan("astward stop") + "\n");
}

// Stop background processes.
export function stopBg(root = process.cwd()) {
  const d = readDaemon(root);
  if (!d || !d.pids?.length) {
    console.log(c.dim("\n  Nothing running in the background.\n"));
    return;
  }
  let stopped = 0;
  for (const pid of d.pids) {
    if (!isAstwardPid(pid)) continue;
    try { process.kill(pid); stopped++; } catch { /* already gone */ }
  }
  writeFileSync(daemonFile(root), JSON.stringify({ pids: [], stoppedAt: new Date().toISOString() }, null, 2));
  console.log(c.green(`\n  ✓ Stopped Astward background (${stopped} process${stopped === 1 ? "" : "es"}).\n`));
}

// Report background status.
export function statusBg(root = process.cwd()) {
  const d = readDaemon(root);
  const alive = (d?.pids || []).filter(isAstwardPid);
  if (alive.length) {
    const cfg = loadConfig(root);
    const port = d.port || cfg.dashboard?.port || 7070;
    const dashUrl = buildDashUrl(port, cfg);
    console.log(c.green("\n  ● Running") + c.dim(` in background · dashboard `) + c.cyan(dashUrl) + "\n");
  } else {
    console.log(c.dim("\n  ○ Not running in the background.\n"));
  }
  return alive.length > 0;
}

// Check whether any background processes are alive (used by `astward watch` guard).
export function isBgAlive(root = process.cwd()) {
  const d = readDaemon(root);
  return !!(d?.pids?.some(isAstwardPid));
}

function readDaemon(root) {
  const f = daemonFile(root);
  if (!existsSync(f)) return null;
  try { return JSON.parse(readFileSync(f, "utf8")); } catch { return null; }
}
function isAlive(pid) {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

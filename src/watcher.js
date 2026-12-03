// src/watcher.js
// Real-time file watcher. Watches the project tree and scans files the moment
// they're saved — so a vibe coder gets flagged BEFORE they even commit.
// Uses Node's built-in fs.watch (no dependencies). Debounced to avoid thrashing.

import { watch, statSync, readdirSync, existsSync } from "node:fs";
import { join, relative, basename } from "node:path";
import { loadConfig } from "./config.js";
import { scanSingleFile, SKIP_DIRS, loadGitignore, isGitignored, isScannableFile } from "./engine.js";
import { atomicReadJSON, atomicWriteJSON } from "./lockstore.js";
import { alertOnReport } from "./alerts.js";

import c from "./colors.js";

// Append a lightweight live event to a rolling feed the dashboard can read.
function pushLiveEvent(root, event) {
  const feedPath = join(root, ".astward", "live.json");
  const feed = atomicReadJSON(feedPath, []);
  feed.unshift(event);
  atomicWriteJSON(feedPath, feed.slice(0, 200));
}

function collectDirs(dir, root, gitignorePatterns, acc = []) {
  acc.push(dir);
  let entries;
  try { entries = readdirSync(dir); } catch { return acc; }
  for (const name of entries) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    const rel = relative(root, full);
    if (gitignorePatterns.length && isGitignored(rel, gitignorePatterns)) continue;
    try {
      if (statSync(full).isDirectory()) collectDirs(full, root, gitignorePatterns, acc);
    } catch { /* ignore */ }
  }
  return acc;
}

export function startWatcher(root = process.cwd()) {
  const debounce = new Map();
  const watchers = [];
  const watchedDirs = new Set();
  const gitignorePatterns = loadGitignore(root);

  console.log(c.bold("\n  Astward watcher running") + c.dim(" — scanning on every save. Ctrl+C to stop.\n"));

  function watchDir(dir) {
    if (watchedDirs.has(dir)) return;
    watchedDirs.add(dir);
    try {
      const w = watch(dir, (eventType, filename) => {
        if (!filename) return;
        const full = join(dir, filename);
        const name = basename(full);
        if (SKIP_DIRS.has(name)) return;
        const rel = relative(root, full);
        if (gitignorePatterns.length && isGitignored(rel, gitignorePatterns)) return;

        // Dynamically watch newly created subdirectories
        if (eventType === "rename") {
          try {
            if (existsSync(full) && statSync(full).isDirectory()) {
              for (const sub of collectDirs(full, root, gitignorePatterns)) {
                watchDir(sub);
              }
              return;
            }
          } catch { /* ignore */ }
        }

        if (!isScannableFile(name)) return;

        // debounce rapid save events (editors fire several per save)
        clearTimeout(debounce.get(full));
        debounce.set(full, setTimeout(() => {
          debounce.delete(full);
          if (!existsSync(full)) return;
          const freshConfig = loadConfig(root);
          const findings = scanSingleFile(full, root, freshConfig);
          const ts = new Date().toISOString();

          if (findings.length === 0) {
            console.log(c.dim(`  ${time()} `) + c.green("✓") + c.dim(` ${rel}`));
            pushLiveEvent(root, { ts, file: rel, status: "clean", findings: [] });
            return;
          }
          const blocked = findings.filter((f) => f.action === "block");
          for (const f of findings) {
            const tag = f.action === "block" ? c.red("BLOCK") : c.yellow("WARN ");
            console.log(`  ${c.dim(time())} ${tag} ${c.cyan(rel)}:${f.line}  ${f.description}`);
          }
          if (blocked.length) {
            console.log(c.red(`  ⚠  ${blocked.length} blocking issue(s) in ${rel} — remove before committing.\n`));
            alertOnReport(freshConfig, { findings }, "watch");
          }
          pushLiveEvent(root, {
            ts, file: rel,
            status: blocked.length ? "blocked" : "warned",
            findings,
          });
        }, 250));
      });
      watchers.push(w);
    } catch { /* some dirs may be unwatchable; skip */ }
  }

  for (const dir of collectDirs(root, root, gitignorePatterns)) {
    watchDir(dir);
  }

  process.on("SIGINT", () => {
    watchers.forEach((w) => w.close());
    console.log(c.dim("\n  Watcher stopped.\n"));
    process.exit(0);
  });
}

function time() {
  return new Date().toLocaleTimeString();
}

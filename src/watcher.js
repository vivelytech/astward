// src/watcher.js
// Real-time file watcher. Watches the project tree and scans files the moment
// they're saved — so a vibe coder gets flagged BEFORE they even commit.
// Uses Node's built-in fs.watch (no dependencies). Debounced to avoid thrashing.

import { watch, statSync, readdirSync, existsSync, mkdirSync } from "node:fs";
import { join, relative, dirname, extname } from "node:path";
import { loadConfig } from "./config.js";
import { scanSingleFile, TEXT_EXT, SKIP_DIRS } from "./engine.js";
import { atomicReadJSON, atomicWriteJSON } from "./lockstore.js";

import c from "./colors.js";

// Append a lightweight live event to a rolling feed the dashboard can read.
function pushLiveEvent(root, config, event) {
  const feedPath = join(root, ".astward", "live.json");
  mkdirSync(dirname(feedPath), { recursive: true });
  const feed = atomicReadJSON(feedPath, []);
  feed.unshift(event);
  atomicWriteJSON(feedPath, feed.slice(0, 200));
}

function collectDirs(dir, acc = []) {
  acc.push(dir);
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    try {
      if (statSync(full).isDirectory()) collectDirs(full, acc);
    } catch { /* ignore */ }
  }
  return acc;
}

export function startWatcher(root = process.cwd()) {
  const config = loadConfig(root);
  const debounce = new Map();

  console.log(c.bold("\n  Astward watcher running") + c.dim(" — scanning on every save. Ctrl+C to stop.\n"));

  const dirs = collectDirs(root);
  const watchers = [];

  for (const dir of dirs) {
    try {
      const w = watch(dir, (eventType, filename) => {
        if (!filename) return;
        const ext = extname(filename);
        if (!TEXT_EXT.has(ext)) return;
        const full = join(dir, filename);

        // debounce rapid save events (editors fire several per save)
        clearTimeout(debounce.get(full));
        debounce.set(full, setTimeout(() => {
          if (!existsSync(full)) return;
          const findings = scanSingleFile(full, root, config);
          const rel = relative(root, full);
          const ts = new Date().toISOString();

          if (findings.length === 0) {
            console.log(c.dim(`  ${time()} `) + c.green("✓") + c.dim(` ${rel}`));
            pushLiveEvent(root, config, { ts, file: rel, status: "clean", findings: [] });
            return;
          }
          const blocked = findings.filter((f) => f.action === "block");
          for (const f of findings) {
            const tag = f.action === "block" ? c.red("BLOCK") : c.yellow("WARN ");
            console.log(`  ${c.dim(time())} ${tag} ${c.cyan(rel)}:${f.line}  ${f.description}`);
          }
          if (blocked.length) {
            console.log(c.red(`  ⚠  ${blocked.length} blocking issue(s) in ${rel} — remove before committing.\n`));
          }
          pushLiveEvent(root, config, {
            ts, file: rel,
            status: blocked.length ? "blocked" : "warned",
            findings,
          });
        }, 250));
      });
      watchers.push(w);
    } catch { /* some dirs may be unwatchable; skip */ }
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

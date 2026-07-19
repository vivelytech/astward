import { test } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, mkdirSync, rmSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { startBg, stopBg } from "../src/runner.js";

function freshRoot() {
  const root = join(tmpdir(), "astward-runner-test-" + Math.random().toString(36).slice(2));
  mkdirSync(root, { recursive: true });
  return root;
}

function isAlive(pid) {
  try { process.kill(pid, 0); return true; } catch { return false; }
}

// Regression test: startBg's own spawned `watch` child used to self-conflict
// with the daemon.json entry startBg had just written for it (the child's
// Node startup is slower than the parent's synchronous write, so the child
// always saw itself as an "already running" instance and exited immediately —
// leaving only the dashboard alive with no live watcher).
test("startBg's spawned watch child stays alive, not killed by a self-conflict", async () => {
  const root = freshRoot();
  const port = 17000 + Math.floor(Math.random() * 3000);
  writeFileSync(join(root, ".astwardrc.json"), JSON.stringify({ dashboard: { port } }));

  startBg(root);
  await new Promise((r) => setTimeout(r, 1500));

  const daemon = JSON.parse(readFileSync(join(root, ".astward", "daemon.json"), "utf8"));
  assert.equal(daemon.pids.length, 2);
  const [watchPid, dashPid] = daemon.pids;
  assert.ok(isAlive(watchPid), "watch child should still be running, not self-conflicted");
  assert.ok(isAlive(dashPid), "dashboard child should still be running");

  stopBg(root);
  rmSync(root, { recursive: true, force: true });
});

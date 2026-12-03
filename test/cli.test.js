import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, mkdirSync, rmSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const CLI = fileURLToPath(new URL("../bin/astward.js", import.meta.url));

function freshRoot() {
  const root = join(tmpdir(), "astward-cli-test-" + Math.random().toString(36).slice(2));
  mkdirSync(root, { recursive: true });
  return root;
}

describe("consolidated 7-command CLI", () => {
  it("supports init, config enable/disable, scan --staged, and scan --ci", () => {
    const root = freshRoot();
    execFileSync("git", ["init"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "t@example.com"], { cwd: root, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Test"], { cwd: root, stdio: "ignore" });

    execFileSync(process.execPath, [CLI, "init", "--yes"], { cwd: root });
    execFileSync(process.execPath, [CLI, "config", "disable", "alerts"], { cwd: root });
    const cfg = JSON.parse(readFileSync(join(root, ".astwardrc.json"), "utf8"));
    assert.equal(cfg.features.alerts, false);

    // Unstaged secret should NOT fail `scan --staged`, staged secret SHOULD fail
    writeFileSync(join(root, "dirty.js"), 'const k = "AKIAIOSFODNN7EXAMPLE";\n');
    writeFileSync(join(root, "clean.js"), "const ok = 1;\n");
    execFileSync("git", ["add", "clean.js"], { cwd: root, stdio: "ignore" });

    const stagedOk = execFileSync(process.execPath, [CLI, "scan", "--staged", "--ci"], {
      cwd: root,
      encoding: "utf8",
    });
    assert.equal(JSON.parse(stagedOk).result, "PASSED");

    execFileSync("git", ["add", "dirty.js"], { cwd: root, stdio: "ignore" });
    let failed = false;
    try {
      execFileSync(process.execPath, [CLI, "scan", "--staged", "--ci"], { cwd: root, stdio: "pipe" });
    } catch (e) {
      failed = e.status === 1;
    }
    assert.equal(failed, true);

    rmSync(root, { recursive: true, force: true });
  });

  it("supports guard status and guard off", () => {
    const root = freshRoot();
    const out = execFileSync(process.execPath, [CLI, "guard", "status"], { cwd: root, encoding: "utf8" });
    assert.ok(out.includes("No MCP servers are currently guarded"));
    const offOut = execFileSync(process.execPath, [CLI, "guard", "off"], { cwd: root, encoding: "utf8" });
    assert.ok(offOut.includes("Nothing was guarded"));
    rmSync(root, { recursive: true, force: true });
  });
});

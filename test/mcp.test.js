// test/mcp.test.js
import { test } from "node:test";
import assert from "node:assert";
import { writeFileSync, mkdirSync, readFileSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { discoverMcpServers, flattenServers } from "../src/mcp/discover.js";
import { backupConfig, rewriteClaudeConfig, restoreAll, guardedList } from "../src/mcp/rewrite.js";

function freshRoot() {
  const root = join(tmpdir(), "astward-mcp-test-" + Math.random().toString(36).slice(2));
  mkdirSync(root, { recursive: true });
  return root;
}

// An empty fake $HOME so discovery doesn't pick up real agent configs (Claude
// Desktop/Code, Cursor, Codex, ...) that may exist on the machine running the tests.
function freshHome() {
  const home = join(tmpdir(), "astward-mcp-home-" + Math.random().toString(36).slice(2));
  mkdirSync(home, { recursive: true });
  return home;
}

test("discovers MCP servers from a project .mcp.json", () => {
  const root = freshRoot();
  const home = freshHome();
  writeFileSync(join(root, ".mcp.json"), JSON.stringify({
    mcpServers: {
      filesystem: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", root] },
      github: { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"] },
    },
  }));
  const discovered = discoverMcpServers(root, home);
  const servers = flattenServers(discovered);
  const names = servers.map(s => s.name).sort();
  assert.deepStrictEqual(names, ["filesystem", "github"]);
  assert.strictEqual(servers.find(s => s.name === "filesystem").transport, "stdio");
  rmSync(root, { recursive: true, force: true });
  rmSync(home, { recursive: true, force: true });
});

test("detects an http MCP server", () => {
  const root = freshRoot();
  const home = freshHome();
  writeFileSync(join(root, ".mcp.json"), JSON.stringify({
    mcpServers: { remote: { url: "https://example.com/mcp" } },
  }));
  const servers = flattenServers(discoverMcpServers(root, home));
  assert.strictEqual(servers[0].transport, "http");
  assert.strictEqual(servers[0].url, "https://example.com/mcp");
  rmSync(root, { recursive: true, force: true });
  rmSync(home, { recursive: true, force: true });
});

test("rewrite then restore round-trips the config exactly", () => {
  const root = freshRoot();
  const cfgPath = join(root, ".mcp.json");
  const original = {
    mcpServers: {
      filesystem: { command: "npx", args: ["-y", "server-filesystem", "/data"] },
    },
  };
  writeFileSync(cfgPath, JSON.stringify(original, null, 2));
  const before = readFileSync(cfgPath, "utf8");

  backupConfig(root, cfgPath);
  const changed = rewriteClaudeConfig(root, cfgPath, "filesystem", 7070, "/fake/bin/astward.js");
  assert.strictEqual(changed, true);

  // after rewrite, the command should now point at the guard
  const rewritten = JSON.parse(readFileSync(cfgPath, "utf8"));
  assert.ok(rewritten.mcpServers.filesystem._astwardGuarded);
  assert.ok(rewritten.mcpServers.filesystem.args.includes("guard-stdio"));

  // it should be tracked
  assert.strictEqual(guardedList(root).length, 1);

  // restore brings it back to the original definition
  restoreAll(root);
  const after = JSON.parse(readFileSync(cfgPath, "utf8"));
  assert.deepStrictEqual(after.mcpServers.filesystem, original.mcpServers.filesystem);
  assert.strictEqual(guardedList(root).length, 0);

  rmSync(root, { recursive: true, force: true });
});

test("rewrite is idempotent (won't double-guard)", () => {
  const root = freshRoot();
  const cfgPath = join(root, ".mcp.json");
  writeFileSync(cfgPath, JSON.stringify({ mcpServers: { fs: { command: "node", args: ["s.js"] } } }));
  backupConfig(root, cfgPath);
  assert.strictEqual(rewriteClaudeConfig(root, cfgPath, "fs", 7070, "/x"), true);
  assert.strictEqual(rewriteClaudeConfig(root, cfgPath, "fs", 7070, "/x"), false); // already guarded
  rmSync(root, { recursive: true, force: true });
});

// src/mcp/rewrite.js
// Backs up an agent config, rewrites it so the agent talks to Astward Guard
// instead of the real MCP server, and can restore it byte-for-byte. The user
// never edits JSON by hand, and `unguard` undoes everything cleanly.

import { readFileSync, writeFileSync, existsSync, mkdirSync, copyFileSync, readdirSync } from "node:fs";
import { join, basename, dirname } from "node:path";
import { createHash } from "node:crypto";

function backupDir(root) { return join(root, ".astward", "mcp-backups"); }
function manifestPath(root) { return join(root, ".astward", "mcp-guard.json"); }

function readManifest(root) {
  const p = manifestPath(root);
  if (!existsSync(p)) return { guarded: [] };
  try { return JSON.parse(readFileSync(p, "utf8")); } catch { return { guarded: [] }; }
}
function writeManifest(root, m) {
  mkdirSync(dirname(manifestPath(root)), { recursive: true });
  writeFileSync(manifestPath(root), JSON.stringify(m, null, 2));
}

// Make a unique backup filename for a config path.
function backupNameFor(configPath) {
  const h = createHash("sha1").update(configPath).digest("hex").slice(0, 8);
  return `${basename(configPath)}.${h}.bak`;
}

// Back up a config file once (idempotent — won't overwrite an existing backup).
export function backupConfig(root, configPath) {
  mkdirSync(backupDir(root), { recursive: true });
  const dest = join(backupDir(root), backupNameFor(configPath));
  if (!existsSync(dest)) copyFileSync(configPath, dest);
  return dest;
}

// Rewrite a Claude-style JSON config so the named server points at Guard.
// For stdio servers: command becomes Guard, original command/args moved into
// args after a separator so Guard knows what to spawn.
// For http servers: url is replaced with the local Guard URL.
// Returns true if a change was written.
export function rewriteClaudeConfig(root, configPath, serverName, guardPort, guardCliPath) {
  const data = JSON.parse(readFileSync(configPath, "utf8"));
  const key = data.mcpServers ? "mcpServers" : (data.mcp_servers ? "mcp_servers" : null);
  if (!key || !data[key] || !data[key][serverName]) return false;

  const def = data[key][serverName];
  // already guarded?
  if (def._astwardGuarded) return false;

  const original = JSON.parse(JSON.stringify(def));
  const isHttp = Boolean(def.url);
  if (isHttp) {
    // HTTP server → route through local guard proxy
    def.url = `http://127.0.0.1:${guardPort}/mcp/${encodeURIComponent(serverName)}`;
  } else {
    // stdio server → Guard spawns the real one. Stash the original to relaunch.
    const realCmd = def.command;
    const realArgs = def.args || [];
    def.command = process.execPath; // node
    def.args = [guardCliPath, "guard-stdio", "--name", serverName, "--", realCmd, ...realArgs];
  }
  def._astwardGuarded = true;
  def._astwardOriginal = original;

  writeFileSync(configPath, JSON.stringify(data, null, 2));

  const m = readManifest(root);
  m.guarded = m.guarded.filter(g => !(g.configPath === configPath && g.serverName === serverName));
  m.guarded.push({
    configPath,
    serverName,
    transport: isHttp ? "http" : "stdio",
    targetUrl: isHttp ? original.url : undefined,
    at: new Date().toISOString(),
  });
  writeManifest(root, m);
  return true;
}

// Restore a single guarded server to its original definition.
export function restoreServer(root, configPath, serverName) {
  if (!existsSync(configPath)) return false;
  const data = JSON.parse(readFileSync(configPath, "utf8"));
  const key = data.mcpServers ? "mcpServers" : (data.mcp_servers ? "mcp_servers" : null);
  if (!key || !data[key] || !data[key][serverName]) return false;
  const def = data[key][serverName];
  if (def._astwardOriginal) {
    data[key][serverName] = def._astwardOriginal;
    writeFileSync(configPath, JSON.stringify(data, null, 2));
    return true;
  }
  return false;
}

// Restore everything that was guarded, then clear the manifest.
export function restoreAll(root) {
  const m = readManifest(root);
  let restored = 0;
  for (const g of m.guarded) {
    try { if (restoreServer(root, g.configPath, g.serverName)) restored++; } catch { /* skip */ }
  }
  writeManifest(root, { guarded: [] });
  return restored;
}

export function guardedList(root) {
  return readManifest(root).guarded;
}

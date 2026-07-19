// src/mcp/discover.js
// Auto-discovers MCP servers by reading the known config files that AI agents
// use. Read-only: this never modifies anything. Returns a normalized list.

import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { homedir, platform } from "node:os";

// Resolve per-OS config locations for each agent. `home` is injectable so
// tests can point discovery at an empty fixture dir instead of the real
// machine's actual agent configs (Claude Desktop/Code, Cursor, Codex, ...).
function agentConfigPaths(root, home) {
  const plat = platform(); // 'win32' | 'darwin' | 'linux'
  const appData = process.env.APPDATA || join(home, "AppData", "Roaming");
  const xdg = process.env.XDG_CONFIG_HOME || join(home, ".config");

  const claudeDesktop =
    plat === "win32" ? join(appData, "Claude", "claude_desktop_config.json")
    : plat === "darwin" ? join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
    : join(xdg, "Claude", "claude_desktop_config.json");

  return [
    { agent: "Claude Desktop", path: claudeDesktop, format: "claude" },
    { agent: "Claude Code (project)", path: join(root, ".mcp.json"), format: "claude" },
    { agent: "Claude Code (user)", path: join(home, ".claude.json"), format: "claude" },
    { agent: "Cursor (project)", path: join(root, ".cursor", "mcp.json"), format: "claude" },
    { agent: "Cursor (user)", path: join(home, ".cursor", "mcp.json"), format: "claude" },
    { agent: "Windsurf", path: join(home, ".codeium", "windsurf", "mcp_config.json"), format: "claude" },
    { agent: "Codex CLI", path: join(home, ".codex", "config.toml"), format: "toml" },
  ];
}

// Parse a Claude-style JSON config: { "mcpServers": { name: {command,args,url} } }
function parseClaudeJson(text) {
  const data = JSON.parse(text);
  const servers = data.mcpServers || data.mcp_servers || {};
  return Object.entries(servers).map(([name, def]) => normalizeServer(name, def));
}

// Minimal TOML parser for Codex [mcp_servers.NAME] blocks (command/args/url only).
function parseCodexToml(text) {
  const out = [];
  const re = /\[mcp_servers\.([^\]]+)\]([^[]*)/g;
  let m;
  while ((m = re.exec(text))) {
    const name = m[1].trim().replace(/['"]/g, "");
    const body = m[2];
    const command = (body.match(/command\s*=\s*["']([^"']+)["']/) || [])[1];
    const url = (body.match(/url\s*=\s*["']([^"']+)["']/) || [])[1];
    const argsRaw = (body.match(/args\s*=\s*\[([^\]]*)\]/) || [])[1];
    const args = argsRaw ? argsRaw.split(",").map(s => s.trim().replace(/['"]/g, "")).filter(Boolean) : [];
    out.push(normalizeServer(name, { command, args, url }));
  }
  return out;
}

function normalizeServer(name, def) {
  const transport = def.url ? "http" : "stdio";
  return {
    name,
    transport,
    command: def.command || null,
    args: def.args || [],
    url: def.url || null,
    env: def.env || {},
  };
}

// Discover all MCP servers. Returns:
//   [{ agent, path, format, servers: [ {name,transport,command,args,url,env} ] }]
// `home` overrides where agent config files are looked for (defaults to the
// real home dir; also settable via ASTWARD_HOME_OVERRIDE for callers that
// can't pass it directly). Used by tests to stay hermetic on machines that
// have real MCP agents configured.
export function discoverMcpServers(root = process.cwd(), home = process.env.ASTWARD_HOME_OVERRIDE || homedir()) {
  const results = [];
  for (const src of agentConfigPaths(root, home)) {
    if (!existsSync(src.path)) continue;
    let servers = [];
    try {
      const text = readFileSync(src.path, "utf8");
      servers = src.format === "toml" ? parseCodexToml(text) : parseClaudeJson(text);
    } catch {
      continue; // unreadable / malformed — skip quietly
    }
    if (servers.length) results.push({ ...src, servers });
  }
  return results;
}

// Flatten to a deduped list of unique servers (by name+transport+target).
export function flattenServers(discovered) {
  const seen = new Map();
  for (const d of discovered) {
    for (const s of d.servers) {
      const key = s.name + "|" + s.transport + "|" + (s.url || s.command || "");
      if (!seen.has(key)) seen.set(key, { ...s, foundIn: [d.agent] });
      else seen.get(key).foundIn.push(d.agent);
    }
  }
  return [...seen.values()];
}

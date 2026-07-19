// src/dashboard/server.js
// Bright, colorful live dashboard. Reads three feeds:
//   .astward/findings.json  (full scans)
//   .astward/live.json      (watcher events)
//   .astward/proxy.json     (LLM proxy events)
// Dependency-free. The "one link, everything visible" view.

import { createServer } from "node:http";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { loadConfig, DEFAULT_CONFIG, ensureDashboardToken } from "../config.js";
import c from "../colors.js";
import { PAGE } from "./page.js";

function readFeed(path) {
  if (!existsSync(path)) return [];
  try { return JSON.parse(readFileSync(path, "utf8")); } catch { return []; }
}

// MCP audit is newline-delimited JSON (one event per line).
function readNdjson(path) {
  if (!existsSync(path)) return [];
  try {
    return readFileSync(path, "utf8").split("\n").filter(l => l.trim()).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  } catch { return []; }
}

export function startDashboard(root = process.cwd(), portOverride) {
  const config = ensureDashboardToken(root);
  const port = portOverride || config.dashboard.port || 7070;
  const base = join(root, ".astward");
  const cfgPath = join(root, ".astwardrc.json");

  // Token auth. Three modes via config.dashboard.auth:
  //   "off"   → no token needed (simplest for local solo use)
  //   "token" → require a token, but keep the SAME one every time (persisted)
  //   default → "token"
  const authMode = config.dashboard?.auth || "token";
  const authToken = authMode !== "off" ? (config.dashboard?.token || "") : "";

  // build the one ready-to-click URL (token already included)
  const fullUrl = authToken
    ? `http://localhost:${port}/?token=${authToken}`
    : `http://localhost:${port}`;

  const server = createServer(async (req, res) => {
    // Auth check
    if (authToken) {
      const url = new URL(req.url, `http://localhost:${port}`);
      const queryToken = url.searchParams.get("token");
      const headerToken = (req.headers.authorization || "").replace("Bearer ", "");
      if (queryToken !== authToken && headerToken !== authToken) {
        res.writeHead(401, { "Content-Type": "text/plain" });
        res.end("Unauthorized — add ?token=XXX to the URL or send Authorization: Bearer XXX");
        return;
      }
    }
    const urlPath = new URL(req.url, `http://localhost:${port}`).pathname;
    if (urlPath === "/api/data") {
      const data = {
        scans: readFeed(join(root, config.logFile)),
        live: readFeed(join(base, "live.json")),
        proxy: readFeed(join(base, "proxy.json")),
        mcp: readNdjson(join(base, "mcp-audit.json")),
      };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data));
      return;
    }

    // read current settings (alerts webhook + team dashboard url)
    if (urlPath === "/api/settings" && req.method === "GET") {
      const cur = loadConfig(root);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        alerts: cur.alerts || DEFAULT_CONFIG.alerts,
      }));
      return;
    }

    // save settings from the dashboard UI — no manual file editing needed
    if (urlPath === "/api/settings" && req.method === "POST") {
      const chunks = [];
      req.on("data", (d) => chunks.push(d));
      req.on("end", () => {
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
          const cur = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : { ...DEFAULT_CONFIG };
          if (body.alerts) {
            cur.alerts = { ...(cur.alerts || {}), ...body.alerts };
            if (cur.alerts.webhook) cur.alerts.enabled = true;
          }
          writeFileSync(cfgPath, JSON.stringify(cur, null, 2));
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
        } catch (e) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, error: e.message }));
        }
      });
      return;
    }

    // download a standalone HTML audit report
    if (urlPath === "/api/report") {
      try {
        const { buildReport } = await import("../report.js");
        const { html } = buildReport(root);
        res.writeHead(200, {
          "Content-Type": "text/html",
          "Content-Disposition": "attachment; filename=astward-audit-report.html",
        });
        res.end(html);
      } catch (e) {
        res.writeHead(500); res.end("report error");
      }
      return;
    }

    // Server-Sent Events endpoint for real-time updates
    if (urlPath === "/api/events") {
      // Auth check for SSE
      if (authToken) {
        const url = new URL(req.url, `http://localhost:${port}`);
        const queryToken = url.searchParams.get("token");
        const headerToken = (req.headers.authorization || "").replace("Bearer ", "");
        if (queryToken !== authToken && headerToken !== authToken) {
          res.writeHead(401, { "Content-Type": "text/plain" });
          res.end("Unauthorized");
          return;
        }
      }
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      res.write("data: {\"type\":\"connected\"}\n\n");
      // Poll for changes every 2s and push if data changes
      const interval = setInterval(() => {
        try {
          const data = {
            scans: readFeed(join(root, config.logFile)),
            live: readFeed(join(base, "live.json")),
            proxy: readFeed(join(base, "proxy.json")),
            mcp: readNdjson(join(base, "mcp-audit.json")),
          };
          res.write("data: " + JSON.stringify(data) + "\n\n");
        } catch {
          // client disconnected
          clearInterval(interval);
        }
      }, 2000);
      req.on("close", () => clearInterval(interval));
      return;
    }

    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(PAGE);
  });

  server.listen(port, () => {
    console.log(`\n  \x1b[1mAstward dashboard\x1b[0m → \x1b[36m${fullUrl}\x1b[0m`);
    if (authToken) console.log(`  \x1b[2m(copy the whole link above — the access token is already in it)\x1b[0m\n`);
    else console.log("");
  });
  return server;
}

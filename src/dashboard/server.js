// src/dashboard/server.js
// Interactive local security dashboard + HTTP MCP guard endpoint. Reads feeds:
//   .astward/findings.json  (full scans)
//   .astward/live.json      (watcher events)
//   .astward/proxy.json     (LLM proxy events)
//   .astward/mcp-audit.json (MCP guard events)
// Dependency-free. Binds to 127.0.0.1 only.

import { createServer, request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { timingSafeEqual } from "node:crypto";
import { readFileSync, existsSync } from "node:fs";
import { join, posix } from "node:path";
import { execFileSync } from "node:child_process";
import { loadConfig, DEFAULT_CONFIG, ensureDashboardToken } from "../config.js";
import { atomicWriteJSON } from "../lockstore.js";
import { validateConfig } from "../schema.js";
import { scanProject } from "../engine.js";
import { quarantineSecrets, formatQuarantineDiff, writeAgentWarning } from "../protect.js";
import { alertOnReport, sendTestWebhook, validateWebhookUrl } from "../alerts.js";
import { decodeBody } from "../proxy-common.js";
import { isBgAlive } from "../runner.js";
import { discoverMcpServers, flattenServers } from "../mcp/discover.js";
import { guardedList } from "../mcp/rewrite.js";
import { inspectOutbound, inspectInbound, logAudit, loadGuardPolicy } from "../mcp/gateway.js";
import { PAGE } from "./page.js";

const MAX_BODY_BYTES = 1024 * 1024;

function tokensEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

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

function readRequestBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (d) => {
      total += d.length;
      if (total > maxBytes) {
        reject(new Error("payload_too_large"));
        req.destroy();
        return;
      }
      chunks.push(d);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function getDiffFiles(root) {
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
  return [...new Set([
    ...diffOutput.trim().split("\n").filter(Boolean),
    ...untrackedOutput.trim().split("\n").filter(Boolean),
  ])].map((f) => join(root, f));
}

function collectStatus(root, cfg) {
  const hookPath = join(root, ".git", "hooks", "pre-commit");
  const hooksInstalled = existsSync(hookPath) && (() => {
    try { return readFileSync(hookPath, "utf8").includes("astward"); } catch { return false; }
  })();
  const giPath = join(root, ".gitignore");
  const envGitignored = existsSync(giPath) && (() => {
    try { return /^\.env\b/m.test(readFileSync(giPath, "utf8")); } catch { return false; }
  })();
  let mcpDiscovered = [];
  try { mcpDiscovered = flattenServers(discoverMcpServers(root)); } catch {}
  return {
    project: root,
    watcherRunning: isBgAlive(root),
    hooksInstalled,
    gitRepo: existsSync(join(root, ".git")),
    envGitignored,
    guardedServers: guardedList(root),
    discoveredServers: mcpDiscovered,
    proxyMode: cfg.proxy?.mode || "redact",
    guardMode: cfg.guard?.mode || "warn",
    mode: cfg.mode || "warn",
  };
}

function buildSarif(report) {
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "Astward", informationUri: "https://github.com/vivelytech/astward" } },
      results: (report.findings || []).map((f) => ({
        ruleId: f.rule,
        level: f.action === "block" ? "error" : "warning",
        message: { text: f.description || f.rule },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file || "" }, region: { startLine: f.line || 1 } } }],
      })),
    }],
  };
}

function findGuardedHttpTarget(root, serverName) {
  const m = readFeed(join(root, ".astward", "mcp-guard.json"));
  const list = Array.isArray(m?.guarded) ? m.guarded : [];
  return list.find((g) => g.serverName === serverName && g.transport === "http" && g.targetUrl) || null;
}

async function handleMcpProxy(root, req, res, parsedUrl) {
  const rest = parsedUrl.pathname.slice("/mcp/".length);
  const slashIdx = rest.indexOf("/");
  const encodedName = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
  const extraPath = slashIdx === -1 ? "" : rest.slice(slashIdx);
  let serverName;
  try { serverName = decodeURIComponent(encodedName); } catch {
    res.writeHead(400, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "invalid_server_name" }));
    return;
  }

  const entry = findGuardedHttpTarget(root, serverName);
  if (!entry) {
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "mcp_server_not_found", server: serverName }));
    return;
  }

  let target;
  try { target = new URL(entry.targetUrl); } catch {
    res.writeHead(502, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "invalid_mcp_target" }));
    return;
  }

  let rawBody;
  try {
    rawBody = await readRequestBody(req, 10 * 1024 * 1024);
  } catch {
    res.writeHead(413, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "payload_too_large" }));
    return;
  }

  const policy = loadGuardPolicy(root);
  let forwardBody = rawBody;
  if (rawBody.length > 0) {
    try {
      const msg = JSON.parse(rawBody.toString("utf8"));
      const verdict = inspectOutbound(msg, policy);
      logAudit(root, { server: serverName, dir: "outbound", method: msg.method, tool: msg.params?.name, action: verdict.action, reason: verdict.reason });
      if (verdict.action === "block") {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          jsonrpc: "2.0",
          id: msg.id ?? null,
          error: { code: -32001, message: "Astward Guard blocked this call: " + verdict.reason },
        }));
        return;
      }
      if (verdict.action === "redact") {
        forwardBody = Buffer.from(JSON.stringify(verdict.redactedMessage), "utf8");
      }
    } catch { /* non-JSON body — pass through */ }
  }

  const headers = { ...req.headers, host: target.host };
  delete headers["content-length"];
  delete headers["transfer-encoding"];
  const isHttps = target.protocol === "https:";
  const reqFn = isHttps ? httpsRequest : httpRequest;

  const normExtra = extraPath ? posix.normalize(extraPath) : "";
  if (normExtra.split("/").includes("..")) {
    res.writeHead(400, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "invalid_mcp_path" }));
    return;
  }
  const basePath = target.pathname === "/" ? "" : target.pathname.replace(/\/$/, "");
  const mergedParams = new URLSearchParams(target.search);
  for (const [k, v] of parsedUrl.searchParams.entries()) mergedParams.set(k, v);
  const qs = mergedParams.toString();
  const fwdPath = (basePath + normExtra || "/") + (qs ? `?${qs}` : "");

  const fwd = reqFn(
    {
      hostname: target.hostname,
      port: target.port ? Number(target.port) : (isHttps ? 443 : 80),
      method: req.method,
      path: fwdPath,
      headers,
      timeout: 30000,
    },
    (upRes) => {
      const isStream = String(upRes.headers["content-type"] || "").includes("text/event-stream");
      if (isStream) {
        res.writeHead(upRes.statusCode || 200, upRes.headers);
        upRes.pipe(res);
        return;
      }
      const upChunks = [];
      let upBytes = 0;
      let tooBig = false;
      upRes.on("data", (d) => {
        upBytes += d.length;
        if (upBytes > 10 * 1024 * 1024) {
          tooBig = true;
          upRes.destroy();
          if (!res.headersSent) {
            res.writeHead(502, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "mcp_response_too_large" }));
          }
          return;
        }
        upChunks.push(d);
      });
      upRes.on("end", () => {
        if (tooBig) return;
        const buf = Buffer.concat(upChunks);
        try {
          const text = decodeBody(buf, upRes.headers["content-encoding"]);
          const msg = JSON.parse(text);
          const verdict = inspectInbound(msg, policy);
          if (verdict.action === "flag") {
            logAudit(root, { server: serverName, dir: "inbound", action: "flag", reason: verdict.reason });
          }
        } catch { /* ignore non-JSON */ }
        res.writeHead(upRes.statusCode || 200, upRes.headers);
        res.end(buf);
      });
    }
  );
  fwd.on("error", (e) => {
    if (!res.headersSent) {
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "mcp_upstream_error", message: e.message }));
    }
  });
  if (forwardBody.length > 0) fwd.write(forwardBody);
  fwd.end();
}

export function startDashboard(root = process.cwd(), portOverride) {
  const config = ensureDashboardToken(root);
  const port = portOverride || config.dashboard.port || 7070;
  const base = join(root, ".astward");
  const cfgPath = join(root, ".astwardrc.json");

  const authMode = config.dashboard?.auth || "token";
  const authToken = authMode !== "off" ? (config.dashboard?.token || "") : "";

  const fullUrl = authToken
    ? `http://localhost:${port}/?token=${authToken}`
    : `http://localhost:${port}`;

  const sendJson = (res, status, payload) => {
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(JSON.stringify(payload));
  };

  const server = createServer(async (req, res) => {
    let parsedUrl;
    try {
      parsedUrl = new URL(req.url || "/", `http://127.0.0.1:${port}`);
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain" });
      res.end("Bad Request");
      return;
    }

    const urlPath = parsedUrl.pathname;

    // Host-header DNS rebinding guard: only accept localhost / 127.0.0.1
    if (req.headers.host) {
      const h = String(req.headers.host).toLowerCase();
      const allowedHosts = new Set([`localhost:${port}`, `127.0.0.1:${port}`, "localhost", "127.0.0.1"]);
      if (!allowedHosts.has(h)) {
        res.writeHead(403, { "Content-Type": "text/plain" });
        res.end("Forbidden host");
        return;
      }
    }

    // Cross-site / CSRF guard: block external Origin on mutations and cross-site Fetch metadata
    const fetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
    if (fetchSite === "cross-site" && (urlPath.startsWith("/api/") || urlPath.startsWith("/mcp/"))) {
      res.writeHead(403, { "Content-Type": "text/plain" });
      res.end("Forbidden cross-site request");
      return;
    }
    if (req.method !== "GET" && req.method !== "HEAD" && req.headers.origin) {
      const allowedOrigins = new Set([`http://localhost:${port}`, `http://127.0.0.1:${port}`]);
      if (!allowedOrigins.has(req.headers.origin)) {
        res.writeHead(403, { "Content-Type": "text/plain" });
        res.end("Forbidden cross-origin request");
        return;
      }
    }

    // HTTP MCP Guard route (bound to 127.0.0.1; forwards only to guarded servers in mcp-guard.json)
    if (urlPath.startsWith("/mcp/")) {
      await handleMcpProxy(root, req, res, parsedUrl);
      return;
    }

    // Auth check for dashboard UI & APIs
    if (authToken) {
      const queryToken = parsedUrl.searchParams.get("token");
      const headerToken = (req.headers.authorization || "").replace("Bearer ", "");
      if (!tokensEqual(queryToken, authToken) && !tokensEqual(headerToken, authToken)) {
        res.writeHead(401, { "Content-Type": "text/plain" });
        res.end("Unauthorized — add ?token=XXX to the URL or send Authorization: Bearer XXX");
        return;
      }
    }

    if (urlPath === "/api/data" && req.method === "GET") {
      const curCfg = loadConfig(root);
      sendJson(res, 200, {
        scans: readFeed(join(root, curCfg.logFile)),
        live: readFeed(join(base, "live.json")),
        proxy: readFeed(join(base, "proxy.json")),
        mcp: readNdjson(join(base, "mcp-audit.json")),
        status: collectStatus(root, curCfg),
      });
      return;
    }

    if (urlPath === "/api/scan" && req.method === "POST") {
      try {
        const raw = await readRequestBody(req);
        const body = JSON.parse(raw.toString("utf8") || "{}");
        let files = null;
        if (body.diff) {
          try { files = getDiffFiles(root); } catch { files = null; }
        }
        const report = scanProject(root, { files });
        try { writeAgentWarning(root, report.findings); } catch {}
        alertOnReport(loadConfig(root), report, "dashboard");
        sendJson(res, 200, { ok: true, report });
      } catch (e) {
        sendJson(res, 500, { ok: false, error: e.message });
      }
      return;
    }

    if (urlPath === "/api/quarantine" && req.method === "POST") {
      try {
        const raw = await readRequestBody(req);
        const body = JSON.parse(raw.toString("utf8") || "{}");
        const rawList = Array.isArray(body.findings) ? body.findings : (body.finding ? [body.finding] : []);
        const list = rawList.filter((f) =>
          f && typeof f === "object" && !Array.isArray(f) &&
          typeof f.file === "string" && f.file.length > 0 &&
          Number.isInteger(f.line) && f.line > 0
        );
        if (!list.length) {
          sendJson(res, 400, { ok: false, error: "Valid finding with file and line is required" });
          return;
        }
        const result = quarantineSecrets(root, list, { apply: Boolean(body.apply) });
        const diff = formatQuarantineDiff(result);
        if (body.apply && result.changes.length > 0) {
          try {
            const rep = scanProject(root);
            writeAgentWarning(root, rep.findings);
          } catch {}
        }
        sendJson(res, 200, { ok: true, result, diff });
      } catch (e) {
        sendJson(res, 400, { ok: false, error: e.message });
      }
      return;
    }

    if (urlPath === "/api/ignore" && req.method === "POST") {
      try {
        const raw = await readRequestBody(req);
        const body = JSON.parse(raw.toString("utf8") || "{}");
        const cur = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : JSON.parse(JSON.stringify(DEFAULT_CONFIG));
        if (body.type === "disable-rule" && typeof body.rule === "string" && body.rule.trim()) {
          const rule = body.rule.trim();
          if (rule === "__proto__" || rule === "constructor" || rule === "prototype") {
            sendJson(res, 400, { ok: false, error: "invalid rule name" });
            return;
          }
          cur.ruleOverrides = cur.ruleOverrides || {};
          cur.ruleOverrides[rule] = { ...(cur.ruleOverrides[rule] || {}), enabled: false };
        } else if ((typeof body.rule === "string" && body.rule.trim()) || (typeof body.file === "string" && body.file.trim())) {
          cur.ignore = Array.isArray(cur.ignore) ? cur.ignore : [];
          const entry = {};
          if (typeof body.rule === "string" && body.rule.trim()) entry.rule = body.rule.trim();
          if (typeof body.file === "string" && body.file.trim()) entry.path = body.file.trim();
          const dup = cur.ignore.some((x) => x && x.rule === entry.rule && x.path === entry.path);
          if (!dup) cur.ignore.push(entry);
        } else {
          sendJson(res, 400, { ok: false, error: "rule or file required" });
          return;
        }
        const errs = validateConfig(cur);
        if (errs.length) {
          sendJson(res, 400, { ok: false, error: errs[0] });
          return;
        }
        atomicWriteJSON(cfgPath, cur);
        try {
          const rep = scanProject(root);
          writeAgentWarning(root, rep.findings);
        } catch {}
        sendJson(res, 200, { ok: true });
      } catch (e) {
        sendJson(res, 400, { ok: false, error: e.message });
      }
      return;
    }

    if (urlPath === "/api/settings" && req.method === "GET") {
      const cur = loadConfig(root);
      sendJson(res, 200, {
        mode: cur.mode || "warn",
        scanners: cur.scanners || DEFAULT_CONFIG.scanners,
        proxy: { mode: cur.proxy?.mode || "redact", port: cur.proxy?.port || 8788 },
        guard: cur.guard || DEFAULT_CONFIG.guard,
        alerts: cur.alerts || DEFAULT_CONFIG.alerts,
        features: cur.features || DEFAULT_CONFIG.features,
      });
      return;
    }

    if (urlPath === "/api/settings" && req.method === "POST") {
      try {
        const raw = await readRequestBody(req);
        const body = JSON.parse(raw.toString("utf8") || "{}");
        const cur = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, "utf8")) : JSON.parse(JSON.stringify(DEFAULT_CONFIG));

        if (body.mode !== undefined) cur.mode = body.mode;
        if (body.scanners && typeof body.scanners === "object" && !Array.isArray(body.scanners)) {
          const s = {};
          for (const k of ["secrets", "exec", "vulns", "code", "minConfidence"]) {
            if (body.scanners[k] !== undefined) s[k] = body.scanners[k];
          }
          cur.scanners = { ...(cur.scanners || DEFAULT_CONFIG.scanners), ...s };
        }
        if (body.proxy && typeof body.proxy === "object" && !Array.isArray(body.proxy)) {
          const p = {};
          if (body.proxy.mode !== undefined) p.mode = body.proxy.mode;
          cur.proxy = { ...(cur.proxy || DEFAULT_CONFIG.proxy), ...p };
        }
        if (body.guard && typeof body.guard === "object" && !Array.isArray(body.guard)) {
          const g = {};
          for (const k of ["mode", "blockPaths", "blockTools", "redactSecrets", "scanInjection"]) {
            if (body.guard[k] !== undefined) g[k] = body.guard[k];
          }
          cur.guard = { ...(cur.guard || DEFAULT_CONFIG.guard), ...g };
        }
        if (body.features && typeof body.features === "object" && !Array.isArray(body.features)) {
          const f = {};
          for (const k of ["scan", "watch", "hooks", "proxy", "dashboard", "alerts"]) {
            if (body.features[k] !== undefined) f[k] = body.features[k];
          }
          cur.features = { ...(cur.features || DEFAULT_CONFIG.features), ...f };
        }
        if (body.alerts && typeof body.alerts === "object" && !Array.isArray(body.alerts)) {
          if (body.alerts.webhook !== undefined && typeof body.alerts.webhook !== "string") {
            throw new Error("alerts.webhook must be a string");
          }
          if (body.alerts.allowLocal !== undefined && typeof body.alerts.allowLocal !== "boolean") {
            throw new Error("alerts.allowLocal must be a boolean");
          }
          if (body.alerts.enabled !== undefined && typeof body.alerts.enabled !== "boolean") {
            throw new Error("alerts.enabled must be a boolean");
          }
          const wh = body.alerts.webhook !== undefined ? body.alerts.webhook.trim() : (cur.alerts?.webhook || "");
          const allowLocal = body.alerts.allowLocal !== undefined ? body.alerts.allowLocal : Boolean(cur.alerts?.allowLocal);
          if (wh) {
            const check = validateWebhookUrl(wh, { allowLocal });
            if (!check.ok) throw new Error(check.error);
          }
          const nextAlerts = { ...(cur.alerts || DEFAULT_CONFIG.alerts), webhook: wh, allowLocal };
          if (body.alerts.on !== undefined) nextAlerts.on = body.alerts.on;
          nextAlerts.enabled = body.alerts.enabled !== undefined ? body.alerts.enabled : Boolean(wh);
          cur.alerts = nextAlerts;
        }

        const errors = validateConfig(cur);
        if (errors.length) {
          sendJson(res, 400, { ok: false, error: errors[0], errors });
          return;
        }
        atomicWriteJSON(cfgPath, cur);
        sendJson(res, 200, { ok: true });
      } catch (e) {
        const status = e.message === "payload_too_large" ? 413 : 400;
        sendJson(res, status, { ok: false, error: e.message });
      }
      return;
    }

    if (urlPath === "/api/test-webhook" && req.method === "POST") {
      try {
        const raw = await readRequestBody(req);
        const body = JSON.parse(raw.toString("utf8") || "{}");
        if (!body || typeof body !== "object" || Array.isArray(body)) {
          throw new Error("invalid request body");
        }
        if (body.webhook !== undefined && typeof body.webhook !== "string") {
          throw new Error("webhook must be a string");
        }
        if (body.allowLocal !== undefined && typeof body.allowLocal !== "boolean") {
          throw new Error("allowLocal must be a boolean");
        }
        const curCfg = loadConfig(root);
        const allowLocal = body.allowLocal !== undefined ? body.allowLocal : Boolean(curCfg.alerts?.allowLocal);
        const result = await sendTestWebhook(body.webhook || curCfg.alerts?.webhook, { allowLocal });
        sendJson(res, result.ok ? 200 : 400, result);
      } catch (e) {
        sendJson(res, 400, { ok: false, error: e.message });
      }
      return;
    }

    if (urlPath === "/api/report" || urlPath === "/api/export") {
      const format = parsedUrl.searchParams.get("format") || "html";
      try {
        const { buildReport } = await import("../report.js");
        const { html, latest } = buildReport(root);
        if (format === "sarif") {
          res.writeHead(200, {
            "Content-Type": "application/sarif+json",
            "Content-Disposition": "attachment; filename=astward.sarif.json",
          });
          res.end(JSON.stringify(buildSarif(latest), null, 2));
          return;
        }
        if (format === "json") {
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Content-Disposition": "attachment; filename=astward-findings.json",
          });
          res.end(JSON.stringify(latest, null, 2));
          return;
        }
        res.writeHead(200, {
          "Content-Type": "text/html",
          "Content-Disposition": "attachment; filename=astward-audit-report.html",
          "Referrer-Policy": "no-referrer",
        });
        res.end(html);
      } catch {
        res.writeHead(500);
        res.end("report error");
      }
      return;
    }

    res.writeHead(200, {
      "Content-Type": "text/html",
      "Referrer-Policy": "no-referrer",
    });
    res.end(PAGE);
  });

  server.listen(port, "127.0.0.1", () => {
    console.log(`\n  \x1b[1mAstward dashboard\x1b[0m → \x1b[36m${fullUrl}\x1b[0m`);
    if (authToken) console.log(`  \x1b[2m(copy the whole link above — the access token is already in it)\x1b[0m\n`);
    else console.log("");
  });
  return server;
}

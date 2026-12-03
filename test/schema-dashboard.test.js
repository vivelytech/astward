import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { writeFileSync, mkdirSync, rmSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { validateConfig } from "../src/schema.js";
import { loadConfig, ensureDashboardToken } from "../src/config.js";
import { quarantineSecrets } from "../src/protect.js";
import { getTemplate } from "../src/ci.js";
import { scanExecPatterns } from "../src/scanners/execpatterns.js";
import { startDashboard } from "../src/dashboard/server.js";
import { rewriteClaudeConfig } from "../src/mcp/rewrite.js";
import { validateWebhookUrl } from "../src/alerts.js";

function freshRoot() {
  const root = join(tmpdir(), "astward-misc-test-" + Math.random().toString(36).slice(2));
  mkdirSync(root, { recursive: true });
  return root;
}

describe("schema & config resilience", () => {
  it("handles null entries in config arrays/objects without crashing", () => {
    const errs = validateConfig({
      mode: "",
      ignore: [null],
      allow: [null],
      ruleOverrides: { foo: null },
      customRules: [null],
      features: { bogus: "yes" },
    });
    assert.ok(errs.length >= 6);
  });

  it("preserves array fields when overridden by a non-array in .astwardrc.json", () => {
    const root = freshRoot();
    writeFileSync(join(root, ".astwardrc.json"), JSON.stringify({ ignore: { bad: true } }));
    const cfg = loadConfig(root);
    assert.ok(Array.isArray(cfg.ignore));
    rmSync(root, { recursive: true, force: true });
  });

  it("generates a 32-char hex dashboard token", () => {
    const root = freshRoot();
    const cfg = ensureDashboardToken(root);
    assert.match(cfg.dashboard.token, /^[0-9a-f]{32}$/);
    rmSync(root, { recursive: true, force: true });
  });
});

describe("quarantineSecrets safety", () => {
  it("skips non-JS/Python files and deduplicates colliding .env keys", () => {
    const root = freshRoot();
    writeFileSync(join(root, "config.yml"), 'api_key: "sk-test1234567890abcdefghijklmnop"\n');
    writeFileSync(join(root, "a.js"), 'const apiKey = "sk-test1234567890abcdefghijklmnop";\n');
    writeFileSync(join(root, "b.js"), 'const apiKey = "sk-test9876543210abcdefghijklmnop";\n');

    const findings = [
      { scanner: "secrets", file: "config.yml", line: 1, severity: "high" },
      { scanner: "secrets", file: "a.js", line: 1, severity: "high" },
      { scanner: "secrets", file: "b.js", line: 1, severity: "high" },
    ];

    const res = quarantineSecrets(root, findings, { apply: true });
    assert.equal(res.changes.length, 2);
    assert.equal(res.skipped.length, 1);
    assert.notEqual(res.changes[0].envKey, res.changes[1].envKey);
    assert.ok(readFileSync(join(root, "config.yml"), "utf8").includes("sk-test"));
    rmSync(root, { recursive: true, force: true });
  });
});

describe("CI template safety", () => {
  it("generated CI templates do not trigger Astward execpatterns scanner", () => {
    for (const plat of ["github", "gitlab", "circle", "azure", "bitbucket", "jenkins", "generic"]) {
      const tpl = getTemplate(plat, { cdMode: true, useDocker: true, strict: true, imageName: "myapp" });
      const hits = scanExecPatterns(tpl.content, tpl.outputFile);
      assert.equal(hits.length, 0, `${plat} template should not self-trigger execpatterns`);
    }
  });
});

describe("dashboard server security & HTTP MCP proxy", () => {
  it("enforces auth, rejects malformed URLs cleanly, and proxies/blocks /mcp/:name", async () => {
    const root = freshRoot();
    // Spin up a dummy HTTP MCP server
    const mcpUpstream = createServer((req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { ok: true } }));
    });
    await new Promise(r => mcpUpstream.listen(0, "127.0.0.1", r));
    const upPort = mcpUpstream.address().port;

    writeFileSync(join(root, ".astwardrc.json"), JSON.stringify({ guard: { mode: "block" } }));
    const mcpCfg = join(root, ".mcp.json");
    writeFileSync(mcpCfg, JSON.stringify({ mcpServers: { remote: { url: `http://127.0.0.1:${upPort}/rpc` } } }));

    const dashPort = 18000 + Math.floor(Math.random() * 2000);
    rewriteClaudeConfig(root, mcpCfg, "remote", dashPort, "/fake/cli");
    const dashServer = startDashboard(root, dashPort);
    await new Promise(r => dashServer.once("listening", r));

    try {
      // Unauthenticated request to /api/data -> 401
      const unauth = await fetch(`http://127.0.0.1:${dashPort}/api/data`);
      assert.equal(unauth.status, 401);

      // Malformed request target -> 400 (does not crash server)
      const badUrl = await fetch(`http://127.0.0.1:${dashPort}//`);
      assert.equal(badUrl.status, 400);

      // Guarded HTTP MCP call to blocked tool -> 403 JSON-RPC error
      const blockedMcp = await fetch(`http://127.0.0.1:${dashPort}/mcp/remote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "delete_all", arguments: {} } }),
      });
      assert.equal(blockedMcp.status, 403);

      // Guarded HTTP MCP call to safe tool -> 200 forwarded
      const okMcp = await fetch(`http://127.0.0.1:${dashPort}/mcp/remote`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_items", arguments: {} } }),
      });
      assert.equal(okMcp.status, 200);
      const body = await okMcp.json();
      assert.equal(body.result.ok, true);

      // Authenticated interactive endpoints: /api/scan, /api/quarantine, /api/ignore, /api/settings, /api/export?format=sarif
      const token = JSON.parse(readFileSync(join(root, ".astwardrc.json"), "utf8")).dashboard.token;
      writeFileSync(join(root, "secret.js"), 'const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";\n');

      const scanRes = await fetch(`http://127.0.0.1:${dashPort}/api/scan?token=${token}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      assert.equal(scanRes.status, 200);
      const scanJson = await scanRes.json();
      assert.ok(scanJson.report.findings.some(f => f.file === "secret.js"));

      const qPrev = await fetch(`http://127.0.0.1:${dashPort}/api/quarantine?token=${token}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ finding: scanJson.report.findings[0], apply: false }),
      });
      assert.equal(qPrev.status, 200);
      const qJson = await qPrev.json();
      assert.equal(qJson.result.changes.length, 1);

      const ignRes = await fetch(`http://127.0.0.1:${dashPort}/api/ignore?token=${token}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rule: "aws-access-key", file: "secret.js" }),
      });
      assert.equal(ignRes.status, 200);

      const protoRes = await fetch(`http://127.0.0.1:${dashPort}/api/ignore?token=${token}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "disable-rule", rule: "__proto__" }),
      });
      assert.equal(protoRes.status, 400);

      const csrfRes = await fetch(`http://127.0.0.1:${dashPort}/mcp/remote`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Origin": "https://evil.example" },
        body: "{}",
      });
      assert.equal(csrfRes.status, 403);

      const sarifRes = await fetch(`http://127.0.0.1:${dashPort}/api/export?format=sarif&token=${token}`);
      assert.equal(sarifRes.status, 200);
      const sarifJson = await sarifRes.json();
      assert.equal(sarifJson.version, "2.1.0");

      assert.equal(validateWebhookUrl("http://169.254.169.254/latest").ok, false);
      assert.equal(validateWebhookUrl("https://user:pass@hooks.slack.com/x").ok, false);
      assert.equal(validateWebhookUrl("https://hooks.slack.com/services/T00/B00/XXX").ok, true);
    } finally {
      dashServer.close();
      mcpUpstream.close();
      rmSync(root, { recursive: true, force: true });
    }
  });
});


const hardFs = await import("node:fs");
const hardOs = await import("node:os");
const hardPath = await import("node:path");
const hardHttp = await import("node:http");
const hardTest = await import("node:test");
const hardAssert = (await import("node:assert/strict")).default;
const hardAlerts = await import("../src/alerts.js");
const hardSchema = await import("../src/schema.js");
const hardConfig = await import("../src/config.js");
const hardDashboard = await import("../src/dashboard/server.js");

function rawHttpRequest({ port, path, method = "GET", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = hardHttp.request(
      { hostname: "127.0.0.1", port, path, method, headers },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString("utf8") });
        });
      }
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

hardTest.describe("webhook SSRF, DNS rebinding & IPv6 mapping hardening", () => {
  hardTest.it("blocks private/loopback/metadata IPs including dotted and hex IPv4-mapped IPv6", () => {
    for (const ip of [
      "0.0.0.0",
      "127.0.0.1",
      "10.0.0.1",
      "172.16.0.1",
      "192.168.1.10",
      "100.64.0.1",
      "169.254.169.254",
      "224.0.0.1",
      "::",
      "::1",
      "fe80::1",
      "fd00:ec2::254",
      "fc00::1",
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "::ffff:169.254.169.254",
      "::ffff:a9fe:a9fe",
      "::ffff:0a00:0001",
    ]) {
      hardAssert.equal(hardAlerts.isBlockedIp(ip, { allowLocal: false }), true, `expected ${ip} blocked`);
    }

    hardAssert.equal(hardAlerts.isBlockedIp("93.184.216.34", { allowLocal: false }), false);
    hardAssert.equal(hardAlerts.isBlockedIp("127.0.0.1", { allowLocal: true }), false);
    hardAssert.equal(hardAlerts.isBlockedIp("::ffff:127.0.0.1", { allowLocal: true }), false);
    hardAssert.equal(hardAlerts.isBlockedIp("::ffff:7f00:1", { allowLocal: true }), false);
    // Cloud metadata & link-local remain blocked even with allowLocal: true
    hardAssert.equal(hardAlerts.isBlockedIp("169.254.169.254", { allowLocal: true }), true);
    hardAssert.equal(hardAlerts.isBlockedIp("::ffff:a9fe:a9fe", { allowLocal: true }), true);
    hardAssert.equal(hardAlerts.isBlockedIp("fe80::1", { allowLocal: true }), true);
    hardAssert.equal(hardAlerts.isBlockedIp("0.0.0.0", { allowLocal: true }), true);
  });

  hardTest.it("createSafeLookup blocks DNS rebinding in single and all-record modes", async () => {
    const callLookup = (lookupFn, opts) =>
      new Promise((resolve) => {
        lookupFn("rebind.example", opts, (err, addr, fam) => resolve({ err, addr, fam }));
      });

    const rebinder = (records) => (_host, opts, cb) => {
      if (opts && opts.all) cb(null, records);
      else cb(null, records[0].address, records[0].family);
    };

    const denyLookup = hardAlerts.createSafeLookup({
      allowLocal: false,
      resolver: rebinder([
        { address: "93.184.216.34", family: 4 },
        { address: "::ffff:7f00:1", family: 6 },
      ]),
    });
    const allRes = await callLookup(denyLookup, { all: true });
    hardAssert.ok(allRes.err, "expected DNS rebind list containing ::ffff:7f00:1 to fail");

    const singleLoopback = hardAlerts.createSafeLookup({
      allowLocal: false,
      resolver: rebinder([{ address: "::ffff:127.0.0.1", family: 6 }]),
    });
    const singleRes = await callLookup(singleLoopback, {});
    hardAssert.ok(singleRes.err, "expected single ::ffff:127.0.0.1 lookup to fail");

    const localAllowed = hardAlerts.createSafeLookup({
      allowLocal: true,
      resolver: rebinder([{ address: "::ffff:7f00:1", family: 6 }]),
    });
    const okLocal = await callLookup(localAllowed, {});
    hardAssert.equal(okLocal.err, null);
    hardAssert.equal(okLocal.addr, "::ffff:7f00:1");

    const metadataEvenLocal = hardAlerts.createSafeLookup({
      allowLocal: true,
      resolver: rebinder([{ address: "::ffff:a9fe:a9fe", family: 6 }]),
    });
    const metaRes = await callLookup(metadataEvenLocal, {});
    hardAssert.ok(metaRes.err, "cloud metadata must remain blocked even with allowLocal: true");
  });

  hardTest.it("validateWebhookUrl and validateConfig enforce alerts.allowLocal rules", () => {
    hardAssert.equal(hardAlerts.validateWebhookUrl("http://127.0.0.1:8080/hook").ok, false);
    hardAssert.equal(
      hardAlerts.validateWebhookUrl("http://127.0.0.1:8080/hook", { allowLocal: true }).ok,
      true
    );
    hardAssert.equal(
      hardAlerts.validateWebhookUrl("http://169.254.169.254/latest", { allowLocal: true }).ok,
      false
    );

    hardAssert.deepEqual(hardSchema.validateConfig(null), ["config: expected a JSON object"]);
    hardAssert.ok(hardSchema.validateConfig({ alerts: { allowLocal: "yes" } }).length > 0);
    hardAssert.deepEqual(hardSchema.validateConfig({ alerts: { allowLocal: true, enabled: false } }), []);
  });
});

hardTest.describe("dashboard Host, CSRF, and API input validation", () => {
  hardTest.it("rejects DNS-rebinding Host headers, cross-site requests, and invalid payloads", async () => {
    const root = hardFs.mkdtempSync(hardPath.join(hardOs.tmpdir(), "astward-dash-hard-"));
    const cfg = hardConfig.ensureDashboardToken(root);
    const token = cfg.dashboard.token;
    const dashPort = 18940 + Math.floor(Math.random() * 500);
    const server = hardDashboard.startDashboard(root, dashPort);
    await new Promise((r) => server.once("listening", r));

    const authHeaders = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    };

    try {
      // 1. Host header DNS rebinding guard
      const badHost = await rawHttpRequest({
        port: dashPort,
        path: "/api/data",
        headers: { Host: "evil.attacker.com", Authorization: `Bearer ${token}` },
      });
      hardAssert.equal(badHost.status, 403);

      // 2. Cross-site Sec-Fetch-Site CSRF guard
      const crossSite = await rawHttpRequest({
        port: dashPort,
        path: "/api/scan",
        method: "POST",
        headers: { ...authHeaders, "Sec-Fetch-Site": "cross-site" },
        body: "{}",
      });
      hardAssert.equal(crossSite.status, 403);

      // 3. /api/quarantine rejects non-boolean apply
      const badQuarantine = await rawHttpRequest({
        port: dashPort,
        path: "/api/quarantine",
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ apply: "yes" }),
      });
      hardAssert.equal(badQuarantine.status, 400);

      // 4. /api/ignore rejects invalid/prototype-polluting action
      const badIgnore = await rawHttpRequest({
        port: dashPort,
        path: "/api/ignore",
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ action: "__proto__", value: "foo" }),
      });
      hardAssert.equal(badIgnore.status, 400);

      // 5. /api/settings validates alerts.allowLocal and persists valid config
      const badSettings = await rawHttpRequest({
        port: dashPort,
        path: "/api/settings",
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ alerts: { allowLocal: "not-a-bool" } }),
      });
      hardAssert.equal(badSettings.status, 400);

      const goodSettings = await rawHttpRequest({
        port: dashPort,
        path: "/api/settings",
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ alerts: { allowLocal: true } }),
      });
      hardAssert.equal(goodSettings.status, 200);

      // 6. /api/test-webhook enforces SSRF unless allowLocal is explicitly enabled
      const ssrfBlocked = await rawHttpRequest({
        port: dashPort,
        path: "/api/test-webhook",
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ webhook: "http://127.0.0.1:9/hook", allowLocal: false }),
      });
      hardAssert.equal(ssrfBlocked.status, 400);
      hardAssert.match(JSON.parse(ssrfBlocked.text).error, /private|loopback|allowLocal/i);
    } finally {
      await new Promise((r) => server.close(r));
      hardFs.rmSync(root, { recursive: true, force: true });
    }
  });
});

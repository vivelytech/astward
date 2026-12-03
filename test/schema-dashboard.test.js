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

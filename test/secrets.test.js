import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { scanText } from "../src/scanners/secrets.js";

describe("scanText", () => {
  it("detects AWS access key IDs", () => {
    const findings = scanText('aws_key = "AKIAIOSFODNN7EXAMPLE"');
    assert.ok(findings.length > 0);
    assert.equal(findings[0].rule, "aws-access-key");
  });

  it("detects GitHub tokens", () => {
    const findings = scanText('token = "ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"');
    assert.ok(findings.length > 0);
    assert.equal(findings[0].rule, "github-token");
  });

  it("detects OpenAI-style API keys", () => {
    const findings = scanText('key = "sk-abcdefghijklmnopqrstuvwx"');
    assert.ok(findings.length > 0);
    assert.equal(findings[0].rule, "openai-key");
  });

  it("detects Anthropic API keys", () => {
    const findings = scanText('key = "sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAA"');
    assert.ok(findings.length > 0);
    assert.equal(findings[0].rule, "anthropic-key");
  });

  it("detects Google API keys", () => {
    const findings = scanText('key = "AIzaSyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"');
    assert.ok(findings.length > 0);
    assert.equal(findings[0].rule, "google-api-key");
  });

  it("detects Slack tokens", () => {
    const findings = scanText('slack = "xoxb-1234567890-ABCDEFGHIJ"');
    assert.ok(findings.length > 0);
    assert.equal(findings[0].rule, "slack-token");
  });

  it("detects private key blocks", () => {
    const findings = scanText("-----BEGIN RSA PRIVATE KEY-----");
    assert.ok(findings.length > 0);
    assert.equal(findings[0].rule, "private-key-block");
  });

  it("detects hardcoded credential assignments", () => {
    const findings = scanText('password = "supersecretpassword123"');
    assert.ok(findings.length > 0);
    assert.equal(findings[0].rule, "generic-secret-assignment");
  });

  it("detects JWTs", () => {
    // Use a bare JWT without token= assignment to avoid generic-secret-assignment matching first
    const findings = scanText('const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"');
    const jwtFinding = findings.find(f => f.rule === "jwt");
    assert.ok(jwtFinding, "Expected a jwt finding to be present");
  });

  it("returns correct line numbers", () => {
    const content = "safe line 1\nsafe line 2\nAKIAIOSFODNN7EXAMPLE\nsafe line 4";
    const findings = scanText(content);
    assert.ok(findings.length > 0);
    assert.equal(findings[0].line, 3);
  });

  it("redacts secrets in snippets", () => {
    const findings = scanText('aws_key = "AKIAIOSFODNN7EXAMPLE"');
    assert.ok(findings.length > 0);
    assert.ok(!findings[0].snippet.includes("AKIAIOSFODNN7EXAMPLE"));
  });

  it("returns empty array for clean code", () => {
    const findings = scanText("const x = 42;\nconsole.log(x);");
    assert.equal(findings.length, 0);
  });

  it("respects astward:ignore suppression (bare)", () => {
    const findings = scanText('password = "supersecretpassword123"  # astward:ignore');
    assert.equal(findings.length, 0);
  });

  it("respects astward:ignore suppression (specific rule)", () => {
    const findings = scanText('password = "supersecretpassword123"  # astward:ignore generic-secret-assignment');
    assert.equal(findings.length, 0);
  });

  it("astward:ignore with wrong rule does NOT suppress", () => {
    const findings = scanText('password = "supersecretpassword123"  # astward:ignore aws-access-key');
    assert.ok(findings.length > 0);
  });

  it("detects multiple findings on the same line", () => {
    // A line with both a JWT and a credential assignment
    const findings = scanText('token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"');
    assert.ok(findings.length >= 2);
  });

  it("detects findings across multiple lines", () => {
    const content = 'AWS_KEY=AKIAIOSFODNN7EXAMPLE\nconst safe = 42\nGITHUB_TOKEN=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
    const findings = scanText(content);
    assert.ok(findings.length >= 2);
  });
});

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { quarantineSecrets } from "../src/protect.js";
import { scanText } from "../src/scanners/secrets.js";

function freshRoot() {
  const root = join(tmpdir(), "astward-protect-test-" + Math.random().toString(36).slice(2));
  mkdirSync(root, { recursive: true });
  return root;
}

function findingsFor(root, relFile, content) {
  writeFileSync(join(root, relFile), content);
  return scanText(content, relFile);
}

describe("quarantineSecrets", () => {
  it("quarantines a `const NAME = \"value\"` declaration, not just bare `NAME = value`", () => {
    const root = freshRoot();
    const content = 'const API_KEY = "sk-test1234567890abcdefghijklmnop";\nconsole.log(API_KEY);';
    const findings = findingsFor(root, "secret.js", content);
    const q = quarantineSecrets(root, findings, { apply: false });
    assert.equal(q.changes.length, 1);
    assert.equal(q.changes[0].name, "API_KEY");
    assert.equal(q.changes[0].after, "const API_KEY = process.env.API_KEY;");
    rmSync(root, { recursive: true, force: true });
  });

  it("fixes a line only once even when multiple rules fire on it", () => {
    const root = freshRoot();
    const content = 'const API_KEY = "sk-test1234567890abcdefghijklmnop";';
    const findings = findingsFor(root, "secret.js", content);
    assert.ok(findings.length > 1); // both openai-key and generic-secret-assignment fire here
    const q = quarantineSecrets(root, findings, { apply: false });
    assert.equal(q.changes.length, 1);
    rmSync(root, { recursive: true, force: true });
  });

  it("surfaces a HIGH+ finding it can't auto-fix instead of dropping it silently", () => {
    const root = freshRoot();
    // not a simple `NAME = "value"` assignment — a private key block spans multiple lines
    const content = '-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK...\n-----END RSA PRIVATE KEY-----';
    const findings = findingsFor(root, "key.pem", content);
    assert.ok(findings.some(f => f.severity === "critical"));
    const q = quarantineSecrets(root, findings, { apply: false });
    assert.equal(q.changes.length, 0);
    assert.ok(q.skipped.some(s => s.severity === "critical"));
    rmSync(root, { recursive: true, force: true });
  });

  it("never mismatches opening/closing quotes or corrupts concatenated expressions", () => {
    const root = freshRoot();
    const mixed = 'const content = \'const API_KEY = "sk-test1234567890abcdefghijklmnop"\';\n';
    const f1 = findingsFor(root, "mixed.js", mixed);
    const q1 = quarantineSecrets(root, f1, { apply: false });
    assert.equal(q1.changes.length, 1);
    assert.equal(q1.changes[0].after, "const content = process.env.CONTENT;");

    const concat = 'const url = "https://x.test?k=" + "AKIAIOSFODNN7EXAMPLE";\n';
    const f2 = findingsFor(root, "concat.js", concat);
    const q2 = quarantineSecrets(root, f2, { apply: false });
    assert.equal(q2.changes.length, 0);
    assert.ok(q2.skipped.length >= 1);

    const traversal = quarantineSecrets(root, [{ scanner: "secrets", file: "../../outside.js", line: 1, severity: "critical" }], { apply: false });
    assert.equal(traversal.changes.length, 0);
    assert.equal(traversal.skipped[0].reason, "path outside project root");
    rmSync(root, { recursive: true, force: true });
  });
});

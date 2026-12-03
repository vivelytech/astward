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


const symFs = await import("node:fs");
const symOs = await import("node:os");
const symPath = await import("node:path");
const symTestMod = await import("node:test");
const symAssertMod = (await import("node:assert/strict")).default;
const symProtect = await import("../src/protect.js");
const symSecrets = await import("../src/scanners/secrets.js");

symTestMod.describe("protect symlink root-escape regression", () => {
  symTestMod.it("rejects symlinked source files escaping project root", () => {
    const base = symFs.mkdtempSync(symPath.join(symOs.tmpdir(), "astward-sym-"));
    const root = symPath.join(base, "proj");
    const outside = symPath.join(base, "outside");
    symFs.mkdirSync(root, { recursive: true });
    symFs.mkdirSync(outside, { recursive: true });

    const outsideSecretFile = symPath.join(outside, "leak.js");
    const original = 'const API_KEY = "sk-test1234567890abcdefghijklmnop";\n';
    symFs.writeFileSync(outsideSecretFile, original);
    symFs.symlinkSync(outsideSecretFile, symPath.join(root, "leak.js"));

    try {
      const findings = symSecrets.scanText(original, "leak.js");
      const res = symProtect.quarantineSecrets(root, findings, { apply: true });
      symAssertMod.equal(res.changes.length, 0);
      symAssertMod.equal(symFs.readFileSync(outsideSecretFile, "utf8"), original);
      symAssertMod.ok(res.skipped.some((s) => s.reason.includes("symlink")));
    } finally {
      symFs.rmSync(base, { recursive: true, force: true });
    }
  });

  symTestMod.it("rejects files reached through a symlinked parent directory escaping root", () => {
    const base = symFs.mkdtempSync(symPath.join(symOs.tmpdir(), "astward-symdir-"));
    const root = symPath.join(base, "proj");
    const outsideDir = symPath.join(base, "outsideDir");
    symFs.mkdirSync(root, { recursive: true });
    symFs.mkdirSync(outsideDir, { recursive: true });

    const outsideApp = symPath.join(outsideDir, "app.js");
    const original = 'const API_KEY = "sk-test1234567890abcdefghijklmnop";\n';
    symFs.writeFileSync(outsideApp, original);
    symFs.symlinkSync(outsideDir, symPath.join(root, "sub"));

    try {
      const findings = symSecrets.scanText(original, "sub/app.js");
      const res = symProtect.quarantineSecrets(root, findings, { apply: true });
      symAssertMod.equal(res.changes.length, 0);
      symAssertMod.equal(symFs.readFileSync(outsideApp, "utf8"), original);
      symAssertMod.ok(res.skipped.length > 0);
    } finally {
      symFs.rmSync(base, { recursive: true, force: true });
    }
  });

  symTestMod.it("refuses symlinked .env, .gitignore, and ASTWARD-SECRETS.md targets", () => {
    const base = symFs.mkdtempSync(symPath.join(symOs.tmpdir(), "astward-symmeta-"));
    const root = symPath.join(base, "proj");
    const outside = symPath.join(base, "outside");
    symFs.mkdirSync(root, { recursive: true });
    symFs.mkdirSync(outside, { recursive: true });

    const outEnv = symPath.join(outside, "env");
    const outWarn = symPath.join(outside, "warn.md");
    symFs.writeFileSync(outEnv, "KEEP=1\n");
    symFs.writeFileSync(outWarn, "DO_NOT_OVERWRITE\n");
    symFs.symlinkSync(outEnv, symPath.join(root, ".env"));
    symFs.symlinkSync(outWarn, symPath.join(root, "ASTWARD-SECRETS.md"));

    const srcContent = 'const API_KEY = "sk-test1234567890abcdefghijklmnop";\n';
    symFs.writeFileSync(symPath.join(root, "app.js"), srcContent);

    try {
      const findings = symSecrets.scanText(srcContent, "app.js");
      symAssertMod.throws(
        () => symProtect.writeAgentWarning(root, findings),
        /symlink|outside|unsafe/i
      );
      symAssertMod.equal(symFs.readFileSync(outWarn, "utf8"), "DO_NOT_OVERWRITE\n");

      symAssertMod.throws(
        () => symProtect.quarantineSecrets(root, findings, { apply: true }),
        /Refusing to write \.env/i
      );
      symAssertMod.equal(symFs.readFileSync(outEnv, "utf8"), "KEEP=1\n");
    } finally {
      symFs.rmSync(base, { recursive: true, force: true });
    }
  });
});

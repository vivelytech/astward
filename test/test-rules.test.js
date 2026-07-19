import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { runTestRules } from "../src/test-rules.js";
import { writeFileSync, mkdirSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomUUID } from "node:crypto";

function makeTmpProject() {
  const dir = join(tmpdir(), `cg-test-${randomUUID()}`);
  mkdirSync(dir, { recursive: true });
  mkdirSync(join(dir, "fixtures"), { recursive: true });
  return dir;
}

describe("test-rules", () => {
  it("returns error when fixtures dir does not exist", () => {
    const root = makeTmpProject();
    try {
      const r = runTestRules(root, "does-not-exist");
      assert.equal(r.ok, false);
      assert.match(r.error, /not found/i);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("returns error when fixtures dir has no fixture files", () => {
    const root = makeTmpProject();
    try {
      const r = runTestRules(root, "fixtures");
      assert.equal(r.ok, false);
      assert.match(r.error, /no fixture files/i);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("passes when expected rule fires", () => {
    const root = makeTmpProject();
    try {
      // minimal config so the scanner uses defaults
      writeFileSync(join(root, ".astwardrc.json"), JSON.stringify({
        customRules: [],
      }));
      writeFileSync(join(root, "fixtures", "aws.txt"), [
        "# expect: aws-access-key",
        'aws_key = "AKIAIOSFODNN7EXAMPLE"',
        "",
      ].join("\n"));

      const r = runTestRules(root, "fixtures");
      assert.equal(r.ok, true);
      assert.equal(r.failed, 0);
      assert.equal(r.passed, 1);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("fails when expected rule does NOT fire", () => {
    const root = makeTmpProject();
    try {
      writeFileSync(join(root, ".astwardrc.json"), JSON.stringify({
        customRules: [],
      }));
      writeFileSync(join(root, "fixtures", "safe.txt"), [
        "# expect: aws-access-key",
        'safe_var = "not-a-key-just-a-string"',
        "",
      ].join("\n"));

      const r = runTestRules(root, "fixtures");
      assert.equal(r.ok, true);
      assert.equal(r.failed, 1);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("passes with `# no expect` when no rule fires", () => {
    const root = makeTmpProject();
    try {
      writeFileSync(join(root, ".astwardrc.json"), JSON.stringify({
        customRules: [],
      }));
      // A clearly-safe line — no secrets, no patterns that match any rule.
      // (Note: test-rules runs with minConfidence: 0 so it sees ALL findings.
      // UUIDs WOULD fire here, so we use a non-matching value.)
      writeFileSync(join(root, "fixtures", "safe.txt"), [
        "# no expect",
        'const greeting = "hello world"',
        "",
      ].join("\n"));

      const r = runTestRules(root, "fixtures");
      assert.equal(r.ok, true);
      assert.equal(r.failed, 0);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("tests custom rules", () => {
    const root = makeTmpProject();
    try {
      writeFileSync(join(root, ".astwardrc.json"), JSON.stringify({
        customRules: [
          { name: "company-key", pattern: "COMPANY-[A-Z]{10}", description: "Company API key", confidence: 0.9 },
        ],
      }));
      writeFileSync(join(root, "fixtures", "company.txt"), [
        "# expect: company-key",
        'api_key = "COMPANY-ABCDEFGHIJ"',
        "",
      ].join("\n"));

      const r = runTestRules(root, "fixtures");
      assert.equal(r.ok, true);
      assert.equal(r.failed, 0);
      assert.equal(r.passed, 1);
      assert.equal(r.customRulesCount, 1);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });

  it("respects ruleOverrides in test-rules (disabled rule shouldn't fire)", () => {
    const root = makeTmpProject();
    try {
      writeFileSync(join(root, ".astwardrc.json"), JSON.stringify({
        customRules: [],
        ruleOverrides: {
          "aws-access-key": { enabled: false },
        },
      }));
      writeFileSync(join(root, "fixtures", "aws.txt"), [
        "# expect: aws-access-key",
        'aws_key = "AKIAIOSFODNN7EXAMPLE"',
        "",
      ].join("\n"));

      const r = runTestRules(root, "fixtures");
      assert.equal(r.ok, true);
      // The expectation should FAIL because we disabled the rule
      assert.equal(r.failed, 1);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
});

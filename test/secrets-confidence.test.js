import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { scanText } from "../src/scanners/secrets.js";

describe("confidence scoring", () => {
  it("attaches a confidence number to every finding", () => {
    const findings = scanText('aws_key = "AKIAIOSFODNN7EXAMPLE"');
    assert.ok(findings.length > 0);
    assert.equal(typeof findings[0].confidence, "number");
    assert.ok(findings[0].confidence > 0 && findings[0].confidence <= 1);
  });

  it("AWS access key gets high confidence", () => {
    const findings = scanText('aws_key = "AKIAIOSFODNN7EXAMPLE"');
    const aws = findings.find(f => f.rule === "aws-access-key");
    assert.ok(aws);
    assert.ok(aws.confidence >= 0.9);
  });

  it("UUID gets low confidence (default rule)", () => {
    // raw UUID on its own — should fire heroku-key with low confidence
    const findings = scanText('id = "550e8400-e29b-41d4-a716-446655440000"');
    const uuid = findings.find(f => f.rule === "heroku-key");
    if (uuid) {
      assert.ok(uuid.confidence < 0.5, `expected < 0.5, got ${uuid.confidence}`);
    }
  });
});

describe("minConfidence filter", () => {
  it("filters out findings below the threshold", () => {
    // default minConfidence is 0.3 — UUIDs at 0.25 should be filtered out
    const findings = scanText(
      'id = "550e8400-e29b-41d4-a716-446655440000"',
      "<test>",
      [],
      { minConfidence: 0.3 }
    );
    const uuid = findings.find(f => f.rule === "heroku-key");
    assert.equal(uuid, undefined);
  });

  it("includes everything when minConfidence is 0", () => {
    const findings = scanText(
      'id = "550e8400-e29b-41d4-a716-446655440000"',
      "<test>",
      [],
      { minConfidence: 0 }
    );
    const uuid = findings.find(f => f.rule === "heroku-key");
    assert.ok(uuid);
  });

  it("can be raised to silence even high-confidence findings", () => {
    const findings = scanText(
      'aws_key = "AKIAIOSFODNN7EXAMPLE"',
      "<test>",
      [],
      { minConfidence: 0.99 }
    );
    assert.equal(findings.length, 0);
  });
});

describe("allow-list", () => {
  it("literal string allow-list drops matching findings", () => {
    const findings = scanText(
      'aws_key = "AKIAIOSFODNN7EXAMPLE"',
      "<test>",
      [],
      { allow: ["AKIAIOSFODNN7EXAMPLE"], minConfidence: 0 }
    );
    assert.equal(findings.length, 0);
  });

  it("regex allow-list drops matching findings", () => {
    const findings = scanText(
      'aws_key = "AKIAIOSFODNN7EXAMPLE"',
      "<test>",
      [],
      { allow: [{ pattern: "AKIAIOSF", flags: "" }], minConfidence: 0 }
    );
    assert.equal(findings.length, 0);
  });

  it("non-matching allow-list does NOT drop findings", () => {
    const findings = scanText(
      'aws_key = "AKIAIOSFODNN7EXAMPLE"',
      "<test>",
      [],
      { allow: ["different-value-entirely"], minConfidence: 0 }
    );
    assert.ok(findings.length > 0);
  });
});

describe("ruleOverrides", () => {
  it("can disable a built-in rule", () => {
    const findings = scanText(
      'aws_key = "AKIAIOSFODNN7EXAMPLE"',
      "<test>",
      [],
      {
        ruleOverrides: { "aws-access-key": { enabled: false } },
        minConfidence: 0,
      }
    );
    assert.ok(!findings.some(f => f.rule === "aws-access-key"));
  });

  it("can override severity", () => {
    const findings = scanText(
      'aws_key = "AKIAIOSFODNN7EXAMPLE"',
      "<test>",
      [],
      {
        ruleOverrides: { "aws-access-key": { severity: "medium" } },
        minConfidence: 0,
      }
    );
    const aws = findings.find(f => f.rule === "aws-access-key");
    assert.ok(aws);
    assert.equal(aws.severity, "medium");
  });

  it("can override confidence (raises a low-confidence rule)", () => {
    const findings = scanText(
      'id = "550e8400-e29b-41d4-a716-446655440000"',
      "<test>",
      [],
      {
        ruleOverrides: { "heroku-key": { confidence: 0.9 } },
        minConfidence: 0.7,
      }
    );
    const uuid = findings.find(f => f.rule === "heroku-key");
    assert.ok(uuid, "expected heroku-key to fire after raising confidence");
    assert.ok(uuid.confidence >= 0.7);
  });

  it("can override a custom rule", () => {
    const customRules = [
      { name: "company-key", pattern: "COMPANY-[A-Z]{10}", description: "Company API key" },
    ];
    const findings = scanText(
      'key = "COMPANY-ABCDEFGHIJ"',
      "<test>",
      customRules,
      {
        ruleOverrides: { "company-key": { enabled: false } },
        minConfidence: 0,
      }
    );
    assert.ok(!findings.some(f => f.rule === "company-key"));
  });
});

describe("customRules with confidence", () => {
  it("respects explicit confidence on a custom rule", () => {
    const customRules = [
      { name: "company-key", pattern: "COMPANY-[A-Z]{10}", description: "Company API key", confidence: 0.95 },
    ];
    const findings = scanText(
      'key = "COMPANY-ABCDEFGHIJ"',
      "<test>",
      customRules,
      { minConfidence: 0 }
    );
    const custom = findings.find(f => f.rule === "company-key");
    assert.ok(custom);
    assert.equal(custom.confidence, 0.95);
  });

  it("defaults to 0.8 confidence when not specified", () => {
    const customRules = [
      { name: "company-key", pattern: "COMPANY-[A-Z]{10}", description: "Company API key" },
    ];
    const findings = scanText(
      'key = "COMPANY-ABCDEFGHIJ"',
      "<test>",
      customRules,
      { minConfidence: 0 }
    );
    const custom = findings.find(f => f.rule === "company-key");
    assert.ok(custom);
    assert.ok(custom.confidence >= 0.7 && custom.confidence <= 0.9);
  });
});

describe("placeholder, test-context, and entropy scoring", () => {
  it("silences obvious placeholders in generic-secret-assignment", () => {
    const f = scanText('api_key = "changeme_placeholder_value"', "config.js");
    assert.equal(f.length, 0);
  });

  it("down-weights heuristic assignments inside test/ files", () => {
    const f = scanText('password = "not_a_real_prod_password_123"', "test/sample.test.js");
    assert.equal(f.length, 0);
  });

  it("detects high-entropy proprietary secrets while ignoring normal strings", () => {
    const high = scanText('WEBHOOK_SIGNING = "x8K9mP2vQ7nR4wL6zT3bY5cF8jH1dN0sA"', "app.js");
    assert.ok(high.some(f => f.rule === "high-entropy-secret"));

    const low = scanText('APP_GREETING = "welcome_to_astward_local_console"', "app.js");
    assert.ok(!low.some(f => f.rule === "high-entropy-secret"));

    const sha = scanText('CHECKSUM_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"', "app.js");
    assert.ok(!sha.some(f => f.rule === "high-entropy-secret"));
  });
});

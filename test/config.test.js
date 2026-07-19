import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { loadConfig, effectiveAction, DEFAULT_CONFIG } from "../src/config.js";

describe("effectiveAction", () => {
  it("global off kills everything", () => {
    assert.equal(effectiveAction("block", "off"), "off");
    assert.equal(effectiveAction("warn", "off"), "off");
  });

  it("scanner block with global warn still blocks", () => {
    assert.equal(effectiveAction("block", "warn"), "block");
  });

  it("scanner warn with global block upgrades to block", () => {
    assert.equal(effectiveAction("warn", "block"), "block");
  });

  it("scanner warn with global warn stays warn", () => {
    assert.equal(effectiveAction("warn", "warn"), "warn");
  });

  it("defaults to warn for unknown levels", () => {
    assert.equal(effectiveAction(undefined, "warn"), "warn");
  });
});

describe("DEFAULT_CONFIG", () => {
  it("has secrets scanner defaulting to block", () => {
    assert.equal(DEFAULT_CONFIG.scanners.secrets, "block");
  });

  it("has mode defaulting to warn", () => {
    assert.equal(DEFAULT_CONFIG.mode, "warn");
  });

  it("has dashboard enabled by default", () => {
    assert.equal(DEFAULT_CONFIG.dashboard.enabled, true);
  });

  it("has proxy disabled by default", () => {
    assert.equal(DEFAULT_CONFIG.proxy.enabled, false);
  });

  it("has dashboard token field", () => {
    assert.ok("token" in DEFAULT_CONFIG.dashboard);
  });
});

describe("loadConfig", () => {
  it("returns defaults when no config file exists", () => {
    const cfg = loadConfig("/nonexistent/path");
    assert.equal(cfg.mode, "warn");
    assert.equal(cfg.scanners.secrets, "block");
  });
});

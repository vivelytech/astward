import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { FEATURES, isEnabled, defaultFeatures } from "../src/features.js";

describe("isEnabled", () => {
  it("core features are always enabled", () => {
    assert.equal(isEnabled({}, "scan"), true);
  });

  it("unknown features are disabled", () => {
    assert.equal(isEnabled({}, "nonexistent"), false);
  });

  it("respects explicit feature flags", () => {
    assert.equal(isEnabled({ features: { proxy: true } }, "proxy"), true);
    assert.equal(isEnabled({ features: { proxy: false } }, "proxy"), false);
  });

  it("uses default when not specified", () => {
    assert.equal(isEnabled({}, "watch"), true);   // default true
    assert.equal(isEnabled({}, "proxy"), false);   // default false
  });
});

describe("defaultFeatures", () => {
  it("returns all features with their defaults", () => {
    const feats = defaultFeatures();
    assert.equal(feats.scan, true);
    assert.equal(feats.proxy, false);
    assert.equal(Object.keys(feats).length, Object.keys(FEATURES).length);
  });
});

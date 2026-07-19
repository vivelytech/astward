import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { detectProvider, PROVIDERS } from "../src/router.js";

describe("detectProvider", () => {
  it("detects Anthropic via x-api-key header", () => {
    const req = { url: "/v1/messages", headers: { "x-api-key": "sk-ant-test" } };
    const result = detectProvider(req);
    assert.equal(result.name, "anthropic");
  });

  it("detects OpenAI via /v1/chat/completions path", () => {
    const req = { url: "/v1/chat/completions", headers: {} };
    const result = detectProvider(req);
    assert.equal(result.name, "openai");
  });

  it("detects Google via generativelanguage path", () => {
    const req = { url: "/v1/models/gemini-pro:generateContent", headers: {} };
    const result = detectProvider(req);
    assert.equal(result.name, "google");
  });

  it("detects Mistral", () => {
    const req = { url: "/v1/agents/chat", headers: {} };
    const result = detectProvider(req);
    assert.equal(result.name, "mistral");
  });

  it("detects Groq", () => {
    const req = { url: "/v1/chat/groq/completions", headers: {} };
    const result = detectProvider(req);
    assert.equal(result.name, "groq");
  });

  it("falls back when no provider matches", () => {
    const req = { url: "/unknown", headers: {} };
    const result = detectProvider(req);
    assert.equal(result.name, "fallback");
  });

  it("honors x-astward-upstream header", () => {
    const req = { url: "/chat", headers: { "x-astward-upstream": "https://my-llm.example.com" } };
    const result = detectProvider(req);
    assert.equal(result.name, "custom");
    assert.equal(result.host, "my-llm.example.com");
  });
});

describe("PROVIDERS", () => {
  it("has at least 5 providers registered", () => {
    assert.ok(PROVIDERS.length >= 5);
  });
});

// src/router.js
// Auto-detects which LLM provider a request is headed to, by inspecting the
// request path + headers. This lets ONE proxy serve many agents without you
// hardcoding an upstream. Set your agent's base URL to the proxy; Astward
// figures out the real destination per request.

const PROVIDERS = [
  {
    name: "anthropic",
    host: "api.anthropic.com",
    // Anthropic uses x-api-key and /v1/messages
    match: (req) =>
      "x-api-key" in lower(req.headers) ||
      (req.url || "").includes("/v1/messages") ||
      "anthropic-version" in lower(req.headers),
  },
  {
    name: "openai",
    host: "api.openai.com",
    match: (req) =>
      (req.url || "").includes("/v1/chat/completions") ||
      (req.url || "").includes("/v1/completions") ||
      (req.url || "").includes("/v1/responses"),
  },
  {
    name: "google",
    host: "generativelanguage.googleapis.com",
    match: (req) =>
      (req.url || "").includes("generativelanguage") ||
      (req.url || "").includes(":generateContent"),
  },
  {
    name: "mistral",
    host: "api.mistral.ai",
    match: (req) => (req.url || "").includes("/v1/agents") || (req.url || "").includes("mistral"),
  },
  {
    name: "groq",
    host: "api.groq.com",
    match: (req) => (req.url || "").includes("groq"),
  },
];

function lower(headers = {}) {
  const out = {};
  for (const k of Object.keys(headers)) out[k.toLowerCase()] = headers[k];
  return out;
}

// Returns { name, host } for the detected provider, or a fallback.
export function detectProvider(req, fallbackHost = "api.anthropic.com") {
  for (const p of PROVIDERS) {
    try {
      if (p.match(req)) return { name: p.name, host: p.host };
    } catch { /* keep trying */ }
  }
  // If the client sent an explicit override header, honor it.
  const h = lower(req.headers);
  if (h["x-astward-upstream"]) {
    try {
      const u = new URL(h["x-astward-upstream"]);
      const port = u.port ? Number(u.port) : (u.protocol === "http:" ? 80 : 443);
      return { name: "custom", host: u.hostname, port, protocol: u.protocol };
    } catch { /* ignore */ }
  }
  return { name: "fallback", host: fallbackHost, port: 443, protocol: "https:" };
}

export { PROVIDERS };

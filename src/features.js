// src/features.js
// The single source of truth for which "tools" Astward ships and whether each
// is enabled. The all-in-one package includes every tool's CODE, but a user can
// turn any of them on/off — so install is one command, and selection is a toggle.
// This is friendlier than publishing many packages a user has to remember.

export const FEATURES = {
  scan: {
    title: "Scanner",
    desc: "On-demand secret/vuln/code scan of the whole project.",
    default: true,
    core: true, // cannot be disabled — it's the foundation
  },
  watch: {
    title: "Live Watcher",
    desc: "Scans each file the moment you save it.",
    default: true,
  },
  hooks: {
    title: "Git Hooks",
    desc: "Blocks commits that contain secrets.",
    default: true,
  },
  proxy: {
    title: "LLM Proxy",
    desc: "Auto-routing guard for prompts/responses to any AI provider.",
    default: false, // opt-in: needs per-agent base-URL setup
  },
  dashboard: {
    title: "Dashboard",
    desc: "Colorful local web view of all activity.",
    default: true,
  },
  alerts: {
    title: "Webhook Alerts",
    desc: "Pings Slack/Discord when something is blocked.",
    default: false, // opt-in: needs a webhook URL
  },
};

// Given the loaded config, is a feature enabled? Core features are always on.
export function isEnabled(config, name) {
  const f = FEATURES[name];
  if (!f) return false;
  if (f.core) return true;
  const sel = config.features || {};
  return name in sel ? !!sel[name] : f.default;
}

// Build the default features map (used by `astward init` / `setup`).
export function defaultFeatures() {
  const out = {};
  for (const [k, v] of Object.entries(FEATURES)) out[k] = v.default;
  return out;
}

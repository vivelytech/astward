// src/alerts.js
// Fires a webhook (Slack, Discord, or any generic JSON endpoint) when Astward
// blocks or flags something. Free: Slack/Discord incoming webhooks cost nothing.
// Configure in .astwardrc.json:
//   "alerts": { "enabled": true, "webhook": "https://hooks.slack.com/...", "on": ["block"] }

import { request as httpsRequest } from "node:https";
import { request as httpRequest } from "node:http";
import { URL } from "node:url";

// Decide if an event should alert, based on config.alerts.on (["block"] | ["block","warn"])
export function shouldAlert(config, action) {
  const a = config.alerts;
  if (!a || !a.enabled || !a.webhook) return false;
  const on = a.on || ["block"];
  return on.includes(action);
}

// Format a Slack-friendly message. Slack & Discord both accept { text }.
function formatPayload(webhook, summary, details) {
  const text = `:rotating_light: *Astward* ${summary}\n${details}`;
  // Slack uses "text"; Discord uses "content". Send both keys — each ignores the other.
  return JSON.stringify({ text, content: text });
}

const BLOCKED_META_HOSTS = new Set(["169.254.169.254", "metadata.google.internal", "0.0.0.0"]);

// Validate webhook URLs consistently across settings, test pings, and live alerts.
export function validateWebhookUrl(webhookUrl) {
  let url;
  try {
    url = new URL(String(webhookUrl || "").trim());
  } catch {
    return { ok: false, error: "Invalid webhook URL" };
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return { ok: false, error: "Webhook must use http:// or https://" };
  }
  if (url.username || url.password) {
    return { ok: false, error: "Webhook URL must not contain embedded credentials" };
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (BLOCKED_META_HOSTS.has(host) || host.startsWith("169.254.") || host.startsWith("fe80:") || host.startsWith("fd00:ec2::254")) {
    return { ok: false, error: "Blocked metadata host" };
  }
  return { ok: true, url };
}

export function sendAlert(config, { summary, details }) {
  const a = config.alerts;
  if (!a || !a.webhook) return;
  const check = validateWebhookUrl(a.webhook);
  if (!check.ok) return;
  const { url } = check;
  const body = formatPayload(a.webhook, summary, details);
  const reqFn = url.protocol === "http:" ? httpRequest : httpsRequest;
  const req = reqFn(
    {
      hostname: url.hostname,
      port: url.port ? Number(url.port) : (url.protocol === "http:" ? 80 : 443),
      path: url.pathname + url.search,
      method: "POST",
      headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) },
    },
    () => {} // fire-and-forget; we don't block the dev's workflow on alert delivery
  );
  req.on("error", () => {}); // never crash the tool because an alert failed
  req.write(body);
  req.end();
}

// Send a test ping and resolve with { ok, status, error } so the dashboard UI can report delivery.
export function sendTestWebhook(webhookUrl) {
  return new Promise((resolve) => {
    const check = validateWebhookUrl(webhookUrl);
    if (!check.ok) {
      resolve({ ok: false, error: check.error });
      return;
    }
    const { url } = check;
    const body = formatPayload(webhookUrl, "test alert", "• Webhook connection verified from Astward dashboard.");
    const reqFn = url.protocol === "http:" ? httpRequest : httpsRequest;
    const req = reqFn(
      {
        hostname: url.hostname,
        port: url.port ? Number(url.port) : (url.protocol === "http:" ? 80 : 443),
        path: url.pathname + url.search,
        method: "POST",
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) },
        timeout: 6000,
      },
      (res) => {
        res.resume();
        const ok = res.statusCode >= 200 && res.statusCode < 300;
        resolve({ ok, status: res.statusCode, error: ok ? null : `HTTP ${res.statusCode}` });
      }
    );
    req.on("timeout", () => { req.destroy(); resolve({ ok: false, error: "Request timed out" }); });
    req.on("error", (e) => resolve({ ok: false, error: e.message }));
    req.write(body);
    req.end();
  });
}

// Convenience: given a finished report, alert if any blocked findings exist.
export function alertOnReport(config, report, context = "scan") {
  if (!report || !report.findings) return;
  const blocked = report.findings.filter((f) => f.action === "block");
  if (blocked.length && shouldAlert(config, "block")) {
    const lines = blocked.slice(0, 8).map((f) => `• ${f.file || "-"}:${f.line || "-"} — ${f.description}`).join("\n");
    sendAlert(config, {
      summary: `blocked ${blocked.length} issue(s) during ${context}`,
      details: lines + (blocked.length > 8 ? `\n…and ${blocked.length - 8} more` : ""),
    });
  }
}

// src/alerts.js
// Fires a webhook (Slack, Discord, or any generic JSON endpoint) when Astward
// blocks or flags something. Free: Slack/Discord incoming webhooks cost nothing.
// Configure in .astwardrc.json:
//   "alerts": { "enabled": true, "webhook": "https://hooks.slack.com/...", "on": ["block"] }

import { request as httpsRequest } from "node:https";
import { request as httpRequest } from "node:http";
import { lookup as dnsLookup } from "node:dns";
import { isIP } from "node:net";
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

const BLOCKED_META_HOSTS = new Set([
  "169.254.169.254",
  "metadata.google.internal",
  "metadata.goog",
  "0.0.0.0",
]);

function unwrapIp(ipStr) {
  const clean = String(ipStr || "").trim().replace(/^\[|\]$/g, "").split("%")[0].toLowerCase();
  const ver = isIP(clean);
  if (ver === 4) return { version: 4, ipv4: clean };
  if (ver !== 6) return null;

  // Unwrap IPv4-mapped IPv6 (dotted ::ffff:a.b.c.d or hex ::ffff:XXXX:YYYY)
  const dottedMapped = clean.match(/^(?:(?:0+:){5}ffff:|::ffff:|::)(\d+\.\d+\.\d+\.\d+)$/);
  if (dottedMapped && isIP(dottedMapped[1]) === 4) {
    return { version: 4, ipv4: dottedMapped[1] };
  }
  const hexMapped = clean.match(/^(?:(?:0+:){5}ffff:|::ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMapped) {
    const hi = parseInt(hexMapped[1], 16);
    const lo = parseInt(hexMapped[2], 16);
    return { version: 4, ipv4: `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}` };
  }
  return { version: 6, ipv6: clean };
}

export function isBlockedIp(ipStr, { allowLocal = false } = {}) {
  const info = unwrapIp(ipStr);
  if (!info) return true;

  if (info.version === 4) {
    const [a, b] = info.ipv4.split(".").map(Number);
    // Always block unspecified (0.0.0.0/8), link-local/IMDS (169.254.0.0/16), multicast/reserved (>=224)
    if (a === 0 || (a === 169 && b === 254) || a >= 224) return true;
    if (allowLocal) return false;
    // Block loopback (127/8), RFC1918 private networks, and CGNAT (100.64/10) unless allowLocal is enabled
    if (a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) {
      return true;
    }
    return false;
  }

  const v6 = info.ipv6;
  // Always block unspecified ::, link-local fe80::/10, AWS IPv6 IMDS fd00:ec2::254, multicast ff00::/8
  if (v6 === "::" || /^(?:0+:){7}0+$/.test(v6)) return true;
  if (/^fe[89ab][0-9a-f]?:/.test(v6)) return true;
  if (v6 === "fd00:ec2::254" || /^ff[0-9a-f]{2}:/.test(v6)) return true;
  if (allowLocal) return false;
  // Block loopback ::1 and unique-local fc00::/7 unless allowLocal is enabled
  if (v6 === "::1" || /^(?:0+:){7}0*1$/.test(v6)) return true;
  if (/^f[cd][0-9a-f]{2}:/.test(v6)) return true;
  return false;
}

// Lookup wrapper that validates ALL resolved A/AAAA records immediately before
// connecting on that exact IP, preventing TOCTOU DNS rebinding.
export function createSafeLookup({ allowLocal = false, resolver = dnsLookup } = {}) {
  return (hostname, opts, cb) => {
    const callback = typeof opts === "function" ? opts : cb;
    const options = typeof opts === "object" && opts ? opts : {};
    const hostClean = String(hostname || "").replace(/^\[|\]$/g, "");

    if (isIP(hostClean)) {
      if (isBlockedIp(hostClean, { allowLocal })) {
        callback(new Error(`Blocked webhook IP: ${hostClean}`));
        return;
      }
      const fam = isIP(hostClean);
      if (options.all) callback(null, [{ address: hostClean, family: fam }]);
      else callback(null, hostClean, fam);
      return;
    }

    resolver(hostClean, { all: true, verbatim: true }, (err, addresses) => {
      if (err) { callback(err); return; }
      const list = Array.isArray(addresses) ? addresses : [];
      if (!list.length) {
        callback(new Error("Webhook host did not resolve"));
        return;
      }
      for (const entry of list) {
        if (isBlockedIp(entry.address, { allowLocal })) {
          callback(new Error(`Blocked resolved webhook IP: ${entry.address}`));
          return;
        }
      }
      if (options.all) callback(null, list);
      else callback(null, list[0].address, list[0].family);
    });
  };
}

// Validate webhook URLs consistently across settings, test pings, and live alerts.
export function validateWebhookUrl(webhookUrl, { allowLocal = false } = {}) {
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
  if (BLOCKED_META_HOSTS.has(host)) {
    return { ok: false, error: "Blocked metadata host" };
  }
  if (isIP(host)) {
    if (isBlockedIp(host, { allowLocal })) {
      return { ok: false, error: allowLocal ? "Blocked metadata or reserved IP" : "Private/local webhook IP requires alerts.allowLocal: true" };
    }
    return { ok: true, url };
  }
  if (!allowLocal && (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal"))) {
    return { ok: false, error: "Local/internal webhook host requires alerts.allowLocal: true" };
  }
  return { ok: true, url };
}

export function sendAlert(config, { summary, details }) {
  const a = config.alerts;
  if (!a || !a.webhook) return;
  const allowLocal = Boolean(a.allowLocal);
  const check = validateWebhookUrl(a.webhook, { allowLocal });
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
      lookup: createSafeLookup({ allowLocal }),
      timeout: 5000,
    },
    (res) => { res.resume(); }
  );
  req.on("timeout", () => req.destroy());
  req.on("error", () => {}); // never crash the tool because an alert failed
  req.write(body);
  req.end();
}

// Send a test ping and resolve with { ok, status, error } so the dashboard UI can report delivery.
export function sendTestWebhook(webhookUrl, { allowLocal = false } = {}) {
  return new Promise((resolve) => {
    const check = validateWebhookUrl(webhookUrl, { allowLocal: Boolean(allowLocal) });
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
        lookup: createSafeLookup({ allowLocal: Boolean(allowLocal) }),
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

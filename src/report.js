// src/report.js
// Generates a standalone, shareable HTML audit report from the findings log.
// Self-contained (inline CSS), opens in any browser, matches the bright theme.

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { loadConfig } from "./config.js";

export function buildReport(root = process.cwd()) {
  const config = loadConfig(root);
  const logPath = join(root, config.logFile);
  const runs = existsSync(logPath) ? safeJSON(readFileSync(logPath, "utf8"), []) : [];
  const latest = runs[0] || { counts: { total: 0, blocked: 0, warnings: 0 }, findings: [], startedAt: new Date().toISOString() };

  const rows = (latest.findings || []).map((f) => `
    <tr>
      <td><span class="tag t-${esc(f.action)}">${esc(f.action)}</span></td>
      <td>${esc(f.scanner)}</td>
      <td><code>${esc(f.rule)}</code></td>
      <td>${esc(f.file)}:${f.line || "-"}</td>
      <td>${esc(f.description || "")}</td>
    </tr>`).join("") || `<tr><td colspan="5" style="text-align:center;padding:30px;color:#6b6786">No findings — clean ✓</td></tr>`;

  const html = `<!doctype html><html><head><meta charset="utf8"/>
<title>Astward Audit Report</title>
<style>
  body{margin:0;font:14px/1.55 ui-sans-serif,system-ui,sans-serif;color:#28243d;background:linear-gradient(135deg,#fef6fb,#eef4ff);padding:0 0 40px}
  header{padding:26px 34px;background:linear-gradient(90deg,#7048e8,#4263eb 50%,#2fb344);color:#fff}
  header h1{margin:0;font-size:22px;font-weight:800}
  .meta{opacity:.92;font-size:13px;margin-top:4px}
  .wrap{max-width:1000px;margin:24px auto;padding:0 20px}
  .stats{display:flex;gap:14px;margin-bottom:22px}
  .stat{flex:1;background:#fff;border-radius:14px;padding:16px 20px;box-shadow:0 4px 16px rgba(40,36,61,.06);border-left:5px solid #7048e8}
  .stat.b{border-color:#e5484d}.stat.w{border-color:#f08c00}
  .stat .n{font-size:28px;font-weight:800}.stat .l{color:#6b6786;font-size:11px;text-transform:uppercase;font-weight:700;letter-spacing:.5px;margin-top:4px}
  .card{background:#fff;border-radius:14px;box-shadow:0 4px 16px rgba(40,36,61,.05);overflow:hidden}
  table{width:100%;border-collapse:collapse}
  td,th{text-align:left;padding:11px 18px;border-bottom:1px solid #ece9f5;font-size:13px}
  th{background:#faf9ff;color:#6b6786;font-size:10.5px;text-transform:uppercase;font-weight:700}
  .tag{padding:3px 10px;border-radius:999px;font-size:10.5px;font-weight:800;text-transform:uppercase}
  .t-block{background:#ffe3e3;color:#e5484d}.t-warn{background:#fff3bf;color:#b35900}
  code{color:#7048e8;background:#f6f1ff;padding:1px 6px;border-radius:5px}
  footer{max-width:1000px;margin:18px auto;padding:0 20px;color:#6b6786;font-size:12px}
</style></head><body>
<header><h1>✳ Astward Audit Report</h1>
<div class="meta">Generated ${new Date().toLocaleString()} · last scan ${new Date(latest.startedAt).toLocaleString()} · project: ${esc(root)}</div></header>
<div class="wrap">
  <div class="stats">
    <div class="stat"><div class="n">${latest.counts.total}</div><div class="l">Total findings</div></div>
    <div class="stat b"><div class="n">${latest.counts.blocked}</div><div class="l">Blocked</div></div>
    <div class="stat w"><div class="n">${latest.counts.warnings}</div><div class="l">Warnings</div></div>
    <div class="stat"><div class="n">${runs.length}</div><div class="l">Scans on record</div></div>
  </div>
  <div class="card"><table>
    <tr><th>Action</th><th>Scanner</th><th>Rule</th><th>Location</th><th>Detail</th></tr>
    ${rows}
  </table></div>
</div>
<footer>Astward — universal security sidecar. This report reflects the most recent scan. Guardrails, not a guarantee.</footer>
</body></html>`;

  return { html, latest, runsCount: runs.length };
}

export function exportReport(root = process.cwd(), outPath) {
  const { html } = buildReport(root);
  const target = outPath || join(root, "astward-audit-report.html");
  writeFileSync(target, html);
  return target;
}

function esc(s) { return String(s == null ? "" : s).replace(/[&<>"'/]/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;","/":"&#x2F;"}[c])); }
function safeJSON(s, d) { try { return JSON.parse(s); } catch { return d; } }

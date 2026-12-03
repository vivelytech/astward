// src/cache.js
// File cache for incremental scanning. Stores a content hash AND the findings
// for each file. Unchanged files return their CACHED findings (not skipped to
// zero) — so a secret in an unchanged file is never silently dropped on re-scan.

import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { createHash } from "node:crypto";

function hashContent(content) {
  return createHash("sha256").update(content).digest("hex").slice(0, 16);
}

// Hash scanner-relevant config so changing rules, allow-list, or minConfidence
// invalidates stale cached findings.
export function hashScannerConfig(config) {
  const payload = JSON.stringify({
    customRules: config.customRules || [],
    allow: config.allow || [],
    ruleOverrides: config.ruleOverrides || {},
    minConfidence: config.scanners?.minConfidence ?? null,
  });
  return hashContent(payload);
}

function cachePath(root) {
  return join(root, ".astward", "cache.json");
}

export function readCache(root) {
  const p = cachePath(root);
  if (!existsSync(p)) return {};
  try {
    const data = JSON.parse(readFileSync(p, "utf8"));
    // migrate old format ({path: hashString}) → new ({path: {hash, findings}})
    for (const k of Object.keys(data)) {
      if (k === "_configHash") continue;
      if (typeof data[k] === "string") data[k] = { hash: data[k], findings: null };
    }
    return data;
  } catch {
    return {};
  }
}

export function writeCache(root, cache) {
  const p = cachePath(root);
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, JSON.stringify(cache, null, 2));
}

// Returns { changed, hash, cachedFindings }.
// cachedFindings is the array stored last time (or null if we don't have it).
export function hasFileChanged(absPath, content, cache) {
  const hash = hashContent(content);
  const entry = cache[absPath];
  const changed = !entry || entry.hash !== hash;
  const cachedFindings = entry && Array.isArray(entry.findings) ? entry.findings : null;
  return { changed, hash, cachedFindings };
}

// Store both the hash and the findings produced for this file.
export function updateCacheEntry(cache, absPath, hash, findings) {
  cache[absPath] = { hash, findings: findings || [] };
  return cache;
}

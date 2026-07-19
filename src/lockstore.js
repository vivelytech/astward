// src/lockstore.js
// Simple file-based atomic read/write to avoid corruption when multiple processes
// (watcher, proxy, scanner) write the same JSON file concurrently.
// Uses "write-to-temp-then-rename" which is atomic on most filesystems.

import { readFileSync, writeFileSync, existsSync, renameSync, unlinkSync } from "node:fs";
import { join, dirname } from "node:path";
import { randomBytes } from "node:crypto";

function tmpPath(filePath) {
  return filePath + ".tmp." + randomBytes(4).toString("hex");
}

export function atomicReadJSON(filePath, fallback = []) {
  if (!existsSync(filePath)) return fallback;
  try {
    return JSON.parse(readFileSync(filePath, "utf8"));
  } catch {
    // If the file is corrupted (concurrent write), return fallback
    return fallback;
  }
}

export function atomicWriteJSON(filePath, data) {
  const dir = dirname(filePath);
  const tmp = tmpPath(filePath);
  try {
    writeFileSync(tmp, JSON.stringify(data, null, 2));
    renameSync(tmp, filePath);
  } catch {
    // If rename fails (cross-device, permissions), fall back to direct write
    try { unlinkSync(tmp); } catch {}
    writeFileSync(filePath, JSON.stringify(data, null, 2));
  }
}

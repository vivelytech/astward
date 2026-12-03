# Releasing `@vivelytech/astward`

This document describes the repository's release security model, required GitHub/npm configuration, and step-by-step release procedure.

---

## 1. npm Trusted Publishing (OIDC) Configuration

`.github/workflows/publish.yml` uses **npm Trusted Publishing** (OIDC federation) with `--provenance --access public` and does **not** use `NPM_TOKEN` or `NODE_AUTH_TOKEN`.

Once npm account access (`vively2025`) is restored, configure the Trusted Publisher on npmjs.com:

1. Open **npmjs.com** -> Package **`@vivelytech/astward`** -> **Settings** -> **Trusted Publisher** -> **GitHub Actions**.
2. Fill in the exact values:
   - **Organization or user:** `vivelytech`
   - **Repository:** `astward`
   - **Workflow filename:** `publish.yml` *(filename only — must match `.github/workflows/publish.yml`)*
   - **Environment name:** *(leave blank)*
3. Save the Trusted Publisher configuration.
4. *(Recommended after first OIDC publish succeeds)* In npm package **Settings** -> **Publishing access**, restrict publishing to **Require two-factor authentication and disallow tokens** so legacy automation tokens cannot bypass OIDC.

### Workflow Security Properties (`.github/workflows/publish.yml`)
- **`verify` job:** Runs with `permissions: contents: read` only (no `id-token: write`). Verifies non-draft/non-prerelease state, `HEAD` ancestry inside protected `origin/master`, exact `v<package.json version>` tag match, full `npm test`, and `npm pack --dry-run`.
- **`publish` job:** Runs only after `needs: verify` succeeds. Holds `id-token: write` solely for this job, runs on `ubuntu-latest` with Node `24` (and ensures `npm >= 11.5.1`), re-verifies `origin/master` ancestry and tag parity, and runs `npm publish --provenance --access public`.

---

## 2. GitHub Tag Protection Ruleset (`v*` tags)

Keep the existing branch protection ruleset (`#20663292`) unchanged. Create a **separate** Tag Ruleset for `refs/tags/v*` so only repository administrators / authorized release actors can create, update, or delete release version tags.

> **Note:** GitHub Repository Rulesets require either a **Public** repository or **GitHub Pro/Team/Enterprise**. (`vivelytech/astward` is Public, so both the Web UI and REST API are available.)

### Manual Setup (GitHub Web UI)
1. Go to **GitHub** -> `vivelytech/astward` -> **Settings** -> **Rules** -> **Rulesets** -> **New ruleset** -> **New tag ruleset**.
2. **Ruleset Name:** `Protect Release Tags (v*)`
3. **Enforcement status:** `Active`
4. **Bypass list:** Add **Repository admin** (or the specific release maintainer role). Do **not** add general write collaborators.
5. **Target tags:** Click **Add target** -> **Include by pattern** -> enter `refs/tags/v*`.
6. **Rules:** Enable all of:
   - **Restrict creations**
   - **Restrict updates** (prevents overwriting existing tags)
   - **Restrict deletions** (prevents deleting published tags)
   - **Block force pushes**
7. Click **Create**.

### Equivalent REST API Payload
```bash
gh api --method POST repos/vivelytech/astward/rulesets \
  --input - <<'EOF'
{
  "name": "Protect Release Tags (v*)",
  "target": "tag",
  "enforcement": "active",
  "bypass_actors": [
    {
      "actor_id": 5,
      "actor_type": "RepositoryRole",
      "bypass_mode": "always"
    }
  ],
  "conditions": {
    "ref_name": {
      "include": ["refs/tags/v*"],
      "exclude": []
    }
  },
  "rules": [
    { "type": "creation" },
    { "type": "update" },
    { "type": "deletion" },
    { "type": "non_fast_forward" }
  ]
}
EOF
```

---

## 3. Post-Recovery Checklist for `v1.3.1`

After PR #2 (`feature/npm-trusted-publishing` -> `master`) passes CI and review, and npm account recovery completes:

1. **Merge PR #2** into `master` (do not force-push or rewrite `v1.3.0`).
2. **Delete redundant `main` branch** (once confirmed unused):
   ```bash
   git push origin --delete main
   ```
3. **Configure GitHub Tag Ruleset (`v*`)** and **npm Trusted Publisher (`publish.yml`)** using Sections 1 and 2 above.
4. **Publish `v1.3.1` via GitHub Release** (must target protected `master` after PR #2 merge):
   ```bash
   gh release create v1.3.1 \
     --target master \
     --title "Astward v1.3.1" \
     --notes-file - <<'EOF'
   ## Astward v1.3.1

   Security hardening release and npm Trusted Publishing (OIDC) readiness.

   ### Security Fixes
   - **Webhook SSRF & DNS Rebinding Protection:** Validates every resolved IPv4/IPv6 address prior to socket connect, unwraps IPv4-mapped IPv6 dotted and hex addresses (`::ffff:a.b.c.d` / `::ffff:XXXX:YYYY`), blocks cloud metadata and link-local/unspecified ranges unconditionally, and adds opt-in `alerts.allowLocal` policy for explicitly authorized local webhooks.
   - **Symlink Project-Root Escape Protection:** Rejects symlinked source files, `.env`, `.gitignore`, and `ASTWARD-SECRETS.md` and enforces `realpathSync` containment inside the project root.
   - **Dashboard & API Hardening:** Enforces `Host` allow-list checks, rejects cross-site (`Sec-Fetch-Site: cross-site`) `/api/*` and `/mcp/*` requests with `403`, and strictly validates payloads across `/api/quarantine`, `/api/ignore`, `/api/settings`, and `/api/test-webhook`.
   - **CI/CD Least Privilege:** Separates verification from OIDC credentialed publishing (`id-token: write` scoped to the `publish` job only), enforces `origin/master` ancestry, tag parity, and provenance attestation.
   EOF
   ```
5. **Verify Workflow Run & npm Registry:**
   - Watch `.github/workflows/publish.yml` complete both `verify` and `publish` jobs.
   - Confirm `@vivelytech/astward@1.3.1` appears on npm with SLSA/OIDC provenance badge.

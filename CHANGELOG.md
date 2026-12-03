# Changelog

All notable changes to `@vivelytech/astward` are documented in this file.

## [1.3.1] - Unreleased

Security hardening release and npm Trusted Publishing (OIDC) preparation.

### Security
- **Webhook SSRF & DNS Rebinding Protection (`src/alerts.js`, `src/config.js`, `src/schema.js`):**
  - Added resolved-IP validation via `createSafeLookup`, validating every resolved IPv4 and IPv6 address immediately prior to socket connection to prevent TOCTOU DNS rebinding.
  - Added `unwrapIp` normalization for dotted (`::ffff:a.b.c.d`) and hex (`::ffff:XXXX:YYYY`) IPv4-mapped IPv6 addresses.
  - Always blocks unspecified (`0.0.0.0/8`), cloud metadata (`169.254.0.0/16`, `fd00:ec2::254`), link-local (`fe80::/10`), and multicast/reserved ranges, even when `alerts.allowLocal` is enabled.
  - Blocks loopback, RFC 1918 private, CGNAT, and IPv6 ULA ranges by default, while allowing explicitly authorized local webhooks when `alerts.allowLocal` is `true` (configurable via `.astwardrc.json` and the dashboard Settings UI).
- **Symlink Project-Root Escape Protection (`src/protect.js`):**
  - Enforced `lstatSync` symlink rejection and `realpathSync` root containment (`checkSafeTarget`) across `writeAgentWarning` (`ASTWARD-SECRETS.md`) and `quarantineSecrets` (source files, `.env`, and `.gitignore`), preventing symlink traversal outside the project root.
- **Dashboard & API Endpoint Hardening (`src/dashboard/server.js`, `src/dashboard/page.js`):**
  - Added strict `Host` header allow-listing (`localhost` / `127.0.0.1`) to mitigate browser DNS rebinding against the local server.
  - Rejected cross-site browser requests (`Sec-Fetch-Site: cross-site`) with HTTP `403` on `/api/*` and `/mcp/*` endpoints.
  - Added strict payload and config schema validation on `/api/quarantine`, `/api/ignore`, `/api/settings`, and `/api/test-webhook`.
- **Release Pipeline & OIDC Least Privilege (`.github/workflows/publish.yml`):**
  - Added npm Trusted Publishing workflow with OIDC provenance (`npm publish --provenance --access public`) and zero long-lived `NPM_TOKEN` secrets.
  - Separated verification (`verify` job, read-only permissions) from credentialed publishing (`publish` job, `id-token: write` scoped exclusively to the publish job).
  - Enforced `origin/master` commit ancestry, `v<package.json version>` tag parity, and `npm >= 11.5.1` prior to publishing.

## [1.3.0] - 2026-07-19

### Added
- Consolidated 7-command CLI (`init`, `scan`, `watch`, `guard`, `proxy`, `config`, `doctor`) plus interactive dashboard (`astward dashboard` / `astward start`) and background control (`stop`, `status`).
- Secret detection with confidence scoring, entropy heuristics, placeholder filtering, and git history scanning (`--history`).
- Execution pattern scanner (`execpatterns`), dependency vulnerability checks, MCP Guard / HTTP MCP proxy inspection, and local `.env` secret quarantine (`astward protect`).
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) testing across Node 18, 20, 22, and 24.

## [1.2.0] - 2026-07-06

### Documentation
- Updated project roadmap, scope boundaries, and per-machine setup documentation in `README.md`.

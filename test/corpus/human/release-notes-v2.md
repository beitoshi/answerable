# Release Notes v2.4.0

Released 2026-03-14. Upgrade requires Node 22 or newer.

## Added

- Added `--json` output flag to `export-audit` for CI scripts.
- Added per-tenant rate limits on `/v2/webhooks` (default 120 req/min).
- Added retry jitter to the S3 uploader so failed chunks do not stampede.

## Fixed

- Fixed a memory leak in long-lived WebSocket rooms when clients disconnect mid-handshake.
- Fixed timezone rounding for weekly digest emails sent to UTC+8 workspaces.
- Fixed CSV header quoting when column names contain commas.

## Breaking changes

Removed the deprecated `LEGACY_TOKEN_HEADER` env var. Send `Authorization: Bearer <token>` instead. See `docs/auth-migration.md` for rollout notes.

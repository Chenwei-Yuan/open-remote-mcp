# Changelog

All notable changes to Open Remote MCP are documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows
[Semantic Versioning](https://semver.org/). Pre-release identifiers (`-preview.N`, `-rc.N`) mark builds that have
not yet passed the public-network acceptance on the user's own accounts (see `AI_DEPLOYMENT.md` §8).

## [1.0.0-preview.3] — 2026-12-22 — Preview

Third public preview: relay free-tier reliability fix (generic architecture defect found in production).

### Fixed

- Durable Object long-poll no longer polls SQL every 120 ms while idle: device long-poll and agent task-wait now wait on in-memory event signals and wake on task submit/receipt/cancel/expiry/offline.
- `expireDue` uses `(status, expires_at)` and `(status, lease_expires_at)` indexes instead of scanning the tasks table; this previously exhausted the Workers Free Durable Objects rows-read allowance (5M/day), returning HTTP 500 for every relay business route while `/health` stayed 200.
- Relay/MCP errors now return sanitized structured diagnostics (`error_code`, `layer`, `http_status`, `request_id`, `retryable`, `retry_after_ms`) while keeping detailed stacks in authorized logs only; the MCP server parses and forwards them in the tool error text.

### Changed

- `agentTaskSubmit` device-waiting detection uses live poller count or recent long-poll activity, preserving single-turn completion when event wake-ups happen under concurrent submissions.
- Public test suite: 14 suites / 249 checks passing locally against the updated relay and rebuilt MCP bundle.

## [1.0.0-preview.2] — 2026-12-22 — Preview

Second public preview: syncs the production-validated single-turn and large-file improvements.

### Added

- Single-turn task-wait path: `task-wait` agent endpoint, device long-poll (up to 25 s), MCP tool internal wait
  (default 12 s), and persistent device worker pool for concurrent tasks. Ordinary reads can complete in one
  tool call without a follow-up message; timed-out tasks remain queryable by the original `task_id`.
- Large-file paged reads with byte-offset and line-based paging, UTF-8 boundary safety, page-level
  `sha256`/`version` metadata, `next_offset_bytes`/`next_start_line`, and version-change detection.
- Shared S4 task schema/limits validation across MCP, relay, agent and executor; batch read now returns bounded
  previews with explicit page metadata instead of silently truncating.
- Compact UTF-8 responses: text reads return `text` only, binary reads return `content_base64` only.

### Changed

- Updated public-tree scanner to skip the `.git` worktree pointer file.
- Public test suite adapted for the shared schema and public import paths (249 checks passing locally).

### Security / privacy

- No new write/delete/terminal capabilities; read-only default and existing path/permission isolation are
  preserved. Public-network acceptance on an operator's own accounts is still required.
## [1.0.0-preview.1] — 2026-12-22 — Preview

First public source release. Clean export (new history) of the privately developed and operated V1.0 prototype.
**Status: Preview** — offline acceptance and the local end-to-end path pass from a clean copy; the public-network
phases (C–F) must be executed by each operator on their own Cloudflare / ChatGPT accounts (they were run in the
private prototype, not re-run against your accounts).

### Added

- `src/relay/` — HTTPS relay: Cloudflare Worker + SQLite Durable Object (`Coordinator`) with
  Ed25519 request signing (`S3REQ1`), admin/agent/device roles, key versions + rotation + revocation,
  persistent task state machine (`queued → claimed → running → success|failed`, `unknown` reconciliation,
  `cancelled`, `expired`), leases, idempotent submission (`client_request_id`), explicit-`task_id` status/cancel,
  signed receipts (`S3-RCPT1` / `S4-RCPT2`), budgets and rate limits, audit log, emergency stop, hard window
  deadline, fail-closed `RELAY_ENABLED`. `wrangler.toml` template included.
- `src/mcp-server/` — MCP endpoint worker exposing 11 `s4_*` tools, owner-only gate (`S1_SITE_OWNER_ID` /
  `S1_SITE_OWNER_EMAIL`, fail-closed), agent-signed relay calls, independent device-receipt verification,
  reproducible bundler (`build.mjs`), artifact validator (`validate-artifact.mjs`), `.openai/hosting.json`.
- `src/device-agent/` — Windows device agent (poll loop with backoff, local task validation, `backend_ping` and
  `s4_*` execution, signed success/failure receipts, durable pending-receipt store, graceful offline marker),
  DPAPI identity CLI (`identity.mjs`, `dpapi.ps1`).
- `src/file-executor/` — deny-by-default structured file executor: `list`, `read`, `batch_read`, `search_name`,
  `search_content`, `create`, `update`, `append`; read/write root separation; traversal/ADS/short-name/reparse/
  hard-link/TOCTOU defences; sensitive-path policy; version preconditions (`expected_version: null`,
  `expected_sha256`); recoverable history before every mutation; per-target lock with safe stale recovery;
  audit log; history CLI (`s4_history_cli.mjs`); stdin-JSON executor CLI (`s4_executor_cli.mjs`).
- `scripts/configure/` — `generate-keys.mjs` (admin + agent Ed25519 identities), `build-site-env.mjs`
  (MCP endpoint env file, masked output), `relay-admin.mjs` (overview, budget, audit, register/rotate/revoke
  device & agent, emergency-stop).
- `scripts/verify/` — `verify-local.mjs` (bundle check + artifact validation + full offline suite),
  `verify-deployment.mjs` (health, device, ping, roundtrip, task, all), `scan-public-tree.mjs`
  (secret / personal-data scanner).
- `scripts/install/` — `install-device.ps1` (one-time elevated install: restricted non-admin account, least
  privilege ACLs, DPAPI device identity, scheduled task, read-only default), `device-runner.ps1` (restart on
  crash, STOP-file kill switch, status file, log rotation).
- `scripts/uninstall/` — `emergency-stop.ps1`, `resume.ps1`, `uninstall-device.ps1` (preview + `-Confirm`).
- `tests/` — offline suite (14 suites, no public network): executor, executor-security, executor-hardening,
  relay-core, relay-security, relay-resilience, agent-limits, agent-watchdog, mcp-server-workerd, local-e2e,
  task-isolation, receipt-verify, cancel-guard, config-and-verify-tools (operator CLIs against a real local HTTP
  relay + in-process device agent), plus `run-all.mjs`.
- Documentation — `README.md`, `README.zh-CN.md`, `AI_DEPLOYMENT.md`, `AI_DEPLOYMENT.zh-CN.md` (AI-native
  deployment runbooks), `SECURITY.md`, `docs/architecture/*`, `docs/deployment/*`, `docs/troubleshooting/*`,
  `docs/security/*`, `examples/*`, GitHub Actions CI (`windows-latest`, Node 22: public-tree scan + `verify-local`).

### Security / privacy

- Clean public tree: legacy project names, production hostnames/site ids, account names, personal paths and
  e-mail addresses removed; placeholders / reserved example domains only.
- CI runs the public-tree scanner; the test suite runs it too.

### Known limitations

- Device side is Windows-only and verified on Windows 10/11 x64 only.
- MCP endpoint verified on the ChatGPT Sites hosting surface only (owner identity headers injected by platform).
- Single owner, single device per endpoint configuration.
- Tool visibility differs between ChatGPT web, mobile and project chats; the connector must be enabled per chat.
- Application-layer path policy is not an OS-level sandbox (see `SECURITY.md`).
- Free-tier quotas / eligibility of third-party platforms may change at any time.
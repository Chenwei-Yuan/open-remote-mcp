# Wire protocol

Single source of truth: `src/relay/protocol.mjs`, `src/relay/s4_task_schema.mjs`, `src/relay/state_machine.mjs`.
All crypto is Ed25519 (raw 32-byte keys; public key = 88 hex chars SPKI DER, private key = hex PKCS#8 DER,
signature = 128 hex chars). Hashing is SHA-256 hex.

## 1. Request signing (`S3REQ1`)

Every `POST /v1/{admin|agent|device}/...` request is signed. The canonical string is:

```
S3REQ1
<role>
<keyId>
POST
<route>
<timestamp_ms>
<nonce>
sha256_hex(body_bytes)
```

joined with `\n` (no trailing newline), signed with the role's Ed25519 private key, and sent as headers:

| Header | Meaning |
|---|---|
| `content-type` | `application/json` |
| `x-s3-role` | `admin` \| `agent` \| `device` |
| `x-s3-key-id` | admin key id, agent id or device id (`^[a-z0-9][a-z0-9-]{2,39}$`) |
| `x-s3-key-version` | integer ≥ 1 (defaults to 1) |
| `x-s3-timestamp` | Unix ms; outside the tolerance window the relay rejects |
| `x-s3-nonce` | 16–64 lowercase hex chars, single-use per key (replay → `REPLAY`) |
| `x-s3-signature` | 128 hex chars |

Rules:
- `route` is the exact path, e.g. `/v1/agent/task-submit`.
- `body_bytes` is the exact UTF-8 body that is sent (the canonical hash is computed over it).
- The client must **not follow redirects** and must reject a response whose final URL differs from
  `<origin><route>`; body size is bounded (relay: 8 KiB request / response bounded client-side).
- The relay clock is authoritative; request timestamps far from server time are rejected.

Reference implementation: `scripts/lib/relay-client.mjs` (`createRelayClient().request(route, body)`).

## 2. Relay read surfaces

### `GET /health` (unsigned)

```json
{ "ok": true, "service": "s3-mcp-relay", "version": "1.0.0", "time": 1790000000000,
  "relay_enabled": true, "window_configured": true, "window_closed": false }
```

`ok` of the health payload only means the Worker answered. **Readiness** is
`relay_enabled === true && window_configured === true && window_closed === false`
(`relay-client` exposes this as `client.health()` → `{ ok, error }`).
`window_configured` is false when `WINDOW_DEADLINE_MS` is missing or non-positive.

## 3. Routes

### Admin role (`/v1/admin/*`) — operator CLI only

| Route | Body | Notes |
|---|---|---|
| `overview` | `{}` | devices (with `derived_online`), agents, `task_counts`, `audit_count`, `emergency_stop` |
| `budget-status` | `{}` | budget view (`limits`, `totals`, `minute`, `keys`, `pressure`, `poll_after_ms`, `emergency_stop`) |
| `audit` | `{ limit }` | 1..200, newest first; metadata only (no file contents) |
| `register-device` | `{ device_id, public_key, key_version?, expires_at?, rotate?, reregister? }` | new → `{ok, device_id, key_version, status:'active'}`; same key again → `duplicate:true`; different key without `rotate` → `409 ALREADY_REGISTERED_USE_ROTATE`; revoked device needs `reregister:true` |
| `register-agent` | `{ agent_id, public_key, ... }` | same semantics as device |
| `revoke-device` | `{ device_id, reason? }` | marks revoked, cancels queued tasks, marks claimed/running tasks `unknown`; returns `cancelled_queued`, `marked_unknown` |
| `revoke-agent` | `{ agent_id, reason? }` | agent key no longer authenticates |
| `emergency-stop` | `{ enabled: boolean, reason? }` | global kill switch; while on, every business route returns `503 EMERGENCY_STOP` (cleanup admin routes remain) |

Admin cleanup routes (`overview`, `budget-status`, `audit`, `revoke-*`, `emergency-stop`) remain reachable
after `WINDOW_DEADLINE_MS` passes; everything else is gated first.

### Agent role (`/v1/agent/*`) — MCP endpoint

| Route | Body | Response |
|---|---|---|
| `task-submit` | `{ client_request_id, device_id, tool, payload, ttl_seconds?, task_id? }` | `{ ok, task, device_online, poll_after_ms }`. `client_request_id` `[A-Za-z0-9_-]{8,64}` is an idempotency key per agent: identical resubmission returns the same task (`duplicate: true`), a different payload under the same id → `409 IDEMPOTENCY_CONFLICT`. `ttl_seconds` 1..900 (default 90). |
| `task-status` | `{ task_id }` | `{ ok, task }` — explicit id required; a task owned by another agent → `404 TASK_NOT_FOUND` |
| `task-latest` | `{ device_id? }` | legacy helper; **not used** by the MCP endpoint (kept only for compatibility/tests) |
| `task-cancel` | `{ task_id }` | explicit id required when `REQUIRE_EXPLICIT_TASK_CANCEL=1` (otherwise `400 TASK_ID_REQUIRED`). `queued`/`claimed` → `cancelled`; `running` → `409 CANCEL_NOT_SAFE_RUNNING`; terminal → `409 TASK_NOT_CANCELLABLE` |
| `device-status` | `{ device_id }` | `{ ok, device: { device_id, configured, status, online, state, last_seen_at, last_poll_age_ms, explicit_offline, key_version, budget_pressure, poll_after_ms } }` |

**Task status values:** `queued`, `claimed`, `running`, `success`, `failed`, `expired`, `cancelled`, `unknown`.
Terminal: `success`, `failed`, `expired`, `cancelled`. (`unknown` means "possibly executed, not confirmed" — only a
valid signed receipt with the same lease can still resolve it to `success`/`failed`.)

**`taskView` fields:** `task_id`, `client_request_id`, `device_id`, `tool`, `payload`, `status`, `created_at`,
`expires_at`, `claimed_at`, `started_at`, `completed_at`; for `success`/`failed` also `result`, `error_code`,
`receipt: { message, signature }`; plus `receipt_verified_by_relay`.

**Limits:** max in-flight per agent 50, per device 20; task TTL ≤ 900 s; lease 30 s; `backend_ping` allowed
payload is only `{ nonce? }` (`[A-Za-z0-9_-]{0,64}`).

### Device role (`/v1/device/*`) — device agent

| Route | Body | Response |
|---|---|---|
| `poll` | `{ device_id }` | `{ ok, task?, in_flight, poll_after_ms }`; claims the oldest queued task for this device, returns its `lease_id` and `lease_expires_at`; marks device online |
| `start` | `{ task_id, lease_id }` | `{ ok, task_id, state: 'running' }` — required before executing (a task cannot jump `claimed → success`) |
| `receipt` | `{ task_id, lease_id, status, receipt_message, receipt_signature, result? \| error_code? }` | `{ ok, task_id, state, duplicate, reconciled }`; identical duplicate receipt → `duplicate: true`; any difference → `409 RECEIPT_CONFLICT` |
| `offline` | `{ device_id?, reason? }` | explicit offline marker (e.g. runner shutdown) |

## 4. Receipts (device → relay → MCP endpoint)

**Success** (any tool):

```
["S3-RCPT1", task_id, lease_id, device_id, "success", sha256_hex(JSON.stringify(result))]
```

**Failure** (`s4_*` tools only — signed failures too):

```
["S4-RCPT2", task_id, lease_id, device_id, "failed", sha256_hex("null"), error_code]
```

`receipt_message = JSON.stringify(array)`, `receipt_signature = Ed25519(device_private_key, receipt_message)`.
`result` for a `s4_*` success is strictly `{ task_id, tool, output }` where `output` is the executor envelope
`{ ok: true, ... }` (see [file operations](file-operations.md)).

The relay recomputes the expected message from its own state and rejects mismatches
(`RECEIPT_MESSAGE_MISMATCH`, `BAD_RECEIPT_SIGNATURE`, `RECEIPT_CONFLICT`, …). The MCP endpoint then performs
its **own independent verification** against the pinned device public key before showing a result to the model:
binding of task id / lease / device / status, result (or `null`) hash, error code, and Ed25519 signature.

Verification outcome surfacing at the MCP endpoint:
`S4_TASK_SUCCESS task_id=… tool=… receipt_verified=true result={…}`,
`S4_TASK_FAILED task_id=… tool=… error_code=… receipt_verified=…`,
`S4_RECEIPT_INVALID`, `S4_TASK_NOT_FOUND`, `S4_TASK_ID_REQUIRED`.

## 5. Relay error codes

Transported as `{ "ok": false, "error": "CODE" }` with HTTP status 400 / 401 / 403 / 404 / 409 / 429 / 503.

- **Gates:** `RELAY_DISABLED` (503), `WINDOW_NOT_CONFIGURED` (503), `WINDOW_CLOSED` (503), `EMERGENCY_STOP` (503)
- **Auth / identity:** `UNAUTHORIZED`, `ROLE_MISMATCH`, `REPLAY`, `DEVICE_NOT_FOUND`, `AGENT_NOT_FOUND`,
  `DEVICE_REVOKED_REREGISTER_REQUIRED`, `AGENT_REVOKED_REREGISTER_REQUIRED`, `ALREADY_REGISTERED_USE_ROTATE`
- **Validation:** `BAD_JSON`, `BODY_MUST_BE_OBJECT`, `BODY_TOO_LARGE`, `BAD_DEVICE_ID`, `BAD_AGENT_ID`,
  `BAD_PUBLIC_KEY`, `BAD_TASK_ID`, `BAD_CLIENT_REQUEST_ID`, `BAD_TTL`, `TOOL_NOT_ALLOWED`, `PAYLOAD_MUST_BE_OBJECT`,
  `UNSUPPORTED_PAYLOAD_FIELD`, `BAD_NONCE_ARG`, `BAD_RECEIPT_STATUS`, `BAD_ERROR_CODE`, …
- **Task flow:** `DEVICE_NOT_ACTIVE`, `TASK_NOT_FOUND`, `TASK_ID_REQUIRED`, `TASK_ID_CONFLICT`,
  `IDEMPOTENCY_CONFLICT`, `TASK_NOT_CANCELLABLE`, `CANCEL_NOT_SAFE_RUNNING`, `DEVICE_MISMATCH`, `LEASE_MISMATCH`,
  `LEASE_EXPIRED`, `RECEIPT_CONFLICT`, `RECEIPT_NOT_ALLOWED_IN_STATE`, `ILLEGAL_TRANSITION`, `BAD_RESULT`,
  `RESULT_TASK_MISMATCH`, `RESULT_NONCE_MISMATCH`
- **Admission / budget:** `MINUTE_BUDGET`, `DEVICE_BUDGET`, `AGENT_BUDGET`, `DAILY_TOTAL_BUDGET`, `BUDGET_EXHAUSTED`,
  `AGENT_INFLIGHT_LIMIT`, `DEVICE_INFLIGHT_LIMIT` (429)

Client-side errors (no HTTP response): `REQUEST_TIMEOUT`, `NETWORK_ERROR`, `REDIRECT_REJECTED`,
`FINAL_ENDPOINT_MISMATCH`, `RESPONSE_TOO_LARGE`, `HTTP_<status>`.

## 6. MCP endpoint tool output (text returned to the model)

| Text prefix | Meaning |
|---|---|
| `S4_TASK_SUBMITTED task_id=<uuid> tool=<name> state=queued device_online=<bool>` | task accepted; **carry this `task_id`** into `s4_task_status` |
| `S4_TASK_SUCCESS task_id=… tool=… receipt_verified=true result={…}` | terminal success with verified receipt |
| `S4_TASK_FAILED task_id=… tool=… error_code=… receipt_verified=<bool>` | terminal failure (executor error code, e.g. `S4_VERSION_CONFLICT`) |
| `S4_TASK_PENDING task_id=… state=queued\|claimed\|running` | not finished yet — wait and poll the same `task_id` |
| `S4_TASK_CANCELLED …` / `S4_TASK_EXPIRED …` / `S4_TASK_UNKNOWN …` | terminal non-success states |
| `S4_TASK_ID_REQUIRED` / `BAD_TASK_ID` | missing or malformed explicit `task_id` |
| `S4_TASK_NOT_FOUND` | unknown `task_id` **or owned by another agent/device** |
| `S4_RECEIPT_INVALID` | the receipt did not verify — never trust the result |
| `S4_DEVICE_ONLINE …` / `S4_DEVICE_OFFLINE …` | synchronous `s4_device_status` output |

## 7. Environment variable contracts

### Relay (`src/relay/wrangler.toml` `[vars]`)

`RELAY_ENABLED` (`yes|no`), `S4_FILE_OPS_ENABLED` (`yes` enables `s4_*`), `WINDOW_DEADLINE_MS` (absolute Unix ms,
strictly > 0; a missing value makes the relay refuse all business traffic with `WINDOW_NOT_CONFIGURED`),
`ADMIN_KEY_ID`, `ADMIN_PUBLIC_KEY` (88 hex), `AUDIT_RETENTION_DAYS`, `AUDIT_MAX_ROWS`, `DAILY_TOTAL`,
`DAILY_DEVICE`, `DAILY_AGENT`, `DAILY_ADMIN`, `PER_MINUTE_TOTAL`, `ANOMALY_WARN`, `BASE_POLL_MS`,
`ONLINE_WINDOW_MS`, `ROTATION_GRACE_MS`, `REQUIRE_EXPLICIT_TASK_CANCEL`. Tests only: `TEST_MODE=yes`
(honours the `x-s3-test-now` header).

### MCP endpoint (site secrets)

`S1_SITE_OWNER_ID` (comma-separated list of platform user ids that match the `oai-authenticated-user-id` header;
fail-closed if empty), `S1_SITE_OWNER_EMAIL` (optional **single** e-mail compared case-insensitively with the
`oai-authenticated-user-email` header as an alternative owner proof), `S4_RELAY_URL` (bare `https://` origin), `S4_AGENT_ID`,
`S4_AGENT_PRIVATE_KEY` (hex PKCS#8, 64–200 hex, treat as secret), `S4_AGENT_KEY_VERSION` (default 1),
`S4_DEVICE_ID`, `S4_DEVICE_PUB` (88 hex), `S4_WINDOW_DEADLINE_MS` (`"0"` = no client-side expiry;
positive = absolute Unix ms after which the endpoint refuses with `S4_WINDOW_CLOSED`).

### Device agent (set by `device-runner.ps1` from `runner.config.json`)

`S3_RELAY_URL`, `S3_DEVICE_ID`, `S3_PRIVATE_KEY_FILE` (DPAPI cipher) or `S3_PRIVATE_KEY_HEX`,
`S3_KEY_VERSION`, `S3_WINDOW_DEADLINE_MS` (`0` = long-running), `S3_MAX_RUNTIME_MS`, `S3_CLEANUP_LEAD_MS`,
`S3_PENDING_RECEIPT_FILE`, `S4_FILE_OPS_ENABLED=yes`, `S4_READ_ROOTS`, `S4_WRITE_ROOTS` (`;`-separated absolute
Windows paths), `S4_MAX_READ_BYTES` (16384), `S4_MAX_WRITE_BYTES` (16384), `S4_MAX_SEARCH_RESULTS` (50),
`S4_MAX_SCAN_BYTES` (1048576), `S4_AUDIT_FILE`, `S4_HISTORY_DIR`, `S4_PROTECTED_DIRS`.

Command-line flags: `agent.mjs --once` (poll once then exit), `--allow-insecure-loopback` (tests only: accept
`http://127.0.0.1`). The runner never passes the loopback flag.
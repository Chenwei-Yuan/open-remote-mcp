# Architecture overview

Open Remote MCP is a **self-hosted, outbound-only** bridge that lets your own AI assistant reach files on
your own Windows PC. Nothing listens for inbound connections on the PC: the device agent polls the relay.

```mermaid
flowchart LR
    A["AI Assistant<br/>(ChatGPT / MCP client)"] -->|"HTTPS · owner identity"| B["MCP Endpoint<br/>(worker, 11 s4_* tools)"]
    B -->|"HTTPS · Ed25519 signed<br/>agent role"| C["HTTPS Relay<br/>(Cloudflare Worker + SQLite Durable Object)"]
    C -->|"task · polled by device"| D["Windows Agent<br/>(restricted local account,<br/>scheduled task runner)"]
    D -->|"allow-listed paths only<br/>+ version checks + history"| E["Authorized Files<br/>(read roots / write roots)"]
    E -->|"signed receipt<br/>(S3-RCPT1 / S4-RCPT2)"| D
    D -->|"receipt (Ed25519)"| C
    C -->|"task status + receipt"| B
    B -->|"verified result"| A
```

## Components

| Component | Directory | Runtime | Role |
|---|---|---|---|
| **MCP endpoint** | `src/mcp-server/` | Worker (ChatGPT Sites runtime) | Authenticates the site owner, exposes 11 `s4_*` MCP tools, submits signed tasks to the relay as the *agent*, polls explicit `task_id`s, **independently verifies** the device's Ed25519 receipt before returning a result |
| **HTTPS relay** | `src/relay/` | Cloudflare Worker + one SQLite Durable Object (`Coordinator`) | Authenticated task queue with leases, state machine, budgets, audit log, key registry (admin/agent/device), emergency stop, hard window deadline |
| **Shared protocol** | `src/relay/protocol.mjs`, `s4_task_schema.mjs`, `state_machine.mjs`, `budget_rules.mjs` | pure ES modules | Canonical signing strings, receipt formats, task payload schema, allowed state transitions, budget/polling policy. Imported by the relay, MCP endpoint, device agent and operator scripts |
| **Device agent** | `src/device-agent/` | Node.js 20+ on Windows | Polls the relay, validates the task locally, executes only `backend_ping` or `s4_*` file operations, signs receipts (success **and** failure), stores receipts durably until acknowledged |
| **File executor** | `src/file-executor/` | Node.js on Windows | Deny-by-default path containment, version-checked atomic create/update/append, history backup, audit log, read/search helpers |
| **Operator scripts** | `scripts/` | Node.js + PowerShell | Key generation, relay admin CLI, site env builder, device installer/runner/uninstaller, deployment verifier, public-tree scanner |

There is intentionally **no separate `src/protocol/` folder**: the protocol is shared verbatim by the relay and
the device agent (`src/relay/protocol.mjs`, `src/relay/s4_task_schema.mjs`) so there is a single source of truth.

## Request lifecycle (a file write through an AI assistant)

1. The assistant calls `s4_update` on the MCP endpoint with `path`, `text`, `expected_sha256`.
2. The endpoint checks the owner identity header, validates the payload against the shared schema, then POSTs a
   signed `task-submit` request to the relay (Ed25519, `S3REQ1` canonical string).
3. The relay authenticates the agent, enforces switches / deadline / budgets, inserts a `queued` task bound to
   one `agent_id → device_id` pair, and returns `task_id` (+ whether the device is currently online).
4. The endpoint returns `S4_TASK_SUBMITTED task_id=… tool=… state=… device_online=…` to the assistant.
5. The device agent (polling about every 30 s, `BASE_POLL_MS`) receives the task, re-validates it locally
   (schema, device id, lease expiry, tool allowlist), calls `device/start` to move the task to `running`, runs
   the executor, and sends back a signed receipt. The executor first writes the previous bytes to the restricted
   history folder, then atomically replaces the file.
6. The assistant polls `s4_task_status` with the **explicit** `task_id` (every 30–35 s, up to ~5–10 minutes).
7. The endpoint fetches the task, checks task id / device / tool binding, verifies the receipt signature against
   the pinned device public key, and only then reports `S4_TASK_SUCCESS … receipt_verified=true result={…}`
   (or `S4_TASK_FAILED … error_code=…` for a validly signed failure).

## Task state machine

```
queued ──► claimed ──► running ──► success
   │          │           │    └──► failed
   │          │           └──────► unknown ──(late, valid signed receipt)──► success | failed
   │          └──► unknown
   ├──► cancelled   (only while queued or claimed, by explicit task_id)
   └──► expired
```

- `claimed`/`running` never return to `queued`: a lease expiry moves them to `unknown`, never to a retry, so a
  write is never executed twice by the relay.
- A late signed receipt for the same lease can reconcile `unknown → success/failed`.
- Terminal states are idempotent with respect to duplicate receipts (`duplicate: true`).
- `cancelled` is refused once the device has started running (`CANCEL_NOT_SAFE_RUNNING`).

## Readiness and reliability model

- **Readiness of the relay** is decided by `GET /health` returning
  `relay_enabled === true && window_configured === true && window_closed === false` — an HTTP 200 from any
  business route is **not** readiness (`RELAY_DISABLED`, `WINDOW_NOT_CONFIGURED`, `WINDOW_CLOSED`,
  `EMERGENCY_STOP` are all returned as failures).
- **Device online** is a heartbeat window (`ONLINE_WINDOW_MS`, default 120 s) updated on every poll, and it is
  independent of task completion.
- **Polling** is bounded: the relay returns `poll_after_ms` (advisory, scaled from `BASE_POLL_MS` under budget
  pressure); the device agent adds backoff + jitter for network errors; the operator tooling polls task status
  at ≥ 5 s by default.
- **Budgets**: application-level daily counters per role/key and a global per-minute counter; exceeding them
  returns `429` with `DEVICE_BUDGET` / `AGENT_BUDGET` / `MINUTE_BUDGET` / `DAILY_TOTAL_BUDGET` / `BUDGET_EXHAUSTED`.
  These are application budgets; they cannot stop a third party from consuming the platform's own free-tier
  quota with invalid traffic.
- **Failure recovery**: receipts not acknowledged by the relay are persisted on the device
  (`S3_PENDING_RECEIPT_FILE`) and re-sent on the next cycle; a timeout in the assistant *never* means the write
  failed — query the same `task_id` again.

## Trust boundaries

| Boundary | Authentication | Notes |
|---|---|---|
| Assistant → MCP endpoint | Hosting-platform owner identity (`oai-authenticated-user-id` / `oai-authenticated-user-email`) — fail-closed | Only the site owner(s) configured in `S1_SITE_OWNER_ID` are allowed |
| MCP endpoint → relay | Ed25519 agent key (`x-s3-role: agent`) | Endpoint holds the agent private key in platform secrets |
| Device agent → relay | Ed25519 device key (`x-s3-role: device`) | Private key DPAPI-wrapped for the restricted local account; public key pinned in `S4_DEVICE_PUB` |
| Operator → relay | Ed25519 admin key (`x-s3-role: admin`) | Used only by `scripts/configure/relay-admin.mjs` from your machine |
| Device agent → files | OS account + process ACLs + executor path rules | See [file operations](file-operations.md) and [threat model](../security/threat-model.md) |
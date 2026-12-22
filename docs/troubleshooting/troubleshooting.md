# Troubleshooting knowledge base

Formatted so an AI agent can look up a symptom and act. Every entry has: **Symptom / Likely cause / Check /
Fix / Verify / Stop condition**. All checks are read-only unless stated. Use synthetic files only.

---

### T01 — Relay answers HTTP 200 on `/health`, but every task fails or `verify-deployment health` is `ok:false`

- **Symptom:** `GET /health` returns 200 with `ok:true`, yet `task-submit` returns 503, or the assistant never gets a task id.
- **Likely cause:** HTTP 200 is not readiness. `relay_enabled=false` (`RELAY_ENABLED` ≠ `"yes"`), or `window_configured=false` (`WINDOW_DEADLINE_MS` missing), or `window_closed=true` (deadline passed).
- **Check:** `node scripts/verify/verify-deployment.mjs health --relay <R> --agent-id <A> --agent-key-file secrets\agent-key.json --device-id <D> --device-public-key <P>` → read `ok`, `health.relay_enabled`, `health.window_configured`, `health.window_closed`, `error`.
- **Fix:** set `RELAY_ENABLED="yes"` / a future `WINDOW_DEADLINE_MS` in `src/relay/wrangler.toml` and `npx wrangler deploy --config src/relay/wrangler.toml`.
- **Verify:** command above returns exit 0 and `"ok":true`.
- **Stop if:** you cannot deploy to the intended Cloudflare account (wrong account / asks for payment) → ask the owner.

### T02 — `503 RELAY_DISABLED` / `503 WINDOW_NOT_CONFIGURED` / `503 WINDOW_CLOSED` / `503 EMERGENCY_STOP`

- **Symptom:** JSON error code from any `/v1/*` route.
- **Likely cause:** master switch off; deadline var missing/invalid; deadline passed; admin turned on the kill switch.
- **Check:** `relay-admin.mjs overview --relay <R>` (shows `emergency_stop`), `/health` flags.
- **Fix:** `emergency-stop --off`, fix `wrangler.toml` vars and redeploy. **Only the owner may re-open after an emergency stop.**
- **Verify:** health `ok:true`; `relay-admin.mjs overview` shows `emergency_stop:false`.
- **Stop if:** the kill switch was turned on by someone other than you → do not touch; report.

### T03 — Device registered, but `register-agent` fails

- **Symptom:** `relay-admin.mjs register-agent` exits 1: `ALREADY_REGISTERED_USE_ROTATE`, `409`, `BAD_PUBLIC_KEY`, `AGENT_REVOKED_REREGISTER_REQUIRED`.
- **Likely cause:** same `agent_id` exists with a different key (e.g. `generate-keys.mjs --force` was re-run) → need `--rotate`; or the previous agent was revoked → need `--reregister`; or the public key is not the 88-hex value from `agent-key.json` (`public_key_hex`, not `private_key_hex`).
- **Check:** `relay-admin.mjs overview --relay <R>` → `agents[]` shows `agent_id`, `key_version`, `status`; compare with `secrets/agent-key.json`.
- **Fix:** rotate: `register-agent --agent-id <A> --public-key <pub> --rotate`; then update `S4_AGENT_KEY_VERSION` in the site secrets to the returned `key_version` and republish/refresh the endpoint env. Revoked: add `--reregister` (key_version increments).
- **Verify:** `overview` shows `status:"active"` and the expected `key_version`; `verify-deployment.mjs device` returns `online:true` (the device-status call authenticates as the agent).
- **Stop if:** the agent key you hold does not match either the registered key or the site secret — decide with the owner which identity is canonical; never blindly overwrite.

### T04 — `DEVICE_NOT_ACTIVE` / `TASK_NOT_FOUND` on task submission or status

- **Symptom:** task-submit `404 DEVICE_NOT_ACTIVE`; or status `404 TASK_NOT_FOUND`; or assistant says "task not found" for a task id it got minutes ago.
- **Likely cause:** device id typo or not registered/revoked; task id from another agent/device (e.g. a different chat/site) or a mistyped id; relay storage was reset (redeploy/new DO).
- **Check:** `relay-admin.mjs overview` → `devices[]` contains `device_id` with `status:"active"`;
  `verify-deployment.mjs device --device-id <D> ...` → `online`.
- **Fix:** `register-device` with the exact `device_public_key_hex` printed by the installer (use `--rotate` if the key changed, `--reregister` if revoked). For a lost task id: never guess; if the assistant lost the id, submit a **read-only** op again — for writes, first read the file to see whether the write landed.
- **Verify:** `verify-deployment.mjs ping ...` returns `ok:true, receipt_verified:true`.
- **Stop if:** `overview` shows the device revoked unexpectedly → do not re-register without the owner.

### T05 — Task "fails" although the device is healthy (premature verdict)

- **Symptom:** assistant says "task failed / timed out", but `s4_task_status` with the same id shortly after returns `S4_TASK_SUCCESS`.
- **Likely cause:** the assistant polled too fast (a few seconds apart) and gave up while the status was still `queued` (device polls every ~30 s). ChatGPT may query 6 times in a few seconds and conclude "not done".
- **Check:** `node scripts/verify/verify-deployment.mjs task --task-id <uuid> --relay <R> ...` (read-only; returns the real terminal state + `receipt_verified`).
- **Fix:** tell the assistant: "use the original task_id, wait ~30 s between polls (up to ~10 tries / 5 min); only `S4_TASK_SUCCESS … receipt_verified=true` counts". Never resubmit the task.
- **Verify:** `verify-deployment.mjs task` → `status:"success"`, `receipt_verified:true`.
- **Stop if:** after 5+ minutes the task is still `queued` → go to T06/T07 (device not polling).

### T06 — Device never becomes `online`

- **Symptom:** `verify-deployment.mjs device` returns `online:false`, `state:"offline"`, `DEVICE_OFFLINE_TIMEOUT`.
- **Likely cause (in order):** runner not running (task disabled / STOP file / reboot); agent account disabled; proxy not started (`runner.config.json.proxy`) so the agent cannot reach the internet; wrong relay URL; system clock far off (signature timestamp rejected); device key not registered / rotated without update.
- **Check (on the PC):**
  ```powershell
  Get-Content "C:\ProgramData\OpenRemoteMCP\state\runner.status.json"
  Get-Content "C:\ProgramData\OpenRemoteMCP\logs\runner.log" -Tail 30
  Get-Content "C:\ProgramData\OpenRemoteMCP\logs\device_agent.log" -Tail 40
  Get-ScheduledTask -TaskName OpenRemoteMCP-Runner | Select-Object State
  Test-Path "C:\ProgramData\OpenRemoteMCP\state\STOP"
  Get-LocalUser OpenRemoteMCPAgent | Select-Object Enabled
  ```
  Look for `runner_error`, `device_identity_unavailable`, `UNAUTHORIZED`, `HTTP 5xx`, `NETWORK_ERROR`, timeouts.
- **Fix:** remove `STOP` + `Enable-ScheduledTask` + `Start-ScheduledTask` (or run `scripts\uninstall\resume.ps1`); if the config `proxy` is set, start the proxy first — or clear `proxy` if you don't need one; re-check the relay URL in `runner.config.json`; if the key was rotated, register the new device key. Reboot test: after `Restart-Computer`, the scheduled task starts the runner 30 s after boot — if it doesn't, check the task history and Event Log.
- **Verify:** `verify-deployment.mjs device --wait 120` → `online:true`; `runner.status.json` shows `"state":"running"`.
- **Stop if:** the identity cipher cannot be decrypted and the only fix is a reinstall (which regenerates the device key) → do it, but note the device must be re-registered with `--rotate`.

### T07 — Agent log shows `UNAUTHORIZED`, `REPLAY`, `DEVICE_REVOKED…`, `CLOCK_ROLLBACK`

- **Symptom:** every poll is rejected.
- **Likely cause:** device public key on the relay ≠ key in `device-public.json` (e.g. after reinstall); device revoked; PC clock wrong by more than the tolerance.
- **Check:** compare `C:\ProgramData\OpenRemoteMCP\keys\device-public.json` → `public_key_hex` with `relay-admin.mjs overview` (`devices[].key_version`) and with `S4_DEVICE_PUB` in the site secrets — **all three must match**.
- **Fix:** sync Windows time (`w32tm /resync` in an elevated shell); register the current key with `--rotate`; update `S4_DEVICE_PUB` in the site secrets and republish.
- **Verify:** `verify-deployment.mjs device` online; `ping` success with `receipt_verified:true`.
- **Stop if:** the keys mismatch in a way you cannot explain (possible tampering) → revoke the device and tell the owner.

### T08 — `S4_RECEIPT_INVALID` / `receipt_verified:false`

- **Symptom:** task terminal, but the endpoint refuses the result.
- **Likely cause:** `S4_DEVICE_PUB` in the site secrets does not match the device that signed (after rotation/reinstall); or result tampered/truncated.
- **Check:** `verify-deployment.mjs task --task-id <uuid>` → `receipt_verified`, `receipt_reason`.
- **Fix:** put the correct device public key in the site env (`build-site-env.mjs` → update secret → republish). Do **not** accept the unverified result.
- **Verify:** new `ping` → `receipt_verified:true`.
- **Stop if:** the same key still fails verification → treat as integrity incident, revoke the device.

### T09 — `429` rate limit / budget codes

- **Symptom:** `MINUTE_BUDGET`, `AGENT_BUDGET`, `DEVICE_BUDGET`, `DAILY_TOTAL_BUDGET`, `BUDGET_EXHAUSTED`, `AGENT_INFLIGHT_LIMIT`, `DEVICE_INFLIGHT_LIMIT`.
- **Likely cause:** polling faster than `poll_after_ms`, many tasks in flight, or the daily application budget for this role is exhausted.
- **Check:** `relay-admin.mjs budget --relay <R>` → `totals`, `minute.used`, `pressure`.
- **Fix:** wait until the minute bucket resets (~60 s) and poll at ≥ 30 s for the assistant / ≥ 5 s for scripts; reduce in-flight tasks. Do **not** raise budgets or buy a paid plan on your own.
- **Verify:** next request returns 200.
- **Stop if:** budgets are exhausted for the day → stop; resume the next UTC day or ask the owner about raising `DAILY_*` deliberately.

### T10 — Duplicate / repeated writes

- **Symptom:** `S4_ALREADY_EXISTS` on `s4_create`, `S4_VERSION_CONFLICT` on update/append, or `idempotency` errors (`409 IDEMPOTENCY_CONFLICT`).
- **Likely cause:** the assistant resubmitted a write because the first one seemed stuck (it usually was not); or two chats are editing the same file; or content changed between read and write.
- **Check:** read the file (`s4_read`) and compare its `sha256` with what you expected; `verify-deployment.mjs task --task-id <first-id>` shows the real outcome of the first attempt.
- **Fix:** never resubmit blindly. Continue from the current file state: get a fresh `sha256` via `s4_read`, then issue a new `s4_update` with the new `expected_sha256`. `IDEMPOTENCY_CONFLICT` means the same `client_request_id` was reused with different content — generate a new request id.
- **Verify:** `S4_TASK_SUCCESS` + history entry (`history_saved:true`) and the read-back content matches.
- **Stop if:** two writers keep conflicting → stop the second writer / tell the owner.

### T11 — Mobile or project chat says "no connector / no tools", web works

- **Symptom:** `当前会话没有可调用的 Open Remote MCP 工具接口` (or similar) on the phone; web chat lists the 11 tools.
- **Likely cause:** that conversation does not have the connector enabled — tool visibility differs per client/chat type; not a server error.
- **Check (read-only):** web chat → connector settings show the connector and 11 tools; the site is reachable (open `https://<your-site>/` → info page).
- **Fix:** mobile: same account → in the chat tap `+` / tools → select `Open Remote MCP` (or start a new chat and `@` the connector first). Project chat: enable the connector for that project's chats too.
- **Verify:** in that chat, `s4_device_status` returns `S4_DEVICE_ONLINE …`.
- **Stop if:** the connector is visible but returns 403 for every call → owner id mismatch (see T12).

### T12 — HTTP 403 `Forbidden` from `/mcp`

- **Symptom:** assistant gets 403 JSON-RPC error `-32001 Forbidden`.
- **Likely cause:** `S1_SITE_OWNER_ID` / `S1_SITE_OWNER_EMAIL` do not match the identity the platform injects; or env not saved/published.
- **Check:** call legacy `ping` tool (not listed in `tools/list` but accepted by `tools/call`) → `OPEN_REMOTE_MCP_OK owner_id_fp=<len>:<sha16>`; compute `sha256(uid).slice(0,16)` for your candidate id and compare. Simpler: set `S1_SITE_OWNER_EMAIL` to your account e-mail (single address), republish, retry.
- **Fix:** update `S1_SITE_OWNER_ID` / e-mail in the site env and publish a new version. Note the owner id is **site-scoped** (differs per site).
- **Verify:** `ping` returns `OPEN_REMOTE_MCP_OK …`; `tools/list` returns 11 tools.
- **Stop if:** the platform does not inject any identity header (no `owner_id_fp=none`) → wrong hosting surface; stop.

### T13 — Endpoint returns `S4_WINDOW_CLOSED` (or `S4_* 未配置` messages)

- **Symptom:** tool answer `S4_WINDOW_CLOSED` or `S4_RELAY_URL 未配置` / `S4_AGENT_ID … 格式不符`.
- **Likely cause:** `S4_WINDOW_DEADLINE_MS` is a positive ms timestamp in the past; or a required env var is missing/malformed in the site.
- **Check:** compare `secrets/site-env.json` names against the table in [protocol.md §7](../architecture/protocol.md).
- **Fix:** set `S4_WINDOW_DEADLINE_MS="0"` (long-running) or a future timestamp; fix the env values; republish.
- **Verify:** `s4_device_status` returns `S4_DEVICE_ONLINE …`.
- **Stop if:** you cannot edit the site env without the owner's account.

### T14 — Installer (`install-device.ps1`) fails

| Error / last JSON `error` | Meaning | Action |
|---|---|---|
| `ADMIN_REQUIRED` | not elevated | re-run in an administrator PowerShell (or `-DryRun` to only validate) |
| `NODE_NOT_FOUND` / `NODE_TOO_OLD` | Node.js < 20 or not on PATH | install Node.js 20+ LTS and reopen the shell |
| `READ_ROOTS_REQUIRED` / `READ_ROOT_MUST_NOT_BE_A_DRIVE_ROOT` / `_MUST_NOT_TARGET_WINDOWS_DIR` | unsafe or empty roots | choose explicit folders (e.g. `C:\OpenRemoteMCPSandbox\read`) |
| `AUTHORIZED_ROOT_NOT_FOUND` | folder missing | create the synthetic folder first |
| `RESTRICTED_ACCOUNT_IS_ADMIN` | chosen account is an admin | use a fresh non-admin name (default `OpenRemoteMCPAgent`) |
| `RELAY_URL_MUST_BE_A_BARE_HTTPS_ORIGIN` | URL has path/query/http | use `https://<name>.<sub>.workers.dev` |
| `DEVICE_ID_INVALID` | id format | `^[a-z0-9][a-z0-9-]{2,39}$`, e.g. `win-home-01` |
| `ICACLS_SETUP_FAILED` | ACL step failed | inspect `icacls <InstallDir>`; rerun; do not weaken ACLs to "make it work" |
| `DEVICE_IDENTITY_LOAD_FAILED` / `DEVICE_CIPHER_NOT_DPAPI_WRAPPED` | identity round trip failed | read step 4 logs; rerun installer (rotates identity) |
| `RUNNER_NOT_RUNNING` | runner started but status never became `running` | read `logs\runner.log` and `logs\device_agent.log` (T06) |

- **Verify:** last stdout line `{"ok":true,…,"runner_running":true}` and `runner.status.json` shows `"state":"running"`.
- **Stop if:** ACL/DPAPI/account errors persist and the only "fix" would be granting admin or disabling ACLs → stop and report.

### T15 — `S4_PATH_OUTSIDE_ALLOWED_ROOTS` / `S4_SENSITIVE_PATH_BLOCKED` / `S4_PATH_TRAVERSAL_REJECTED`

- **Symptom:** read/list/write rejected although the file exists.
- **Likely cause:** path not inside `read_roots` / `write_roots` (typo, different drive letter, 8.3 name, forward slashes, symlinked/junctioned folder); write attempted on a read-only device (`write_roots` empty); path contains `.git`, `.env`, key files, the install dir, or a reparse point.
- **Check:** `runner.config.json` → `read_roots`, `write_roots`, `protected_dirs`; `s4_list` on the parent folder to see the exact accepted spelling.
- **Fix:** use the exact absolute path under an allowed root; to grant a new folder, re-run the installer with the extra root (remember: read-only stays the default) and re-run acceptance on synthetic files. **Never** add a drive root or your whole profile.
- **Verify:** the same op succeeds on a synthetic file in the root.
- **Stop if:** the user asks to "just allow C:\" → refuse and explain.

### T16 — `S4_VERSION_CONFLICT` / `S4_ALREADY_EXISTS` in the round-trip test

- **Symptom:** `verify-deployment.mjs roundtrip` fails at `update` or `negative-*`.
- **Likely cause:** only genuine conflicts should appear in the **negative** steps (expected). If a *positive* step returns them: the device returned a partial read (file larger than `max_bytes` → `sha256` of the prefix), another process modified the file, or a previous round-trip file with the same name exists (names include a timestamp; unlikely).
- **Check:** `s4_read` the file, compare `size`/`sha256` with the tool outputs in `steps[]`.
- **Fix:** re-read then update with the fresh hash; ensure nothing else writes to the test folder.
- **Verify:** round-trip passes with `steps[].ok === true`.
- **Stop if:** conflicts occur on a file nobody else touches → collect the audit log and stop.

### T17 — `WRITE` operations fail with `S4_PATH_OUTSIDE_ALLOWED_WRITE_ROOTS` although `read_roots` contains the folder

- **Symptom:** reads work, writes rejected.
- **Likely cause:** the device is **read-only** (`-WriteRoots` was empty; `runner.config.json.write_roots == ""`).
- **Check:** `Get-Content "C:\ProgramData\OpenRemoteMCP\state\runner.config.json" | ConvertFrom-Json | Select-Object read_roots,write_roots`.
- **Fix:** only after the owner explicitly approves: re-run the installer with the same read roots plus `-WriteRoots "<folder>"` (reinstall regenerates the device identity → re-register with `--rotate`), then grant the agent account Modify ACL on that folder.
- **Verify:** round-trip passes; `install-result.json` shows `"mode":"read-write"`.
- **Stop if:** the write root would be a whole drive, the user profile, or a folder with irreplaceable data → refuse.

### T18 — `scripts/verify/verify-local.mjs` or tests fail after a change

- **Check:** `node tests/run-all.mjs --only <suite>`; read `tests/.reports/fail-<suite>.log`.
- **Common causes:** `miniflare` not installed (`npm ci`), Node < 20, Windows path assumptions when running on Linux (some suites require Windows), leftover temp files, a port/process from a previous run.
- **Fix:** `npm ci`, Node 22 LTS, rerun; do not edit tests to make them pass unless the expectation is genuinely wrong (and say so).
- **Verify:** `node scripts/verify/verify-local.mjs` → `{"suite":"verify-local","ok":true,…}`.
- **Stop if:** failures point at a security check → never weaken the check.

### T19 — First request after a PC reboot fails / agent offline for a minute

- **Likely cause:** by design the runner starts 30 s after boot (`AtStartup` + `PT30S` delay); the proxy may also need to start first.
- **Fix:** wait ~1 min and re-check `device-status`. If the proxy is required and auto-starts later, either delay the agent or use a proxy-less network.
- **Verify:** `verify-deployment.mjs device` online.
- **Stop if:** the task stays offline after 3 minutes → T06.

### T20 — "It works on the web but the phone never gets a receipt / query returns another task"

- **Symptom:** status shows a task that belongs to a different request.
- **Likely cause:** using the legacy "latest task" endpoint or reusing a `task_id` from another chat. The MCP endpoint only accepts explicit `task_id`; `s4_task_status` also checks the optional `tool` argument.
- **Fix:** always pass the `task_id` returned by `S4_TASK_SUBMITTED`; never call status without one.
- **Verify:** `task_id` in the status reply equals the one you submitted.
- **Stop if:** the endpoint returns a different `task_id` than requested → integrity bug; stop and report.
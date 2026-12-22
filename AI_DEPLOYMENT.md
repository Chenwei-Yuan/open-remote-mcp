# Open Remote MCP — English AI Deployment Guide (task book for an executing AI)

> **This file is not a tutorial to be read line by line by a human. It is a complete task book to hand to an AI
> that can run commands.**
> How to use: give this file (or the whole repository) to Codex, Claude Code, or any coding agent with local
> terminal access, and say:
> **"Deploy Open Remote MCP by following `AI_DEPLOYMENT.md`. Stop and tell me only at the steps that only I can do."**
>
> - Applies to version `1.0.0-preview.1` (Preview).
> - Verified platform: **Windows 10/11 x64** (PowerShell 5.1+, Node.js 20+, tested on Node 22),
>   Cloudflare Workers (free plan + SQLite Durable Object), a private ChatGPT Sites site + custom connector.
>   Other operating systems and other MCP clients are **untested and must not be claimed as supported**.
> - Equivalent Chinese version: `AI_DEPLOYMENT.zh-CN.md`.
>
> "One-click" means: you hand this whole task book to the AI and it checks, installs, configures and verifies
> automatically. It **does not** mean skipping the account sign-ins, authorisations, one-time administrator
> elevation and security approvals that only the user can give.

---

## 1. Your role and single objective

You are the **deployment execution agent**. Your only objective is to deploy Open Remote MCP on the user's own
computer and the user's own accounts until acceptance phases A–F have all passed **with real evidence**, and the
user can reach the folders they authorised on their PC from their own AI assistant. Then deliver the report in
§12 and **stop**.

You are not the developer. Do not rewrite code, add features, change the architecture or substitute another
implementation. The code in this repository has already passed its offline suites; your job is to deploy it and
verify it for real.

If you have not read the repository's detailed docs, consult them only when needed (do not read everything up front):

| When you need | Read |
|---|---|
| Relay deployment details | `docs/deployment/cloudflare-relay.md` |
| Windows device details | `docs/deployment/windows.md` |
| MCP endpoint and ChatGPT connector | `docs/deployment/mcp-endpoint.md` |
| Architecture and protocol | `docs/architecture/overview.md`, `protocol.md`, `file-operations.md` |
| Troubleshooting | `docs/troubleshooting/troubleshooting.md` (T01–T20) |
| Security boundaries | `SECURITY.md`, `docs/security/threat-model.md` |

---

## 2. Hard rules and stop conditions (never violate)

1. **Touch only what you must.** Operate only inside the repository folder, `src/relay/wrangler.toml`,
   `secrets/`, the synthetic sandbox (default `C:\OpenRemoteMCPSandbox\`), the install directory (default
   `C:\ProgramData\OpenRemoteMCP`) and the user's own Cloudflare / ChatGPT accounts. Do not modify other user
   files and do not disturb any existing deployment or production service.
2. **Default deny, default read-only, least privilege.** Never make a write root the whole drive, the user
   profile, Desktop, Documents root or any system folder; never add the agent account to Administrators; never
   loosen `<InstallDir>` ACLs; never disable DPAPI, signed receipts, version checks, history backup, the
   `RELAY_ENABLED` gate or the window deadline.
3. **No spending, no silent upgrades.** Do not buy servers/domains, enable paid APIs, upgrade plans or add a
   payment method. If a step says you need to pay or the account is not eligible: **stop that phase**, record the
   symptom, report to the user and wait.
4. **Never fake, never substitute.** Evidence must be real tool output, real signed receipts
   (`receipt_verified=true`) and real content checks (SHA-256 / byte counts). "Code is written", "test files
   generated" or "AI self-assessment passed" are not acceptance. Do not invent command output or present plans
   as results.
5. **Private keys never leave the machine.** Never print, echo, paste, log or report any `private_key_hex`,
   account password, DPAPI cipher or Cloudflare API token. Only public keys (`public_key_hex`) and IDs may appear
   in the report.
6. **Synthetic files only for tests.** Do every acceptance step under `C:\OpenRemoteMCPSandbox\` (e.g.
   `hello.txt`). Never run write/update/append/restore tests against the user's real business data.
7. **Stop when only a human can act.** Browser OAuth logins (`wrangler login`), ChatGPT/Codex account sign-in,
   UAC elevation, security approvals and spending decisions: give exact copy-pasteable commands or click paths,
   wait until the user replies "done", then continue.
8. **Pause when unsure.** Unknown environment, docs and behaviour disagree, two failed fix attempts, suspicious
   data access or any cost prompt: stop and report. Do not keep guessing.
9. **Stop at the finish line.** Once A–F pass, write the report and end. Do not add features, rewrite docs or
   tidy unrelated files.

---

## 3. Environment discovery (do this first, before changing anything)

In PowerShell at the repository root, run the following and record the results for the report table. **Read-only
commands; change nothing.**

```powershell
# OS and privilege
[System.Environment]::OSVersion.VersionString
$PSVersionTable.PSVersion.ToString()
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)   # True = elevated

# Runtime and tools
node -v ; npm -v ; git --version
(Get-Command node).Source ; (Get-Command npx -ErrorAction SilentlyContinue).Source
npx wrangler --version

# Network and proxy (record; only treat as "needs a proxy" if the machine really cannot reach the Internet directly)
$env:HTTP_PROXY ; $env:HTTPS_PROXY ; [System.Net.WebRequest]::DefaultWebProxy.GetProxy("https://api.cloudflare.com")

# Existing deployment? Avoid clashing with existing services
Test-Path "C:\ProgramData\OpenRemoteMCP"
Get-ScheduledTask -TaskName "OpenRemoteMCP-Runner" -ErrorAction SilentlyContinue | Select-Object TaskName,State
Test-Path ".\secrets"
git status --porcelain
```

Decision rules:

| Item | Requirement | If not met |
|---|---|---|
| OS | Windows 10/11 x64 | **Stop**: the device side only supports and was only verified on Windows. Do not "adapt by analogy" on macOS/Linux |
| PowerShell | 5.1 or later (`powershell` or `pwsh`) | Stop and report |
| Node.js | ≥ 20 (22 LTS recommended); `node`/`npm`/`npx` on PATH | Guide the user to install Node 22 LTS (official site, LTS, free), then re-check |
| Administrator | Needed **only** for installing the device side and for device-side emergency stop/resume/uninstall; everything else runs as a normal user | Ask the user to elevate at phase 3 (§5) |
| Proxy | If proxy variables exist and a direct request to `https://api.cloudflare.com` fails, record "needs proxy" | Pass `HTTPS_PROXY`/`HTTP_PROXY` to wrangler during relay deployment; pass `-Proxy` to the device installer. **Note**: the local proxy program must be running; after a reboot it may not be up yet (see T19 / T06) |
| Ports | This design **opens no inbound port** (the device only dials out on 443) | Nothing to check or open |
| Existing `C:\ProgramData\OpenRemoteMCP` or scheduled task | The device side was installed before | **Do not overwrite.** Report to the user and ask whether to upgrade/reinstall (rotates device identity; requires `register-device --rotate`) or abandon. Stay at phase 0 until the user decides |
| `secrets/` already exists | Keys were generated before | **Do not overwrite** unless the user explicitly asks to rotate. Reuse the files; check that `admin-key.json`'s `public_key_hex` equals `ADMIN_PUBLIC_KEY` in `wrangler.toml` |

Put the outputs into an "Environment" table in the report.

---

## 4. Accounts and free resources

### 4.1 Cloudflare (hosts the HTTPS relay)

1. Run `npx wrangler whoami`.
   - Logged in → record account name/ID (the account ID is not a secret; the report may show only the name).
   - Not logged in → ask **the user** to run `npx wrangler login` in their terminal (official Cloudflare OAuth in
     the browser). Give the exact command, wait for confirmation, then re-check with `npx wrangler whoami`. Never
     ask for or record a Global API Key.
2. Confirm the account can host the target: **1 Worker + 1 SQLite-class Durable Object** (`new_sqlite_classes`).
   If `wrangler deploy` says SQLite Durable Objects are unavailable or asks for a plan upgrade → **stop**. Do not
   click any "upgrade" or "add payment method"; report to the user.
3. **Never claim anything is free forever.** Free quotas, whether SQLite Durable Objects are included in the free
   plan, and request/storage limits are decided by Cloudflare and can change. Before deploying, check the current
   official pricing/docs page once; state "checked on <date> + conclusion" in the report. You may tell the user
   that the template's default budgets (`DAILY_TOTAL 8000`, `PER_MINUTE_TOTAL 60`, 30 s polling) sit well below
   typical free allowances — but that is engineering headroom, not a promise about the provider's terms.

### 4.2 ChatGPT account (hosts the MCP endpoint and acts as the assistant)

1. In the verified prototype the endpoint lived on a **private ChatGPT Sites site** owned by one person and
   reachable only by that person's ChatGPT account, connected via a ChatGPT custom connector (Settings →
   Connectors/Apps → Developer mode if required → Add custom connector). Availability depends on the user's plan
   and client — **go by what the user's account actually shows**.
2. The user must confirm two things by looking at their own account (do not guess):
   - the Connectors / Apps (or Developer mode → custom connector) entry exists;
   - the account/Codex client can create a private Sites project (official Sites workflow).
3. If either is missing → **do not fake an endpoint** (do not host it on a public third-party service or a
   public page without auth). Mark phases D–F as `BLOCKED: platform capability not available` in the report;
   A–C must still be completed.
4. If you (the AI) have the platform's official publishing capability (e.g. you run inside a Codex environment
   that can drive the official Sites workflow) and the user is signed in there and has authorised it, publish the
   private site per `docs/deployment/mcp-endpoint.md` §4. Otherwise hand exact step-by-step instructions to the
   user. Follow the platform's **current official** instructions for button names — do not copy names that may
   have changed.

### 4.3 Cost red lines (repeated on purpose)

Do not: buy servers/VPS/domains, enable any paid API, turn on pay-as-you-go, upgrade plans, add payment methods,
or buy a third-party "remote MCP" service. If any such prompt appears → stop → report → wait for the user.

---

## 5. Automatic deployment (phases in order, each with a gate)

> Conventions: all commands run at the **repository root** in **PowerShell**. `$R` is your relay origin (obtained
> after deployment). Every script's result is judged by the `ok` field of the JSON on its last stdout line
> (`ok === true` = pass) and exit code 0.

Placeholders (replace with real values while deploying; use the same names in the report):

| Placeholder | Meaning | Example |
|---|---|---|
| `<relay-url>` | Obtained after deploying the relay | `https://open-remote-mcp-relay.<your-subdomain>.workers.dev` |
| `<device-id>` | Device id, regex `^[a-z0-9][a-z0-9-]{2,39}$` | `win-home-01` |
| `<agent-id>` | Agent id | `my-agent-01` |
| `<admin-id>` | Admin key id (equals `key_id` in `admin-key.json`) | `admin-1` |
| `<sandbox>` | Synthetic test folder | `C:\OpenRemoteMCPSandbox` (with `read`, `write`) |
| `<install-dir>` | Device install dir | `C:\ProgramData\OpenRemoteMCP` |
| `<account>` | Restricted local account | `OpenRemoteMCPAgent` |

### Phase 0 — Baseline: dependencies and offline acceptance (gate A + offline part of B)

```powershell
npm ci
node scripts/verify/verify-local.mjs      # build --check, validate-artifact, then all 14 offline suites
node scripts/verify/scan-public-tree.mjs  # expect last line: scan clean: N files, 0 findings
```

Pass criteria: `verify-local.mjs` exits 0 with `all_ok:true` (8 unit + 6 integration suites all PASS); the scan
prints `0 findings`. **Record `tests/.reports/manifest.json` as evidence E-A/B.**
If it fails → see T18. Do not modify tests to make them pass. If you would have to modify source code at this
offline stage, **stop and report** (that is beyond a deployment agent's authority).

### Phase 1 — Generate keys (local, once)

```powershell
node scripts/configure/generate-keys.mjs --out-dir secrets --admin-id admin-1 --agent-id my-agent-01
```

- The stdout JSON contains `admin.key_id`, `admin.public_key_hex` (88 hex chars), `agent.agent_id`,
  `agent.public_key_hex`. **No private key is printed** (they are written only to `secrets\admin-key.json` and
  `secrets\agent-key.json`).
- Do not `Get-Content` those two key files; do not pass `--force` unless the user asks to rotate. `secrets/` is
  already in `.gitignore`.
- Record `ADMIN_PUB_KEY`, `AGENT_PUB_KEY`, `ADMIN_ID=admin-1`, `AGENT_ID=my-agent-01`.

### Phase 2 — Deploy the HTTPS relay (disabled first)

1. Check `src/relay/wrangler.toml` (it is the placeholder template; if it was deleted, restore it with
   `Copy-Item examples\relay\wrangler.toml.example src\relay\wrangler.toml`) and set:

   | Setting | Value |
   |---|---|
   | `name` | Globally unique Worker name; if deploy reports a clash, use `open-remote-mcp-relay-<4 random chars>` |
   | `ADMIN_KEY_ID` | `admin-1` |
   | `ADMIN_PUBLIC_KEY` | `admin.public_key_hex` from phase 1 (88 hex) |
   | `RELAY_ENABLED` | **keep `"no"`** |
   | `WINDOW_DEADLINE_MS` | Absolute Unix-ms hard deadline. For a trial: `[DateTimeOffset]::UtcNow.AddDays(3).ToUnixTimeMilliseconds()`; for longer use, move it out later (e.g. `1893456000000` = 2030-01-01). After it, every business route returns `WINDOW_CLOSED` |
   | `S4_FILE_OPS_ENABLED` | `"yes"` |
   | Budgets/polling | Keep template defaults: `DAILY_TOTAL 8000`, `DAILY_DEVICE 5000`, `DAILY_AGENT 2000`, `DAILY_ADMIN 200`, `PER_MINUTE_TOTAL 60`, `BASE_POLL_MS 30000`, `ONLINE_WINDOW_MS 120000`, `REQUIRE_EXPLICIT_TASK_CANCEL "1"` |

   If the network needs a proxy: `$env:HTTPS_PROXY="http://127.0.0.1:<port>"` (the user's actual proxy port), for
   this shell session only.

2. Deploy:

   ```powershell
   npx wrangler deploy --config src/relay/wrangler.toml
   ```

   Take the Worker URL from the output: `$R = "https://<name>.<subdomain>.workers.dev"`.
   If it says you are not logged in → go back to 4.1 and have the user run `npx wrangler login`.

3. First check (the relay should now be "configured but not enabled"):

   ```powershell
   Invoke-RestMethod "$R/health" | ConvertTo-Json
   ```

   Expect `ok: true`, `relay_enabled: false`, `window_configured: true`, `window_closed: false`.
   Record as evidence E-C1. **Note: HTTP 200 from `/health` does not mean ready** — only the three flags above do
   (see §7).

### Phase 3 — Install the Windows device side (needs user elevation; synthetic sandbox first)

1. Create synthetic sandbox files (only under `C:\OpenRemoteMCPSandbox`; **never** the user's real folders):

   ```powershell
   New-Item -ItemType Directory -Force "C:\OpenRemoteMCPSandbox\read","C:\OpenRemoteMCPSandbox\write" | Out-Null
   Set-Content -Path "C:\OpenRemoteMCPSandbox\read\hello.txt" -Value "hello from open-remote-mcp" -Encoding UTF8 -NoNewline
   Set-Content -Path "C:\OpenRemoteMCPSandbox\read\notes.md" -Value "# synthetic`r`nline two" -Encoding UTF8
   ```

2. **DryRun first** (no admin needed, changes nothing):

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install\install-device.ps1 -DryRun `
     -RelayUrl "$R" -DeviceId "win-home-01" `
     -ReadRoots "C:\OpenRemoteMCPSandbox\read" -WriteRoots "C:\OpenRemoteMCPSandbox\write"
   ```

   Expect last-line JSON `ok:true`. Errors like `READ_ROOT_MUST_NOT_BE_A_DRIVE_ROOT` mean an illegal root was
   passed (drive root, `C:\Windows`, `Program Files`, the install dir itself) — fix the input. If `$R` is
   reachable only through a proxy, add `-Proxy "http://127.0.0.1:<port>"`.

3. **Real install**: requires an elevated PowerShell. If your session is not elevated:
   - Give the user the block below (placeholders replaced) and ask them to open PowerShell **as Administrator**,
     paste it, and return **only the last JSON line** (it contains no secrets):

     ```powershell
     cd <repository root>
     powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install\install-device.ps1 `
       -RelayUrl "$R" -DeviceId "win-home-01" `
       -ReadRoots "C:\OpenRemoteMCPSandbox\read" -WriteRoots "C:\OpenRemoteMCPSandbox\write"
     ```

   - If your terminal is already elevated (discovery said True), run it yourself.
   - Expected: `ok:true`, `device_id:"win-home-01"`, `device_public_key_hex:"<88 hex>"`,
     `identity_reused:false`, `requires_device_registration:true`, `mode:"read-write"`, `runner_running:true`,
     `task_name:"OpenRemoteMCP-Runner"`. The same object is saved to
     `C:\ProgramData\OpenRemoteMCP\logs\install-result.json`.
   - Record `$DEV_PUB = device_public_key_hex`. If `runner_running` is not true or `ok` is not true → T14 / T06.

   > Note: with the default `-WriteRoots ""` the installer produces a read-only device. To complete acceptance E
   > the sandbox write root `C:\OpenRemoteMCPSandbox\write` is added from the start — it is a throwaway folder.
   > Real user folders are added only after A–F pass and only when the user names them (§5 phase 6). If you
   > prefer read-only first and add the write root later, re-running the installer **rotates the device identity**
   > (`identity_reused:false`): register the new public key with `relay-admin.mjs register-device ... --rotate`
   > and redo the site environment of phase 4/5.

4. Grant the restricted account NTFS access to the sandbox folders (the installer **never** changes ACLs outside
   `<InstallDir>`; this is an administrator action):

   ```powershell
   icacls "C:\OpenRemoteMCPSandbox\read"  /grant "OpenRemoteMCPAgent:(OI)(CI)(RX)" /T
   icacls "C:\OpenRemoteMCPSandbox\write" /grant "OpenRemoteMCPAgent:(OI)(CI)(M)"  /T
   ```

   Verification: the account's password is random and never stored, so `runas` is not usable; inspect the ACL
   list with `icacls "C:\OpenRemoteMCPSandbox\read"` and confirm the `OpenRemoteMCPAgent` entry is present.

### Phase 4 — Register identities, enable the relay, verify device online and the round trip

```powershell
# 1) register device and agent (both must print ok:true)
node scripts/configure/relay-admin.mjs register-device --relay $R --device-id win-home-01 --public-key $DEV_PUB
node scripts/configure/relay-admin.mjs register-agent  --relay $R --agent-id my-agent-01  --public-key <AGENT_PUB_KEY>

# 2) overview
node scripts/configure/relay-admin.mjs overview --relay $R
```

- `overview` must list device `win-home-01` and agent `my-agent-01`. `derived_online` may still be `false`:
  the device polls about every 30 s and the scheduled task starts 30 s after boot → **allow up to ~90 s for the
  first online** (§7).
- If `register-agent` reports `ALREADY_REGISTERED_USE_ROTATE` → that agent id is already bound to another key;
  see T03 (use a new id or `--rotate`).
- Then edit `src/relay/wrangler.toml`: `RELAY_ENABLED = "yes"` and redeploy:

  ```powershell
  npx wrangler deploy --config src/relay/wrangler.toml
  ```

- Readiness and device-online checks (credentials are read from `secrets\agent-key.json`):

  ```powershell
  node scripts/verify/verify-deployment.mjs health --relay $R --agent-id my-agent-01 --agent-key-file secrets\agent-key.json --device-id win-home-01 --device-public-key $DEV_PUB
  node scripts/verify/verify-deployment.mjs device --relay $R --agent-id my-agent-01 --agent-key-file secrets\agent-key.json --device-id win-home-01 --device-public-key $DEV_PUB --wait 120
  ```

  `health` must be `ok:true` (= `relay_enabled && window_configured && !window_closed`). `device` must be
  `ok:true` with `online:true`. If not online within 120 s: do not reinstall; follow T06 (status file, logs,
  proxy running, system clock), wait and retry `device` once (`--wait 120`).

- End-to-end round trip (**writes only to the synthetic sandbox** `C:\OpenRemoteMCPSandbox\write`):

  ```powershell
  node scripts/verify/verify-deployment.mjs roundtrip --relay $R --agent-id my-agent-01 --agent-key-file secrets\agent-key.json --device-id win-home-01 --device-public-key $DEV_PUB --dir "C:\OpenRemoteMCPSandbox\write" --wait 120 --poll-interval-ms 5000
  ```

  This runs an 8-step round trip in the sandbox — `create`, `update`, `append`, `read-back`, `list`,
  `negative-stale-version` (expected `VERSION_CONFLICT`), `negative-create-existing` (expected `ALREADY_EXISTS`),
  `read-after-negatives` — verifying the device-signed receipt at each step; `ok:true` means pass. Save the full
  JSON as evidence E-C2.
- Explicit `task_id` lookup (verifies task ownership and status API):

  ```powershell
  node scripts/verify/verify-deployment.mjs task --relay $R --agent-id my-agent-01 --agent-key-file secrets\agent-key.json --device-id win-home-01 --device-public-key $DEV_PUB --task-id <any task_id returned by roundtrip>
  ```

### Phase 5 — MCP endpoint (private site) and AI assistant connection

1. Validate the endpoint artifact locally (offline):

   ```powershell
   node src/mcp-server/build.mjs --check
   node src/mcp-server/validate-artifact.mjs
   ```

   Expect `ok:true`; `hosting.json`'s `project_id` is still the placeholder at this point
   (`project_id_placeholder:true` in the report is normal; the user replaces it with their own site project id
   before publishing).

2. Build the site environment file (masked output; the private key is written only to `secrets\site-env.json`):

   ```powershell
   node scripts/configure/build-site-env.mjs --relay-url "$R" --device-id "win-home-01" --device-public-key "$DEV_PUB" --owner-id "<platform user id, see below>" --agent-id "my-agent-01" --agent-key-file secrets\agent-key.json --deadline-ms 0 --out secrets\site-env.json
   ```

   - `--owner-id`: the owner user id injected by the site platform (`oai-authenticated-user-id`). **How to get
     it** (choose one):
     - **E-mail route (simplest):** skip `--owner-id` and pass `--owner-email "<the user's ChatGPT account
       e-mail>"` instead (a single address; the endpoint compares it with the injected
       `oai-authenticated-user-email`, case-insensitively; still fail-closed).
     - **Fingerprint route:** publish first with a temporary `S1_SITE_OWNER_ID`, then ask your assistant to call
       the legacy diagnostic tool `ping` (not listed in `tools/list`, callable via `tools/call`). It answers
       `OPEN_REMOTE_MCP_OK owner_id_fp=<len>:<sha256-prefix>`; compare with
       `len(id) + ":" + sha256(id).slice(0,16)` for candidate ids. **Never paste the raw id anywhere public.**
   - `S4_WINDOW_DEADLINE_MS` may be `0` on the endpoint side (no client-side expiry); a positive value hard-stops
     the endpoint at that time.

3. Publish the private site per `docs/deployment/mcp-endpoint.md` §4. In short: publish a folder containing only
   `.openai/hosting.json` (replace `project_id` with the user's own site project id), `worker/index.js` (the
   verified build artifact = `src/mcp-server/worker/index.js`) and `package.json`; set access to **only the
   owner**; add the `env` entries from `secrets/site-env.json` to the site settings, marking
   `S4_AGENT_PRIVATE_KEY` as a secret. The resulting origin is
   `https://<site>.<subdomain>.chatgpt.site`. **This step normally has to be done by the user inside their own
   account**; give step-by-step instructions and wait for confirmation. If the user's AI environment itself
   supports the official Sites publishing workflow with rights, you may do it.

4. Connect the assistant (user action; give exact steps):
   - **ChatGPT web:** Settings → Connectors / Apps → (Developer mode if required) → Add custom connector →
     Name: `Open Remote MCP` → URL: `https://<site>...chatgpt.site` → sign in with the **same account** (private
     site auth; no bearer token).
   - Start a new chat and confirm 11 tools are visible: `s4_device_status`, `s4_list`, `s4_read`, `s4_batch_read`,
     `s4_search_name`, `s4_search_content`, `s4_create`, `s4_update`, `s4_append`, `s4_task_status`,
     `s4_task_cancel`.
   - **Mobile:** use the `+` / tools (connectors) picker next to the input box and tick `Open Remote MCP`. If the
     mobile chat says no connector tools are available, that conversation was started without the connector:
     leave and reopen it, enable the connector in that chat, or start a new chat and pick the connector first.
     **Project chats must enable it separately too.**
   - If the endpoint returns HTTP 403 Forbidden → owner gate mismatch (T12). Never clear `S1_SITE_OWNER_*` just to
     "make it work".

### Phase 6 — Acceptance A–F and (optional) adding real user folders

Execute §8 item by item and collect evidence. Only after everything passes, the optional "widen the authorisation":

- Only when **the user personally names** the folder(s) to expose, re-run the installer with that folder in
  `-ReadRoots` (or `-WriteRoots`), and grant `OpenRemoteMCPAgent` the minimum NTFS right with `icacls`
  (read: `(OI)(CI)(RX)`; write: `(OI)(CI)(M)`).
- Reinstalling rotates the device identity → `register-device --rotate` with the new `device_public_key_hex` →
  re-run `build-site-env.mjs` to refresh `S4_DEVICE_PUB` → update the site env and republish → re-run
  `verify-deployment device`.
- Never grant by default: whole drives, `C:\Users\<you>` (the user profile), Desktop, Documents, `AppData`,
  `C:\ProgramData` (the install dir), `C:\Windows`, browser profiles, `.ssh`/`.aws`/`.git`, or any folder holding
  keys or tokens.

### Phase 7 — Wrap up and hand over

- Produce the report (§12). Optional cleanup: delete the synthetic files that roundtrip created in
  `C:\OpenRemoteMCPSandbox\write` (**only files created by this flow inside that sandbox**; list them first).
- Tell the user: how to check the device is online day to day, how to emergency-stop (§10), where the logs are
  (`C:\ProgramData\OpenRemoteMCP\logs\`, `audit\s4_audit.jsonl`), and that `WINDOW_DEADLINE_MS` must be extended
  before it expires.

---

## 6. Security isolation (baseline that must be kept; never relax one item to "get it working first")

| Baseline | Meaning | Violation examples (forbidden) |
|---|---|---|
| Default deny / default read-only | Without `-WriteRoots` the device is read-only; writes need an explicit write root | Setting `C:\` or `C:\Users\<you>` as a read/write root (the installer rejects drive roots; never try to bypass it) |
| Least-privilege account | The agent runs as a dedicated **non-admin** local account `OpenRemoteMCPAgent`; the program folder is read-only to it | `net localgroup Administrators OpenRemoteMCPAgent /add`; running the agent as the user's own admin account |
| User-named folders | Only folders the user explicitly named go into `read_roots`/`write_roots` | Quietly adding Desktop, Documents or Downloads "for convenience" |
| No dangerous operations | Only 11 tools; no delete, move, rename, shell, terminal, Python or arbitrary URL | Running `Remove-Item`/`runas` on the PC on the user's behalf instead of using the tools; proposing "temporary scripts" |
| Path defences | Rejects traversal (`..`, absolute paths, `/`), NTFS ADS (`:`), DOS short names, reserved device names, symlinks / directory junctions / hard links, TOCTOU directory swaps, root itself as operand; blocks `.git`, `.env*`, `*.pem`, `*.key`, `id_rsa`, the keys/history/audit/state folders | Emptying `protected_dirs`; adding the history folder or install dir to a write root |
| Version checks + history | `create` requires `expected_version:null` and never overwrites; `update`/`append` require the current `expected_sha256` (mismatch → `VERSION_CONFLICT`); previous bytes are saved to history before commit (fail-closed) | Skipping `expected_sha256`; clearing `history\` by hand to "save space" |
| Signed receipts | Success and failure both carry a device-signed receipt; relay verifies once, endpoint verifies again; only `receipt_verified=true` counts | Treating `S4_TASK_SUCCESS` with `receipt_verified=false` as success; disabling verification |
| Relay gates | `RELAY_ENABLED` fail-closed; `WINDOW_DEADLINE_MS` must be positive on the relay; `REQUIRE_EXPLICIT_TASK_CANCEL "1"`; budgets and rate limits on | Setting relay `WINDOW_DEADLINE_MS` to `0` or negative; raising budgets "because we got rate limited" |
| App-layer ≠ OS-level jail | The executor constrains the agent process by path policy; what the agent account can read via NTFS ACLs is still readable at OS level. Stronger isolation requires the user to tighten other folders' ACLs | Telling the user this is an "OS sandbox" or "absolute isolation" (forbidden) |

Tell the user verbatim: **this is an application-layer least-privilege design + a non-admin account + path policy;
it is not equivalent to OS-level absolute isolation.**

---

## 7. Communication reliability (verified behaviour; follow it, do not guess)

| Trap | Fact and correct behaviour |
|---|---|
| `/health` returns HTTP 200 but the service is not ready | 200 is not readiness. The criterion is `ok:true` from `verify-deployment.mjs health` (= `relay_enabled && window_configured && !window_closed`). Business routes return 503 `RELAY_DISABLED` / `WINDOW_NOT_CONFIGURED` / `WINDOW_CLOSED` / `EMERGENCY_STOP` |
| Device registered ≠ agent registered | `register-device` and `register-agent` are two independent calls; both must succeed and both must appear in `overview` |
| A task is judged failed before it finishes | Never fail a task because "nothing happened for a while". File tools return `S4_TASK_SUBMITTED task_id=<uuid>`; always query `s4_task_status` with **that same `task_id`**; `queued`/`running` means keep waiting |
| "Wrong task" returned | Always pass an **explicit `task_id`**, never "latest". `task-status` for a task that is not this agent's returns `404 TASK_NOT_FOUND` by design |
| Duplicate writes | Until a task is terminal (`success`/`failed`/`expired`/`cancelled`/`unknown`), **do not submit** `s4_create`/`s4_update`/`s4_append` again. Submission is idempotent (same `client_request_id` + same payload → `duplicate`; different payload → `409 IDEMPOTENCY_CONFLICT`). After a timeout/disconnect re-query the original `task_id`, do not create a new task. A lease-expired `claimed`/`running` task only becomes `unknown`, **it is never re-queued** — check the real file with `s4_read` before deciding |
| 429 rate limit | On `429 MINUTE_BUDGET` etc.: wait about 60 s, then retry according to `poll_after_ms`; status polling interval ≥ 3–5 s (scripts default 5000 ms); **do not poll faster and do not raise the budgets** |
| Polling rhythm | The device polls about every 30 s (`BASE_POLL_MS=30000`), so a task usually completes 0–40 s after submission. Assistant side: wait ~30 s, query again, up to ~10 times (~5 min). Online window is `ONLINE_WINDOW_MS=120000` (offline after 2 min without heartbeat); the scheduled task starts 30 s after boot → **after a reboot, wait ~90 s before deciding the device is offline** |
| Mobile vs web connector visibility differs | Every chat / project chat must enable the connector separately (see 5.4). Working on web but not on mobile does not mean the endpoint is broken — check T11 first |
| PC reboot / proxy not started / network down | After a reboot the scheduled task restarts the runner automatically (+30 s), no manual step. If the user's network requires a local proxy and the proxy program is not running or not auto-started → the agent cannot reach the relay → offline. Once the proxy is back, wait ~90 s and re-check. `-Proxy` is only passed at install time (stored as `proxy` in `runner.config.json`); changing it needs a reinstall or a config edit plus restarting the scheduled task |
| Clock skew | Signed requests carry timestamps: tolerance 120 s; a clock rollback > 300 s is rejected (`CLOCK_ROLLBACK`). Check `w32tm /query /status` first |

---

## 8. Staged acceptance A–F (real return values + signed receipts + content checks are the evidence)

**General rules:** record each phase in the table; `PASS` must come with evidence (command / JSON excerpt / raw
tool output / file SHA-256). No phase may be substituted by "AI self-assessment" or "code implemented". Use
synthetic files; never touch the user's real business data.

| Phase | Name | How | Pass criteria (evidence) |
|---|---|---|---|
| **A** | Offline unit tests | `node tests/run-all.mjs --unit` | All 8 suites PASS: executor, executor-security, executor-hardening, relay-core, relay-security, relay-resilience, agent-limits, agent-watchdog; `failed=0` in `tests/.reports/manifest.json` |
| **B** | Local isolated integration | `node tests/run-all.mjs --integration`; then `node scripts/verify/verify-local.mjs` (includes `build.mjs --check`, `validate-artifact.mjs`); `node scripts/verify/scan-public-tree.mjs` | All 6 suites PASS: mcp-server-workerd, local-e2e, task-isolation, receipt-verify, cancel-guard, config-and-verify-tools (real local HTTP relay + in-process device agent + real signed receipts); `verify-local` overall `all_ok:true`; scan `0 findings` |
| **C** | Public-network communication and authentication | ① `/health` three flags (done in phase 2, evidence E-C1); ② `verify-deployment.mjs health/device/ping` all `ok:true`; ③ negative probes: an unsigned business call such as `Invoke-WebRequest "$R/v1/admin/overview" -SkipHttpErrorCheck` must be `401`; `Invoke-WebRequest "$R/mcp" -Method Post -Body '{}'` without platform identity must be `403` (`validate-artifact` already proves the same gate locally on workerd) | Positive calls all `ok:true`; unsigned / non-owner calls rejected (record HTTP status + error code) |
| **D** | MCP connection and read-only test | In a ChatGPT chat confirm 11 tools exist → call `s4_device_status` (should be `online`); the synthetic read files exist in the sandbox read folder → ask the assistant to run `s4_list` on the read folder, `s4_read` on `hello.txt`, `s4_search_name` for `hello`, `s4_search_content` for `from open-remote-mcp`, and `s4_batch_read` on both files | Each returns `S4_TASK_SUCCESS … receipt_verified=true` (or the matching success receipt for `batch_read`); `s4_read`'s text/SHA-256 matches PowerShell `Get-FileHash -Algorithm SHA256 C:\OpenRemoteMCPSandbox\read\hello.txt` and `[IO.File]::ReadAllBytes(...).Length` |
| **E** | Create / update / append / read-back loop | In the write sandbox `C:\OpenRemoteMCPSandbox\write` (empty is best), ask the assistant to do the following in order, waiting for `receipt_verified=true` after each step: ① `s4_create` a new file `roundtrip.txt` with content `"V1\n"` (must pass `expected_version:null`); ② `s4_read` to get `sha256`; ③ `s4_update` with that `expected_sha256` and content `"UPDATE_OK\n"`; ④ `s4_read` to get the new `sha256`; ⑤ `s4_append` with that `expected_sha256` appending `"APPEND_OK\n"`; ⑥ `s4_read` read-back; ⑦ deliberately `s4_update` again with a **stale** `expected_sha256`, which must fail with `S4_VERSION_CONFLICT` | Final `s4_read` text is `UPDATE_OK\nAPPEND_OK\n`, `size=20`; on-disk `Get-Content -Raw C:\OpenRemoteMCPSandbox\write\roundtrip.txt` and `Get-FileHash` match the tool's `sha256`; step ⑦ is a failure receipt that is still signed (`receipt_verified=true`, `state=failed`); the history folder gained records (see F) |
| **F** | History, restore, emergency stop | ① **History**: `node src\file-executor\s4_history_cli.mjs list --history-dir "C:\ProgramData\OpenRemoteMCP\history"` (from an elevated session or one with access to `history`), then `show` and `verify` the record for the file above; ② **Restore**: `s4_read` the current `sha256`, then `node src\file-executor\s4_history_cli.mjs restore --history-dir "C:\ProgramData\OpenRemoteMCP\history" --record <record name> --expected-sha256 <current sha> [--content]` to restore the historical version (only paths that exist in the record; a wrong `expected-sha256` is rejected), then `s4_read` and confirm content/hash; ③ **Cloud emergency stop**: `relay-admin.mjs emergency-stop --on --relay $R` → `/health` shows the stop, `verify-deployment health` is not ok, a task submission returns `503 EMERGENCY_STOP` → `emergency-stop --off` → `health` back to `ok:true`; ④ **Device emergency stop** (elevated): `powershell -File scripts\uninstall\emergency-stop.ps1` → JSON `ok:true`; `state\STOP` exists, `runner.status.json` shows `stopped_stop_file`, scheduled task Disabled, account Disabled, `verify-deployment device` reports offline; `resume.ps1` → `state:running`, task and account enabled → wait ≤ 90 s → `verify-deployment device` `ok:true` again; ⑤ revoke and restore: `revoke-device` → tasks rejected / device unreachable → `register-device ... --reregister --public-key $DEV_PUB` → `device` `ok:true` again | Every command's JSON `ok` and expected state match; the restored file's content + SHA-256 equal the historical version; unrelated files outside the sandbox are untouched (spot-check a pre-recorded hash of an unrelated file taken before the stop/resume test) |

**If any phase has not passed:** do not say "deployment complete". Troubleshoot per §9; if it still fails, stop and
report per §10.

---

## 9. Troubleshooting (knowledge base the AI can look up)

Full knowledge base: **`docs/troubleshooting/troubleshooting.md` (T01–T20)**. Each entry has: symptom / likely
cause / check / fix / verify after fix / stop condition. **Fixed procedure:** read the matching entry → run its
"check" to confirm the root cause (do not guess from the symptom) → apply the "fix" → re-run that entry's
"verify after fix" → if a "stop condition" is hit, stop and report immediately. At most two self-directed fix
attempts per fault; if both fail, stop and report with the check outputs.

| Symptom | Entry |
|---|---|
| `/health` is 200 but tasks always fail / `health` is `ok:false` | T01 |
| `503 RELAY_DISABLED` / `WINDOW_NOT_CONFIGURED` / `WINDOW_CLOSED` / `EMERGENCY_STOP` | T02 |
| Device registered but `register-agent` fails | T03 |
| `DEVICE_NOT_ACTIVE` / `TASK_NOT_FOUND` | T04 |
| A task did not fail but was declared dead early | T05 |
| Device never becomes `online` | T06 |
| Log shows `UNAUTHORIZED` / `REPLAY` / `DEVICE_REVOKED` / `CLOCK_ROLLBACK` | T07 |
| `S4_RECEIPT_INVALID` / `receipt_verified:false` | T08 |
| `429` rate limit / budget error codes | T09 |
| Duplicate writes / the same file succeeding several times | T10 |
| Mobile or project chat shows no connector/tools | T11 |
| `/mcp` returns HTTP 403 | T12 |
| Endpoint returns `S4_WINDOW_CLOSED` or "S4_* not configured" | T13 |
| `install-device.ps1` fails | T14 |
| `S4_PATH_OUTSIDE_ALLOWED_ROOTS` / `S4_SENSITIVE_PATH_BLOCKED` / `S4_PATH_TRAVERSAL_REJECTED` | T15 |
| `S4_VERSION_CONFLICT` / `S4_ALREADY_EXISTS` in the round-trip test | T16 |
| Write operations fail with `S4_PATH_OUTSIDE_ALLOWED_WRITE_ROOTS` although the folder is in `read_roots` | T17 |
| `verify-local.mjs` or a test fails | T18 |
| First request after a reboot fails / offline for about a minute | T19 |
| Web works but the phone never gets a receipt / a different task is returned | T20 |

---

## 10. Stop and roll back

### 10.1 Stop actions, lightest to heaviest

| Goal | Command (repository root; device side needs elevation) | Effect |
|---|---|---|
| Cloud kill switch (keeps data, reversible) | `node scripts/configure/relay-admin.mjs emergency-stop --on --relay $R` | All business routes return `503 EMERGENCY_STOP`; `--off` restores |
| Hard-disable the relay | set `RELAY_ENABLED="no"` in `wrangler.toml` and `npx wrangler deploy --config src/relay/wrangler.toml` | Business routes `503 RELAY_DISABLED`; `/health` still answers |
| Revoke identities | `relay-admin.mjs revoke-device --device-id win-home-01 --relay $R` / `revoke-agent --agent-id my-agent-01 --relay $R` | The revoked party stops working immediately; re-enable with `--reregister` |
| Device emergency stop | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall\emergency-stop.ps1` | Writes `STOP` → kills the agent → disables the scheduled task → disables the account; deletes no user data |
| Resume the device | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall\resume.ps1` | Removes `STOP` → enables account and task → starts the runner |
| Uninstall the device side | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall\uninstall-device.ps1` (preview only) → add `-Confirm` to execute (removes `<InstallDir>`; `-DeleteAccount` also deletes the account) | Then `revoke-device` and (optionally) remove the site env vars |
| Remove the relay entirely | `npx wrangler delete --config src/relay/wrangler.toml` | Deletes the Worker and its Durable Object storage (tasks, identities, audit) — irreversible; get the user's consent first |
| Stop the MCP endpoint | Unpublish/delete the site in the platform console (user action) and remove the custom connector in ChatGPT | The assistant can no longer reach anything |
| Revoke folder access | Remove the ACL: `icacls "<dir>" /remove "OpenRemoteMCPAgent"` (or drop the root from the config and reinstall) | The device account has no access to that folder at all |
| Clean test resources | Delete only what you created: `C:\OpenRemoteMCPSandbox\*`, `secrets\` (only with user consent), `tests\.reports\` | **Never delete user business files or the old versions in `history\` unless the user explicitly asks** |

**Suggested rollback order:** cloud emergency stop → device emergency stop → (if needed) revoke/uninstall →
remove site env vars → report to the user.

### 10.2 Conditions under which you must stop and hand over to the user

- Any prompt to pay, add a payment method or upgrade a plan; or an unexpected cost/billing alert.
- The user's account lacks a required capability (SQLite DO, Sites, custom connector) and you cannot solve it for free.
- You are asked to relax the security baseline (make the agent an admin, open whole drives / the profile, disable
  verification/version checks/history/gates/deadline).
- Suspected key or personal-data leak (e.g. a key was written to a log, pasted into chat, or committed).
- Something you cannot explain (docs and behaviour clearly disagree, files changed by someone unknown, requests
  in the log you did not make).
- Two fix attempts for the same fault failed; or any step could touch the user's real business data without their
  explicit consent.
- Continuing would require changing repository source code (beyond a deployment agent's role).

---

## 11. Behaviour constraints for the executing AI (self-check during deployment)

1. **Execute first, advise second.** Run every command you can run yourself; hand back only browser logins,
   UAC elevation, account-console clicks and security/cost decisions.
2. **Inspect before acting.** Do not reinstall what is already installed, overwrite existing keys, or restart
   running services unless troubleshooting requires it.
3. **Reuse the mature components.** Use only the scripts and config templates in this repository; add no new
   third-party dependencies, switch no platform, do no "casual upgrades".
4. **Parallelise independent work.** Read-only checks may run in parallel; dependent steps (deploy → register →
   enable → verify) run in order. Never run two operations in parallel that both edit `wrangler.toml` or write
   `secrets/`.
5. **Never fake results.** Every "passed" needs a re-checkable real output; a failed command is reported as
   failed; a skipped step is `SKIPPED` with a reason.
6. **Protect privacy.** No private keys, passwords, tokens or the raw platform user id in the report (use the
   fingerprint or "configured"); do not paste `secrets/` into chat.
7. **Do not widen privileges.** No admin group membership, no whole-drive roots, no folders the user did not name,
   no extra accounts.
8. **Never disable a safety mechanism because a step is hard.** Rate-limited → wait; rejected → find the cause;
   never raise budgets, empty protection lists or turn off verification to "pass".
9. **Wait on the real cadence.** Up to ~90 s for the device to come online; task completion on a 30 s rhythm, up
   to ~10 checks. Do not hammer the relay once per second.
10. **The Chinese and English editions are equivalent.** The steps and criteria are the same whichever file the
    user picked.
11. **Stop when acceptance is reached.** No new features, no refactoring, no extra "improvement list" unless the
    user asks.

---

## 12. Final report template (fill it in at the end; concise and checkable)

```markdown
# Open Remote MCP deployment report

- Version: 1.0.0-preview.1 | Date: <YYYY-MM-DD> | Environment: <Windows build> / PowerShell <x> / Node <x>
- Result: <all done / partially done — list the blocked phase and reason>

## Environment
| Item | Value |
|---|---|
| OS / PowerShell / Node / npm / wrangler | … |
| Proxy (yes/no) | … |
| Existing deployment found | … |

## Phase results
| Phase | Status | Evidence (excerpt/path) |
|---|---|---|
| 0 Baseline & offline acceptance | PASS/FAIL | tests/.reports/manifest.json: suites=14 passed=… failed=0; scan 0 findings |
| 1 Keys | DONE | admin key_id=admin-1; public key prefix=… |
| 2 Relay deployed | DONE | $R = https://…workers.dev; first /health flags … |
| 3 Device installed | DONE | device_id=win-home-01; runner_running=true; mode=read-write (synthetic sandbox only) |
| 4 Registered & enabled | DONE | register-device ok; register-agent ok; health ok |
| 5 Endpoint & connector | DONE/BLOCKED | site URL (optional); tools=11 |
| A Offline unit | PASS | 8/8, passed=… |
| B Local integration | PASS | 6/6, passed=… |
| C Public network & auth | PASS | health ok; device online; ping ok; unsigned=401; no-identity /mcp=403 |
| D MCP read-only | PASS | list/read/search/batch_read receipts receipt_verified=true; sha256=… |
| E Write loop | PASS | final content "UPDATE_OK\nAPPEND_OK\n", size=20, sha256=…; stale sha → VERSION_CONFLICT (signed receipt) |
| F History/restore/stop | PASS | history records=…; sha256 after restore=…; stop on/off both ok; device online again |

## Current state
- Relay: $R (RELAY_ENABLED=yes, window deadline <date>)
- Device: win-home-01 (read-only or read-write: folders authorised by the user listed here)
- Assistant connection: <connected/not connected>; tools available: 11

## Three things for the user
1. How to use it in ChatGPT: … (example prompt)
2. To add a folder: tell me only the folder you want to expose; I will update it with least privilege
3. To stop at any time: cloud `relay-admin emergency-stop --on`; device `scripts\uninstall\emergency-stop.ps1`
```

**Only when A–F are all `PASS` with real evidence may the report say "deployment complete, ready to use".**
Otherwise write "not complete", list the blockers, what was done, and the current state of the system (any relay,
account or scheduled task left behind) so the user can decide to keep or roll back.
# Deploy the Windows device side

**Verified platform: Windows 10 / 11 (x64) with Windows PowerShell 5.1+ and Node.js 20+.** macOS / Linux device
agents have **not** been tested — the executor relies on Windows path rules (drive letters, NTFS ADS, reparse
points, hard links) and Windows DPAPI. Do not claim other platforms as supported.

## What the installer does (`scripts/install/install-device.ps1`)

| Step | Action |
|---|---|
| 0 | Validates inputs (absolute drive paths only, refuses drive roots, `C:\Windows`, `Program Files`, the install dir itself), requires an elevated shell unless `-DryRun`, requires `node.exe` ≥ 20 on `PATH` |
| 1 | Creates `<InstallDir>` (default `C:\ProgramData\OpenRemoteMCP`) with `app\{device-agent,relay,file-executor,runner}`, `keys`, `state`, `state\tmp`, `logs`, `history`, `audit` |
| 2 | Copies the verified runtime from the repository (read-only source) + `node.exe` into `app\` |
| 3 | Creates/reuses a **non-administrator** local account (`-Account`, default `OpenRemoteMCPAgent`) with a random password that is never written to disk; refuses an account that is a member of Administrators; applies least-privilege ACLs to `<InstallDir>` **only** |
| 4 | Runs `identity.mjs generate` **as the restricted account** (DPAPI CurrentUser) → moves the cipher to `keys\device-identity.dpapi.json`, locks it read-only, verifies a DPAPI decrypt round-trip, writes `keys\device-public.json` |
| 5 | Writes `state\runner.config.json` (default **read-only** when `-WriteRoots` is empty) |
| 6 | Registers scheduled task `OpenRemoteMCP-Runner` (AtStartup + 30 s delay, runs as the restricted account, `RunLevel Limited`, restart 3×/1 min, no execution time limit, battery-safe) |
| 7 | Removes a stale `STOP` file, starts the task, waits up to 30 s for `state\runner.status.json` to report `"state":"running"`, prints one JSON object (last stdout line) |

The installer **never** modifies ACLs of your data folders (see "Granting the agent account access" below) and
never touches files outside `<InstallDir>`.

## Parameters

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install\install-device.ps1 `
  -RelayUrl   "https://<your-relay>.workers.dev" `   # required, bare https origin
  -DeviceId   "win-home-01" `                        # required, ^[a-z0-9][a-z0-9-]{2,39}$
  -ReadRoots  "C:\OpenRemoteMCPSandbox\read" `       # required, ';'-separated absolute folders
  -WriteRoots "" `                                   # optional, default "" = read-only device
  [-InstallDir "C:\ProgramData\OpenRemoteMCP"] `
  [-Account    "OpenRemoteMCPAgent"] `
  [-TaskName   "OpenRemoteMCP-Runner"] `
  [-Proxy      "http://127.0.0.1:10800"] `
  [-ProtectedDirs "C:\extra\protected;..."] `
  [-MaxReadBytes 16384] [-MaxWriteBytes 16384] [-MaxSearchResults 50] [-MaxScanBytes 1048576] `
  [-DryRun]
```

- `-DryRun` validates everything and prints the plan; it changes nothing and needs no admin rights.
- The final stdout line is JSON: `ok`, `install_dir`, `device_id`, `device_public_key_hex`,
  `device_public_file`, `identity_reused`, `requires_device_registration`, `mode` (`read-only`/`read-write`),
  `runner_status`, and on failure `error`. The same object is saved to `logs\install-result.json`.
- **Re-running the installer** rotates the account password, which makes the old DPAPI cipher unreadable: a new
  device identity is generated (`identity_reused: false`, `requires_device_registration: true`). Register the new
  public key on the relay with `--rotate` (or `--reregister` if the device was revoked).

## Installed layout

```
C:\ProgramData\OpenRemoteMCP\
├─ app\
│  ├─ node.exe
│  ├─ device-agent\   agent.mjs  identity.mjs  dpapi.ps1
│  ├─ relay\          protocol.mjs  s4_task_schema.mjs
│  ├─ file-executor\  s4_executor.mjs  s4_history_cli.mjs
│  └─ runner\         device-runner.ps1  emergency-stop.ps1  resume.ps1  uninstall-device.ps1
├─ keys\              device-identity.dpapi.json  device-public.json
├─ state\             runner.config.json  runner.status.json  pending-receipt.json  STOP  tmp\
├─ logs\              runner.log  device_agent.log  install-result.json
├─ history\           (previous file versions, bucketed by path hash)
└─ audit\             s4_audit.jsonl
```

`agent.mjs` imports `../relay/protocol.mjs`, `../relay/s4_task_schema.mjs` and `../file-executor/s4_executor.mjs`,
so the installed `app\` layout mirrors `src\` and is self-contained.

## ACLs applied to `<InstallDir>`

| Path | Administrators / SYSTEM | Restricted agent account | Installing operator |
|---|---|---|---|
| `<InstallDir>`, `app\` | Full | Read + execute | Read + execute |
| `keys\` | Full | Read | Read |
| `state\` | Full | Modify | Modify (so you can create `STOP` without admin) |
| `state\tmp\` | Full | Modify | Full |
| `logs\`, `history\`, `audit\` | Full | Modify | Read + execute |

`/inheritance:r` is used so nothing is inherited from `C:\ProgramData`. The device private key file is further
locked to `R` for the agent/operator, `F` for admins/SYSTEM — the agent can read its cipher but not modify it.

## Runner behaviour (`app\runner\device-runner.ps1`)

- Reads `state\runner.config.json`; derives `<Base>` from its own location (so a custom `-InstallDir` works).
- Verifies the device identity with `identity.mjs public --file keys\device-identity.dpapi.json` (DPAPI decrypt
  happens inside the agent process only; the runner never sees plaintext key material).
- Starts `app\node.exe app\device-agent\agent.mjs` with the allowlist environment: `S3_RELAY_URL`,
  `S3_DEVICE_ID`, `S3_PRIVATE_KEY_FILE`, `S3_KEY_VERSION`, `S3_WINDOW_DEADLINE_MS=0` (long-running),
  `S3_PENDING_RECEIPT_FILE`, `S4_FILE_OPS_ENABLED=yes`, `S4_READ_ROOTS`, `S4_WRITE_ROOTS`, the four `S4_MAX_*`
  limits, `S4_AUDIT_FILE`, `S4_HISTORY_DIR`, `S4_PROTECTED_DIRS`. Proxy variables are set only when
  `runner.config.json.proxy` is non-empty.
- Writes `state\runner.status.json` (`state`: `starting` → `running` → `restarting` / `stopped` / `stopped_stop_file` / `error`)
  and appends JSON lines to `logs\runner.log`; agent stdout/stderr go to `logs\device_agent.log` (rotated at 10 MB).
- Restarts the agent after 5 s if it exits unexpectedly (logged `restarts`).
- Watches `state\STOP` every 300 ms: kills the agent process tree and exits.

## Granting the agent account access to your folders

The executor enforces the allowlist, but the Windows account must also be **able** to read the folders. After
the installer has created the account, grant it read-only (or modify for write roots) with NTFS ACLs — do this
yourself, deliberately, per folder; the installer does not change ACLs outside `<InstallDir>`:

```powershell
# read-only sandbox folder (recommended first step)
icacls "C:\OpenRemoteMCPSandbox\read" /grant "OpenRemoteMCPAgent:(OI)(CI)(RX)" /T
# add a write root only after the acceptance tests pass
icacls "C:\OpenRemoteMCPSandbox\write" /grant "OpenRemoteMCPAgent:(OI)(CI)(M)" /T
```

Verify effective access **as that account**, not as the administrator (e.g. `runas /user:OpenRemoteMCPAgent cmd`
then `dir C:\OpenRemoteMCPSandbox\read`).

## Logs & status

```powershell
Get-Content "C:\ProgramData\OpenRemoteMCP\state\runner.status.json"
Get-Content "C:\ProgramData\OpenRemoteMCP\logs\runner.log" -Tail 20
Get-Content "C:\ProgramData\OpenRemoteMCP\logs\device_agent.log" -Tail 40
Get-ScheduledTask -TaskName OpenRemoteMCP-Runner | Select-Object TaskName,State
Get-Content "C:\ProgramData\OpenRemoteMCP\audit\s4_audit.jsonl" -Tail 10
```

## Emergency stop, resume, uninstall

```powershell
# emergency stop: STOP file + kill agent + disable task + disable account (user data untouched)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall\emergency-stop.ps1
# resume
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall\resume.ps1
# uninstall: preview, then execute (removes task, disables account, deletes <InstallDir>; add -DeleteAccount to delete the account)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall\uninstall-device.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall\uninstall-device.ps1 -Confirm
```

All three accept `-InstallDir`, `-TaskName`, `-Account` (account defaults to the value in
`state\runner.config.json`). After uninstalling, revoke the device on the relay:
`node scripts\configure\relay-admin.mjs revoke-device --device-id <id> --relay <url>`.
Installed copies of these scripts live in `C:\ProgramData\OpenRemoteMCP\app\runner\`.

> An emergency stop on the device does **not** stop the cloud side: also run
> `relay-admin.mjs emergency-stop --on` (or set `RELAY_ENABLED="no"` / revoke the device) if you want a full stop.
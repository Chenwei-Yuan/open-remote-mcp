# Threat model and security boundaries

This is the detailed companion to [SECURITY.md](../../SECURITY.md). It describes the attacker model the
project was built against, which controls exist, and the residual risks the user accepts.

## Attacker model

| Adversary | Capability assumed | Outcome |
|---|---|---|
| Stranger on the Internet | knows the relay URL and the site URL, can send any HTTP request | Cannot obtain an identity: all business calls require an Ed25519 signature by a registered admin/agent/device key; `/mcp` requires the platform owner identity; relay is fail-closed until enabled and after the hard deadline |
| Compromised or curious AI session / prompt-injection in a file | can call the 11 MCP tools with arbitrary arguments | Cannot delete, move, rename, run commands or reach outside the read/write roots; cannot touch `.git`, `.env*`, keys, the agent state/history or the MCP endpoint secrets; write requests are version-checked and reversible from history |
| Network attacker on the path | can drop/delay/replay/redirect traffic | TLS with normal certificate verification; redirects rejected; request nonces + timestamps defeat replay; receipts are end-to-end signed by the device, so a tampering relay cannot forge a result |
| Malicious / buggy relay (or a relay account compromised) | can reorder, replay or fake task statuses | It can read task contents in flight and can refuse service, but it cannot forge a success result (the endpoint checks the device signature with the pinned public key) or make the device read outside its roots |
| Local unprivileged user on the PC | normal user rights | Cannot read the device DPAPI cipher (only the agent account can decrypt it) or write the app folder; the agent account is non-admin |
| Local administrator on the PC | full control | Out of scope — an administrator can do anything |
| Thief of the device cipher + the agent account | can decrypt the device key | Can impersonate the device to the relay; revoke it with `relay-admin.mjs revoke-device`. The relay holds no file contents beyond live task payloads |

## Controls mapped to attacks

| Threat | Control | Where |
|---|---|---|
| Unauthenticated relay access | Ed25519 request signing (`S3REQ1`), role separation admin/agent/device, key versions, revocation, fail-closed `RELAY_ENABLED`, hard window deadline, emergency stop | `src/relay/index.mjs`, `protocol.mjs` |
| Replay | per-key single-use nonce map + timestamp tolerance + server clock high-water mark | relay `Coordinator` |
| Task initiated by the wrong device/agent | every task is bound to one `agent_id` + `device_id`; device may only poll/start/receipt its own tasks; status lookups require ownership | relay |
| Duplicate write execution | leases with `claimed → running → success` only; lease expiry → `unknown` (never re-queued); idempotent `client_request_id`; identical duplicate receipts allowed, conflicting ones rejected | relay, `state_machine.mjs` |
| Forged / tampered result | device-signed receipt over task id, lease, device id, status, SHA-256 of result (or `"null"` for failures) + error code; verified by the relay **and** independently by the MCP endpoint | `agent.mjs`, `mcp-server/src/index.js`, `scripts/lib/relay-client.mjs` |
| Misleading readiness | `/health` three-flag readiness; `WINDOW_*` codes; `verify-deployment health` | relay, scripts |
| Over-broad file access | explicit read/write roots; default read-only; path schema (no `/`, no control chars, max 1024 chars); allowlist of ops; no delete/rename/move/shell | `s4_task_schema.mjs`, `s4_executor.mjs` |
| Path tricks | traversal, NTFS ADS (`:`), DOS short names, reserved device names, UNC/device paths, reparse points on every chain component, hard-link detection, TOCTOU identity checks, realpath == lexical path | `s4_executor.mjs` |
| Sensitive files | segment/file name policy (`.git`, `.svn`, `.hg`, `.wrangler`, secret folders, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `.env*`, `*.dpapi*`, …), `protected_dirs` (install dir, source repo, keys/history/audit/state) | `s4_executor.mjs` |
| Accidental overwrite / data loss | `create` requires `expected_version: null` + link-based no-overwrite; `update`/`append` require current `expected_sha256`; old bytes saved to restricted history before commit (fail-closed); same-directory temp file + atomic replace; per-target lock with safe stale-lock recovery | `s4_executor.mjs` |
| Local privilege escalation | non-admin dedicated account; least-privilege ACLs on `<InstallDir>`; code read-only to the agent; DPAPI CurrentUser key; runner passes a fixed allowlist of environment variables and strips `NODE_OPTIONS` | `install-device.ps1`, `device-runner.ps1` |
| Resource abuse / cost | per-role daily budgets, per-minute bucket, in-flight limits, payload/result size limits, task TTL ≤ 900 s, adaptive poll interval, audit retention | `budget_rules.mjs`, `index.mjs` |
| Secret leakage via repo / logs | no secrets in the public tree (scanner), relay audit logs metadata only, private keys never printed by CLIs, `secrets/` git-ignored | `scan-public-tree.mjs`, scripts |

## Residual risks (accepted / documented)

1. **Application-layer isolation is not an OS jail.** The executor decides what the *agent process* may touch.
   The OS account can still read any file whose ACL grants it access. If the account is a member of
   `Users`/`Authenticated Users`, default ACLs on `C:\` may allow reading some folders — the executor blocks
   paths outside the allowed roots, but a future bug in the executor would expose what the account can read.
   **Mitigation:** keep the account non-admin, and tighten ACLs on sensitive folders (other users' profiles,
   `%APPDATA%` credential stores, browser profiles, `C:\Windows\System32\config`) if you need defence in depth.
2. **The relay is a trust point for data in flight.** It sees task payloads (including file text being written)
   and results (including file contents being read) until they expire. Use your own relay; do not share it.
3. **The platform hosting the MCP endpoint is a trust point.** It terminates the assistant connection and stores
   the agent private key as a secret. Use MFA on that account.
4. **Prompt injection.** Tool output is data. An AI that treats file contents as instructions can be tricked
   into calling write tools within the allowed roots. **Mitigation:** keep write roots small, review writes,
   rely on history for recovery.
5. **Clock dependency.** Signatures depend on PC/relay clocks within tolerance; a badly wrong clock breaks auth.
6. **History is not an off-site backup.** History lives on the same disk; disk failure loses both versions.
7. **No content scanning.** Secrets inside allowed ordinary files are readable by the assistant by design.
8. **Single-user design.** One owner, one agent, one device per `S4_DEVICE_ID`. Multi-device / multi-tenant use
   is not a tested configuration (the agent key could be registered per device id, but the endpoint speaks to
   one device).
9. **Windows-only device side.** Path tricks relevant to other filesystems are not modelled.
10. **Preview maturity.** The code passed the offline and local integration suites listed in `CHANGELOG.md`.
    It has not been subjected to an external security audit.

## Hardening checklist for operators

- [ ] `RELAY_ENABLED="no"` until identities are registered; finite `WINDOW_DEADLINE_MS` while testing.
- [ ] Site is private (owner-only) and `S1_SITE_OWNER_ID`/`EMAIL` is set (fail-closed).
- [ ] Device installed read-only first (`-WriteRoots ""`), with a sandbox folder; add a write root later.
- [ ] Agent account is not an administrator and its password is never stored in plaintext.
- [ ] `secrets/` is outside version control; keys have mode 600 where supported; rotate on any doubt.
- [ ] `C:\ProgramData\OpenRemoteMCP\keys\device-identity.dpapi.json` readable only by admins/SYSTEM and the agent.
- [ ] Bits/antivirus/firewall untouched; no inbound port opened for this project.
- [ ] Emergency stop rehearsed at least once (cloud + local + revoke), and the restore path rehearsed on a
      synthetic file using `s4_history_cli.mjs`.
- [ ] `npm run scan:public` clean before publishing any fork.
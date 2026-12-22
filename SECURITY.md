# Security Policy

Open Remote MCP lets an AI assistant read (and, if you opt in, modify) files on **your own Windows PC**
through a self-hosted HTTPS relay. It is a security-sensitive bridge by design, so the project follows a
**deny-by-default, read-only-first** model. This document states what the project protects, what it does
**not** protect, and how to report a problem.

## Supported versions

| Version | Status | Security fixes |
|---|---|---|
| `1.0.0-preview.*` | Preview (offline + local integration verified) | Yes, best effort |
| anything older | Unsupported | No |

## Reporting a vulnerability

- Preferred: open a **private** GitHub Security Advisory in this repository ("Security → Report a vulnerability").
- Please do **not** open a public issue for an exploitable problem.
- Include: affected component (`relay`, `mcp-server`, `device-agent`, `file-executor`, `scripts`), version,
  reproduction steps using **synthetic** files only, and the impact you believe it has.
- Never send real private keys, tokens, personal file contents or production URLs. Rotate/revoke anything you
  may have exposed before reporting.
- Acknowledgement target: 7 days. This is a volunteer project; there is no bug bounty.

## Threat model (what is defended)

| Asset | Control |
|---|---|
| Relay API (Cloudflare Worker + Durable Object) | Every request is signed with Ed25519 (`S3REQ1` canonical string), timestamped, nonce-based replay protection, per-role keys (admin / agent / device), key versions, revocation, runtime kill switch (`emergency-stop`), global hard deadline (`WINDOW_DEADLINE_MS`), **fail-closed** master switch (`RELAY_ENABLED`), request budgets and per-minute rate limits |
| Task integrity | Tasks are bound to a single `agent → device` pair (`client_request_id`, explicit `task_id`), leased with expiry, and can only be cancelled by explicit `task_id` |
| Result integrity | The device signs a receipt (Ed25519) for **both** success (`S3-RCPT1`) and failure (`S4-RCPT2`) outcomes; the MCP endpoint verifies the signature, task/lease/device binding, tool and result digest before reporting success |
| File access on the PC | Separate read roots / write roots chosen by the user; default **read-only**; path traversal, NTFS alternate data streams, DOS short names, reserved device names, reparse points (symlinks/junctions) and hard links are rejected; sensitive path segments (`.git`, key/credential files, the agent's own state/audit/history) are blocked |
| Accidental data loss | No delete / move / rename tool exists. `create` refuses to overwrite (`expected_version: null`). `update` / `append` require the current SHA-256 (`expected_sha256`) and fail on conflict. Every mutation first saves a recoverable copy of the previous bytes to a restricted history directory (fail-closed if the backup cannot be written) and writes atomically |
| Local privilege | The device agent runs as a dedicated **non-administrator** local account via a scheduled task; code and keys are read-only for that account; state/logs/history/audit are the only writable directories; the device private key is stored with Windows DPAPI (CurrentUser = the restricted account) and never printed |
| Cloud-side abuse | The relay never stores file contents in audit logs; task payloads / results expire; the relay can be disabled globally in one call; revoked devices/agents fail authentication immediately |
| Supply chain in this repo | No vendored third-party source code; runtime code uses only Node.js built-ins and Web Crypto. The only dependency is the dev dependency `miniflare` (MIT) used by the test suite — see [docs/security/license-review.md](docs/security/license-review.md) |

## Security boundaries (what is NOT guaranteed)

1. **Application-layer restrictions are not an operating-system jail.** The file executor enforces allowed
   roots and safe path handling inside the agent process. The OS account can still read anything that the
   Windows ACLs of that account allow. Therefore: run the agent under a non-admin account and scope the ACLs
   of the authorized folders to what that account really needs (see `AI_DEPLOYMENT.md` §6, "Security isolation").
2. **No inbound desktop port is opened, but the relay is a trust point.** The relay sees task payloads and
   results in flight (it stores them transiently in the Durable Object). Self-host it in your own Cloudflare
   account; do not share a relay between people who do not trust each other.
3. **The MCP endpoint authenticates its owner via the hosting platform identity headers** (`oai-authenticated-user-id`
   / `oai-authenticated-user-email`). That trust is exactly as strong as the hosting platform. Do not expose
   the worker behind a proxy that lets clients forge those headers.
4. **File content is untrusted data.** Text returned from files may contain prompt-injection attempts. The
   model/assistant consuming tool output must treat it as data, not instructions.
5. **No malware scanning, DLP or content classification.** The executor blocks path patterns (e.g. `.env`,
   `id_rsa`, `.git`), not "secrets inside an ordinary-looking file".
6. **Preview status.** The public-network acceptance on your own accounts (see `AI_DEPLOYMENT.md` §8) has not
   been re-run by the maintainer for every platform change. Verify before trusting it with important data.
7. **A read-only deployment can still leak data** to whoever controls the AI assistant or the relay account.
   Start with synthetic files and a dedicated test folder.

## Operational security checklist

- Start read-only (`-WriteRoots ""`), then add one write root after the acceptance tests pass on synthetic files.
- Never commit `secrets/`, `*.local.json`, `.dev.vars`, `node_modules/`, or logs. `.gitignore` protects you,
  `npm run scan:public` verifies the tree.
- Never paste private keys into chat, issues or logs. Private keys exist only in `secrets/` (chmod 600 where
  supported), in Cloudflare/Sites secret settings, and — for the device — inside a DPAPI-wrapped cipher.
- Rotate by re-running `generate-keys.mjs --force` (admin/agent) and `register-device --rotate` / `register-agent --rotate`
  on the relay; revoke lost devices with `relay-admin.mjs revoke-device`.
- Use the cloud kill switch `relay-admin.mjs emergency-stop --on` and the local `scripts/uninstall/emergency-stop.ps1`.
- Keep `WINDOW_DEADLINE_MS` finite for trials; use `0` only for a long-running personal setup you monitor.
- Pin `miniflare` via `package-lock.json`; run `npm audit` before upgrading dev dependencies.
- Report security issues privately as described above.
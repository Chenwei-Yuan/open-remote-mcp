# Open Remote MCP

**Self-hosted bridge that lets your own AI assistant reach files on your own Windows PC — safely, with signed receipts and no inbound ports.**

[![CI](https://github.com/Chenwei-Yuan/open-remote-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Chenwei-Yuan/open-remote-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: Preview](https://img.shields.io/badge/status-preview-orange.svg)](CHANGELOG.md)

> **Deploy entry points**
> - 🤖 **[English AI Deployment Guide — hand this file to your coding agent](AI_DEPLOYMENT.md)**
> - 🀄 **[中文 AI 一键辅助部署指南 — 把这份任务书拖给你的执行型 AI](AI_DEPLOYMENT.zh-CN.md)**
>
> "One-click" means *the whole deployment task book is handed to an AI agent that can run local commands* — it
> does not skip the account sign-ins, authorizations or security approvals that only you can give.

---

## What problem does it solve?

Cloud AI assistants (ChatGPT, Claude, …) cannot read files on your computer. Open Remote MCP fills that gap for
**your own** machine:

- your AI assistant talks to a small **MCP endpoint** that only you can use;
- the endpoint talks to an **HTTPS relay** (a Cloudflare Worker you deploy in your own free account) that keeps a
  durable, authenticated task queue;
- a **Windows device agent** on your PC polls the relay, performs **only allow-listed structured file operations**
  inside folders you explicitly choose, and signs a receipt for every success *and* failure;
- the endpoint verifies the device's signature before your assistant ever sees a result.

No inbound port on your PC, no shared SaaS middleman holding your files, no shell/terminal/Python/delete tool.

## Why self-hosted?

| Hosted "remote computer" SaaS | Open Remote MCP |
|---|---|
| Your files pass through a vendor's service | Relay, keys and task data live in **your** Cloudflare account |
| Vendor decides what the agent can do | You choose the folders, read-only by default, explicit write roots |
| Opaque logging and retention | Self-controlled audit log (metadata only), history of previous file versions |
| Broad capabilities (shell, delete, GUI) | Deliberately minimal: 11 file tools, no delete/move/rename/shell/Python |
| Trust the vendor's claims | Verify yourself: Ed25519 request signing, signed receipts verified end-to-end, open source |

## What it actually does

| Capability | Status |
|---|---|
| Read / list / search / batch-read files inside authorized read roots | ✅ implemented, tested offline |
| Create new files (never overwrites), version-checked update, append | ✅ implemented, tested offline; write roots are opt-in |
| Every mutation keeps the previous bytes in a restricted history folder | ✅ |
| Recoverable history CLI (list / show / verify / restore) | ✅ (`src/file-executor/s4_history_cli.mjs`) |
| Signed receipts for success **and** failure, verified by the relay and again by the endpoint | ✅ |
| Device online status | ✅ (`s4_device_status`) |
| Task status with explicit `task_id`, safe cancel while queued | ✅ |
| Cloud-side emergency stop, device-side emergency stop, revoke device/agent, key rotation | ✅ |
| Delete / move / rename / shell / terminal / Python / arbitrary URL | ❌ **not implemented on purpose** |
| macOS / Linux device, multi-device, GUI control | ❌ not supported |

## Architecture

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

| Component | Path | Responsibility |
|---|---|---|
| MCP endpoint | `src/mcp-server/` | 11 MCP tools, owner gate, agent-signed relay calls, independent receipt verification |
| HTTPS relay | `src/relay/` | Signed API, durable task queue + state machine, budgets, audit, kill switch |
| Device agent | `src/device-agent/` | Poll, validate, execute, sign, retry receipts |
| File executor | `src/file-executor/` | Path containment, version checks, atomic writes, history, audit |
| Operator scripts | `scripts/` | Keys, relay admin, site env, Windows install/runner/uninstall, verification, public-tree scan |
| Tests | `tests/` | 14 offline suites (unit + integration, Miniflare/workerd, no public network) |

Deeper reading: [architecture overview](docs/architecture/overview.md) ·
[wire protocol](docs/architecture/protocol.md) · [file operations](docs/architecture/file-operations.md) ·
[threat model](docs/security/threat-model.md) · [troubleshooting](docs/troubleshooting/troubleshooting.md).

## AI-native deployment

You do not need to read all the docs or be a programmer. The intended flow:

1. Open this repository and download it (or `git clone`).
2. Read / attach **`AI_DEPLOYMENT.md`** (English) or **`AI_DEPLOYMENT.zh-CN.md`** (中文) to an AI agent that can
   run commands on your computer (e.g. Codex, Claude Code, or any local-terminal-capable coding agent).
3. The agent inspects your environment, installs dependencies, generates keys, deploys the relay and endpoint,
   installs the device side, and runs the acceptance tests A–F.
4. You take part only where a human must: logging in to your Cloudflare / ChatGPT account, approving folder
   access, elevating for the one-time device install, and any spend or security decision (there should be no
   spend).
5. Then you use your own assistant (web / mobile) to read and, if you opt in, edit files on your PC.

The runbook is deliberately strict: it forbids silent paid upgrades, forbids opening whole disks, forbids
disabling security controls, requires synthetic test files, and requires real tool outputs + verified receipts as
evidence — an AI's self-assessment is never accepted as a pass.

## Quick start (manual, for developers)

```powershell
# 0. prerequisites: Node.js 20+ (tested on Node 22), npm, a Cloudflare account, a ChatGPT account with a
#    private "Sites"-capable / custom-connector client. Windows 10/11 x64 for the device side.
npm ci
node scripts/verify/verify-local.mjs        # offline acceptance: reproducible bundle + artifact check + 14 suites
node scripts/verify/scan-public-tree.mjs    # secret / personal-data scan of the tree

# 1. keys
node scripts/configure/generate-keys.mjs --out-dir secrets

# 2. edit src/relay/wrangler.toml (ADMIN_KEY_ID / ADMIN_PUBLIC_KEY; keep RELAY_ENABLED="no"), then:
npx wrangler login
npx wrangler deploy --config src/relay/wrangler.toml

# 3. install the device side (elevated PowerShell; read-only first, synthetic sandbox folder)
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install\install-device.ps1 `
  -RelayUrl "https://<your-relay>.workers.dev" -DeviceId "win-home-01" `
  -ReadRoots "C:\OpenRemoteMCPSandbox\read" -WriteRoots ""

# 4. register identities on the relay, enable it, verify
node scripts/configure/relay-admin.mjs register-device --relay "https://<your-relay>.workers.dev" --device-id win-home-01 --public-key <device_public_key_hex>
node scripts/configure/relay-admin.mjs register-agent  --relay "https://<your-relay>.workers.dev" --agent-id my-agent-01 --public-key <agent public_key_hex>
#   set RELAY_ENABLED="yes" in src/relay/wrangler.toml and redeploy
node scripts/verify/verify-deployment.mjs all --relay "https://<your-relay>.workers.dev" `
  --agent-id my-agent-01 --agent-key-file secrets\agent-key.json `
  --device-id win-home-01 --device-public-key <device_public_key_hex> --dir "C:\OpenRemoteMCPSandbox\write"

# 5. build the endpoint env, publish the MCP endpoint, connect your assistant (see docs/deployment/mcp-endpoint.md)
node scripts/configure/build-site-env.mjs --relay-url "https://<your-relay>.workers.dev" `
  --device-id win-home-01 --device-public-key <device_public_key_hex> `
  --owner-id "<your platform user id>" --agent-id my-agent-01 --agent-key-file secrets\agent-key.json
```

Full guides: [relay](docs/deployment/cloudflare-relay.md) · [Windows device](docs/deployment/windows.md) ·
[MCP endpoint & connector](docs/deployment/mcp-endpoint.md). Or let an AI do it with `AI_DEPLOYMENT.md`.

## Security boundaries (short version)

- **Default deny, default read-only.** The device is read-only until you pass a write root. No delete, move,
  rename, shell, terminal, Python or URL tools exist.
- **Least privilege on the PC.** The agent runs as a dedicated non-admin local account via a scheduled task; code
  and the DPAPI-wrapped device key are read-only to it.
- **Signed everything.** Requests are Ed25519-signed; results carry device-signed receipts verified twice; a
  timeout is never proof that a write failed — query the same `task_id`.
- **Application-layer policy is not an OS jail.** Read [SECURITY.md](SECURITY.md) and the
  [threat model](docs/security/threat-model.md) before trusting it with important data.
- **You are the owner.** The MCP endpoint only answers your platform identity; the relay only answers your keys.

## Free resources — conditions and honesty

- The intended stack is **free-tier friendly**: one Cloudflare Worker + one SQLite Durable Object, plus a private
  ChatGPT Sites endpoint (availability depends on your plan/client). The builder scripts default to conservative
  daily budgets (`DAILY_TOTAL 8000`, `PER_MINUTE_TOTAL 60`, ~30 s polling).
- **No third-party service is claimed to be permanently free.** Quotas, free-plan eligibility (e.g. SQLite
  Durable Objects, custom connectors / developer mode) and pricing are set by Cloudflare / OpenAI and can change.
  Check their current official terms for your account.
- The deployment runbook forbids an AI from buying servers, enabling paid APIs or upgrading plans on its own.
  If a step needs payment, it must stop and ask you.

## Verified platform

| Piece | Verified on |
|---|---|
| Device side | Windows 10/11 x64, Windows PowerShell 5.1+, Node.js 22 LTS |
| Relay | Cloudflare Workers + SQLite Durable Objects (Miniflare `4.20260730.0` for offline tests) |
| MCP endpoint | Worker bundle validated with workerd/Miniflare; hosting surface used: private ChatGPT Sites |
| AI assistant | ChatGPT web + mobile + project chats (custom connector); other MCP clients are untested |

## Current version and known limitations

- **Version `1.0.0-preview.2` (Preview).** Offline acceptance, local end-to-end (real local HTTP relay + real
  device agent + signed receipts) and operator-tool tests pass from a clean copy. The public-network acceptance
  (phases C–F in `AI_DEPLOYMENT.md`) must be run by you on your own accounts; the maintainer's private run is not
  shipped as evidence.
- Windows-only device agent; single owner + single device per endpoint config.
- ChatGPT Sites injects the owner identity headers this endpoint relies on; other hosting surfaces are untested.
- Tool visibility can differ between web, mobile and project chats in ChatGPT — enable the connector per chat.
- No malware/DLP scanning; prompt-injection in file content is a real risk (treat tool output as data).
- No external security audit has been performed.

## Project layout

```
open-remote-mcp/
├── README.md / README.zh-CN.md
├── AI_DEPLOYMENT.md / AI_DEPLOYMENT.zh-CN.md   ← hand these to your AI agent
├── LICENSE  SECURITY.md  CHANGELOG.md
├── src/
│   ├── mcp-server/      MCP endpoint worker (source, bundler, artifact validator, built bundle, hosting.json)
│   ├── relay/           HTTPS relay Worker + protocol/schema/state-machine/budget modules + wrangler.toml
│   ├── device-agent/    Windows device agent + DPAPI identity CLI
│   └── file-executor/   deny-by-default file executor + history CLI + stdin CLI
├── scripts/
│   ├── configure/       generate-keys, build-site-env, relay-admin
│   ├── install/         install-device.ps1, device-runner.ps1
│   ├── verify/          verify-local, verify-deployment, scan-public-tree
│   ├── uninstall/       emergency-stop, resume, uninstall-device
│   └── lib/             relay-client (signing + receipt verification)
├── examples/            placeholder-only configuration templates
├── tests/               unit/ + integration/ (14 suites, run-all.mjs)
├── docs/                architecture/, deployment/, troubleshooting/, security/
└── .github/workflows/   ci.yml (windows-latest, Node 22: scan + verify-local)
```

The protocol modules live in `src/relay/` (`protocol.mjs`, `s4_task_schema.mjs`, `state_machine.mjs`,
`budget_rules.mjs`) and are imported directly by the MCP endpoint and the device agent — there is no separate
`src/protocol/` folder, so there is a single source of truth.

## License, provenance and non-affiliation

- **License:** [MIT](LICENSE) — all code in this repository is original work of the copyright holder; no
  third-party source is vendored; dependency licenses are all permissive
  ([review](docs/security/license-review.md)).
- **Provenance:** clean export of a privately operated prototype (no private Git history, credentials, personal
  paths or production identifiers).
- **Non-affiliation:** Open Remote MCP is an independent project. It is **not affiliated with, endorsed by or
  connected to** Desktop Commander / *Remote Desktop Commander*, OpenAI, ChatGPT, Cloudflare, or any other
  third-party project or platform. An unrelated third-party repository with the same name exists on GitHub; see
  [the name check](docs/security/license-review.md#5-name-check-and-non-affiliation-checked-2026-12-22).
- **Security reports:** please follow [SECURITY.md](SECURITY.md) (private advisory, no public issue).
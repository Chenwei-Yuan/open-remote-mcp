# Deploy the MCP endpoint and connect your AI assistant

The MCP endpoint is a small worker (`src/mcp-server/src/index.js`, bundled to
`src/mcp-server/worker/index.js`) that the hosting platform runs for you. In the verified prototype it was a
**private ChatGPT Sites site** owned by one person and reachable only by that person's ChatGPT account.

> The hosted "Sites / custom connector" surface is owned by the platform and changes over time. This document
> describes the artifact and the configuration values; follow the platform's **current official** instructions
> for creating a site/app from a source folder and for adding a custom MCP connector. If your plan or client does
> not offer it, stop and report — do not fake an endpoint or switch to a paid plan without the owner's approval.

## 1. What you deploy

| File | Purpose |
|---|---|
| `src/mcp-server/src/index.js` | Source of the endpoint worker (imports `../../relay/s4_task_schema.mjs`) |
| `src/mcp-server/build.mjs` | Zero-dependency bundler → writes the single-file `src/mcp-server/worker/index.js` |
| `src/mcp-server/worker/index.js` | The built artifact you actually upload / publish |
| `src/mcp-server/validate-artifact.mjs` | Static checks + a local workerd/Miniflare smoke test of the bundle (owner 403 gate included) |
| `src/mcp-server/.openai/hosting.json` | Hosting manifest: `capabilities: ["mcp"]`, `project_id` placeholder to replace with your own site project id |
| `src/mcp-server/package.json` | `build` / `validate` scripts for the endpoint |
| `scripts/configure/build-site-env.mjs` | Produces `secrets/site-env.json` (the environment variables / secrets for the site) |
| `scripts/configure/relay-admin.mjs` | Registers the device and the agent on the relay |

## 2. Build and validate locally (offline)

```powershell
node src/mcp-server/build.mjs            # rebuild worker/index.js from src/index.js
node src/mcp-server/build.mjs --check    # verify the committed worker/index.js matches the source
node src/mcp-server/validate-artifact.mjs
```

`validate-artifact.mjs` prints a JSON report (`static` checks, tool list, `project_id_placeholder: true` when
`hosting.json` still has the placeholder, and a workerd smoke test proving `/mcp` rejects an unknown caller with
403 and accepts the configured owner).

## 3. Environment variables (site secrets)

```powershell
node scripts/configure/build-site-env.mjs `
  --relay-url "https://<your-relay>.workers.dev" `
  --device-id "win-home-01" `
  --device-public-key "<88-hex device_public_key_hex from install-device.ps1>" `
  --owner-id   "<your platform user id>" `
  [--owner-email "owner@example.com"] `
  --agent-id   "my-agent-01" `
  --agent-key-file secrets\agent-key.json `
  --deadline-ms 0 `
  --out secrets\site-env.json
```

| Variable | Value | Secret? |
|---|---|---|
| `S1_SITE_OWNER_ID` | the platform's owner user id (the value the platform sends as `oai-authenticated-user-id` for your site) | no |
| `S1_SITE_OWNER_EMAIL` | optional fallback owner e-mail (single address) | no |
| `S4_RELAY_URL` | bare `https://` origin of your relay | no |
| `S4_AGENT_ID` | agent id registered on the relay (`agent-key.json` → `agent_id`) | no |
| `S4_AGENT_KEY_VERSION` | `1` (or the value returned by `register-agent --rotate`) | no |
| `S4_AGENT_PRIVATE_KEY` | `private_key_hex` from `secrets/agent-key.json` | **YES — store as a secret** |
| `S4_DEVICE_ID` | device id registered on the relay | no |
| `S4_DEVICE_PUB` | device public key (88 hex) — the endpoint verifies every receipt against it | no |
| `S4_WINDOW_DEADLINE_MS` | `"0"` = no client-side expiry; a positive Unix-ms value hard-stops the endpoint after that time | no |

**How do I find `--owner-id`?** After the first deploy with a temporary `S1_SITE_OWNER_ID`, call the endpoint
from your assistant with the legacy diagnostic tool `ping` (accepted by `tools/call` although not listed in
`tools/list`): it answers `OPEN_REMOTE_MCP_OK owner_id_fp=<len>:<sha256-prefix>` — a non-reversible fingerprint
of the platform-injected user id. Compute `len(uid) + ":" + sha256(uid).slice(0,16)` for your candidate id and
compare; never paste your raw user id into a public place. Alternatively set only `S1_SITE_OWNER_EMAIL` first
(single owner) and add the id later. Both checks are **fail-closed**: no matching owner → HTTP 403.

## 4. Publish the site (private, owner-only)

Use the official Sites/Codex workflow for your account to create a **private** project from a folder containing:

```
your-site/
├─ .openai/hosting.json          <- project_id from your own site (replace the placeholder)
├─ worker/index.js               <- built bundle (src/mcp-server/worker/index.js)
└─ package.json                  <- optional (name + type: module)
```

Set the access policy to **only you** (allowed users = your account), add the environment variables from
`secrets/site-env.json` in the site settings (mark `S4_AGENT_PRIVATE_KEY` as a secret), and publish a new private
version. The site URL is `https://<your-site>.<your-subdomain>.chatgpt.site` and the MCP endpoint is
`POST /mcp` on that origin (`GET /` returns a one-line info page).

> The site is a *private* site: only the owner account is allowed by the platform, and the worker adds its own
> `S1_SITE_OWNER_ID` / `S1_SITE_OWNER_EMAIL` gate on top of it.

## 5. Connect the assistant

**ChatGPT web:** Settings → Connectors / Apps → enable developer mode if required → *Add custom connector* →
Name: `Open Remote MCP` → URL: `https://<your-site>...chatgpt.site` → sign in with the same ChatGPT account when
asked (private site auth, no bearer token). Afterwards a new chat should list 11 `s4_*` tools
(`s4_device_status`, `s4_list`, `s4_read`, `s4_batch_read`, `s4_search_name`, `s4_search_content`, `s4_create`,
`s4_update`, `s4_append`, `s4_task_status`, `s4_task_cancel`).

**ChatGPT mobile:** same account, use the tools / connectors picker next to the input box (or `@Open Remote MCP`)
in the conversation. **If the mobile chat replies that no connector tools are available**, that conversation was
started without the connector: reopen it, tap `+` → tools/connectors, enable `Open Remote MCP`, or start a new
chat and select the connector first. The same applies to *Projects*: a project chat only sees the connector if
it is enabled for that chat (verify web and mobile separately).

## 6. How the assistant must poll (put this in your custom instructions)

- `s4_device_status` is synchronous; the other file tools return `S4_TASK_SUBMITTED task_id=<uuid> …`.
- Always call `s4_task_status` with **that explicit `task_id`** (never "latest"). The device polls the relay
  about every 30 s (`poll_after_ms=30000`), so a task usually completes 0–40 s after submission.
- If status is `queued` / `running`: wait ~30 s, query the **same** `task_id` again; up to ~10 times (~5 min).
  Never resubmit a `s4_create` / `s4_update` / `s4_append` while the old one is not terminal — you would either
  get `S4_ALREADY_EXISTS` / `S4_VERSION_CONFLICT` or a duplicate logical write.
- Only `S4_TASK_SUCCESS … receipt_verified=true` means the operation really happened. `failed` carries an
  `error_code` (e.g. `S4_VERSION_CONFLICT`); `expired`/`cancelled`/`unknown` are not success.
- If the client stops polling too early, simply query the original `task_id` again — do not re-create the task.

## 7. Updating / rollback

- Change `src/mcp-server/src/index.js` (or `src/relay/*.mjs` it shares) → `node src/mcp-server/build.mjs` →
  `node src/mcp-server/validate-artifact.mjs` → publish a new version of the site.
- Keep the previous site version id: the platform lets you re-publish a previous version for rollback.
- Rotating the agent key: `node scripts/configure/generate-keys.mjs --out-dir secrets --force` → rerun
  `relay-admin.mjs register-agent ... --rotate` → rebuild `secrets/site-env.json` → update `S4_AGENT_PRIVATE_KEY`
  and `S4_AGENT_KEY_VERSION` in the site secrets → publish.

## 8. Honest limitations

- Only the ChatGPT Sites hosting surface was verified with this worker: it relies on the platform injecting
  `oai-authenticated-user-id` / `oai-authenticated-user-email` headers. Self-hosting it on another runtime would
  require a trusted authenticating front proxy — **not tested, not claimed**.
- Tool visibility can differ between web, mobile and project chats; verify in the client you actually use.
- The site secrets are stored by the platform; treat your platform account security (MFA, device list) as part of
  the threat model.
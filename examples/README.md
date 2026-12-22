# Examples

Every file here is a **template with placeholders**. Nothing in this folder contains real keys, real hosts or
production identifiers, and nothing works until you replace the placeholders.

| File | What it is | Produced for real by |
|---|---|---|
| `relay/wrangler.toml.example` | Cloudflare Worker configuration for the HTTPS relay | you copy it to `src/relay/wrangler.toml` and fill in `ADMIN_KEY_ID` / `ADMIN_PUBLIC_KEY` |
| `mcp-server/site-env.example.json` | Environment variables (secrets) for the MCP endpoint worker | `node scripts/configure/build-site-env.mjs ...` → `secrets/site-env.json` |
| `device/runner.config.example.json` | `<InstallDir>\state\runner.config.json` used by the device runner | `scripts/install/install-device.ps1` |
| `device/install-command.example.ps1` | How to call the installer (read-only first) | — |

Related templates that live next to the code they configure:

- `src/relay/wrangler.toml` — the relay template (placeholder admin key; `RELAY_ENABLED = "no"`).
- `src/mcp-server/.openai/hosting.json` — MCP endpoint hosting manifest (`project_id` placeholder).
- `src/mcp-server/worker/index.js` — the built, validated single-file MCP endpoint bundle (`node src/mcp-server/build.mjs`).
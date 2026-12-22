# Deploy the HTTPS relay (Cloudflare Workers, free plan)

The relay is a single Worker (`src/relay/index.mjs`) with one SQLite Durable Object class
(`Coordinator`). It stores identities, the task queue, budgets and an audit log. It is deployed to **your own**
Cloudflare account.

> Platform terms, free-tier quotas and whether SQLite-backed Durable Objects are included in the free plan can
> change. Check the Cloudflare dashboard / official pricing page for your account before relying on "free".
> No third-party service is claimed to be permanently free.

## 0. Prerequisites

- Node.js 20+ and npm.
- A Cloudflare account (the free plan is sufficient for personal use at the budgets in the template).
- Network access to `api.cloudflare.com` (configure `HTTPS_PROXY` / `HTTP_PROXY` if you are behind a proxy).

## 1. Generate keys (once, on your PC)

```powershell
node scripts/configure/generate-keys.mjs --out-dir secrets
```

This writes `secrets/admin-key.json` and `secrets/agent-key.json` (private keys; keep them out of git).
It prints the **admin public key** you need below. Never paste private keys anywhere.

## 2. Configure `src/relay/wrangler.toml`

Copy `examples/relay/wrangler.toml.example` over `src/relay/wrangler.toml` (or edit it in place) and set:

| Setting | Value |
|---|---|
| `name` | a globally unique Worker name in your account, e.g. `open-remote-mcp-relay` (add a suffix if taken) |
| `ADMIN_KEY_ID` | the `key_id` from `admin-key.json` (default `admin-1`; pass `--admin-id` to `generate-keys.mjs` if you want another) |
| `ADMIN_PUBLIC_KEY` | `public_key_hex` from `admin-key.json` (88 hex) |
| `RELAY_ENABLED` | keep `"no"` for the first deploy |
| `WINDOW_DEADLINE_MS` | absolute Unix ms hard deadline, e.g. `1893456000000` (2030-01-01). Every business route fails with `WINDOW_CLOSED` after it. |
| `BASE_POLL_MS` | `30000` (verified value) |
| budgets | `DAILY_TOTAL 8000`, `DAILY_DEVICE 5000`, `DAILY_AGENT 2000`, `DAILY_ADMIN 200`, `PER_MINUTE_TOTAL 60` |

## 3. Deploy

```powershell
npx wrangler login                       # opens the browser for the official OAuth flow (you do this)
npx wrangler deploy --config src/relay/wrangler.toml
# note the printed URL: https://<name>.<your-subdomain>.workers.dev
```

First deploy runs with `RELAY_ENABLED = "no"`; that is intended. `GET /health` will answer
`relay_enabled: false` and every business route returns `503 RELAY_DISABLED`.

## 4. Verify the deployment

```powershell
$R = "https://<name>.<your-subdomain>.workers.dev"
Invoke-RestMethod "$R/health" | ConvertTo-Json
# expect: ok=true, relay_enabled=false, window_configured=true, window_closed=false  (before enabling)
```

## 5. Register identities, then enable

```powershell
# device public key: printed by scripts\install\install-device.ps1 (device_public_key_hex)
node scripts/configure/relay-admin.mjs register-device --relay $R --device-id win-demo-01 --public-key <88-hex>
node scripts/configure/relay-admin.mjs register-agent  --relay $R --agent-id  my-agent-01 --public-key <88-hex from agent-key.json>
node scripts/configure/relay-admin.mjs overview --relay $R
```

Then set `RELAY_ENABLED = "yes"` in `src/relay/wrangler.toml` and redeploy:

```powershell
npx wrangler deploy --config src/relay/wrangler.toml
node scripts/verify/verify-deployment.mjs health --relay $R --agent-id my-agent-01 --agent-key-file secrets\agent-key.json --device-id win-demo-01 --device-public-key <88-hex>
# ok === true  <=>  relay_enabled && window_configured && !window_closed
```

> An HTTP 200 on `/health` is **not** readiness. Only `ok: true` from `verify-deployment.mjs health` (or the
> three flags above) means the relay is ready.

## 6. Day-to-day operations

| Task | Command |
|---|---|
| Overview (devices, agents, task counts, kill switch) | `node scripts/configure/relay-admin.mjs overview --relay $R` |
| Budget usage / pressure | `node scripts/configure/relay-admin.mjs budget --relay $R` |
| Recent audit entries (metadata only) | `node scripts/configure/relay-admin.mjs audit --limit 20 --relay $R` |
| Cloud kill switch ON / OFF | `node scripts/configure/relay-admin.mjs emergency-stop --on` / `--off` |
| Rotate a device key | reinstall the device → `register-device ... --rotate` (or `--reregister` after revoke) |
| Revoke a lost device / agent | `relay-admin.mjs revoke-device --device-id <id>` / `revoke-agent --agent-id <id>` |
| Live logs (optional) | `npx wrangler tail --config src/relay/wrangler.toml` |

The admin private key defaults to `secrets/admin-key.json` when the CLI is run from the repository root; pass
`--admin-key-file <path>` (or `ADMIN_PRIVATE_KEY_FILE`) otherwise. `relay-admin.mjs` never prints the key.

## 7. Hard-disable / remove

- **Fast:** `RELAY_ENABLED = "no"` + redeploy (or `emergency-stop --on`) → all business traffic fails closed.
- **Complete:** `npx wrangler delete --config src/relay/wrangler.toml` removes the Worker and its Durable Object
  storage (identities, task history, audit log). Optionally revoke keys first for an audit trail.

## 8. Troubleshooting pointers

| Symptom | Likely cause | See |
|---|---|---|
| `503 RELAY_DISABLED` | `RELAY_ENABLED` still `"no"` | re-deploy after editing `wrangler.toml` |
| `503 WINDOW_NOT_CONFIGURED` | `WINDOW_DEADLINE_MS` missing / non-positive | fix the var |
| `503 WINDOW_CLOSED` | deadline passed | set a new future deadline and redeploy |
| `401 UNAUTHORIZED` from the CLI | `ADMIN_KEY_ID` / `ADMIN_PUBLIC_KEY` mismatch, or key file from another `generate-keys` run | compare `overview`-independent: the public key in `wrangler.toml` must equal `secrets/admin-key.json`'s `public_key_hex` |
| `429 MINUTE_BUDGET` | polling too fast | wait ~60 s, poll at `poll_after_ms` |
| Deploy asks for a paid plan / DO unavailable | account eligibility changed | stop; do not upgrade silently — ask the owner |
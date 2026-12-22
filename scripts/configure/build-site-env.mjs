// Builds the environment variable JSON for the MCP endpoint worker (ChatGPT Sites env settings).
// Usage:
//   node scripts/configure/build-site-env.mjs --relay-url https://<relay> --device-id <id> \
//        --device-public-key <88-hex> --owner-id <oai-authenticated-user-id> \
//        [--owner-email <email>] [--agent-id <id>] [--agent-key-file secrets/agent-key.json] \
//        [--deadline-ms 0] [--out secrets/site-env.json]
// Output file shape: { "env": { ... } }  (values to paste into the Sites environment settings UI/API)
import fs from 'node:fs'
import path from 'node:path'

const args = process.argv.slice(2)
const opt = (name, def = null) => { const i = args.indexOf(`--${name}`); return i >= 0 && i + 1 < args.length ? args[i + 1] : def }
const has = name => args.includes(`--${name}`)

try {
  const relayUrl = opt('relay-url') || process.env.RELAY_URL
  const agentKeyFile = opt('agent-key-file') || process.env.AGENT_KEY_FILE
  const agentIdArg = opt('agent-id') || process.env.AGENT_ID
  const deviceId = opt('device-id')
  const devicePublicKey = opt('device-public-key')
  const ownerId = opt('owner-id')
  const ownerEmail = opt('owner-email', '')
  const deadlineMs = opt('deadline-ms', '0')
  const out = path.resolve(opt('out') || path.join('secrets', 'site-env.json'))

  if (!relayUrl) throw new Error('--relay-url is required')
  const u = new URL(relayUrl)
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash || u.pathname !== '/') throw new Error('--relay-url must be a bare https:// origin')
  if (!deviceId || !/^[a-z0-9][a-z0-9-]{2,39}$/.test(deviceId)) throw new Error('--device-id must match ^[a-z0-9][a-z0-9-]{2,39}$')
  if (!devicePublicKey || !/^[a-f0-9]{88}$/.test(devicePublicKey)) throw new Error('--device-public-key must be an 88-char hex Ed25519 SPKI public key')
  if (!ownerId && !ownerEmail) throw new Error('--owner-id (oai-authenticated-user-id) or --owner-email is required')
  if (!agentKeyFile) throw new Error('--agent-key-file is required (secrets/agent-key.json from generate-keys.mjs)')
  if (!/^\d+$/.test(deadlineMs)) throw new Error('--deadline-ms must be 0 (no expiry) or a Unix ms timestamp')

  const key = JSON.parse(fs.readFileSync(agentKeyFile, 'utf8'))
  if (!key.private_key_hex || !key.public_key_hex) throw new Error('agent key file must contain private_key_hex and public_key_hex')
  const agentId = agentIdArg || key.agent_id
  if (!agentId || !/^[a-z0-9][a-z0-9-]{2,39}$/.test(agentId)) throw new Error('agent id must match ^[a-z0-9][a-z0-9-]{2,39}$')

  const env = {
    S1_SITE_OWNER_ID: ownerId || '',
    S4_RELAY_URL: u.origin,
    S4_AGENT_ID: agentId,
    S4_AGENT_KEY_VERSION: '1',
    S4_AGENT_PRIVATE_KEY: key.private_key_hex,
    S4_DEVICE_ID: deviceId,
    S4_DEVICE_PUB: devicePublicKey,
    S4_WINDOW_DEADLINE_MS: deadlineMs
  }
  if (ownerEmail) env.S1_SITE_OWNER_EMAIL = ownerEmail
  fs.mkdirSync(path.dirname(out), { recursive: true, mode: 0o700 })
  fs.writeFileSync(out, JSON.stringify({ env }, null, 2) + '\n', { mode: 0o600 })

  const masked = { ...env, S4_AGENT_PRIVATE_KEY: '<redacted ' + env.S4_AGENT_PRIVATE_KEY.length + ' hex chars>' }
  console.log(JSON.stringify({ ok: true, out, env_masked: masked, note: 'Set these variables in the ChatGPT Sites environment (S4_AGENT_PRIVATE_KEY must be a secret).' }, null, 2))
} catch (e) {
  console.error(JSON.stringify({ ok: false, error: e?.message || String(e) }))
  process.exit(1)
}
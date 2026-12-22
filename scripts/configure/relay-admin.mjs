// Operator (admin) CLI for the Open Remote MCP relay.
// Usage:
//   node scripts/configure/relay-admin.mjs <command> [options]
//
// Commands:
//   overview                                  Show devices, agents, task counts, emergency-stop flag.
//   budget                                    Show daily/minute budget usage.
//   audit [--limit N]                         Recent audit entries.
//   register-device --device-id ID --public-key HEX [--key-version N] [--rotate] [--reregister] [--expires-at MS]
//   register-agent  --agent-id  ID --public-key HEX [--key-version N] [--rotate] [--reregister] [--expires-at MS]
//   revoke-device --device-id ID [--reason TEXT]
//   revoke-agent  --agent-id  ID [--reason TEXT]
//   emergency-stop --on|--off [--reason TEXT]  Cloud-side kill switch (relay fails closed while on).
//
// Connection options (or environment variables):
//   --relay URL            RELAY_URL
//   --admin-key-file FILE  ADMIN_PRIVATE_KEY_FILE   (default: secrets/admin-key.json when present)
//   --admin-id ID          ADMIN_KEY_ID             (default: key_id stored in the key file)
//   --admin-key HEX        ADMIN_PRIVATE_KEY
//   --allow-insecure-loopback                      (local testing only: http://127.0.0.1)
//   --pretty                                       Pretty-print JSON output.
import fs from 'node:fs'
import path from 'node:path'
import { createRelayClient, loadKeyFile, sha256Hex } from '../lib/relay-client.mjs'

const argv = process.argv.slice(2)
const command = argv[0]
const flag = name => argv.includes(`--${name}`)
const opt = (name, def = null) => { const i = argv.indexOf(`--${name}`); return i >= 0 && i + 1 < argv.length ? argv[i + 1] : def }

function fail(command, error, extra = {}) {
  console.error(JSON.stringify({ ok: false, command, error, ...extra }, null, flag('pretty') ? 2 : 0))
  process.exit(1)
}

if (!command || command === '--help' || command === '-h') {
  console.log('Usage: node scripts/configure/relay-admin.mjs <overview|budget|audit|register-device|register-agent|revoke-device|revoke-agent|emergency-stop> [options]')
  process.exit(0)
}

try {
  const relayUrl = opt('relay') || process.env.RELAY_URL
  if (!relayUrl) throw new Error('Relay URL is required: --relay https://... or RELAY_URL')
  let adminId = opt('admin-id') || process.env.ADMIN_KEY_ID
  let privateKeyHex = opt('admin-key') || process.env.ADMIN_PRIVATE_KEY || null
  let keyFile = opt('admin-key-file') || process.env.ADMIN_PRIVATE_KEY_FILE
  if (!keyFile && !privateKeyHex) {
    const dflt = path.resolve('secrets', 'admin-key.json')
    if (fs.existsSync(dflt)) keyFile = dflt
  }
  if (keyFile) {
    const k = loadKeyFile(keyFile)
    privateKeyHex = privateKeyHex || k.private_key_hex
    adminId = adminId || k.key_id
  }
  if (!privateKeyHex) throw new Error('Admin key required: --admin-key-file secrets/admin-key.json (or ADMIN_PRIVATE_KEY_FILE / ADMIN_PRIVATE_KEY)')
  if (!adminId) throw new Error('Admin key id required: --admin-id or ADMIN_KEY_ID (or the key file key_id)')

  const client = createRelayClient({
    relayUrl, role: 'admin', keyId: adminId, keyVersion: 1,
    privateKeyHex, allowInsecureLoopback: flag('allow-insecure-loopback')
  })

  let route, body = {}
  if (command === 'overview') { route = '/v1/admin/overview' }
  else if (command === 'budget') { route = '/v1/admin/budget-status' }
  else if (command === 'audit') { route = '/v1/admin/audit'; const limit = Number(opt('limit', '20')); if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new Error('--limit must be 1..200'); body = { limit } }
  else if (command === 'register-device' || command === 'register-agent') {
    const idField = command === 'register-device' ? 'device_id' : 'agent_id'
    const id = opt(command === 'register-device' ? 'device-id' : 'agent-id')
    const publicKey = opt('public-key')
    if (!id) throw new Error(`--${command === 'register-device' ? 'device-id' : 'agent-id'} is required`)
    if (!publicKey) throw new Error('--public-key <88-hex> is required')
    route = command === 'register-device' ? '/v1/admin/register-device' : '/v1/admin/register-agent'
    body = { [idField]: id, public_key: publicKey }
    if (opt('key-version')) body.key_version = Number(opt('key-version'))
    if (flag('rotate')) body.rotate = true
    if (flag('reregister')) body.reregister = true
    if (opt('expires-at')) body.expires_at = Number(opt('expires-at'))
  } else if (command === 'revoke-device' || command === 'revoke-agent') {
    const device = command === 'revoke-device'
    const id = opt(device ? 'device-id' : 'agent-id')
    if (!id) throw new Error(`--${device ? 'device-id' : 'agent-id'} is required`)
    route = device ? '/v1/admin/revoke-device' : '/v1/admin/revoke-agent'
    body = { [device ? 'device_id' : 'agent_id']: id, reason: opt('reason', 'revoked') }
  } else if (command === 'emergency-stop') {
    if (!flag('on') && !flag('off')) throw new Error('emergency-stop requires --on or --off')
    route = '/v1/admin/emergency-stop'
    body = { enabled: flag('on'), reason: opt('reason', 'operator-cli') }
  } else {
    throw new Error('Unknown command: ' + command)
  }

  const res = await client.request(route, body)
  const out = { ok: res.ok === true, command, status: res.status, error: res.error || undefined, response: res.data ?? undefined }
  console.log(JSON.stringify(out, null, flag('pretty') ? 2 : 0))
  process.exit(res.ok ? 0 : 1)
} catch (e) {
  fail(command, e?.message || String(e))
}
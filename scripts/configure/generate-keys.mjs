// Generates Ed25519 identities for the operator (admin) and the MCP endpoint agent.
// Usage:
//   node scripts/configure/generate-keys.mjs [--out-dir ./secrets] [--admin-id admin-1] [--agent-id open-remote-agent] [--force]
// Output: secrets/admin-key.json, secrets/agent-key.json (mode 0600 where supported) + JSON summary on stdout.
// Private keys are NEVER printed to stdout. Keep the secrets directory out of any repository.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '..', '..')

function parseArgs(argv) {
  const out = { outDir: path.join(ROOT, 'secrets'), adminId: 'admin-1', agentId: 'open-remote-agent', force: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--out-dir') out.outDir = path.resolve(argv[++i])
    else if (a === '--admin-id') out.adminId = argv[++i]
    else if (a === '--agent-id') out.agentId = argv[++i]
    else if (a === '--force') out.force = true
  }
  return out
}

function newKey() {
  const kp = crypto.generateKeyPairSync('ed25519')
  return {
    public_key_hex: kp.publicKey.export({ type: 'spki', format: 'der' }).toString('hex'),
    private_key_hex: kp.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('hex')
  }
}

const ID_RE = /^[a-z0-9][a-z0-9-]{2,39}$/

try {
  const args = parseArgs(process.argv.slice(2))
  if (!ID_RE.test(args.adminId)) throw new Error('admin id must be 3-40 chars: a-z 0-9 -')
  if (!ID_RE.test(args.agentId)) throw new Error('agent id must be 3-40 chars: a-z 0-9 -')
  fs.mkdirSync(args.outDir, { recursive: true, mode: 0o700 })
  const adminFile = path.join(args.outDir, 'admin-key.json')
  const agentFile = path.join(args.outDir, 'agent-key.json')
  for (const f of [adminFile, agentFile]) {
    if (fs.existsSync(f) && !args.force) throw new Error('Refusing to overwrite existing key file (use --force to rotate): ' + f)
  }
  const now = new Date().toISOString()
  const admin = newKey()
  const agent = newKey()
  fs.writeFileSync(adminFile, JSON.stringify({ schema: 'open-remote-mcp-key-v1', role: 'admin', key_id: args.adminId, ...admin, created_at: now }, null, 2) + '\n', { mode: 0o600 })
  fs.writeFileSync(agentFile, JSON.stringify({ schema: 'open-remote-mcp-key-v1', role: 'agent', agent_id: args.agentId, ...agent, created_at: now }, null, 2) + '\n', { mode: 0o600 })
  try { fs.chmodSync(args.outDir, 0o700); fs.chmodSync(adminFile, 0o600); fs.chmodSync(agentFile, 0o600) } catch {}

  console.log(JSON.stringify({
    ok: true,
    out_dir: args.outDir,
    admin: { key_id: args.adminId, public_key_hex: admin.public_key_hex, file: adminFile },
    agent: { agent_id: args.agentId, public_key_hex: agent.public_key_hex, file: agentFile },
    next: [
      'Put admin.public_key_hex into src/relay/wrangler.toml ADMIN_PUBLIC_KEY (and ADMIN_KEY_ID) before deploying the relay.',
      'Register the agent public key with: node scripts/configure/relay-admin.mjs register-agent --agent-id <id> --public-key <hex>',
      'Build the ChatGPT Sites env file with: node scripts/configure/build-site-env.mjs ...'
    ],
    warning: 'Keep the secrets directory private. Never commit, paste into chat, or share the private keys.'
  }, null, 2))
} catch (e) {
  console.error(JSON.stringify({ ok: false, error: e?.message || String(e) }))
  process.exit(1)
}
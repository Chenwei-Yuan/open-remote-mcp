// S3 长期设备身份：Ed25519 密钥生成/加载 + Windows DPAPI 当前用户加密存储。
// 不把私钥写入日志；CLI 只输出公钥与保存路径。
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const DPAPI_PS1 = path.join(__dirname, 'dpapi.ps1')

export function generateIdentity({ device_id, key_version = 1, created_at = Date.now() } = {}) {
  if (typeof device_id !== 'string' || !/^[a-z0-9][a-z0-9-]{2,39}$/.test(device_id)) throw new Error('BAD_DEVICE_ID')
  const kp = crypto.generateKeyPairSync('ed25519')
  const publicKeyHex = kp.publicKey.export({ type: 'spki', format: 'der' }).toString('hex')
  const privateKeyHex = kp.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('hex')
  return { format: 'S3-IDENTITY-v1', device_id, key_version, created_at, public_key_hex: publicKeyHex, private_key_hex: privateKeyHex }
}

function runDpapi(action, inputBase64) {
  if (process.platform !== 'win32') throw new Error('DPAPI_ONLY_ON_WINDOWS')
  const ps = process.env.SystemRoot ? path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe') : 'powershell.exe'
  const r = spawnSync(ps, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', DPAPI_PS1, '-Action', action], {
    input: inputBase64,
    encoding: 'utf8',
    timeout: 15000,
    windowsHide: true,
    maxBuffer: 1024 * 1024
  })
  if (r.status !== 0) throw new Error('DPAPI_FAILED:' + (r.stderr || '').trim().slice(0, 120))
  const out = (r.stdout || '').trim()
  if (!out) throw new Error('DPAPI_EMPTY_OUTPUT')
  return out
}

export function protectIdentityJson(identity) {
  const plain = Buffer.from(JSON.stringify(identity), 'utf8').toString('base64')
  const enc = runDpapi('Protect', plain)
  return { format: 'S3-DPAPI-v1', scope: 'CurrentUser', protected_base64: enc }
}

export function unprotectIdentityJson(wrapped) {
  if (!wrapped || wrapped.format !== 'S3-DPAPI-v1' || typeof wrapped.protected_base64 !== 'string') throw new Error('BAD_DPAPI_FILE')
  const plain = runDpapi('Unprotect', wrapped.protected_base64)
  const identity = JSON.parse(Buffer.from(plain, 'base64').toString('utf8'))
  if (!identity || identity.format !== 'S3-IDENTITY-v1' || typeof identity.private_key_hex !== 'string') throw new Error('BAD_IDENTITY_CONTENT')
  return identity
}

export function saveIdentity(identity, outPath, { useDpapi = true } = {}) {
  const abs = path.resolve(outPath)
  fs.mkdirSync(path.dirname(abs), { recursive: true })
  const payload = useDpapi ? protectIdentityJson(identity) : identity
  fs.writeFileSync(abs, JSON.stringify(payload, null, 2), { encoding: 'utf8', mode: 0o600 })
  return abs
}

export function loadIdentity(filePath) {
  const raw = JSON.parse(fs.readFileSync(path.resolve(filePath), 'utf8'))
  if (raw?.format === 'S3-DPAPI-v1') return unprotectIdentityJson(raw)
  if (raw?.format === 'S3-IDENTITY-v1' && typeof raw.private_key_hex === 'string') return raw
  throw new Error('BAD_IDENTITY_FILE')
}

// 仅用于测试/临时内存：从 pkcs8 hex 推导公钥 spki hex。
export function publicFromPrivate(privateKeyHex) {
  const priv = crypto.createPrivateKey({ key: Buffer.from(privateKeyHex, 'hex'), format: 'der', type: 'pkcs8' })
  const pub = crypto.createPublicKey(priv)
  return pub.export({ type: 'spki', format: 'der' }).toString('hex')
}

function main(argv) {
  const cmd = argv[0]
  if (cmd === 'generate') {
    const get = name => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined }
    const deviceId = get('--device-id')
    const out = get('--out')
    const noDpapi = argv.includes('--no-dpapi')
    if (!deviceId || !out) throw new Error('usage: identity.mjs generate --device-id ID --out FILE [--no-dpapi]')
    const id = generateIdentity({ device_id: deviceId })
    const abs = saveIdentity(id, out, { useDpapi: !noDpapi })
    console.log(JSON.stringify({ ok: true, device_id: deviceId, public_key_hex: id.public_key_hex, key_version: 1, saved_to: abs, dpapi: !noDpapi }))
    return
  }
  if (cmd === 'public') {
    const i = argv.indexOf('--file')
    if (i < 0) throw new Error('usage: identity.mjs public --file FILE')
    const id = loadIdentity(argv[i + 1])
    console.log(JSON.stringify({ ok: true, device_id: id.device_id, public_key_hex: id.public_key_hex, key_version: id.key_version }))
    return
  }
  throw new Error('usage: identity.mjs <generate|public> ...')
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { main(process.argv.slice(2)) } catch (e) { console.error(e.message); process.exit(1) }
}
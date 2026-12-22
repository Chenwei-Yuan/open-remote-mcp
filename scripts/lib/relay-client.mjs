// Shared relay client used by operator scripts (relay-admin, verify-deployment).
// - Ed25519 request signing: canonical = S3REQ1\nrole\nkeyId\nPOST\nroute\nts\nnonce\nsha256(body)
// - Strict transport: fixed https origin, no redirects, bounded response size and timeout.
// - Independent device receipt verification (success: S3-RCPT1 / failed: S4-RCPT2).
import crypto from 'node:crypto'
import fs from 'node:fs'

export const TERMINAL_STATES = new Set(['success', 'failed', 'expired', 'cancelled', 'unknown'])
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const HEX128_RE = /^[a-f0-9]{128}$/
const MAX_RESPONSE_BYTES = 262144
const DEFAULT_TIMEOUT_MS = 10000

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex')
}

export function hexToPublicKey(hex) {
  if (typeof hex !== 'string' || !/^[a-f0-9]{88}$/.test(hex)) throw new Error('Public key must be an 88-character hex SPKI Ed25519 key')
  return crypto.createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' })
}

export function hexToPrivateKey(hex) {
  if (typeof hex !== 'string' || !/^[a-f0-9]{64,200}$/.test(hex)) throw new Error('Private key must be hex-encoded PKCS8 Ed25519 key material')
  return crypto.createPrivateKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'pkcs8' })
}

// Reads a hex key from: a key JSON file ({private_key_hex|public_key_hex}), or a raw hex file / hex string.
export function readKeyHex(value) {
  if (!value) return null
  if (fs.existsSync(value) && fs.statSync(value).isFile()) {
    const text = fs.readFileSync(value, 'utf8').trim()
    if (text.startsWith('{')) {
      const j = JSON.parse(text)
      return j.private_key_hex || j.public_key_hex || null
    }
    return text
  }
  return value
}

export function loadKeyFile(file) {
  const j = JSON.parse(fs.readFileSync(file, 'utf8'))
  if (!j.private_key_hex || !j.public_key_hex) throw new Error('Key file must contain private_key_hex and public_key_hex: ' + file)
  return j
}

export function normalizeRelayUrl(url, { allowInsecureLoopback = false } = {}) {
  let u
  try { u = new URL(url) } catch { throw new Error('RELAY_URL is not a valid URL: ' + url) }
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname)
  if (u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) throw new Error('RELAY_URL must be a bare origin without path, query, hash or credentials')
  if (u.protocol === 'https:') return u.origin
  if (allowInsecureLoopback && u.protocol === 'http:' && loopback) return u.origin
  throw new Error('RELAY_URL must use https:// (http:// is accepted only for loopback with --allow-insecure-loopback)')
}

export function createRelayClient({
  relayUrl, role, keyId, keyVersion = 1, privateKeyHex,
  allowInsecureLoopback = false, timeoutMs = DEFAULT_TIMEOUT_MS, fetchImpl = globalThis.fetch
}) {
  if (!['admin', 'agent', 'device'].includes(role)) throw new Error('role must be admin, agent or device')
  if (typeof keyId !== 'string' || !/^[a-z0-9][a-z0-9-]{2,39}$/.test(keyId)) throw new Error('Invalid key id (3-40 chars: a-z 0-9 -)')
  const origin = normalizeRelayUrl(relayUrl, { allowInsecureLoopback })
  const privateKey = hexToPrivateKey(privateKeyHex)
  const publicKeyHex = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).toString('hex')

  async function request(route, bodyObj = {}) {
    if (!/^\/v1\/[a-z]+\/[a-z-]+$/.test(route)) throw new Error('Route not allowed: ' + route)
    const body = JSON.stringify(bodyObj ?? {})
    const ts = Date.now()
    const nonce = crypto.randomBytes(16).toString('hex')
    const canonical = ['S3REQ1', role, keyId, 'POST', route, String(ts), nonce, sha256Hex(Buffer.from(body, 'utf8'))].join('\n')
    const signature = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('hex')
    const ctl = new AbortController()
    const timer = setTimeout(() => ctl.abort(), timeoutMs)
    let resp
    try {
      resp = await fetchImpl(origin + route, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-s3-role': role,
          'x-s3-key-id': keyId,
          'x-s3-key-version': String(keyVersion),
          'x-s3-timestamp': String(ts),
          'x-s3-nonce': nonce,
          'x-s3-signature': signature
        },
        body,
        redirect: 'manual',
        signal: ctl.signal
      })
    } catch (e) {
      return { ok: false, status: 0, error: ctl.signal.aborted ? 'REQUEST_TIMEOUT' : 'NETWORK_ERROR', message: e?.message || String(e) }
    } finally { clearTimeout(timer) }
    if (resp.redirected === true || (resp.status >= 300 && resp.status < 400)) return { ok: false, status: resp.status, error: 'REDIRECT_REJECTED' }
    if (typeof resp.url === 'string' && resp.url.length > 0 && resp.url !== origin + route) return { ok: false, status: resp.status, error: 'FINAL_ENDPOINT_MISMATCH' }
    let text = ''
    try { text = await resp.text() } catch { return { ok: false, status: resp.status, error: 'RESPONSE_READ_FAILED' } }
    if (text.length > MAX_RESPONSE_BYTES) return { ok: false, status: resp.status, error: 'RESPONSE_TOO_LARGE' }
    let data = null
    try { data = JSON.parse(text) } catch {}
    return { ok: resp.status === 200 && data?.ok === true, status: resp.status, data, error: resp.status === 200 ? (data?.ok === true ? null : 'BAD_RESPONSE') : (data?.error || `HTTP_${resp.status}`), httpStatus: resp.status }
  }

  async function health() {
    const ctl = new AbortController()
    const timer = setTimeout(() => ctl.abort(), timeoutMs)
    try {
      const resp = await fetchImpl(origin + '/health', { method: 'GET', redirect: 'manual', signal: ctl.signal })
      if (resp.status !== 200) return { ok: false, status: resp.status, error: `HTTP_${resp.status}` }
      const data = await resp.json().catch(() => null)
      const ok = !!data && data.ok === true && data.relay_enabled === true && data.window_configured === true && data.window_closed === false
      const error = !data ? 'BAD_RESPONSE' : data.relay_enabled !== true ? 'RELAY_DISABLED' : data.window_configured !== true ? 'WINDOW_NOT_CONFIGURED' : data.window_closed === true ? 'WINDOW_CLOSED' : null
      return { ok, status: 200, data, error }
    } catch (e) {
      return { ok: false, status: 0, error: ctl.signal.aborted ? 'REQUEST_TIMEOUT' : 'NETWORK_ERROR', message: e?.message || String(e) }
    } finally { clearTimeout(timer) }
  }

  return { origin, role, keyId, keyVersion, publicKeyHex, request, health }
}

// Independently verifies a terminal task receipt with the device public key.
// success (s4_*): ["S3-RCPT1", task_id, lease_id, device_id, "success", sha256(JSON.stringify(result))]
// failed  (s4_*): ["S4-RCPT2", task_id, lease_id, device_id, "failed", sha256("null"), error_code]
export function verifyTaskReceipt(task, devicePublicKey, { expectDeviceId = null, expectTool = null } = {}) {
  const pub = typeof devicePublicKey === 'string' ? hexToPublicKey(devicePublicKey) : devicePublicKey
  if (!task || typeof task !== 'object') return { ok: false, reason: 'NO_TASK' }
  if (task.status !== 'success' && task.status !== 'failed') return { ok: false, reason: 'NOT_TERMINAL' }
  if (expectDeviceId && task.device_id !== expectDeviceId) return { ok: false, reason: 'DEVICE_MISMATCH' }
  if (expectTool && task.tool !== expectTool) return { ok: false, reason: 'TOOL_MISMATCH' }
  const r = task.receipt
  if (!r || typeof r.message !== 'string' || typeof r.signature !== 'string' || !HEX128_RE.test(r.signature)) return { ok: false, reason: 'NO_RECEIPT' }
  let arr
  try { arr = JSON.parse(r.message) } catch { return { ok: false, reason: 'BAD_RECEIPT_MESSAGE' } }
  if (!Array.isArray(arr)) return { ok: false, reason: 'BAD_RECEIPT_MESSAGE' }
  const isFailed = task.status === 'failed'
  if (arr.length !== (isFailed ? 7 : 6)) return { ok: false, reason: 'BAD_RECEIPT_SHAPE' }
  if (arr[0] !== (isFailed ? 'S4-RCPT2' : 'S3-RCPT1') || arr[1] !== task.task_id || !UUID_RE.test(String(arr[2])) || arr[3] !== task.device_id || arr[4] !== task.status) {
    return { ok: false, reason: 'RECEIPT_BINDING_MISMATCH' }
  }
  if (!isFailed) {
    if (arr[5] !== sha256Hex(Buffer.from(JSON.stringify(task.result ?? null), 'utf8'))) return { ok: false, reason: 'RECEIPT_RESULT_HASH_MISMATCH' }
  } else {
    if (arr[5] !== sha256Hex(Buffer.from('null', 'utf8'))) return { ok: false, reason: 'RECEIPT_RESULT_HASH_MISMATCH' }
    if (typeof task.error_code !== 'string' || !task.error_code || arr[6] !== task.error_code) return { ok: false, reason: 'RECEIPT_ERROR_CODE_MISMATCH' }
  }
  const valid = crypto.verify(null, Buffer.from(r.message, 'utf8'), pub, Buffer.from(r.signature, 'hex'))
  if (!valid) return { ok: false, reason: 'BAD_SIGNATURE' }
  return { ok: true, reason: 'OK' }
}

export function sleep(ms) { return new Promise(r => setTimeout(r, ms)) }

export function randomRequestId(prefix = 'verify') {
  return `${prefix}-${Date.now().toString(36)}-${crypto.randomBytes(6).toString('hex')}`
}
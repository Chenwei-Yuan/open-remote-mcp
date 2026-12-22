// Shared test helpers: Miniflare + SQLite Durable Object.
// Every request is a local simulation (dispatchFetch); no public network calls are made.
const path = require('node:path')
const fs = require('node:fs')
const os = require('node:os')
const crypto = require('node:crypto')
const assert = require('node:assert/strict')

const ROOT = path.resolve(__dirname, '..')
const SRC_DIR = path.join(ROOT, 'src')
const WORKER_DIR = path.join(SRC_DIR, 'relay')
const MCP_DIR = path.join(SRC_DIR, 'mcp-server')
const SITES_BUNDLE = path.join(MCP_DIR, 'worker', 'index.js')
const SITES_SOURCE = path.join(MCP_DIR, 'src', 'index.js')
const AGENT_DIR = path.join(SRC_DIR, 'device-agent')
const EXEC_DIR = path.join(SRC_DIR, 'file-executor')
const REPORT_DIR = process.env.ORMCP_REPORT_DIR || path.join(__dirname, '.reports')
fs.mkdirSync(REPORT_DIR, { recursive: true })

let Miniflare
if (process.env.S3_MINIFLARE_PATH) {
  ({ Miniflare } = require(process.env.S3_MINIFLARE_PATH))
} else {
  ({ Miniflare } = require('miniflare'))
}

const RELAY_ORIGIN = 'https://relay.local.test'
const tmpDirs = []

function makeKey() {
  const kp = crypto.generateKeyPairSync('ed25519')
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    publicKeyHex: kp.publicKey.export({ type: 'spki', format: 'der' }).toString('hex'),
    privateKeyHex: kp.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('hex')
  }
}

// Canonicalise the temp root: an 8.3 short-path TEMP (a RUNNER~1-style directory) would otherwise be rejected by the executor's short-name policy
function canonTmp(p) { const r = fs.realpathSync.native(p); return r.startsWith('\\\\?\\') ? r.slice(4) : r }
function tempDir(label) {
  const d = canonTmp(fs.mkdtempSync(path.join(os.tmpdir(), 'ormcp-' + label + '-')))
  tmpDirs.push(d)
  return d
}

function cleanupTmp() {
  for (const d of tmpDirs.splice(0)) {
    try { fs.rmSync(d, { recursive: true, force: true }) } catch {}
  }
}

function openRelay({ adminKey, bindings = {}, persist = null } = {}) {
  const opts = {
    modules: true,
    modulesRoot: WORKER_DIR,
    scriptPath: path.join(WORKER_DIR, 'index.mjs'),
    compatibilityDate: '2026-08-06',
    durableObjects: { COORDINATOR: { className: 'Coordinator', useSQLite: true } },
    bindings: {
      RELAY_ENABLED: 'yes',
      TEST_MODE: 'yes',
      ADMIN_KEY_ID: 'admin-bootstrap',
      ADMIN_PUBLIC_KEY: adminKey.publicKeyHex,
      WINDOW_DEADLINE_MS: '4102444800000',
      BASE_POLL_MS: '15000',
      ONLINE_WINDOW_MS: '180000',
      ROTATION_GRACE_MS: '600000',
      DAILY_TOTAL: '40000',
      DAILY_DEVICE: '20000',
      DAILY_AGENT: '10000',
      DAILY_ADMIN: '1000',
      PER_MINUTE_TOTAL: '60',
      ...bindings
    }
  }
  if (persist) opts.durableObjectsPersist = persist
  return new Miniflare(opts)
}

function signedHeaders({ role, keyId, privateKey, keyVersion, path: reqPath, bodyStr, now, nonce }) {
  const bodySha = crypto.createHash('sha256').update(bodyStr, 'utf8').digest('hex')
  const canonical = ['S3REQ1', role, keyId, 'POST', reqPath, String(now), nonce, bodySha].join('\n')
  const signature = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('hex')
  const headers = {
    'content-type': 'application/json',
    'x-s3-role': role,
    'x-s3-key-id': keyId,
    'x-s3-timestamp': String(now),
    'x-s3-nonce': nonce,
    'x-s3-signature': signature
  }
  if (keyVersion !== undefined && keyVersion !== null) headers['x-s3-key-version'] = String(keyVersion)
  return headers
}

async function call(mf, { role, keyId, key, keyVersion, path: reqPath, body = {}, now = Date.now(), nonce = crypto.randomBytes(16).toString('hex'), headers: extra = {}, rawBody = null }) {
  const bodyStr = rawBody !== null ? rawBody : JSON.stringify(body)
  const headers = signedHeaders({ role, keyId, privateKey: key.privateKey, keyVersion, path: reqPath, bodyStr, now, nonce })
  headers['x-s3-test-now'] = String(now)
  Object.assign(headers, extra)
  const resp = await mf.dispatchFetch(RELAY_ORIGIN + reqPath, { method: 'POST', headers, body: bodyStr })
  let data = null
  const text = await resp.text()
  try { data = JSON.parse(text) } catch { data = { raw: text } }
  return { status: resp.status, data, headers: resp.headers }
}

function pathOf(url) {
  return new URL(url).pathname
}

async function adminCall(mf, adminKey, reqPath, body = {}, now = Date.now()) {
  return call(mf, { role: 'admin', keyId: 'admin-bootstrap', key: adminKey, path: reqPath, body, now })
}

async function registerDevice(mf, adminKey, deviceId, deviceKey, now, extra = {}) {
  return adminCall(mf, adminKey, '/v1/admin/register-device', { device_id: deviceId, public_key: deviceKey.publicKeyHex, key_version: 1, ...extra }, now)
}
async function registerAgent(mf, adminKey, agentId, agentKey, now, extra = {}) {
  return adminCall(mf, adminKey, '/v1/admin/register-agent', { agent_id: agentId, public_key: agentKey.publicKeyHex, key_version: 1, ...extra }, now)
}

async function submitTask(mf, agentId, agentKey, body, now) {
  return call(mf, { role: 'agent', keyId: agentId, key: agentKey, keyVersion: 1, path: '/v1/agent/task-submit', body, now })
}
async function pollDevice(mf, deviceId, deviceKey, now, keyVersion = 1) {
  return call(mf, { role: 'device', keyId: deviceId, key: deviceKey, keyVersion, path: '/v1/device/poll', body: { device_id: deviceId }, now })
}
async function startDevice(mf, deviceId, deviceKey, taskId, leaseId, now, keyVersion = 1) {
  return call(mf, { role: 'device', keyId: deviceId, key: deviceKey, keyVersion, path: '/v1/device/start', body: { task_id: taskId, lease_id: leaseId }, now })
}
async function deviceStatus(mf, agentId, agentKey, deviceId, now) {
  return call(mf, { role: 'agent', keyId: agentId, key: agentKey, keyVersion: 1, path: '/v1/agent/device-status', body: { device_id: deviceId }, now })
}
async function taskStatus(mf, agentId, agentKey, taskId, now) {
  return call(mf, { role: 'agent', keyId: agentId, key: agentKey, keyVersion: 1, path: '/v1/agent/task-status', body: { task_id: taskId }, now })
}
async function latestTask(mf, agentId, agentKey, deviceId, now) {
  return call(mf, { role: 'agent', keyId: agentId, key: agentKey, keyVersion: 1, path: '/v1/agent/task-latest', body: { device_id: deviceId }, now })
}
async function cancelTask(mf, agentId, agentKey, now, taskId) {
  const body = taskId ? { task_id: taskId } : {}
  return call(mf, { role: 'agent', keyId: agentId, key: agentKey, keyVersion: 1, path: '/v1/agent/task-cancel', body, now })
}

async function makeReceipt(task, deviceId, deviceKey, resultOverride = null, status = 'success', errorCode = null) {
  const result = status === 'success' ? (resultOverride ?? {
    marker: 'S3_BACKEND_PING_OK',
    task_id: task.task_id,
    nonce: task.payload?.nonce ?? null,
    executed_at: Date.now(),
    runtime: 's3-device-v1'
  }) : null
  const resultStr = status === 'success' ? JSON.stringify(result) : 'null'
  const resultSha = crypto.createHash('sha256').update(resultStr, 'utf8').digest('hex')
  const message = JSON.stringify(status === 'failed' && task.tool?.startsWith('s4_')
    ? ['S4-RCPT2', task.task_id, task.lease_id, deviceId, status, resultSha, errorCode]
    : ['S3-RCPT1', task.task_id, task.lease_id, deviceId, status, resultSha])
  const signature = crypto.sign(null, Buffer.from(message, 'utf8'), deviceKey.privateKey).toString('hex')
  return { result, message, signature }
}

async function sendReceipt(mf, deviceId, deviceKey, taskId, leaseId, receipt, { status = 'success', errorCode = null, now, keyVersion = 1, signatureOverride = null } = {}) {
  const body = {
    task_id: taskId,
    lease_id: leaseId,
    status,
    receipt_message: receipt.message,
    receipt_signature: signatureOverride ?? receipt.signature
  }
  if (status === 'success') body.result = receipt.result
  else body.error_code = errorCode || 'EXECUTION_FAILED'
  return call(mf, { role: 'device', keyId: deviceId, key: deviceKey, keyVersion, path: '/v1/device/receipt', body, now })
}

async function offlineDevice(mf, deviceId, deviceKey, now) {
  return call(mf, { role: 'device', keyId: deviceId, key: deviceKey, keyVersion: 1, path: '/v1/device/offline', body: { device_id: deviceId, reason: 'SHUTDOWN' }, now })
}

module.exports = {
  ROOT, SRC_DIR, S3_ROOT: SRC_DIR, WORKER_DIR, MCP_DIR, SITES_BUNDLE, SITES_SOURCE, AGENT_DIR, EXEC_DIR, REPORT_DIR, Miniflare, RELAY_ORIGIN,
  makeKey, tempDir, cleanupTmp, openRelay, call, adminCall, registerDevice, registerAgent,
  submitTask, pollDevice, startDevice, deviceStatus, taskStatus, latestTask, cancelTask,
  makeReceipt, sendReceipt, offlineDevice, pathOf, assert
}
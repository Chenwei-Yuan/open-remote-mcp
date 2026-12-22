// Live deployment verification (runs from the operator's side, talking to the deployed relay as the agent identity).
// Every write to the device is done on a synthetic file that this script creates under --dir.
//
// Usage:
//   node scripts/verify/verify-deployment.mjs <health|device|ping|roundtrip|task|all> [options]
//
// Environment (or flags):
//   RELAY_URL / --relay                 https://<your-relay-host>
//   AGENT_ID / --agent-id               agent id registered on the relay
//   AGENT_KEY_FILE / --agent-key-file   secrets/agent-key.json (or AGENT_PRIVATE_KEY hex)
//   AGENT_KEY_VERSION                   default 1
//   DEVICE_ID / --device-id             device id registered on the relay
//   DEVICE_PUBLIC_KEY / --device-public-key  or --device-public-key-file (JSON with public_key_hex)
//
// Options:
//   --wait <seconds>            Max wait for device online / task completion (default: device 120, task 120)
//   --poll-interval-ms <ms>     Task status polling interval (default 5000; keep >= 3000 to respect relay budgets)
//   --dir <absolute path>       Existing folder inside the device's authorized write root (roundtrip only)
//   --task-id <uuid>            Explicit task id (task command)
//   --tool <s4_name>            Optional expected tool for the task command
//   --allow-insecure-loopback   Local testing only: accept http://127.0.0.1 relay URLs
//
// Progress goes to stderr; the final result is one JSON object on stdout. Exit code 0 only when ok === true.
import path from 'node:path'
import crypto from 'node:crypto'
import fs from 'node:fs'
import {
  createRelayClient, verifyTaskReceipt, normalizeRelayUrl, readKeyHex,
  TERMINAL_STATES, sleep, randomRequestId, sha256Hex
} from '../lib/relay-client.mjs'

const argv = process.argv.slice(2)
const command = argv[0]
const flag = name => argv.includes(`--${name}`)
const opt = (name, def = null) => { const i = argv.indexOf(`--${name}`); return i >= 0 && i + 1 < argv.length ? argv[i + 1] : def }
const log = (...a) => console.error('[verify]', ...a)

if (!command || command === '--help' || command === '-h') {
  console.log('Usage: node scripts/verify/verify-deployment.mjs <health|device|ping|roundtrip|task|all> [options]  (see header of this file)')
  process.exit(0)
}

function finish(result, code) {
  console.log(JSON.stringify(result))
  process.exit(code ?? (result.ok ? 0 : 1))
}

function resolveConfig() {
  const relayUrl = opt('relay') || process.env.RELAY_URL
  const agentId = opt('agent-id') || process.env.AGENT_ID
  const deviceId = opt('device-id') || process.env.DEVICE_ID
  let privateKeyHex = process.env.AGENT_PRIVATE_KEY || null
  const keyFile = opt('agent-key-file') || process.env.AGENT_KEY_FILE
  if (keyFile) {
    const j = JSON.parse(fs.readFileSync(keyFile, 'utf8'))
    privateKeyHex = privateKeyHex || j.private_key_hex
  }
  let devicePub = opt('device-public-key') || process.env.DEVICE_PUBLIC_KEY || null
  const pubFile = opt('device-public-key-file')
  if (!devicePub && pubFile) {
    const j = JSON.parse(fs.readFileSync(pubFile, 'utf8'))
    devicePub = j.public_key_hex || j.public_key || null
  }
  if (!relayUrl) throw new Error('RELAY_URL / --relay is required')
  if (!agentId) throw new Error('AGENT_ID / --agent-id is required')
  if (!privateKeyHex) throw new Error('AGENT_KEY_FILE / --agent-key-file is required')
  if (!deviceId) throw new Error('DEVICE_ID / --device-id is required')
  if (!devicePub) throw new Error('DEVICE_PUBLIC_KEY / --device-public-key is required')
  const allowInsecureLoopback = flag('allow-insecure-loopback')
  const keyVersion = Number(opt('agent-key-version') || process.env.AGENT_KEY_VERSION || 1)
  const client = createRelayClient({ relayUrl, role: 'agent', keyId: agentId, keyVersion, privateKeyHex, allowInsecureLoopback })
  return { relayUrl: normalizeRelayUrl(relayUrl, { allowInsecureLoopback }), agentId, deviceId, devicePub, client }
}

function validateDevicePub(hex) {
  if (!/^[a-f0-9]{88}$/.test(hex || '')) throw new Error('Device public key must be an 88-char hex SPKI Ed25519 key')
  return crypto.createPublicKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'spki' })
}

async function cmdHealth(cfg) {
  const h = await cfg.client.health()
  return { ok: h.ok === true, command: 'health', relay: cfg.relayUrl, status: h.status, error: h.error || undefined, health: h.data || undefined }
}

async function cmdDevice(cfg, waitSec) {
  const deadline = Date.now() + waitSec * 1000
  let last = null
  while (true) {
    const r = await cfg.client.request('/v1/agent/device-status', { device_id: cfg.deviceId })
    if (!r.ok) return { ok: false, command: 'device', error: r.error, status: r.status }
    last = r.data.device
    if (last.online === true) return { ok: true, command: 'device', device_id: cfg.deviceId, online: true, state: last.state, poll_after_ms: last.poll_after_ms, budget_pressure: last.budget_pressure, last_seen_at: last.last_seen_at }
    if (Date.now() >= deadline) return { ok: false, command: 'device', device_id: cfg.deviceId, online: false, state: last.state, error: 'DEVICE_OFFLINE_TIMEOUT', waited_s: waitSec, hint: 'Check that the device agent is installed, running and can reach the relay (runner.status.json, logs).' }
    log(`device offline (${last.state}); waiting...`)
    await sleep(5000)
  }
}

async function waitTask(cfg, taskId, { expectTool = null, waitSec = 120, pollMs = 5000 } = {}) {
  const pub = validateDevicePub(cfg.devicePub)
  const deadline = Date.now() + waitSec * 1000
  let lastStatus = 'unknown'
  while (true) {
    const r = await cfg.client.request('/v1/agent/task-status', { task_id: taskId })
    if (r.status === 429) { log('relay rate limit (429); backing off 10s'); await sleep(Math.max(10000, pollMs)); continue }
    if (!r.ok) return { ok: false, task_id: taskId, status: lastStatus, error: r.error || `HTTP_${r.status}` }
    const t = r.data.task
    if (!t || t.task_id !== taskId) return { ok: false, task_id: taskId, status: lastStatus, error: 'TASK_ID_MISMATCH' }
    if (t.device_id !== cfg.deviceId) return { ok: false, task_id: taskId, status: t.status, error: 'TASK_DEVICE_MISMATCH' }
    if (expectTool && t.tool !== expectTool) return { ok: false, task_id: taskId, status: t.status, error: 'TASK_TOOL_MISMATCH', tool: t.tool }
    lastStatus = t.status
    if (TERMINAL_STATES.has(t.status)) {
      const v = verifyTaskReceipt(t, pub, { expectDeviceId: cfg.deviceId, expectTool: expectTool || undefined })
      return {
        ok: true,
        task_id: taskId,
        tool: t.tool,
        status: t.status,
        receipt_verified: v.ok,
        receipt_reason: v.reason,
        error_code: t.error_code || null,
        result: t.status === 'success' ? t.result : null
      }
    }
    if (Date.now() >= deadline) {
      return { ok: false, task_id: taskId, status: lastStatus, error: 'TASK_PENDING_TIMEOUT', waited_s: waitSec, hint: 'The task may still complete. Do NOT resubmit a write task; query it again with: verify-deployment.mjs task --task-id ' + taskId }
    }
    log(`task ${taskId.slice(0, 8)}… status=${lastStatus}; polling again in ${pollMs} ms`)
    await sleep(pollMs)
  }
}

async function submitTask(cfg, tool, payload) {
  const body = { client_request_id: randomRequestId('verify'), device_id: cfg.deviceId, tool, payload, ttl_seconds: 90 }
  const r = await cfg.client.request('/v1/agent/task-submit', body)
  if (!r.ok) {
    const hint = r.status === 429 ? 'Relay rate limit reached (PER_MINUTE_TOTAL). Wait ~60 s before retrying.' : r.error === 'DEVICE_NOT_ACTIVE' ? 'Device is not registered/active on the relay. Register it with relay-admin.mjs register-device.' : undefined
    return { ok: false, error: r.error || `HTTP_${r.status}`, status: r.status, hint }
  }
  const t = r.data.task
  if (!t || typeof t.task_id !== 'string') return { ok: false, error: 'BAD_TASK_RESPONSE' }
  log(`submitted ${tool} task_id=${t.task_id} device_online=${r.data.device_online === true}`)
  return { ok: true, task_id: t.task_id, device_online: r.data.device_online === true }
}

async function runTool(cfg, tool, payload, { waitSec, pollMs, expectTool = tool } = {}) {
  const sub = await submitTask(cfg, tool, payload)
  if (!sub.ok) return { ok: false, tool, error: sub.error, status: sub.status, hint: sub.hint }
  const res = await waitTask(cfg, sub.task_id, { expectTool, waitSec, pollMs })
  res.tool = tool
  return res
}

async function cmdPing(cfg, { waitSec, pollMs }) {
  const nonce = 'verify' + crypto.randomBytes(6).toString('hex')
  const res = await runTool(cfg, 'backend_ping', { nonce }, { waitSec, pollMs })
  const ok = res.ok && res.status === 'success' && res.receipt_verified === true && res.result?.marker === 'S3_BACKEND_PING_OK' && res.result?.nonce === nonce
  return { ok, command: 'ping', ...res, detail: ok ? undefined : (res.receipt_verified === false ? `RECEIPT_INVALID:${res.receipt_reason}` : res.error || `status=${res.status}`) }
}

async function cmdRoundtrip(cfg, { dir, waitSec, pollMs }) {
  if (!dir) return { ok: false, command: 'roundtrip', error: 'MISSING_DIR' }
  const targetDir = path.win32.normalize(dir)
  if (!/^[A-Za-z]:\\/.test(targetDir)) return { ok: false, command: 'roundtrip', error: 'DIR_MUST_BE_ABSOLUTE_WINDOWS_DRIVE_PATH', dir }
  const name = `ormcp-accept-${Date.now()}.txt`
  const file = path.win32.join(targetDir, name)
  const TEXT1 = 'CREATE_OK\n', TEXT2 = 'UPDATE_OK\n', TEXT3 = 'APPEND_OK\n', FINAL = TEXT2 + TEXT3
  const steps = []
  const step = async (label, tool, payload, judge) => {
    const res = await runTool(cfg, tool, payload, { waitSec, pollMs })
    const pass = res.ok === true && res.receipt_verified === true && judge(res) === true
    steps.push({ step: label, tool, task_id: res.task_id, status: res.status, receipt_verified: res.receipt_verified, error_code: res.error_code, ok: pass })
    log(`${label}: ${pass ? 'PASS' : 'FAIL'} (status=${res.status}, receipt_verified=${res.receipt_verified})`)
    return { res, pass }
  }
  const out = await step('create', 's4_create', { op: 'create', args: { path: file, text: TEXT1, expected_version: null } },
    r => r.status === 'success' && r.result?.output?.ok === true && r.result.output.sha256 === sha256Hex(Buffer.from(TEXT1, 'utf8')))
  const sha1 = out.res.result?.output?.sha256
  if (!out.pass) return { ok: false, command: 'roundtrip', file, steps, error: 'CREATE_STEP_FAILED', last: out.res }

  const up = await step('update', 's4_update', { op: 'update', args: { path: file, text: TEXT2, expected_sha256: sha1 } },
    r => r.status === 'success' && r.result?.output?.previous_sha256 === sha1 && r.result.output.sha256 === sha256Hex(Buffer.from(TEXT2, 'utf8')) && r.result.output.history_saved === true)
  const sha2 = up.res.result?.output?.sha256
  if (!up.pass) return { ok: false, command: 'roundtrip', file, steps, error: 'UPDATE_STEP_FAILED', last: up.res }

  const ap = await step('append', 's4_append', { op: 'append', args: { path: file, text: TEXT3, expected_sha256: sha2 } },
    r => r.status === 'success' && r.result?.output?.sha256 === sha256Hex(Buffer.from(FINAL, 'utf8')) && r.result.output.size === Buffer.byteLength(FINAL) && r.result.output.history_saved === true)
  if (!ap.pass) return { ok: false, command: 'roundtrip', file, steps, error: 'APPEND_STEP_FAILED', last: ap.res }
  const finalSha = sha256Hex(Buffer.from(FINAL, 'utf8'))

  const rd = await step('read-back', 's4_read', { op: 'read', args: { path: file } },
    r => r.status === 'success' && r.result?.output?.text === FINAL && r.result.output.sha256 === finalSha && r.result.output.utf8_valid === true)
  await step('list', 's4_list', { op: 'list', args: { path: targetDir } },
    r => r.status === 'success' && Array.isArray(r.result?.output?.entries) && r.result.output.entries.some(e => e.name === name))
  // Negative: stale version must fail with a signed failure receipt and must not modify the file.
  await step('negative-stale-version', 's4_update', { op: 'update', args: { path: file, text: 'SHOULD_NOT_WRITE', expected_sha256: '0'.repeat(64) } },
    r => r.status === 'failed' && r.error_code === 'S4_VERSION_CONFLICT')
  await step('negative-create-existing', 's4_create', { op: 'create', args: { path: file, text: 'SHOULD_NOT_WRITE', expected_version: null } },
    r => r.status === 'failed' && r.error_code === 'S4_ALREADY_EXISTS')
  await step('read-after-negatives', 's4_read', { op: 'read', args: { path: file } },
    r => r.status === 'success' && r.result?.output?.text === FINAL && r.result.output.sha256 === finalSha)

  const ok = steps.every(s => s.ok === true)
  return { ok, command: 'roundtrip', file, final_sha256: finalSha, final_size: Buffer.byteLength(FINAL), steps }
}

async function cmdTask(cfg, { taskId, tool, waitSec, pollMs }) {
  if (!taskId || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(taskId)) return { ok: false, command: 'task', error: 'TASK_ID_REQUIRED_UUID_V4' }
  const res = await waitTask(cfg, taskId, { expectTool: tool || null, waitSec, pollMs })
  return { command: 'task', ...res, ok: res.ok === true && res.receipt_verified === true }
}

;(async () => {
  try {
    const cfg = resolveConfig()
    const waitSec = Number(opt('wait', command === 'device' ? '120' : '120'))
    const pollMs = Math.max(1000, Number(opt('poll-interval-ms') || '5000'))
    let result
    if (command === 'health') result = await cmdHealth(cfg)
    else if (command === 'device') result = await cmdDevice(cfg, waitSec)
    else if (command === 'ping') result = await cmdPing(cfg, { waitSec, pollMs })
    else if (command === 'roundtrip') result = await cmdRoundtrip(cfg, { dir: opt('dir'), waitSec, pollMs })
    else if (command === 'task') result = await cmdTask(cfg, { taskId: opt('task-id'), tool: opt('tool'), waitSec, pollMs })
    else if (command === 'all') {
      const health = await cmdHealth(cfg)
      if (!health.ok) { finish({ ok: false, command: 'all', health, error: 'HEALTH_FAILED' }); return }
      const device = await cmdDevice(cfg, waitSec)
      if (!device.ok) { finish({ ok: false, command: 'all', health, device }); return }
      const ping = await cmdPing(cfg, { waitSec, pollMs })
      if (!ping.ok) { finish({ ok: false, command: 'all', health, device, ping }); return }
      const roundtrip = await cmdRoundtrip(cfg, { dir: opt('dir'), waitSec, pollMs })
      result = { ok: health.ok && device.ok && ping.ok && roundtrip.ok, command: 'all', health, device, ping, roundtrip }
    } else {
      result = { ok: false, error: 'UNKNOWN_COMMAND', command }
    }
    finish(result)
  } catch (e) {
    finish({ ok: false, command, error: e?.message || String(e) }, 1)
  }
})()
// Offline integration test for the operator tooling shipped in scripts/ (no public network):
//   - scripts/configure/generate-keys.mjs      (Ed25519 admin + agent identities, no stdout secrets)
//   - scripts/configure/build-site-env.mjs     (MCP endpoint env file, masked output)
//   - scripts/configure/relay-admin.mjs        (real HTTP calls to a local Miniflare relay: register/overview/budget/audit/emergency-stop/revoke)
//   - scripts/verify/verify-deployment.mjs     (health / device / ping / roundtrip / task against the same local relay + in-process DeviceAgent)
//   - src/mcp-server/build.mjs --check, validate-artifact.mjs
//   - scripts/verify/scan-public-tree.mjs      (public tree stays free of secrets / personal identifiers)
// Everything runs against 127.0.0.1 with synthetic keys and synthetic files in a temporary directory.
// Child processes are spawned asynchronously on purpose: the in-process DeviceAgent must keep polling
// (its timers share the event loop) while the operator CLI processes talk to the local relay.
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { spawn } from 'node:child_process'
import { createRequire } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'

const require = createRequire(import.meta.url)
const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '..', '..')
const H = require(path.join(ROOT, 'tests', 'helpers.cjs'))

const results = []
let failed = 0
let skipped = 0
const check = (name, ok, detail = '') => { if (!ok) failed++; results.push({ name, ok: !!ok, detail: String(detail) }); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + String(detail).slice(0, 180) : ''}`) }
const skip = (name, why) => { skipped++; results.push({ name, ok: true, skipped: true, detail: why }); console.log(`SKIP ${name} :: ${why}`) }
const sleep = ms => new Promise(r => setTimeout(r, ms))

function lastJson(text) {
  const full = String(text || '').trim()
  if (!full) return null
  try { return JSON.parse(full) } catch {}
  const lines = full.split(/\r?\n/)
  for (let i = lines.length - 1; i >= 0; i--) {
    if (!lines[i].trim().startsWith('{')) continue
    try { return JSON.parse(lines.slice(i).join('\n')) } catch {}
    try { return JSON.parse(lines[i]) } catch {}
  }
  return null
}
function runNode(script, args, { timeout = 180000 } = {}) {
  return new Promise(resolve => {
    let stdout = ''; let stderr = ''; let settled = false
    const child = spawn(process.execPath, [script, ...args], { cwd: ROOT, env: { ...process.env }, stdio: ['ignore', 'pipe', 'pipe'] })
    const timer = setTimeout(() => { try { child.kill() } catch {} }, timeout)
    child.stdout.on('data', d => { stdout += d.toString('utf8') })
    child.stderr.on('data', d => { stderr += d.toString('utf8') })
    child.on('error', err => {
      if (settled) return; settled = true; clearTimeout(timer)
      resolve({ status: -1, stdout, stderr: stderr + '\n' + String(err?.message || err), json: null })
    })
    child.on('close', code => {
      if (settled) return; settled = true; clearTimeout(timer)
      resolve({ status: code, stdout, stderr, json: lastJson(stdout) || lastJson(stderr) })
    })
  })
}

const base = H.tempDir('tools')
const secretsDir = path.join(base, 'secrets')
let relay = null
let stopPolling = false
let polling = null
let devAgent = null

try {
  // ---------- 1) generate-keys ----------
  const gen = await runNode(path.join(ROOT, 'scripts', 'configure', 'generate-keys.mjs'), ['--out-dir', secretsDir, '--admin-id', 'admin-tools-1', '--agent-id', 'agent-tools-01'])
  const gj = gen.json || {}
  check('generate-keys exits 0 and reports ok', gen.status === 0 && gj.ok === true, `exit=${gen.status}`)
  check('generate-keys returns two 88-hex public keys', /^[a-f0-9]{88}$/.test(gj.admin?.public_key_hex || '') && /^[a-f0-9]{88}$/.test(gj.agent?.public_key_hex || ''))
  check('generate-keys never prints private key material', !/[0-9a-f]{128}/.test(gen.stdout) && !/private_key_hex/.test(gen.stdout))
  const adminKeyFile = path.join(secretsDir, 'admin-key.json')
  const agentKeyFile = path.join(secretsDir, 'agent-key.json')
  check('generate-keys wrote key files', fs.existsSync(adminKeyFile) && fs.existsSync(agentKeyFile))
  const genAgain = await runNode(path.join(ROOT, 'scripts', 'configure', 'generate-keys.mjs'), ['--out-dir', secretsDir])
  check('generate-keys refuses to overwrite without --force', genAgain.status !== 0 && genAgain.json?.ok === false)

  // ---------- 2) build-site-env ----------
  const deviceKey = H.makeKey()
  const siteEnvFile = path.join(secretsDir, 'site-env.json')
  const siteEnv = await runNode(path.join(ROOT, 'scripts', 'configure', 'build-site-env.mjs'), [
    '--relay-url', 'https://relay.example.workers.dev', '--device-id', 'win-tools-01', '--device-public-key', deviceKey.publicKeyHex,
    '--owner-id', 'owner-tools-test', '--agent-id', 'agent-tools-01', '--agent-key-file', agentKeyFile, '--deadline-ms', '0', '--out', siteEnvFile
  ])
  const sj = siteEnv.json || {}
  let siteEnvDoc = null
  try { siteEnvDoc = JSON.parse(fs.readFileSync(siteEnvFile, 'utf8')) } catch {}
  const e = siteEnvDoc?.env || {}
  check('build-site-env writes the expected env keys', siteEnv.status === 0 && sj.ok === true &&
    e.S1_SITE_OWNER_ID === 'owner-tools-test' && e.S4_RELAY_URL === 'https://relay.example.workers.dev' && e.S4_AGENT_ID === 'agent-tools-01' &&
    e.S4_DEVICE_ID === 'win-tools-01' && e.S4_DEVICE_PUB === deviceKey.publicKeyHex && e.S4_WINDOW_DEADLINE_MS === '0' && /^[0-9a-f]{64,200}$/.test(e.S4_AGENT_PRIVATE_KEY || ''))
  check('build-site-env masks the private key on stdout', /<redacted \d+ hex chars>/.test(JSON.stringify(sj.env_masked || {})) && !JSON.stringify(sj.env_masked || {}).includes(e.S4_AGENT_PRIVATE_KEY || 'x'))
  const siteEnvBad = await runNode(path.join(ROOT, 'scripts', 'configure', 'build-site-env.mjs'), ['--relay-url', 'http://insecure.example', '--device-id', 'win-tools-01', '--device-public-key', deviceKey.publicKeyHex, '--owner-id', 'o', '--agent-key-file', agentKeyFile, '--out', path.join(secretsDir, 'bad.json')])
  check('build-site-env rejects non-https relay urls', siteEnvBad.status !== 0 && siteEnvBad.json?.ok === false)

  // ---------- 3) local relay over real HTTP (Miniflare workerd on 127.0.0.1) ----------
  const adminPubHex = gj.admin.public_key_hex
  const adminKeyJson = JSON.parse(fs.readFileSync(adminKeyFile, 'utf8'))
  const adminKey = {
    publicKeyHex: adminPubHex,
    privateKey: crypto.createPrivateKey({ key: Buffer.from(adminKeyJson.private_key_hex, 'hex'), format: 'der', type: 'pkcs8' })
  }
  relay = H.openRelay({
    adminKey,
    bindings: {
      ADMIN_KEY_ID: 'admin-tools-1', S4_FILE_OPS_ENABLED: 'yes', WINDOW_DEADLINE_MS: '4102444800000',
      PER_MINUTE_TOTAL: '600', DAILY_TOTAL: '40000', DAILY_DEVICE: '20000', DAILY_AGENT: '10000', DAILY_ADMIN: '1000',
      BASE_POLL_MS: '5000', ONLINE_WINDOW_MS: '180000'
    }
  })
  const relayUrl = await relay.ready
  const origin = new URL(String(relayUrl)).origin
  const cli = (script, args) => runNode(path.join(ROOT, 'scripts', script), args)
  const adminArgs = ['--relay', origin, '--allow-insecure-loopback', '--admin-key-file', adminKeyFile]
  const DEVICE_ID = 'win-tools-01'
  const AGENT_ID = 'agent-tools-01'

  const ov0 = await cli('configure/relay-admin.mjs', ['overview', ...adminArgs])
  check('relay-admin overview works over real HTTP', ov0.status === 0 && ov0.json?.ok === true && ov0.json?.command === 'overview', `exit=${ov0.status} ${ov0.stderr.slice(0, 120)}`)

  const regDev = await cli('configure/relay-admin.mjs', ['register-device', '--device-id', DEVICE_ID, '--public-key', deviceKey.publicKeyHex, ...adminArgs])
  const regAgent = await cli('configure/relay-admin.mjs', ['register-agent', '--agent-id', AGENT_ID, '--public-key', gj.agent.public_key_hex, ...adminArgs])
  check('relay-admin registers device and agent', regDev.status === 0 && regDev.json?.ok === true && regAgent.status === 0 && regAgent.json?.ok === true, `device=${regDev.status} agent=${regAgent.status}`)

  const budget = await cli('configure/relay-admin.mjs', ['budget', ...adminArgs])
  check('relay-admin budget reports limits', budget.status === 0 && budget.json?.ok === true && budget.json?.response?.budget?.limits?.perMinuteTotal === 600)
  const audit = await cli('configure/relay-admin.mjs', ['audit', '--limit', '5', ...adminArgs])
  check('relay-admin audit returns entries', audit.status === 0 && audit.json?.ok === true && Array.isArray(audit.json?.response?.entries))

  const esOn = await cli('configure/relay-admin.mjs', ['emergency-stop', '--on', ...adminArgs])
  const esOff = await cli('configure/relay-admin.mjs', ['emergency-stop', '--off', ...adminArgs])
  check('relay-admin emergency-stop on/off toggles the cloud kill switch', esOn.status === 0 && esOn.json?.ok === true && esOn.json?.response?.emergency_stop === true &&
    esOff.status === 0 && esOff.json?.ok === true && esOff.json?.response?.emergency_stop === false, `on=${esOn.status} off=${esOff.status}`)

  // ---------- 4) verify-deployment against the local relay + real DeviceAgent ----------
  const allowed = path.join(base, 'allowed'); const writable = path.join(allowed, 'writable')
  fs.mkdirSync(writable, { recursive: true })
  const agentMod = await import(pathToFileURL(path.join(ROOT, 'src', 'device-agent', 'agent.mjs')).href)
  devAgent = new agentMod.DeviceAgent({
    relayUrl: origin, deviceId: DEVICE_ID, privateKeyHex: deviceKey.privateKeyHex, keyVersion: 1, allowInsecureLoopback: true,
    absoluteDeadlineMs: Number.MAX_SAFE_INTEGER, maxRuntimeMs: 30 * 60 * 1000, cleanupLeadMs: 5000,
    s4Enabled: true, s4ReadRoots: [allowed], s4WriteRoots: [writable],
    s4Limits: { maxReadBytes: 16384, maxWriteBytes: 16384, maxSearchResults: 50, maxScanBytes: 1048576 },
    s4AuditFile: path.join(base, 's4_audit.jsonl'), s4HistoryDir: path.join(base, 'history'), logger: () => {}
  })
  const pollErrors = []
  polling = (async () => {
    while (!stopPolling) {
      try { const r = await devAgent.pollOnce(); if (r && r.stopped) break } catch (err) { pollErrors.push(err.message) }
      await sleep(150)
    }
  })()

  const vArgs = ['--relay', origin, '--allow-insecure-loopback', '--agent-id', AGENT_ID, '--agent-key-file', agentKeyFile, '--device-id', DEVICE_ID, '--device-public-key', deviceKey.publicKeyHex]
  const health = await cli('verify/verify-deployment.mjs', ['health', ...vArgs])
  check('verify-deployment health ok', health.status === 0 && health.json?.ok === true && health.json?.health?.relay_enabled === true, `exit=${health.status} ${health.stderr.slice(0, 120)}`)

  const devRes = await cli('verify/verify-deployment.mjs', ['device', '--wait', '30', ...vArgs])
  check('verify-deployment device reports online', devRes.status === 0 && devRes.json?.ok === true && devRes.json?.online === true && devRes.json?.device_id === DEVICE_ID, `exit=${devRes.status} ${devRes.stdout.slice(0, 160)}`)

  const ping = await cli('verify/verify-deployment.mjs', ['ping', '--wait', '40', '--poll-interval-ms', '1000', ...vArgs])
  check('verify-deployment ping returns a signed verified receipt', ping.status === 0 && ping.json?.ok === true && ping.json?.status === 'success' && ping.json?.receipt_verified === true, `exit=${ping.status} ${ping.stdout.slice(0, 200)}`)

  if (process.platform === 'win32') {
    const rt = await cli('verify/verify-deployment.mjs', ['roundtrip', '--dir', writable, '--wait', '60', '--poll-interval-ms', '1000', ...vArgs])
    const rj = rt.json || {}
    const steps = Array.isArray(rj.steps) ? rj.steps : []
    check('verify-deployment roundtrip create/update/append/read-back/list all pass', rt.status === 0 && rj.ok === true && steps.length === 8 && steps.every(s => s.ok === true),
      `exit=${rt.status} ok=${rj.ok} steps=${steps.map(s => s.step + ':' + (s.ok ? 'P' : 'F')).join(',')}`)
    check('verify-deployment roundtrip leaves the synthetic file intact and history saved', /UPDATE_OK\nAPPEND_OK\n/.test(fs.existsSync(rj.file || '') ? fs.readFileSync(rj.file, 'utf8') : '') && fs.existsSync(path.join(base, 'history')))
    const firstTaskId = steps[0]?.task_id
    if (firstTaskId) {
      const tk = await cli('verify/verify-deployment.mjs', ['task', '--task-id', firstTaskId, '--tool', 's4_create', '--wait', '30', '--poll-interval-ms', '1000', ...vArgs])
      check('verify-deployment task verifies an explicit task id', tk.status === 0 && tk.json?.ok === true && tk.json?.task_id === firstTaskId && tk.json?.receipt_verified === true, `exit=${tk.status} ${tk.stdout.slice(0, 160)}`)
    } else skip('verify-deployment task verifies an explicit task id', 'no task id from roundtrip')
  } else {
    skip('verify-deployment roundtrip (Windows-only file executor paths)', 'requires Windows drive-letter paths')
  }
  check('device agent polling reported no unexpected errors', pollErrors.length === 0, pollErrors.slice(0, 3).join(' | '))

  stopPolling = true
  await polling
  await devAgent.markOffline('TEST_END').catch(() => {})

  // ---------- 5) revoke flow ----------
  const rvAgent = await cli('configure/relay-admin.mjs', ['revoke-agent', '--agent-id', AGENT_ID, ...adminArgs])
  const rvDev = await cli('configure/relay-admin.mjs', ['revoke-device', '--device-id', DEVICE_ID, ...adminArgs])
  check('relay-admin revoke-device / revoke-agent succeed', rvAgent.status === 0 && rvAgent.json?.ok === true && rvDev.status === 0 && rvDev.json?.ok === true, `agent=${rvAgent.status} device=${rvDev.status}`)

  // ---------- 6) repository artefacts ----------
  const buildCheck = await runNode(path.join(ROOT, 'src', 'mcp-server', 'build.mjs'), ['--check'])
  check('mcp-server bundle is reproducible (build.mjs --check)', buildCheck.status === 0, `exit=${buildCheck.status} ${(buildCheck.stderr || '').slice(0, 160)}`)
  const validate = await runNode(path.join(ROOT, 'src', 'mcp-server', 'validate-artifact.mjs'), [], { timeout: 240000 })
  check('mcp-server artifact validates (static + workerd smoke)', validate.status === 0, `exit=${validate.status} ${(validate.stderr || validate.stdout || '').slice(-160)}`)
  const scan = await runNode(path.join(ROOT, 'scripts', 'verify', 'scan-public-tree.mjs'), [])
  check('public tree secret/personal-data scan is clean', scan.status === 0 && /scan clean/.test(scan.stdout), (scan.stdout || scan.stderr || '').split(/\r?\n/)[0])
} catch (err) {
  check('tools test harness completed without unexpected exception', false, err?.stack || String(err))
} finally {
  stopPolling = true
  try { if (polling) await polling } catch {}
  try { if (relay) await relay.dispose() } catch {}
  try { H.cleanupTmp() } catch {}
}

const summary = {
  suite: 'config-and-verify-tools',
  runtime: 'Miniflare relay over real HTTP on 127.0.0.1 + in-process DeviceAgent; operator CLIs spawned as child processes',
  platform: process.platform, node: process.version,
  passed: results.filter(r => r.ok && !r.skipped).length, skipped, failed, total: results.length,
  results
}
console.log(JSON.stringify(summary))
process.exit(failed ? 1 : 0)
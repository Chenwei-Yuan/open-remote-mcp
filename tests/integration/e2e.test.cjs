// S4.1 完整端到端离线集成：Sites workerd → 实际 S3 relay Worker/DO → Windows DeviceAgent → S4 执行器 → 签名回执 → Sites 独立验签
// 仅使用 Miniflare 本地运行时与合成临时目录；无公网请求。Sites outboundService 仅做本地传输转发到实际 relay Worker（不是模拟响应）。
const path = require('node:path')
const fs = require('node:fs')
const os = require('node:os')
const crypto = require('node:crypto')
const { pathToFileURL } = require('node:url')

const ROOT = path.resolve(__dirname, '..', '..')
const H = require(path.join(ROOT, 'tests', 'helpers.cjs'))
const SITES_SCRIPT = path.join(ROOT, 'src', 'mcp-server', 'worker', 'index.js')
const OWNER = 'owner-s41-e2e'
const S4_AGENT_ID = 'sites-agent-s41e2e'
const DEVICE_ID = 'win-s41-01'

const results = []
let failed = 0
const check = (name, ok, detail = '') => { if (!ok) failed++; results.push({ name, ok: !!ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`) }
const textOf = r => r.json?.result?.content?.[0]?.text || ''
const parseResult = t => { const i = t.indexOf('result='); try { return i >= 0 ? JSON.parse(t.slice(i + 7)) : null } catch { return null } }

;(async () => {
  // Canonicalise the temp root: an 8.3 short-path TEMP (a RUNNER~1-style directory) would otherwise be rejected by the executor's short-name policy
  const canonTmp = p => { const r = fs.realpathSync.native(p); return r.startsWith('\\\\?\\') ? r.slice(4) : r };
  const base = canonTmp(fs.mkdtempSync(path.join(os.tmpdir(), 's41-e2e-')))
  const allowed = path.join(base, 'allowed')
  const writable = path.join(allowed, 'writable')
  const outside = path.join(base, 'outside')
  fs.mkdirSync(writable, { recursive: true }); fs.mkdirSync(outside, { recursive: true })
  const auditFile = path.join(base, 's4_audit.jsonl')
  const adminKey = H.makeKey(), agentKey = H.makeKey(), deviceKey = H.makeKey()
  const relay = H.openRelay({ adminKey, bindings: { S4_FILE_OPS_ENABLED: 'yes', PER_MINUTE_TOTAL: '300', DAILY_TOTAL: '3000', DAILY_DEVICE: '2000', DAILY_AGENT: '1000' } })
  let sites = null; let dev = null
  try {
    const now = Date.now()
    const rd = await H.registerDevice(relay, adminKey, DEVICE_ID, deviceKey, now)
    const ra = await H.registerAgent(relay, adminKey, S4_AGENT_ID, agentKey, now)
    check('relay-register-s4-actors', rd.status === 200 && ra.status === 200, `device=${rd.status} agent=${ra.status}`)

    const sitesBindings = {
      S1_SITE_OWNER_ID: OWNER,
      S4_RELAY_URL: 'https://relay-s4test.invalid',
      S4_AGENT_ID,
      S4_AGENT_PRIVATE_KEY: agentKey.privateKeyHex,
      S4_DEVICE_ID: DEVICE_ID,
      S4_DEVICE_PUB: deviceKey.publicKeyHex,
      S4_WINDOW_DEADLINE_MS: String(Date.now() + 15 * 60 * 1000)
    }
    // 本地传输适配：将 workerd 内 https 测试域名的请求原样转发给实际 relay Miniflare（真实 Worker+DO 逻辑，不伪造响应）。
    let forwardCount = 0
    let failNextForward = false
    const outboundService = async request => {
      forwardCount++
      if (failNextForward) { failNextForward = false; throw new Error('simulated network interruption') }
      const url = request.url
      const body = await request.arrayBuffer()
      return relay.dispatchFetch(url, { method: request.method, headers: request.headers, body: Buffer.from(body) })
    }
    sites = new H.Miniflare({ modules: true, scriptPath: SITES_SCRIPT, compatibilityDate: '2026-07-01', bindings: sitesBindings, outboundService })
    const sitesCall = async (name, args = {}) => {
      const r = await sites.dispatchFetch('http://site.local/mcp', { method: 'POST', headers: { 'content-type': 'application/json', 'oai-authenticated-user-id': OWNER }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) })
      return { status: r.status, json: await r.json().catch(() => null) }
    }
    const agentMod = await import(pathToFileURL(path.join(ROOT, 'src', 'device-agent', 'agent.mjs')).href)
    dev = new agentMod.DeviceAgent({
      relayUrl: 'http://127.0.0.1:8787', deviceId: DEVICE_ID, privateKeyHex: deviceKey.privateKeyHex, keyVersion: 1,
      allowInsecureLoopback: true, fetchImpl: (url, init) => relay.dispatchFetch(url, init),
      absoluteDeadlineMs: Date.now() + 15 * 60 * 1000, maxRuntimeMs: 10 * 60 * 1000, cleanupLeadMs: 5000,
      s4Enabled: true, s4ReadRoots: [allowed], s4WriteRoots: [writable],
      s4Limits: { maxReadBytes: 16384, maxWriteBytes: 16384, maxSearchResults: 50, maxScanBytes: 1048576 },
      s4AuditFile: auditFile
    })
    check('device-s4-executor-enabled', dev.s4Enabled === true && dev.s4Executor !== null && dev.s4Executor.auditFile === auditFile)

    const runVia = async (tool, args, expectSuccess = true) => {
      const sub = await sitesCall(tool, args)
      const subText = textOf(sub)
      if (!subText.includes('S4_TASK_SUBMITTED')) return { subText, statusText: '', poll: null, output: null }
      // S4.3：任务状态查询必须显式 task_id（不再有“最新任务”默认路径）。
      const taskId = /task_id=([0-9a-f-]{36})/.exec(subText)?.[1]
      const poll = await dev.pollOnce()
      const st = await sitesCall('s4_task_status', { task_id: taskId })
      return { subText, statusText: textOf(st), poll, output: parseResult(textOf(st)) }
    }

    const file = path.join(writable, 'e2e.txt')
    // 1 create
    let r = await runVia('s4_create', { path: file, text: 'hello s41', expected_version: null })
    check('e2e-create', r.statusText.includes('S4_TASK_SUCCESS') && r.statusText.includes('receipt_verified=true') && fs.readFileSync(file, 'utf8') === 'hello s41', r.statusText.slice(0, 120))
    let sha = r.output?.sha256
    // 2 read
    r = await runVia('s4_read', { path: file })
    check('e2e-read', r.statusText.includes('S4_TASK_SUCCESS') && r.output?.text === 'hello s41' && r.output?.sha256 === sha && r.output?.utf8_valid === true, r.statusText.slice(0, 120))
    // 3 update
    r = await runVia('s4_update', { path: file, text: 'updated s41', expected_sha256: sha })
    check('e2e-update', r.statusText.includes('S4_TASK_SUCCESS') && fs.readFileSync(file, 'utf8') === 'updated s41', r.statusText.slice(0, 120))
    sha = r.output?.sha256
    // 4 append
    r = await runVia('s4_append', { path: file, text: ' +tail', expected_sha256: sha })
    check('e2e-append', r.statusText.includes('S4_TASK_SUCCESS') && fs.readFileSync(file, 'utf8') === 'updated s41 +tail', r.statusText.slice(0, 120))
    // 5 list
    r = await runVia('s4_list', { path: writable })
    check('e2e-list', r.statusText.includes('S4_TASK_SUCCESS') && Array.isArray(r.output?.entries) && r.output.entries.some(e => e.name === 'e2e.txt'), r.statusText.slice(0, 120))
    // 6 search_name
    r = await runVia('s4_search_name', { root: allowed, query: 'e2e' })
    check('e2e-search-name', r.statusText.includes('S4_TASK_SUCCESS') && r.output?.results?.some(x => x.path.endsWith('e2e.txt')), r.statusText.slice(0, 120))
    // 7 search_content
    r = await runVia('s4_search_content', { root: allowed, query: 'updated s41' })
    check('e2e-search-content', r.statusText.includes('S4_TASK_SUCCESS') && r.output?.results?.length === 1 && r.output.results[0].path.endsWith('e2e.txt'), r.statusText.slice(0, 120))
    // 8 batch_read
    r = await runVia('s4_batch_read', { paths: [file] })
    check('e2e-batch-read', r.statusText.includes('S4_TASK_SUCCESS') && r.output?.items?.[0]?.ok === true && r.output.items[0].text === 'updated s41 +tail', r.statusText.slice(0, 120))

    // Negative: unauthorized directory via Sites → relay → device → executor failed receipt
    const outFile = path.join(outside, 'secret.txt'); fs.writeFileSync(outFile, 'OUTSIDE_SYNTHETIC_SECRET')
    r = await runVia('s4_read', { path: outFile }, false)
    check('e2e-negative-outside-root-failed-receipt', r.statusText.includes('S4_TASK_FAILED') && r.statusText.includes('S4_PATH_OUTSIDE_ALLOWED_ROOTS'), r.statusText.slice(0, 160))
    // Negative: malicious traversal path rejected by executor and not executed
    r = await runVia('s4_read', { path: `${allowed}\\..\\outside\\secret.txt` }, false)
    check('e2e-negative-traversal-rejected', r.statusText.includes('S4_TASK_FAILED') && r.statusText.includes('S4_PATH_TRAVERSAL_REJECTED'), r.statusText.slice(0, 160))
    // Negative: stale version conflict must not overwrite
    r = await runVia('s4_update', { path: file, text: 'HACK', expected_sha256: '0'.repeat(64) }, false)
    check('e2e-negative-version-conflict', r.statusText.includes('S4_TASK_FAILED') && r.statusText.includes('S4_VERSION_CONFLICT') && fs.readFileSync(file, 'utf8') === 'updated s41 +tail', r.statusText.slice(0, 160))

    // Relay payload tamper: extra field / wrong op / delete tool rejected before task creation
    const bad1 = await H.submitTask(relay, S4_AGENT_ID, agentKey, { device_id: DEVICE_ID, tool: 's4_read', payload: { op: 'read', args: { path: file, cmd: 'whoami' } }, ttl_seconds: 90 }, Date.now())
    check('relay-reject-extra-arg', bad1.status === 400 && bad1.data.error === 'S4_ARG_NOT_ALLOWED', `${bad1.status} ${bad1.data.error}`)
    const bad2 = await H.submitTask(relay, S4_AGENT_ID, agentKey, { device_id: DEVICE_ID, tool: 's4_read', payload: { op: 'update', args: { path: file } }, ttl_seconds: 90 }, Date.now())
    check('relay-reject-op-mismatch', bad2.status === 400 && bad2.data.error === 'S4_OP_MISMATCH', `${bad2.status} ${bad2.data.error}`)
    const bad3 = await H.submitTask(relay, S4_AGENT_ID, agentKey, { device_id: DEVICE_ID, tool: 's4_delete', payload: { op: 'delete', args: { path: file } }, ttl_seconds: 90 }, Date.now())
    check('relay-reject-delete-tool', bad3.status === 400 && bad3.data.error === 'TOOL_NOT_ALLOWED', `${bad3.status} ${bad3.data.error}`)
    const bad4 = await H.submitTask(relay, S4_AGENT_ID, agentKey, { device_id: DEVICE_ID, tool: 's4_create', payload: { op: 'create', args: { path: path.join(writable, 'x.txt'), text: 'x' } }, ttl_seconds: 90 }, Date.now())
    check('relay-reject-create-without-null-version', bad4.status === 400 && bad4.data.error === 'S4_CREATE_REQUIRES_NULL_VERSION', `${bad4.status} ${bad4.data.error}`)

    // Direct relay result tamper: valid signature over invalid S4 result shape must be rejected
    const sub = await H.submitTask(relay, S4_AGENT_ID, agentKey, { device_id: DEVICE_ID, tool: 's4_list', payload: { op: 'list', args: { path: writable } }, ttl_seconds: 90 }, Date.now())
    const tSub = sub.data.task
    const pollDirect = await H.pollDevice(relay, DEVICE_ID, deviceKey, Date.now())
    const t0 = pollDirect.data.task
    check('relay-direct-poll-task', pollDirect.status === 200 && t0?.task_id === tSub.task_id && typeof t0.lease_id === 'string', `${pollDirect.status}`)
    await H.startDevice(relay, DEVICE_ID, deviceKey, t0.task_id, t0.lease_id, Date.now())
    const badResult = { task_id: t0.task_id, tool: 's4_list', output: { ok: true }, extra: 'tamper' }
    const rc = await H.makeReceipt({ task_id: t0.task_id, lease_id: t0.lease_id, payload: {} }, DEVICE_ID, deviceKey, badResult, 'success', null)
    const badReceipt = await H.sendReceipt(relay, DEVICE_ID, deviceKey, t0.task_id, t0.lease_id, rc, { status: 'success', now: Date.now() })
    check('relay-reject-tampered-s4-result', badReceipt.status === 400 && badReceipt.data.error === 'S4_RESULT_SHAPE', `${badReceipt.status} ${badReceipt.data.error}`)
    // Tampered receipt signature
    const goodResult = { task_id: t0.task_id, tool: 's4_list', output: { ok: true, op: 'list', entries: [], truncated: false } }
    const rc2 = await H.makeReceipt({ task_id: t0.task_id, lease_id: t0.lease_id, payload: {} }, DEVICE_ID, deviceKey, goodResult, 'success', null)
    const badSig = await H.sendReceipt(relay, DEVICE_ID, deviceKey, t0.task_id, t0.lease_id, rc2, { status: 'success', signatureOverride: 'f'.repeat(128), now: Date.now() })
    check('relay-reject-tampered-receipt-signature', badSig.status === 401 && badSig.data.error === 'BAD_RECEIPT_SIGNATURE', `${badSig.status} ${badSig.data.error}`)
    // Complete direct task normally to finish lifecycle
    const okReceipt = await H.sendReceipt(relay, DEVICE_ID, deviceKey, t0.task_id, t0.lease_id, rc2, { status: 'success', now: Date.now() })
    check('relay-accept-valid-s4-result-after-tamper', okReceipt.status === 200 && okReceipt.data.state === 'success', `${okReceipt.status} ${okReceipt.data.state}`)

    // Duplicate task idempotency (S4)
    const dupBody = { device_id: DEVICE_ID, tool: 's4_list', payload: { op: 'list', args: { path: writable } }, ttl_seconds: 90, client_request_id: 's41-dup-001' }
    const d1 = await H.submitTask(relay, S4_AGENT_ID, agentKey, dupBody, Date.now())
    const d2 = await H.submitTask(relay, S4_AGENT_ID, agentKey, dupBody, Date.now())
    check('relay-s4-idempotent-duplicate', d1.status === 200 && d2.status === 200 && d2.data.duplicate === true && d1.data.task.task_id === d2.data.task.task_id, `${d1.status}/${d2.status}`)

    // Network interruption on Sites outbound: error returned, no task side effect; next call succeeds
    failNextForward = true
    const ni = await sitesCall('s4_device_status', {})
    const niText = textOf(ni)
    const nl = await sitesCall('s4_device_status', {})
    check('sites-network-interruption-recovers', niText.includes('S4 请求失败') && textOf(nl).includes('S4_DEVICE_'), `first=${niText.slice(0, 60)} second=${textOf(nl).slice(0, 60)}`)

    // Audit persistence: file exists, contains no content/paths/secret
    const auditText = fs.existsSync(auditFile) ? fs.readFileSync(auditFile, 'utf8') : ''
    check('device-audit-persisted-redacted', auditText.length > 0 && !auditText.includes('hello s41') && !auditText.includes('updated s41') && !auditText.includes(allowed) && auditText.includes('"op":"create"'), `lines=${auditText.split('\n').filter(Boolean).length}`)
    // S4 Sites no delete tool
    const tl = await sites.dispatchFetch('http://site.local/mcp', { method: 'POST', headers: { 'content-type': 'application/json', 'oai-authenticated-user-id': OWNER }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) })
    const tj = await tl.json(); const names = (tj.result?.tools || []).map(t => t.name)
    check('sites-no-delete-or-terminal-tools', names.length === 11 && !names.some(n => /delete|exec|python|shell/.test(n)), names.join(','))
  } catch (e) {
    check('e2e-suite-uncaught', false, e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : String(e))
  } finally {
    try { if (sites) await sites.dispose() } catch {}
    try { await relay.dispose() } catch {}
    try { fs.rmSync(base, { recursive: true, force: true }) } catch {}
    H.cleanupTmp()
  }
  console.log(JSON.stringify({ suite: 'local-e2e', runtime: 'Miniflare relay+DO + workerd Sites + Node Windows DeviceAgent + S4 executor', platform: process.platform, node: process.version, passed: results.filter(r => r.ok).length, failed, total: results.length, results }))
  process.exit(failed ? 1 : 0)
})()
// S4.3 A组 · 任务状态与并发隔离离线测试（真实 relay Worker/DO + 真实 Sites worker）。
// 覆盖：多分经理（多 agent 身份）并发、同一 agent 下普通聊天框/Project 聊天框并发不串号；
// 缺 task_id fail-closed；未知/其他 agent/非 site- 前缀/设备不匹配/tool 不匹配拒绝且不泄露；
// 取消任务显式 task_id 隔离。回执篡改独立验签用例见 s43_receipt_verify.test.cjs。
// 全部本地 Miniflare/DO 合成数据，无公网请求。
const path = require('node:path')
const fs = require('node:fs')
const os = require('node:os')
const crypto = require('node:crypto')

const ROOT = path.resolve(__dirname, '..', '..')
const H = require(path.join(ROOT, 'tests', 'helpers.cjs'))
const SITES_SCRIPT = path.join(ROOT, 'src', 'mcp-server', 'worker', 'index.js')

const OWNER = 'owner-s43-isolation'
const DEV1 = 'win-s43-01'
const DEV2 = 'win-s43-02'

const results = []
let failed = 0
const check = (name, ok, detail = '') => { if (!ok) failed++; results.push({ name, ok: !!ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`) }
const textOf = r => r.json?.result?.content?.[0]?.text || ''
const TASK_ID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}/

;(async () => {
  // Canonicalise the temp root: an 8.3 short-path TEMP (a RUNNER~1-style directory) would otherwise be rejected by the executor's short-name policy
  const canonTmp = p => { const r = fs.realpathSync.native(p); return r.startsWith('\\\\?\\') ? r.slice(4) : r };
  const base = canonTmp(fs.mkdtempSync(path.join(os.tmpdir(), 's43-iso-')))
  const allowed = path.join(base, 'allowed')
  const writable = path.join(allowed, 'writable')
  const outside = path.join(base, 'outside')
  fs.mkdirSync(writable, { recursive: true }); fs.mkdirSync(outside, { recursive: true })
  const helloFile = path.join(allowed, 'hello.txt')
  fs.writeFileSync(helloFile, 'hello s43 isolation')
  const secretFile = path.join(outside, 'secret.txt')
  fs.writeFileSync(secretFile, 'OUTSIDE_SYNTHETIC_SECRET')

  const adminKey = H.makeKey()
  const agentA1 = { id: 'sites-agent-a1', key: H.makeKey() }
  const agentA2 = { id: 'sites-agent-a2', key: H.makeKey() }
  const agentA3 = { id: 'sites-agent-a3', key: H.makeKey() }
  const deviceKey = H.makeKey()
  const deviceKey2 = H.makeKey()

  const relay = H.openRelay({ adminKey, bindings: { S4_FILE_OPS_ENABLED: 'yes', PER_MINUTE_TOTAL: '300', DAILY_TOTAL: '3000', DAILY_DEVICE: '2000', DAILY_AGENT: '1000' } })
  const sitesInstances = []
  try {
    const now = Date.now()
    const rd1 = await H.registerDevice(relay, adminKey, DEV1, deviceKey, now)
    const rd2 = await H.registerDevice(relay, adminKey, DEV2, deviceKey2, now)
    const ra1 = await H.registerAgent(relay, adminKey, agentA1.id, agentA1.key, now)
    const ra2 = await H.registerAgent(relay, adminKey, agentA2.id, agentA2.key, now)
    const ra3 = await H.registerAgent(relay, adminKey, agentA3.id, agentA3.key, now)
    check('relay-register-actors', rd1.status === 200 && rd2.status === 200 && ra1.status === 200 && ra2.status === 200 && ra3.status === 200, `d1=${rd1.status} d2=${rd2.status} a1=${ra1.status} a2=${ra2.status} a3=${ra3.status}`)

    function makeSites(agent, deviceId, devicePub) {
      const bindings = {
        S1_SITE_OWNER_ID: OWNER,
        S4_RELAY_URL: 'https://relay-s4test.invalid',
        S4_AGENT_ID: agent.id,
        S4_AGENT_PRIVATE_KEY: agent.key.privateKeyHex,
        S4_DEVICE_ID: deviceId,
        S4_DEVICE_PUB: devicePub,
        S4_WINDOW_DEADLINE_MS: String(Date.now() + 15 * 60 * 1000)
      }
      // 本地传输适配：workerd 内测试域名请求原样转发给真实 relay Miniflare（真实 Worker+DO，不伪造响应）。
      const outboundService = async req => {
        const body = await req.arrayBuffer()
        return relay.dispatchFetch(req.url, { method: req.method, headers: req.headers, body: Buffer.from(body) })
      }
      const mf = new H.Miniflare({ modules: true, scriptPath: SITES_SCRIPT, compatibilityDate: '2026-07-01', bindings, outboundService })
      sitesInstances.push(mf)
      return mf
    }
    async function call(sites, name, args) {
      const r = await sites.dispatchFetch('http://site.local/mcp', { method: 'POST', headers: { 'content-type': 'application/json', 'oai-authenticated-user-id': OWNER }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) })
      const j = await r.json().catch(() => null)
      return { status: r.status, json: j, text: textOf({ json: j }) }
    }
    async function submitVia(sites, tool, args) {
      const r = await call(sites, tool, args)
      const m = /task_id=([0-9a-f-]{36})/.exec(r.text)
      return { text: r.text, taskId: m?.[1] || null }
    }
    // 经 relay 轮询/开始/回执驱动一个任务到终态。outcome: { type:'success', output } | { type:'failed', errorCode }
    async function executeTask(taskId, outcome) {
      const poll = await H.pollDevice(relay, DEV1, deviceKey, Date.now())
      const t = poll.data.task
      H.assert.ok(t && t.task_id === taskId, `poll returned ${t?.task_id} expected ${taskId}`)
      await H.startDevice(relay, DEV1, deviceKey, t.task_id, t.lease_id, Date.now())
      if (outcome.type === 'success') {
        const result = { task_id: t.task_id, tool: t.tool, output: outcome.output }
        const rc = await H.makeReceipt(t, DEV1, deviceKey, result, 'success', null)
        await H.sendReceipt(relay, DEV1, deviceKey, t.task_id, t.lease_id, rc, { status: 'success', now: Date.now() })
      } else {
        const rc = await H.makeReceipt(t, DEV1, deviceKey, null, 'failed', outcome.errorCode)
        await H.sendReceipt(relay, DEV1, deviceKey, t.task_id, t.lease_id, rc, { status: 'failed', errorCode: outcome.errorCode, now: Date.now() })
      }
      return t
    }

    // ---------- 1. 多 agent + 同 agent 双会话并发，显式 task_id 查询不串号 ----------
    const sitesA1S1 = makeSites(agentA1, DEV1, deviceKey.publicKeyHex) // 普通聊天框
    const sitesA1S2 = makeSites(agentA1, DEV1, deviceKey.publicKeyHex) // Project 聊天框
    const sitesA2 = makeSites(agentA2, DEV1, deviceKey.publicKeyHex)
    const sitesA3 = makeSites(agentA3, DEV1, deviceKey.publicKeyHex)

    // S1 成功读；S2 失败（越权目录）；A2 成功读；A3 成功列目录。
    const s1 = await submitVia(sitesA1S1, 's4_read', { path: helloFile })
    const s2 = await submitVia(sitesA1S2, 's4_read', { path: secretFile })
    const a2 = await submitVia(sitesA2, 's4_read', { path: helloFile })
    const a3 = await submitVia(sitesA3, 's4_list', { path: writable })
    check('submit-four-tasks', [s1.taskId, s2.taskId, a2.taskId, a3.taskId].every(Boolean), `s1=${s1.taskId} s2=${s2.taskId} a2=${a2.taskId} a3=${a3.taskId}`)
    check('submit-task-ids-distinct', new Set([s1.taskId, s2.taskId, a2.taskId, a3.taskId]).size === 4)

    await executeTask(s1.taskId, { type: 'success', output: { ok: true, text: 'hello s43 isolation', utf8_valid: true, path: helloFile } })
    await executeTask(s2.taskId, { type: 'failed', errorCode: 'S4_PATH_OUTSIDE_ALLOWED_ROOTS' })
    await executeTask(a2.taskId, { type: 'success', output: { ok: true, text: 'hello s43 isolation', utf8_valid: true, path: helloFile } })
    await executeTask(a3.taskId, { type: 'success', output: { ok: true, entries: [] } })

    const q1 = await call(sitesA1S1, 's4_task_status', { task_id: s1.taskId })
    const q2 = await call(sitesA1S2, 's4_task_status', { task_id: s2.taskId })
    const qa2 = await call(sitesA2, 's4_task_status', { task_id: a2.taskId })
    const qa3 = await call(sitesA3, 's4_task_status', { task_id: a3.taskId })

    check('isolation-s1-success-matches', q1.text.includes('S4_TASK_SUCCESS') && q1.text.includes(`task_id=${s1.taskId}`) && q1.text.includes('tool=s4_read') && q1.text.includes('receipt_verified=true') && q1.text.includes('hello s43 isolation'), q1.text.slice(0, 160))
    check('isolation-s2-failed-matches', q2.text.includes('S4_TASK_FAILED') && q2.text.includes(`task_id=${s2.taskId}`) && q2.text.includes('tool=s4_read') && q2.text.includes('receipt_verified=true') && q2.text.includes('S4_PATH_OUTSIDE_ALLOWED_ROOTS'), q2.text.slice(0, 160))
    check('isolation-a2-success-matches', qa2.text.includes('S4_TASK_SUCCESS') && qa2.text.includes(`task_id=${a2.taskId}`) && qa2.text.includes('tool=s4_read'), qa2.text.slice(0, 160))
    check('isolation-a3-success-matches', qa3.text.includes('S4_TASK_SUCCESS') && qa3.text.includes(`task_id=${a3.taskId}`) && qa3.text.includes('tool=s4_list'), qa3.text.slice(0, 160))

    // 零串号：每条返回文本只能含自己的 task_id。
    const ownIds = { q1: s1.taskId, q2: s2.taskId, qa2: a2.taskId, qa3: a3.taskId }
    const texts = { q1: q1.text, q2: q2.text, qa2: qa2.text, qa3: qa3.text }
    const crossTalk = Object.entries(texts).flatMap(([k, txt]) => Object.values(ownIds).filter(id => id !== ownIds[k] && txt.includes(id)).map(id => `${k}->${id}`))
    check('isolation-zero-cross-talk', crossTalk.length === 0, crossTalk.join(','))

    // 同 agent 双会话：S2 用 S1 的 task_id 查询（agent 作用域内可达，但必须精确返回该任务，不得返回“最新”）。
    const qS2onS1 = await call(sitesA1S2, 's4_task_status', { task_id: s1.taskId })
    check('same-agent-explicit-lookup-returns-exact-task', qS2onS1.text.includes(`task_id=${s1.taskId}`) && qS2onS1.text.includes('S4_TASK_SUCCESS'), qS2onS1.text.slice(0, 160))

    // ---------- 2. 负向拒绝：缺/非法/未知/越权/非 site- / 设备不匹配 / tool 不匹配 / 未知参数 ----------
    const qMissing = await call(sitesA1S1, 's4_task_status', {})
    check('negative-missing-task-id-fail-closed', qMissing.text.includes('S4_TASK_ID_REQUIRED') && !TASK_ID_RE.test(qMissing.text), qMissing.text.slice(0, 120))

    const qBad = await call(sitesA1S1, 's4_task_status', { task_id: 'not-a-uuid-123' })
    check('negative-malformed-task-id-rejected', qBad.text.includes('S4_TASK_ID_REQUIRED'), qBad.text.slice(0, 120))

    const qRandom = await call(sitesA1S1, 's4_task_status', { task_id: crypto.randomUUID() })
    check('negative-unknown-task-id-not-found', qRandom.text.includes('S4_TASK_NOT_FOUND') && !TASK_ID_RE.test(qRandom.text.replace('S4_TASK_NOT_FOUND', '')), qRandom.text.slice(0, 120))

    const qOtherAgent = await call(sitesA1S1, 's4_task_status', { task_id: a2.taskId })
    check('negative-other-agent-task-not-found', qOtherAgent.text.includes('S4_TASK_NOT_FOUND') && !qOtherAgent.text.includes('hello s43 isolation'), qOtherAgent.text.slice(0, 120))

    // 非 site- 前缀（模拟运营/自动测试直接提交的 s42- 任务）不可经 Sites 查询。
    const legacy = await H.submitTask(relay, agentA1.id, agentA1.key, { device_id: DEV1, tool: 's4_read', payload: { op: 'read', args: { path: helloFile } }, client_request_id: 's42-auto-0001', ttl_seconds: 90 }, Date.now())
    check('legacy-task-created', legacy.status === 200 && legacy.data.task?.task_id, `${legacy.status} ${legacy.data.error || ''}`)
    const qLegacy = await call(sitesA1S1, 's4_task_status', { task_id: legacy.data.task.task_id })
    check('negative-non-site-prefix-rejected', qLegacy.text.includes('S4_TASK_NOT_SITE_SUBMITTED') && !qLegacy.text.includes('hello s43 isolation'), qLegacy.text.slice(0, 120))

    // tool 入参与任务不匹配：拒绝且不泄露结果。
    const qToolMismatch = await call(sitesA1S1, 's4_task_status', { task_id: s1.taskId, tool: 's4_list' })
    check('negative-tool-mismatch-rejected', qToolMismatch.text.includes('S4_TOOL_MISMATCH') && !qToolMismatch.text.includes('hello s43 isolation'), qToolMismatch.text.slice(0, 120))

    // 设备不匹配：任务在 DEV2 上，Sites 绑定 DEV1。
    const dev2Task = await H.submitTask(relay, agentA1.id, agentA1.key, { device_id: DEV2, tool: 's4_read', payload: { op: 'read', args: { path: helloFile } }, client_request_id: 'site-dev2-0001', ttl_seconds: 90 }, Date.now())
    check('dev2-task-created', dev2Task.status === 200 && dev2Task.data.task?.task_id, `${dev2Task.status} ${dev2Task.data.error || ''}`)
    const qDevMismatch = await call(sitesA1S1, 's4_task_status', { task_id: dev2Task.data.task.task_id })
    check('negative-device-mismatch-rejected', qDevMismatch.text.includes('S4_DEVICE_MISMATCH'), qDevMismatch.text.slice(0, 120))

    // 未知参数拒绝。
    const qUnknown = await call(sitesA1S1, 's4_task_status', { task_id: s1.taskId, foo: 1 })
    check('negative-unknown-param-rejected', qUnknown.text.includes('S4_UNKNOWN_PARAM'), qUnknown.text.slice(0, 120))

    // ---------- 3. 取消任务显式 task_id 隔离 ----------
    const c1 = await submitVia(sitesA1S1, 's4_list', { path: writable })
    const c2 = await submitVia(sitesA1S1, 's4_list', { path: allowed })
    check('cancel-two-queued', c1.taskId && c2.taskId && c1.taskId !== c2.taskId, `c1=${c1.taskId} c2=${c2.taskId}`)

    const cancel1 = await call(sitesA1S1, 's4_task_cancel', { task_id: c1.taskId })
    check('cancel-explicit-c1-ok', cancel1.text.includes('S4_TASK_CANCELLED') && cancel1.text.includes(`task_id=${c1.taskId}`), cancel1.text.slice(0, 120))
    const qC2after = await call(sitesA1S1, 's4_task_status', { task_id: c2.taskId })
    check('cancel-c2-untouched-queued', qC2after.text.includes('S4_TASK_QUEUED') && qC2after.text.includes(`task_id=${c2.taskId}`), qC2after.text.slice(0, 120))
    const qC1after = await call(sitesA1S1, 's4_task_status', { task_id: c1.taskId })
    check('cancel-c1-state-cancelled', qC1after.text.includes('S4_TASK_CANCELLED'), qC1after.text.slice(0, 120))

    const cancelMissing = await call(sitesA1S1, 's4_task_cancel', {})
    check('cancel-missing-task-id-fail-closed', cancelMissing.text.includes('S4_TASK_ID_REQUIRED'), cancelMissing.text.slice(0, 120))

    const cancelOther = await call(sitesA2, 's4_task_cancel', { task_id: c2.taskId })
    check('cancel-other-agent-task-not-found', cancelOther.text.includes('S4_TASK_NOT_FOUND'), cancelOther.text.slice(0, 120))
    const qC2still = await call(sitesA1S1, 's4_task_status', { task_id: c2.taskId })
    check('cancel-other-agent-c2-still-queued', qC2still.text.includes('S4_TASK_QUEUED'), qC2still.text.slice(0, 120))

    const cancelRandom = await call(sitesA1S1, 's4_task_cancel', { task_id: crypto.randomUUID() })
    check('cancel-unknown-task-not-found', cancelRandom.text.includes('S4_TASK_NOT_FOUND'), cancelRandom.text.slice(0, 120))
  } catch (e) {
    check('isolation-suite-uncaught', false, e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : String(e))
  } finally {
    for (const mf of sitesInstances) { try { await mf.dispose() } catch {} }
    try { await relay.dispose() } catch {}
    try { fs.rmSync(base, { recursive: true, force: true }) } catch {}
    H.cleanupTmp()
  }

  const summary = {
    suite: 's43-task-status-isolation',
    runtime: 'Miniflare relay+DO + workerd Sites worker (real schema + Ed25519 verify)',
    platform: process.platform, node: process.version,
    passed: results.filter(r => r.ok).length, failed, total: results.length, results
  }
  console.log(JSON.stringify(summary))
  process.exit(failed ? 1 : 0)
})()

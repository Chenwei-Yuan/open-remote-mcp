// S4.3 A组 · 回执独立验签离线测试（workerd/Miniflare 真实 Sites worker）。
// 说明：relay 层在回执提交时已校验设备签名与结果形状（见 S4.1 测试）；本文件在 worker 侧独立验签路径上，
// 用构造的 relay 响应喂给真实 worker，验证 success / failed 回执的签名、消息绑定、结果哈希篡改都会被拒绝，
// 且拒绝响应不泄露 error_code / result 细节。outbound 仅返回固定任务 JSON，不发起公网请求。
const path = require('node:path')
const crypto = require('node:crypto')

const ROOT = path.resolve(__dirname, '..', '..')
const H = require(path.join(ROOT, 'tests', 'helpers.cjs'))
const SITES_SCRIPT = path.join(ROOT, 'src', 'mcp-server', 'worker', 'index.js')

const OWNER = 'owner-s43-receipt'
const DEV = 'win-s4-rcpt'
const LEASE = '11111111-1111-4111-8111-111111111111'

const results = []
let failed = 0
const check = (name, ok, detail = '') => { if (!ok) failed++; results.push({ name, ok: !!ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`) }
const sha256 = s => crypto.createHash('sha256').update(s, 'utf8').digest('hex')
const sign = (priv, msg) => crypto.sign(null, Buffer.from(msg, 'utf8'), priv).toString('hex')

;(async () => {
  const adminKey = H.makeKey()
  const agentKey = H.makeKey()
  const deviceKey = H.makeKey()

  function makeSites(craftedTask) {
    const bindings = {
      S1_SITE_OWNER_ID: OWNER,
      S4_RELAY_URL: 'https://relay-s4test.invalid',
      S4_AGENT_ID: 'sites-agent-rcpt',
      S4_AGENT_PRIVATE_KEY: agentKey.privateKeyHex,
      S4_DEVICE_ID: DEV,
      S4_DEVICE_PUB: deviceKey.publicKeyHex,
      S4_WINDOW_DEADLINE_MS: String(Date.now() + 15 * 60 * 1000)
    }
    const outboundService = async () => new Response(JSON.stringify({ ok: true, task: craftedTask }), { status: 200, headers: { 'content-type': 'application/json' } })
    return new H.Miniflare({ modules: true, scriptPath: SITES_SCRIPT, compatibilityDate: '2026-07-01', bindings, outboundService })
  }
  async function call(sites, args) {
    const r = await sites.dispatchFetch('http://site.local/mcp', { method: 'POST', headers: { 'content-type': 'application/json', 'oai-authenticated-user-id': OWNER }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 's4_task_status', arguments: args } }) })
    const j = await r.json().catch(() => null)
    return { status: r.status, text: j?.result?.content?.[0]?.text || '' }
  }
  const baseTask = taskId => ({
    task_id: taskId, client_request_id: 'site-receipt-001', device_id: DEV, tool: 's4_read', status: 'success', result: null, receipt: null
  })
  const successResult = taskId => ({ task_id: taskId, tool: 's4_read', output: { ok: true, text: 'ORIGINAL_RESULT', utf8_valid: true } })
  const successReceipt = (taskId, result) => {
    const msg = JSON.stringify(['S3-RCPT1', taskId, LEASE, DEV, 'success', sha256(JSON.stringify(result))])
    return { message: msg, signature: sign(deviceKey.privateKey, msg) }
  }
  const failedReceipt = (taskId, { status = 'failed', resultSha = sha256('null') } = {}) => {
    const msg = JSON.stringify(['S4-RCPT2', taskId, LEASE, DEV, status, resultSha, 'S4_EXEC_FAILED'])
    return { message: msg, signature: sign(deviceKey.privateKey, msg) }
  }

  const instances = []
  try {
    // 1. success 合法回执 → 验签通过，返回结果。
    const t1 = crypto.randomUUID()
    const r1 = successResult(t1)
    const task1 = { ...baseTask(t1), status: 'success', result: r1, receipt: successReceipt(t1, r1) }
    const mf1 = makeSites(task1); instances.push(mf1)
    const c1 = await call(mf1, { task_id: t1 })
    check('receipt-success-valid-verified', c1.text.includes('S4_TASK_SUCCESS') && c1.text.includes('receipt_verified=true') && c1.text.includes('ORIGINAL_RESULT'), c1.text.slice(0, 160))

    // 2. success 回执签名篡改 → S4_RECEIPT_INVALID，不泄露结果。
    const t2 = crypto.randomUUID()
    const r2 = successResult(t2)
    const rc2 = successReceipt(t2, r2)
    const task2 = { ...baseTask(t2), status: 'success', result: r2, receipt: { message: rc2.message, signature: 'f'.repeat(128) } }
    const mf2 = makeSites(task2); instances.push(mf2)
    const c2 = await call(mf2, { task_id: t2 })
    check('receipt-success-tampered-signature-rejected', c2.text.includes('S4_RECEIPT_INVALID') && !c2.text.includes('ORIGINAL_RESULT') && !c2.text.includes('error_code='), c2.text.slice(0, 160))

    // 3. success 结果被篡改（回执哈希绑定原始结果）→ 哈希不符，S4_RECEIPT_INVALID。
    const t3 = crypto.randomUUID()
    const r3orig = successResult(t3)
    const rc3 = successReceipt(t3, r3orig)
    const r3tampered = { ...r3orig, output: { ok: true, text: 'HACKED_RESULT', utf8_valid: true } }
    const task3 = { ...baseTask(t3), status: 'success', result: r3tampered, receipt: rc3 }
    const mf3 = makeSites(task3); instances.push(mf3)
    const c3 = await call(mf3, { task_id: t3 })
    check('receipt-success-tampered-result-rejected', c3.text.includes('S4_RECEIPT_INVALID') && !c3.text.includes('HACKED_RESULT') && !c3.text.includes('ORIGINAL_RESULT'), c3.text.slice(0, 160))

    // 4. failed 合法回执 → 验签通过，返回 error_code。
    const t4 = crypto.randomUUID()
    const task4 = { ...baseTask(t4), status: 'failed', result: null, error_code: 'S4_EXEC_FAILED', receipt: failedReceipt(t4) }
    const tampered = makeSites({...task4,error_code:'S4_VERSION_CONFLICT'}); instances.push(tampered)
    const ct = await call(tampered,{task_id:t4}); check('error-code-tamper-rejected',ct.text.includes('S4_RECEIPT_INVALID') && !ct.text.includes('error_code='))
    const mf4 = makeSites(task4); instances.push(mf4)
    const c4 = await call(mf4, { task_id: t4 })
    check('receipt-failed-valid-verified', c4.text.includes('S4_TASK_FAILED') && c4.text.includes('receipt_verified=true') && c4.text.includes('error_code=S4_EXEC_FAILED'), c4.text.slice(0, 160))

    // 5. failed 回执消息状态被改成 success → 绑定不符，S4_RECEIPT_INVALID。
    const t5 = crypto.randomUUID()
    const task5 = { ...baseTask(t5), status: 'failed', result: null, error_code: 'S4_EXEC_FAILED', receipt: failedReceipt(t5, { status: 'success' }) }
    const mf5 = makeSites(task5); instances.push(mf5)
    const c5 = await call(mf5, { task_id: t5 })
    check('receipt-failed-tampered-message-rejected', c5.text.includes('S4_RECEIPT_INVALID') && !c5.text.includes('error_code='), c5.text.slice(0, 160))

    // 6. failed 回执签名篡改 → S4_RECEIPT_INVALID。
    const t6 = crypto.randomUUID()
    const rc6 = failedReceipt(t6)
    const task6 = { ...baseTask(t6), status: 'failed', result: null, error_code: 'S4_EXEC_FAILED', receipt: { message: rc6.message, signature: '0'.repeat(128) } }
    const mf6 = makeSites(task6); instances.push(mf6)
    const c6 = await call(mf6, { task_id: t6 })
    check('receipt-failed-tampered-signature-rejected', c6.text.includes('S4_RECEIPT_INVALID') && !c6.text.includes('error_code='), c6.text.slice(0, 160))
  } catch (e) {
    check('receipt-suite-uncaught', false, e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : String(e))
  } finally {
    for (const mf of instances) { try { await mf.dispose() } catch {} }
    H.cleanupTmp()
  }

  const summary = {
    suite: 'receipt-verify',
    runtime: 'workerd/Miniflare Sites worker; crafted relay task responses; real Ed25519 verify',
    platform: process.platform, node: process.version,
    passed: results.filter(r => r.ok).length, failed, total: results.length, results
  }
  console.log(JSON.stringify(summary))
  process.exit(failed ? 1 : 0)
})()

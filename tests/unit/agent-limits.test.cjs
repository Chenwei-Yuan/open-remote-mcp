// S4.1 边界与兼容：默认关闭、S4 任务体上限、绝对截止、请求预算、设备端缺省拒绝、S4 开启时 S3 backend_ping 兼容
const path = require('node:path')
const { pathToFileURL } = require('node:url')

const ROOT = path.resolve(__dirname, '..', '..')
const H = require(path.join(ROOT, 'tests', 'helpers.cjs'))
const results = []
let failed = 0
const check = (name, ok, detail = '') => { if (!ok) failed++; results.push({ name, ok: !!ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`) }
const UUID1 = '11111111-1111-4111-8111-111111111111', UUID2 = '22222222-2222-4222-8222-222222222222'
const s4Task = (over = {}) => ({ task_id: UUID1, lease_id: UUID2, device_id: 'd1', tool: 's4_read', lease_expires_at: Date.now() + 60000, expires_at: Date.now() + 120000, payload: { op: 'read', args: { path: 'C:\\allowed\\a.txt' } }, ...over })

;(async () => {
  const agentMod = await import(pathToFileURL(path.join(ROOT, 'src', 'device-agent', 'agent.mjs')).href)
  // 1 客户端默认关闭：不启用 S4 时拒绝 S4 任务；启用后格式错误仍拒绝
  check('device-default-off-rejects-s4-tool', agentMod.validatePolledTask(s4Task(), 'd1', Date.now()) === 'TOOL_NOT_ALLOWED')
  check('device-enabled-rejects-wrong-s4-op', agentMod.validatePolledTask(s4Task({ payload: { op: 'update', args: { path: 'C:\\allowed\\a.txt' } } }), 'd1', Date.now(), { s4Enabled: true }) === 'S4_OP_MISMATCH')
  check('device-enabled-accepts-valid-s4', agentMod.validatePolledTask(s4Task(), 'd1', Date.now(), { s4Enabled: true }) === null)
  const offAgent = new agentMod.DeviceAgent({ relayUrl: 'https://relay-s4test.invalid', deviceId: 'win-off-01', privateKeyHex: '00'.repeat(32) })
  check('device-default-no-s4-executor', offAgent.s4Enabled === false && offAgent.s4Executor === null)

  // 2 relay 默认关闭 S4：backend_ping 仍可提交，S4 工具被拒
  const adminKey = H.makeKey(), agentKey = H.makeKey(), deviceKey = H.makeKey()
  const relayOff = H.openRelay({ adminKey })
  try {
    const now = Date.now()
    await H.registerDevice(relayOff, adminKey, 'win-off-01', deviceKey, now)
    await H.registerAgent(relayOff, adminKey, 'a-off', agentKey, now)
    const r1 = await H.submitTask(relayOff, 'a-off', agentKey, { device_id: 'win-off-01', tool: 's4_read', payload: { op: 'read', args: { path: 'C:\\allowed\\a.txt' } }, ttl_seconds: 90 }, now)
    check('relay-default-off-rejects-s4', r1.status === 400 && r1.data.error === 'TOOL_NOT_ALLOWED', `${r1.status} ${r1.data.error}`)
    const r2 = await H.submitTask(relayOff, 'a-off', agentKey, { device_id: 'win-off-01', tool: 'backend_ping', payload: { nonce: 'abc12345' }, ttl_seconds: 90 }, now)
    check('relay-default-off-keeps-s3-ping', r2.status === 200 && r2.data.task?.tool === 'backend_ping', `${r2.status}`)
  } finally { await relayOff.dispose().catch(() => {}) }

  // 3 relay 开启 S4：S3 backend_ping 与 S4 混合执行兼容；超过 S4 体积拒绝
  const relayOn = H.openRelay({ adminKey, bindings: { S4_FILE_OPS_ENABLED: 'yes' } })
  try {
    const now = Date.now()
    await H.registerDevice(relayOn, adminKey, 'win-on-01', deviceKey, now)
    await H.registerAgent(relayOn, adminKey, 'a-on', agentKey, now)
    const sub = await H.submitTask(relayOn, 'a-on', agentKey, { device_id: 'win-on-01', tool: 'backend_ping', payload: { nonce: 'ping1234' }, ttl_seconds: 90 }, now)
    const dev = new agentMod.DeviceAgent({
      relayUrl: 'http://127.0.0.1:8787', deviceId: 'win-on-01', privateKeyHex: deviceKey.privateKeyHex, keyVersion: 1, allowInsecureLoopback: true,
      fetchImpl: (url, init) => relayOn.dispatchFetch(url, init), absoluteDeadlineMs: Date.now() + 600000, cleanupLeadMs: 5000,
      s4Enabled: true, s4ReadRoots: [], s4WriteRoots: []
    })
    const poll = await dev.pollOnce()
    const st = await H.taskStatus(relayOn, 'a-on', agentKey, sub.data.task.task_id, Date.now())
    check('mixed-mode-s3-ping-works-with-s4-enabled', poll?.executed === true && poll.state === 'success' && st.status === 200 && JSON.stringify(st.data).includes('success'), `poll=${poll?.state} relay=${JSON.stringify(st.data).slice(0, 120)}`)
    // body 超过 maxBodyBytes(65536) 被入口拒绝（413），不超过 8192 的 S4 小任务可提交
    const big = 'A'.repeat(66000)
    const raw = JSON.stringify({ device_id: 'win-on-01', tool: 's4_create', payload: { op: 'create', args: { path: 'C:\\allowed\\big.txt', text: big, expected_version: null } }, ttl_seconds: 90 })
    const rb = await H.call(relayOn, { role: 'agent', keyId: 'a-on', key: agentKey, keyVersion: 1, path: '/v1/agent/task-submit', rawBody: raw, now: Date.now() })
    check('relay-s4-body-over-limit-413', rb.status === 413, `${rb.status} ${rb.data?.error}`)
    const small = await H.submitTask(relayOn, 'a-on', agentKey, { device_id: 'win-on-01', tool: 's4_list', payload: { op: 'list', args: { path: 'C:\\allowed' } }, ttl_seconds: 90 }, Date.now())
    check('relay-s4-small-task-accepted', small.status === 200 && small.data.task?.tool === 's4_list', `${small.status}`)
  } finally { await relayOn.dispose().catch(() => {}) }

  // 4 服务端绝对截止：窗口已结束 503 WINDOW_CLOSED，不创建任务
  const relayClosed = H.openRelay({ adminKey, bindings: { S4_FILE_OPS_ENABLED: 'yes', WINDOW_DEADLINE_MS: String(Date.now() - 1000) } })
  try {
    const r = await H.adminCall(relayClosed, adminKey, '/v1/admin/register-device', { device_id: 'x', public_key: deviceKey.publicKeyHex, key_version: 1 }, Date.now())
    check('relay-absolute-deadline-closed', r.status === 503 && r.data.error === 'WINDOW_CLOSED', `${r.status} ${r.data.error}`)
  } finally { await relayClosed.dispose().catch(() => {}) }

  // 5 请求预算：超过每分钟总量 429 BUDGET_EXHAUSTED
  const relayBudget = H.openRelay({ adminKey, bindings: { S4_FILE_OPS_ENABLED: 'yes', PER_MINUTE_TOTAL: '6', PER_MINUTE_ADMIN: '6', PER_MINUTE_AGENT: '6' } })
  try {
    const now = Date.now()
    await H.registerDevice(relayBudget, adminKey, 'win-b-01', deviceKey, now)
    await H.registerAgent(relayBudget, adminKey, 'a-b', agentKey, now)
    const statuses = []
    for (let i = 0; i < 8; i++) {
      const r = await H.submitTask(relayBudget, 'a-b', agentKey, { device_id: 'win-b-01', tool: 's4_list', payload: { op: 'list', args: { path: 'C:\\allowed' } }, ttl_seconds: 90, client_request_id: `budget-${i}` }, Date.now())
      statuses.push(`${r.status}:${r.data.error || 'ok'}`)
    }
    const exhausted = statuses.some(s => s === '429:MINUTE_BUDGET')
    check('relay-budget-exhausted-429', exhausted && statuses.includes('200:ok'), statuses.join(' '))
  } finally { await relayBudget.dispose().catch(() => {}) }
  console.log(JSON.stringify({ suite: 'agent-limits', platform: process.platform, node: process.version, passed: results.filter(r => r.ok).length, failed, total: results.length, results }))
  process.exit(failed ? 1 : 0)
})().catch(e => { console.log('FAIL suite-uncaught :: ' + (e && e.stack || e)); process.exit(1) })
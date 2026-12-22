// S3 综合离线自动化测试：Miniflare + SQLite DO + 实际设备端模块 + Sites Worker。
// 不发起任何真实公网请求；虚拟时钟测试与本地实际运行测试分别在测试名称中标注。
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const { spawnSync } = require('node:child_process')
const { pathToFileURL } = require('node:url')
const h = require('../helpers.cjs')
const assert = h.assert

const S3_ROOT = h.S3_ROOT
const results = []
const startedAt = Date.now()

async function suite(name, fn) {
  const t0 = Date.now()
  try {
    const detail = await fn()
    results.push({ name, status: 'PASS', ms: Date.now() - t0, detail: detail ?? null })
    console.log(`PASS ${name} (${Date.now() - t0} ms)${detail ? ' :: ' + detail : ''}`)
  } catch (e) {
    results.push({ name, status: 'FAIL', ms: Date.now() - t0, error: e.stack || String(e) })
    console.error(`FAIL ${name}: ${e.message}`)
    throw e
  }
}

function makeReceiptLocal(task, deviceId, deviceKey, status = 'success', errorCode = null) {
  const result = status === 'success' ? {
    marker: 'S3_BACKEND_PING_OK', task_id: task.task_id, nonce: task.payload?.nonce ?? null,
    executed_at: Date.now(), runtime: 's3-device-v1'
  } : null
  const resultStr = status === 'success' ? JSON.stringify(result) : 'null'
  const resultSha = crypto.createHash('sha256').update(resultStr, 'utf8').digest('hex')
  const message = JSON.stringify(['S3-RCPT1', task.task_id, task.lease_id, deviceId, status, resultSha])
  const signature = crypto.sign(null, Buffer.from(message, 'utf8'), deviceKey.privateKey).toString('hex')
  return { result, message, signature }
}

async function main() {
  await suite('U1 状态机/预算规则/退避纯函数（单元）', async () => {
    const sm = await import(pathToFileURL(path.join(S3_ROOT, 'relay/state_machine.mjs')).href)
    const br = await import(pathToFileURL(path.join(S3_ROOT, 'relay/budget_rules.mjs')).href)
    const ag = await import(pathToFileURL(path.join(S3_ROOT, 'device-agent/agent.mjs')).href)
    assert.deepEqual(sm.STATES, ['queued', 'claimed', 'running', 'success', 'failed', 'expired', 'unknown', 'cancelled'])
    assert.equal(sm.canTransition('queued', 'claimed'), true)
    assert.equal(sm.canTransition('queued', 'running'), false)
    assert.equal(sm.canTransition('claimed', 'success'), false)
    assert.equal(sm.canTransition('running', 'unknown'), true)
    assert.equal(sm.canTransition('unknown', 'success'), true)
    assert.equal(sm.canTransition('success', 'failed'), false)
    assert.equal(sm.canTransition('expired', 'queued'), false)
    assert.equal(sm.canTransition('cancelled', 'claimed'), false)
    assert.equal(sm.isTerminal('unknown'), false)
    assert.equal(sm.isTerminal('cancelled'), true)
    assert.equal(sm.receiptSourceAllowed('claimed'), false)
    assert.equal(sm.receiptSourceAllowed('running'), true)
    assert.equal(sm.receiptSourceAllowed('unknown'), true)
    assert.equal(sm.leaseExpiryTarget('running'), 'unknown')
    assert.equal(sm.leaseExpiryTarget('queued'), null)
    assert.throws(() => sm.assertTransition('success', 'running'), /ILLEGAL_TRANSITION/)
    // 退避：指数、抖动、次数/时间预算
    const b0 = new ag.Backoff({ baseMs: 1000, maxMs: 8000, jitter: 0.25, maxAttempts: 4, maxElapsedMs: 60000, random: () => 0, now: () => 1000 })
    assert.equal(b0.nextDelay().delay_ms, 750)
    assert.equal(b0.nextDelay().delay_ms, 1500)
    assert.equal(b0.nextDelay().delay_ms, 3000)
    assert.equal(b0.nextDelay().delay_ms, 6000)
    assert.equal(b0.nextDelay().exhausted, true)
    const b1 = new ag.Backoff({ baseMs: 1000, maxMs: 8000, jitter: 0.25, maxAttempts: 10, maxElapsedMs: 5000, random: () => 1, now: () => 0 })
    assert.equal(b1.nextDelay().delay_ms, 1250)
    b1.now = () => 6000
    assert.equal(b1.nextDelay().exhausted, true)
    assert.equal(b1.nextDelay().reason, 'MAX_ELAPSED')
    b1.reset(); b1.now = () => 0
    assert.equal(b1.nextDelay().attempt, 1)
    // 自适应轮询
    assert.equal(br.adaptivePollMs({ ratio: 0.1, baseMs: 15000 }), 15000)
    assert.equal(br.adaptivePollMs({ ratio: 0.75, baseMs: 15000 }), 30000)
    assert.equal(br.adaptivePollMs({ ratio: 0.9, baseMs: 15000 }), 60000)
    assert.equal(br.adaptivePollMs({ ratio: 0.99, baseMs: 15000 }), 120000)
    assert.equal(br.pressureFromRatio(0.95), 'critical')
    assert.equal(br.utcDay(Date.UTC(2026, 11, 20, 23, 59, 59)), '2026-12-20')
    assert.equal(br.utcDay(Date.UTC(2026, 11, 21, 0, 0, 0)), '2026-12-21')
    return 'state transitions, backoff, adaptive polling, UTC day'
  })

  await suite('U2 默认关闭开关、入口方法限制与请求体上限', async () => {
    const admin = h.makeKey()
    const mf0 = h.openRelay({ adminKey: admin, bindings: { RELAY_ENABLED: 'no' } })
    try {
      const health = await mf0.dispatchFetch(h.RELAY_ORIGIN + '/health')
      assert.equal(health.status, 200)
      assert.equal((await health.json()).ok, true)
      const disabled = await h.adminCall(mf0, admin, '/v1/admin/overview', {}, Date.now())
      assert.equal(disabled.status, 503)
      assert.equal(disabled.data.error, 'RELAY_DISABLED')
    } finally { await mf0.dispose() }
    const mf = h.openRelay({ adminKey: admin })
    try {
      const now = Date.now()
      assert.equal((await mf.dispatchFetch(h.RELAY_ORIGIN + '/v1/admin/overview')).status, 405)
      assert.equal((await mf.dispatchFetch(h.RELAY_ORIGIN + '/v2/nope', { method: 'POST', body: '{}' })).status, 404)
      const unknown = await h.adminCall(mf, admin, '/v1/admin/nope', {}, now)
      assert.equal(unknown.status, 404)
      assert.equal(unknown.data.error, 'NOT_FOUND')
      const huge = await h.call(mf, { role: 'admin', keyId: 'admin-bootstrap', key: admin, path: '/v1/admin/overview', rawBody: 'x'.repeat(9000), now })
      assert.equal(huge.status, 413)
    } finally { await mf.dispose() }
    return 'RELAY_DISABLED=503, health=200, method/route/size gates'
  })

  await suite('AUTH 身份注册、角色隔离、错签、过期时间戳、重放、密钥轮换', async () => {
    const admin = h.makeKey(), dev = h.makeKey(), agent = h.makeKey(), wrong = h.makeKey()
    const base = Date.UTC(2026, 11, 20, 12, 0, 0)
    const mf = h.openRelay({ adminKey: admin })
    try {
      const r1 = await h.registerDevice(mf, admin, 'win-test-01', dev, base)
      assert.equal(r1.status, 200); assert.equal(r1.data.key_version, 1)
      const r1b = await h.registerDevice(mf, admin, 'win-test-01', dev, base + 100)
      assert.equal(r1b.status, 200); assert.equal(r1b.data.duplicate, true)
      const ra = await h.registerAgent(mf, admin, 'agent-a', agent, base + 200)
      assert.equal(ra.status, 200)
      // 错签 / 错角色 / 未注册 key
      const badSig = await h.pollDevice(mf, 'win-test-01', wrong, base + 1000)
      assert.equal(badSig.status, 401)
      const roleMismatch = await h.call(mf, { role: 'agent', keyId: 'agent-a', key: agent, path: '/v1/device/poll', body: { device_id: 'win-test-01' }, now: base + 1100 })
      assert.equal(roleMismatch.status, 403); assert.equal(roleMismatch.data.error, 'ROLE_MISMATCH')
      const crossRole = await h.call(mf, { role: 'device', keyId: 'agent-a', key: agent, path: '/v1/device/poll', body: { device_id: 'agent-a' }, now: base + 1200 })
      assert.equal(crossRole.status, 401); assert.equal(crossRole.data.reason, 'UNKNOWN_DEVICE')
      const unknownAgent = await h.call(mf, { role: 'agent', keyId: 'agent-x', key: agent, path: '/v1/agent/task-latest', body: {}, now: base + 1300 })
      assert.equal(unknownAgent.status, 401); assert.equal(unknownAgent.data.reason, 'UNKNOWN_AGENT')
      // 过期时间戳
      const stale = await h.call(mf, { role: 'agent', keyId: 'agent-a', key: agent, path: '/v1/agent/task-latest', body: {}, now: base + 130000, nonce: 'a'.repeat(32), headers: {} })
      // 上面签名时间戳等于 now，未过期；显式构造旧时间戳：
      const oldTs = base - 200000
      const staleHeadersBody = '{}'
      const bodySha = crypto.createHash('sha256').update(staleHeadersBody).digest('hex')
      const canonical = ['S3REQ1', 'agent', 'agent-a', 'POST', '/v1/agent/task-latest', String(oldTs), 'b'.repeat(32), bodySha].join('\n')
      const sig = crypto.sign(null, Buffer.from(canonical), agent.privateKey).toString('hex')
      const resp = await mf.dispatchFetch(h.RELAY_ORIGIN + '/v1/agent/task-latest', {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-s3-test-now': String(base), 'x-s3-role': 'agent', 'x-s3-key-id': 'agent-a', 'x-s3-key-version': '1', 'x-s3-timestamp': String(oldTs), 'x-s3-nonce': 'b'.repeat(32), 'x-s3-signature': sig }, body: staleHeadersBody
      })
      assert.equal(resp.status, 401)
      assert.equal((await resp.json()).reason, 'STALE_TIMESTAMP')
      // 重放：同一 nonce/同一请求第二次拒绝
      const fixedNonce = 'c'.repeat(32)
      const first = await h.call(mf, { role: 'agent', keyId: 'agent-a', key: agent, keyVersion: 1, path: '/v1/agent/task-latest', body: {}, now: base + 2000, nonce: fixedNonce })
      assert.equal(first.status, 200)
      const replay = await h.call(mf, { role: 'agent', keyId: 'agent-a', key: agent, keyVersion: 1, path: '/v1/agent/task-latest', body: {}, now: base + 2000, nonce: fixedNonce })
      assert.equal(replay.status, 401); assert.equal(replay.data.error, 'REPLAY')
      // 轮换：旧 key 被 KEY_ROTATED，新 key 可用
      const dev2 = h.makeKey()
      const rot = await h.adminCall(mf, admin, '/v1/admin/register-device', { device_id: 'win-test-01', public_key: dev2.publicKeyHex, rotate: true }, base + 3000)
      assert.equal(rot.status, 200); assert.equal(rot.data.key_version, 2); assert.equal(rot.data.rotated, true)
      const oldKey = await h.pollDevice(mf, 'win-test-01', dev, base + 4000, 1)
      assert.equal(oldKey.status, 401); assert.equal(oldKey.data.reason, 'KEY_ROTATED')
      const oldKeyV2 = await h.pollDevice(mf, 'win-test-01', dev, base + 4100, 2)
      assert.equal(oldKeyV2.status, 401); assert.equal(oldKeyV2.data.reason, 'BAD_SIGNATURE')
      const newKey = await h.pollDevice(mf, 'win-test-01', dev2, base + 5000, 2)
      assert.equal(newKey.status, 200)
      // 审计与概览不泄露私钥/签名
      const audit = await h.adminCall(mf, admin, '/v1/admin/audit', { limit: 200 }, base + 6000)
      assert.equal(audit.status, 200)
      const auditText = JSON.stringify(audit.data)
      for (const secret of [admin.privateKeyHex, dev.privateKeyHex, dev2.privateKeyHex, agent.privateKeyHex]) assert.ok(!auditText.includes(secret))
      const overview = await h.adminCall(mf, admin, '/v1/admin/overview', {}, base + 7000)
      assert.equal(overview.status, 200)
      assert.equal(overview.data.devices.find(d => d.device_id === 'win-test-01').key_version, 2)
    } finally { await mf.dispose() }
    return 'Ed25519 auth, role separation, replay/timestamp, rotation, audit redaction'
  })

  await suite('T1 正常闭环、幂等提交、重复回执、多设备不重复领取、参数白名单', async () => {
    const admin = h.makeKey(), dev = h.makeKey(), dev2 = h.makeKey(), agent = h.makeKey()
    const base = Date.UTC(2026, 11, 20, 12, 10, 0)
    const mf = h.openRelay({ adminKey: admin })
    try {
      await h.registerDevice(mf, admin, 'win-test-01', dev, base)
      await h.registerDevice(mf, admin, 'win-test-02', dev2, base + 100)
      await h.registerAgent(mf, admin, 'agent-a', agent, base + 200)
      // 白名单：仅 backend_ping + 仅 nonce
      assert.equal((await h.submitTask(mf, 'agent-a', agent, { device_id: 'win-test-01', tool: 'shell', payload: {}, ttl_seconds: 60 }, base + 1000)).status, 400)
      assert.equal((await h.submitTask(mf, 'agent-a', agent, { device_id: 'win-test-01', tool: 'backend_ping', payload: { command: 'whoami' }, ttl_seconds: 60 }, base + 1100)).data.error, 'UNSUPPORTED_PAYLOAD_FIELD')
      assert.equal((await h.submitTask(mf, 'agent-a', agent, { device_id: 'win-test-01', tool: 'backend_ping', payload: { url: 'https://example.com' }, ttl_seconds: 60 }, base + 1200)).status, 400)
      assert.equal((await h.submitTask(mf, 'agent-a', agent, { device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 901 }, base + 1300)).data.error, 'BAD_TTL')
      const submitBody = { client_request_id: 'req-life-0001', device_id: 'win-test-01', tool: 'backend_ping', payload: { nonce: 'n-life-1' }, ttl_seconds: 90 }
      const sub = await h.submitTask(mf, 'agent-a', agent, submitBody, base + 2000)
      assert.equal(sub.status, 200); assert.equal(sub.data.task.status, 'queued'); assert.equal(sub.data.task.receipt_verified_by_relay, false)
      const taskId = sub.data.task.task_id
      assert.match(taskId, /^[0-9a-f-]{36}$/)
      const dupSub = await h.submitTask(mf, 'agent-a', agent, submitBody, base + 2100)
      assert.equal(dupSub.status, 200); assert.equal(dupSub.data.duplicate, true); assert.equal(dupSub.data.task.task_id, taskId)
      const conflictSub = await h.submitTask(mf, 'agent-a', agent, { ...submitBody, payload: { nonce: 'different' } }, base + 2200)
      assert.equal(conflictSub.status, 409); assert.equal(conflictSub.data.error, 'IDEMPOTENCY_CONFLICT')
      // 错误设备不能领取
      const wrongDev = await h.pollDevice(mf, 'win-test-02', dev2, base + 3000)
      assert.equal(wrongDev.status, 200); assert.equal(wrongDev.data.task, null)
      const poll = await h.pollDevice(mf, 'win-test-01', dev, base + 3100)
      assert.equal(poll.status, 200); assert.ok(poll.data.task)
      const task = poll.data.task
      assert.equal(task.task_id, taskId); assert.equal(task.tool, 'backend_ping'); assert.equal(task.payload.nonce, 'n-life-1')
      // 同一任务不重复下发
      const pollAgain = await h.pollDevice(mf, 'win-test-01', dev, base + 3200)
      assert.equal(pollAgain.status, 200); assert.equal(pollAgain.data.task, null); assert.equal(pollAgain.data.in_flight, true)
      const stClaimed = await h.startDevice(mf, 'win-test-01', dev, task.task_id, task.lease_id, base + 3300)
      assert.equal(stClaimed.status, 200); assert.equal(stClaimed.data.state, 'running')
      const stDup = await h.startDevice(mf, 'win-test-01', dev, task.task_id, task.lease_id, base + 3400)
      assert.equal(stDup.status, 200); assert.equal(stDup.data.duplicate, true)
      const rc = await h.makeReceipt(task, 'win-test-01', dev)
      // 回执内层签名独立可验证
      assert.equal(crypto.verify(null, Buffer.from(rc.message), dev.publicKey, Buffer.from(rc.signature, 'hex')), true)
      const rec = await h.sendReceipt(mf, 'win-test-01', dev, task.task_id, task.lease_id, rc, { now: base + 4000 })
      assert.equal(rec.status, 200); assert.equal(rec.data.state, 'success'); assert.equal(rec.data.duplicate, false)
      const recDup = await h.sendReceipt(mf, 'win-test-01', dev, task.task_id, task.lease_id, rc, { now: base + 4100 })
      assert.equal(recDup.status, 200); assert.equal(recDup.data.duplicate, true)
      // 同一任务不同结果回执 → 冲突且不改状态
      const rcBad = await h.makeReceipt(task, 'win-test-01', dev, { marker: 'S3_BACKEND_PING_OK', task_id: task.task_id, nonce: 'n-life-1', executed_at: Date.now() + 1, runtime: 's3-device-v1' })
      const recConflict = await h.sendReceipt(mf, 'win-test-01', dev, task.task_id, task.lease_id, rcBad, { now: base + 4200 })
      assert.equal(recConflict.status, 409); assert.equal(recConflict.data.error, 'RECEIPT_CONFLICT')
      const stat = await h.taskStatus(mf, 'agent-a', agent, task.task_id, base + 5000)
      assert.equal(stat.status, 200); assert.equal(stat.data.task.status, 'success')
      assert.equal(stat.data.task.receipt_verified_by_relay, true)
      assert.equal(stat.data.task.result.marker, 'S3_BACKEND_PING_OK')
      const verified = crypto.verify(null, Buffer.from(stat.data.task.receipt.message), dev.publicKey, Buffer.from(stat.data.task.receipt.signature, 'hex'))
      assert.equal(verified, true)
      // 非法结果内容
      const sub2 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-life-0002', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 90 }, base + 6000)
      const p2 = await h.pollDevice(mf, 'win-test-01', dev, base + 6100)
      const t2 = p2.data.task
      await h.startDevice(mf, 'win-test-01', dev, t2.task_id, t2.lease_id, base + 6200)
      const rcWrongNonce = await h.makeReceipt(t2, 'win-test-01', dev, { marker: 'S3_BACKEND_PING_OK', task_id: t2.task_id, nonce: 'wrong', executed_at: Date.now(), runtime: 's3-device-v1' })
      const badRes = await h.sendReceipt(mf, 'win-test-01', dev, t2.task_id, t2.lease_id, rcWrongNonce, { now: base + 6300 })
      assert.equal(badRes.status, 400); assert.equal(badRes.data.error, 'RESULT_NONCE_MISMATCH')
      const badSigResp = await h.sendReceipt(mf, 'win-test-01', dev, t2.task_id, t2.lease_id, rcWrongNonce, { now: base + 6400, signatureOverride: '0'.repeat(128) })
      assert.equal(badSigResp.status, 401); assert.equal(badSigResp.data.error, 'BAD_RECEIPT_SIGNATURE')
    } finally { await mf.dispose() }
    return 'submit->claim->start->receipt->status, duplicate/conflict, non-redelivery, validation'
  })

  await suite('T2 任务过期、租约超时 unknown、迟到回执对账、取消规则', async () => {
    const admin = h.makeKey(), dev = h.makeKey(), agent = h.makeKey()
    const base = Date.UTC(2026, 11, 20, 13, 0, 0)
    const mf = h.openRelay({ adminKey: admin })
    try {
      await h.registerDevice(mf, admin, 'win-test-01', dev, base)
      await h.registerAgent(mf, admin, 'agent-a', agent, base + 100)
      // 队列过期
      const s1 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-exp-0001', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 5 }, base + 1000)
      const id1 = s1.data.task.task_id
      const st0 = await h.taskStatus(mf, 'agent-a', agent, id1, base + 7000)
      assert.equal(st0.data.task.status, 'expired')
      const p0 = await h.pollDevice(mf, 'win-test-01', dev, base + 7100)
      assert.equal(p0.data.task, null)
      // running 租约超时 → unknown，且不重派；迟到回执对账成功
      const s2 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-exp-0002', device_id: 'win-test-01', tool: 'backend_ping', payload: { nonce: 'n-unk' }, ttl_seconds: 90 }, base + 10000)
      const p2 = await h.pollDevice(mf, 'win-test-01', dev, base + 10100)
      const task2 = p2.data.task
      await h.startDevice(mf, 'win-test-01', dev, task2.task_id, task2.lease_id, base + 10200)
      const stRun = await h.taskStatus(mf, 'agent-a', agent, task2.task_id, base + 10300)
      assert.equal(stRun.data.task.status, 'running')
      const pLate = await h.pollDevice(mf, 'win-test-01', dev, base + 42000) // lease 30s 已过
      assert.equal(pLate.data.task, null); assert.notEqual(pLate.data.in_flight, true)
      const stUnknown = await h.taskStatus(mf, 'agent-a', agent, task2.task_id, base + 42100)
      assert.equal(stUnknown.data.task.status, 'unknown')
      const rc = await h.makeReceipt(task2, 'win-test-01', dev)
      const rec = await h.sendReceipt(mf, 'win-test-01', dev, task2.task_id, task2.lease_id, rc, { now: base + 43000 })
      assert.equal(rec.status, 200); assert.equal(rec.data.reconciled, true); assert.equal(rec.data.state, 'success')
      const stRec = await h.taskStatus(mf, 'agent-a', agent, task2.task_id, base + 43100)
      assert.equal(stRec.data.task.status, 'success')
      // 取消 queued
      const s3 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-exp-0003', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 90 }, base + 50000)
      const c3 = await h.cancelTask(mf, 'agent-a', agent, base + 50100)
      assert.equal(c3.status, 200); assert.equal(c3.data.task.status, 'cancelled'); assert.equal(c3.data.task.task_id, s3.data.task.task_id)
      const c3dup = await h.cancelTask(mf, 'agent-a', agent, base + 50200, s3.data.task.task_id)
      assert.equal(c3dup.status, 200); assert.equal(c3dup.data.duplicate, true)
      const p3 = await h.pollDevice(mf, 'win-test-01', dev, base + 50300)
      assert.equal(p3.data.task, null)
      // claimed 未运行可取消；取消后 start 被拒绝
      const s4 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-exp-0004', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 90 }, base + 51000)
      const p4 = await h.pollDevice(mf, 'win-test-01', dev, base + 51100)
      const c4 = await h.cancelTask(mf, 'agent-a', agent, base + 51200, s4.data.task.task_id)
      assert.equal(c4.status, 200); assert.equal(c4.data.task.status, 'cancelled')
      const startCancelled = await h.startDevice(mf, 'win-test-01', dev, p4.data.task.task_id, p4.data.task.lease_id, base + 51300)
      assert.equal(startCancelled.status, 409)
      // running 不可取消
      const s5 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-exp-0005', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 90 }, base + 52000)
      const p5 = await h.pollDevice(mf, 'win-test-01', dev, base + 52100)
      await h.startDevice(mf, 'win-test-01', dev, p5.data.task.task_id, p5.data.task.lease_id, base + 52200)
      const c5 = await h.cancelTask(mf, 'agent-a', agent, base + 52300, s5.data.task.task_id)
      assert.equal(c5.status, 409); assert.equal(c5.data.error, 'CANCEL_NOT_SAFE_RUNNING')
      const rc5 = await h.makeReceipt(p5.data.task, 'win-test-01', dev)
      assert.equal((await h.sendReceipt(mf, 'win-test-01', dev, p5.data.task.task_id, p5.data.task.lease_id, rc5, { now: base + 52400 })).status, 200)
      // claimed 未 start 直接回执 → 拒绝
      const s6 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-exp-0006', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 90 }, base + 53000)
      const p6 = await h.pollDevice(mf, 'win-test-01', dev, base + 53100)
      const rc6 = await h.makeReceipt(p6.data.task, 'win-test-01', dev)
      const rec6 = await h.sendReceipt(mf, 'win-test-01', dev, p6.data.task.task_id, p6.data.task.lease_id, rc6, { now: base + 53200 })
      assert.equal(rec6.status, 409); assert.equal(rec6.data.error, 'RECEIPT_NOT_ALLOWED_IN_STATE')
    } finally { await mf.dispose() }
    return 'expired, lease->unknown, late receipt reconcile, cancel matrix'
  })

  await suite('T3 设备在线/显式离线/超时离线/重连与两设备隔离', async () => {
    const admin = h.makeKey(), dev1 = h.makeKey(), dev2 = h.makeKey(), agent = h.makeKey()
    const base = Date.UTC(2026, 11, 20, 14, 0, 0)
    const mf = h.openRelay({ adminKey: admin })
    try {
      await h.registerDevice(mf, admin, 'win-test-01', dev1, base)
      await h.registerDevice(mf, admin, 'win-test-02', dev2, base + 100)
      await h.registerAgent(mf, admin, 'agent-a', agent, base + 200)
      const s0 = await h.deviceStatus(mf, 'agent-a', agent, 'win-test-01', base + 1000)
      assert.equal(s0.data.device.state, 'offline'); assert.equal(s0.data.device.last_seen_at, null)
      await h.pollDevice(mf, 'win-test-01', dev1, base + 2000)
      const s1 = await h.deviceStatus(mf, 'agent-a', agent, 'win-test-01', base + 3000)
      assert.equal(s1.data.device.state, 'online'); assert.equal(s1.data.device.online, true)
      await h.offlineDevice(mf, 'win-test-01', dev1, base + 4000)
      const s2 = await h.deviceStatus(mf, 'agent-a', agent, 'win-test-01', base + 5000)
      assert.equal(s2.data.device.state, 'offline'); assert.equal(s2.data.device.explicit_offline, true)
      await h.pollDevice(mf, 'win-test-01', dev1, base + 6000) // 重连
      const s3 = await h.deviceStatus(mf, 'agent-a', agent, 'win-test-01', base + 7000)
      assert.equal(s3.data.device.state, 'online')
      const s4 = await h.deviceStatus(mf, 'agent-a', agent, 'win-test-01', base + 7000 + 181000) // 超在线窗口，模拟断线
      assert.equal(s4.data.device.state, 'offline')
      // 两设备各自任务，不交叉领取
      const t0 = base + 200000
      const a = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-dev-0001', device_id: 'win-test-01', tool: 'backend_ping', payload: { nonce: 'd1' }, ttl_seconds: 90 }, t0)
      const b = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-dev-0002', device_id: 'win-test-02', tool: 'backend_ping', payload: { nonce: 'd2' }, ttl_seconds: 90 }, t0 + 100)
      const p2 = await h.pollDevice(mf, 'win-test-02', dev2, t0 + 1000)
      const p1 = await h.pollDevice(mf, 'win-test-01', dev1, t0 + 1100)
      assert.equal(p2.data.task.task_id, b.data.task.task_id); assert.equal(p1.data.task.task_id, a.data.task.task_id)
      assert.notEqual(p1.data.task.task_id, p2.data.task.task_id)
    } finally { await mf.dispose() }
    return 'online/offline detection, reconnect, two-device isolation'
  })

  await suite('T4 多 Agent 并发、幂等竞争、任务与结果隔离、处理顺序', async () => {
    const admin = h.makeKey(), dev = h.makeKey(), agentA = h.makeKey(), agentB = h.makeKey()
    const base = Date.UTC(2026, 11, 20, 15, 0, 0)
    const mf = h.openRelay({ adminKey: admin })
    try {
      await h.registerDevice(mf, admin, 'win-test-01', dev, base)
      await h.registerAgent(mf, admin, 'agent-a', agentA, base + 100)
      await h.registerAgent(mf, admin, 'agent-b', agentB, base + 200)
      const [sa, sb] = await Promise.all([
        h.submitTask(mf, 'agent-a', agentA, { client_request_id: 'req-agent-A1', device_id: 'win-test-01', tool: 'backend_ping', payload: { nonce: 'A1' }, ttl_seconds: 120 }, base + 1000),
        h.submitTask(mf, 'agent-b', agentB, { client_request_id: 'req-agent-B1', device_id: 'win-test-01', tool: 'backend_ping', payload: { nonce: 'B1' }, ttl_seconds: 120 }, base + 1001)
      ])
      assert.equal(sa.status, 200); assert.equal(sb.status, 200)
      assert.notEqual(sa.data.task.task_id, sb.data.task.task_id)
      const taskA = sa.data.task.task_id, taskB = sb.data.task.task_id
      // 同一 Agent 并发重复提交：一个新建，一个幂等返回同 ID
      const raceBody = { client_request_id: 'req-race-0001', device_id: 'win-test-01', tool: 'backend_ping', payload: { nonce: 'race' }, ttl_seconds: 120 }
      const [r1, r2] = await Promise.all([
        h.submitTask(mf, 'agent-a', agentA, raceBody, base + 2000),
        h.submitTask(mf, 'agent-a', agentA, raceBody, base + 2000)
      ])
      assert.equal(r1.status, 200); assert.equal(r2.status, 200)
      assert.equal(r1.data.task.task_id, r2.data.task.task_id)
      assert.equal([r1.data.duplicate === true, r2.data.duplicate === true].filter(Boolean).length, 1)
      const taskC = r1.data.task.task_id
      // 隔离：B 不能读 A 的任务
      const cross = await h.taskStatus(mf, 'agent-b', agentB, taskA, base + 3000)
      assert.equal(cross.status, 404)
      const latestA = await h.latestTask(mf, 'agent-a', agentA, 'win-test-01', base + 3100)
      const latestB = await h.latestTask(mf, 'agent-b', agentB, 'win-test-01', base + 3200)
      assert.equal(latestA.data.task.task_id, taskC)
      assert.equal(latestB.data.task.task_id, taskB)
      // 按创建顺序处理：A1 先于 B1；race-C 最后；每步完成后再领取
      const order = []
      for (let i = 0; i < 3; i++) {
        const p = await h.pollDevice(mf, 'win-test-01', dev, base + 10000 + i * 2000)
        assert.ok(p.data.task)
        const t = p.data.task
        order.push(t.task_id)
        await h.startDevice(mf, 'win-test-01', dev, t.task_id, t.lease_id, base + 10100 + i * 2000)
        const rc = await h.makeReceipt(t, 'win-test-01', dev)
        const rr = await h.sendReceipt(mf, 'win-test-01', dev, t.task_id, t.lease_id, rc, { now: base + 10200 + i * 2000 })
        assert.equal(rr.status, 200)
      }
      assert.deepEqual(order.slice(0, 2).sort(), [taskA, taskB].sort())
      assert.equal(order[2], taskC)
      for (const [agentId, key, own, other, nonce] of [['agent-a', agentA, taskA, taskB, 'A1'], ['agent-b', agentB, taskB, taskA, 'B1']]) {
        const ownSt = await h.taskStatus(mf, agentId, key, own, base + 20000)
        assert.equal(ownSt.data.task.status, 'success')
        assert.equal(ownSt.data.task.result.nonce, nonce)
        const otherSt = await h.taskStatus(mf, agentId, key, other, base + 20100)
        assert.equal(otherSt.status, 404)
      }
      // 一个 Agent 的取消只影响自己的最新排队任务
      const sb2 = await h.submitTask(mf, 'agent-b', agentB, { client_request_id: 'req-agent-B2', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 120 }, base + 21000)
      const sc2 = await h.submitTask(mf, 'agent-a', agentA, { client_request_id: 'req-agent-A2', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 120 }, base + 21010)
      const cancelB = await h.cancelTask(mf, 'agent-b', agentB, base + 21100)
      assert.equal(cancelB.data.task.task_id, sb2.data.task.task_id)
      const stillQueuedA = await h.taskStatus(mf, 'agent-a', agentA, sc2.data.task.task_id, base + 21200)
      assert.equal(stillQueuedA.data.task.status, 'queued')
    } finally { await mf.dispose() }
    return 'two agents concurrent, duplicate race, per-agent isolation, FIFO claim'
  })

  await suite('T5 Worker/DO 重启后状态、预算与身份持久化', async () => {
    const admin = h.makeKey(), dev = h.makeKey(), agent = h.makeKey()
    const base = Date.UTC(2026, 11, 20, 16, 0, 0)
    const persist = h.tempDir('persist')
    let mf = h.openRelay({ adminKey: admin, persist })
    let taskId, totalBefore
    try {
      await h.registerDevice(mf, admin, 'win-test-01', dev, base)
      await h.registerAgent(mf, admin, 'agent-a', agent, base + 100)
      const s = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-persist-01', device_id: 'win-test-01', tool: 'backend_ping', payload: { nonce: 'persist' }, ttl_seconds: 300 }, base + 1000)
      taskId = s.data.task.task_id
      const p = await h.pollDevice(mf, 'win-test-01', dev, base + 2000)
      await h.startDevice(mf, 'win-test-01', dev, p.data.task.task_id, p.data.task.lease_id, base + 3000)
      const rc = await h.makeReceipt(p.data.task, 'win-test-01', dev)
      await h.sendReceipt(mf, 'win-test-01', dev, p.data.task.task_id, p.data.task.lease_id, rc, { now: base + 4000 })
      const bs = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, base + 5000)
      totalBefore = bs.data.budget.totals.total
    } finally { await mf.dispose() }
    mf = h.openRelay({ adminKey: admin, persist })
    try {
      const chk = await h.taskStatus(mf, 'agent-a', agent, taskId, base + 10000)
      assert.equal(chk.status, 200); assert.equal(chk.data.task.status, 'success'); assert.equal(chk.data.task.result.nonce, 'persist')
      const bs2 = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, base + 11000)
      assert.equal(bs2.status, 200)
      assert.equal(bs2.data.budget.totals.total, totalBefore + 2) // taskStatus + budget-status 两次请求
      const ov = await h.adminCall(mf, admin, '/v1/admin/overview', {}, base + 12000)
      assert.equal(ov.data.devices[0].device_id, 'win-test-01')
      assert.equal(ov.data.task_counts.success, 1)
      const pollAfter = await h.pollDevice(mf, 'win-test-01', dev, base + 13000)
      assert.equal(pollAfter.status, 200)
    } finally { await mf.dispose() }
    return 'DO storage persisted across dispose/recreate: task, audit, budget, identities'
  })

  await suite('B1 预算：每分钟限额、设备/Agent 独立预算、UTC 日切换、日总预算、时钟回退、紧急停用', async () => {
    const admin = h.makeKey(), dev = h.makeKey(), agent = h.makeKey()
    // 1) 每分钟限额
    let mf = h.openRelay({ adminKey: admin, bindings: { DAILY_TOTAL: '100', PER_MINUTE_TOTAL: '3', DAILY_DEVICE: '100', DAILY_AGENT: '100' } })
    try {
      const t = Date.UTC(2026, 11, 20, 17, 0, 0)
      await h.registerDevice(mf, admin, 'win-test-01', dev, t)
      await h.registerAgent(mf, admin, 'agent-a', agent, t + 100)
      const a = await h.pollDevice(mf, 'win-test-01', dev, t + 1000)
      assert.equal(a.status, 200)
      const b = await h.pollDevice(mf, 'win-test-01', dev, t + 2000)
      assert.equal(b.status, 429); assert.equal(b.data.error, 'MINUTE_BUDGET'); assert.ok(Number(b.headers.get('retry-after')) >= 1)
      const c = await h.pollDevice(mf, 'win-test-01', dev, t + 61000)
      assert.equal(c.status, 200)
    } finally { await mf.dispose() }
    // 2) 设备/Agent 独立预算 + UTC 日切换
    mf = h.openRelay({ adminKey: admin, bindings: { DAILY_TOTAL: '100', PER_MINUTE_TOTAL: '60', DAILY_DEVICE: '2', DAILY_AGENT: '2' } })
    try {
      const t = Date.UTC(2026, 11, 20, 18, 0, 0)
      await h.registerDevice(mf, admin, 'win-test-01', dev, t)
      await h.registerAgent(mf, admin, 'agent-a', agent, t + 100)
      assert.equal((await h.pollDevice(mf, 'win-test-01', dev, t + 1000)).status, 200)
      assert.equal((await h.pollDevice(mf, 'win-test-01', dev, t + 2000)).status, 200)
      const dev3 = await h.pollDevice(mf, 'win-test-01', dev, t + 3000)
      assert.equal(dev3.status, 429); assert.equal(dev3.data.error, 'DEVICE_BUDGET')
      const subOk = { device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 300 }
      assert.equal((await h.submitTask(mf, 'agent-a', agent, { ...subOk, client_request_id: 'req-b-0001' }, t + 4000)).status, 200)
      assert.equal((await h.submitTask(mf, 'agent-a', agent, { ...subOk, client_request_id: 'req-b-0002' }, t + 5000)).status, 200)
      const ag3 = await h.submitTask(mf, 'agent-a', agent, { ...subOk, client_request_id: 'req-b-0003' }, t + 6000)
      assert.equal(ag3.status, 429); assert.equal(ag3.data.error, 'AGENT_BUDGET')
      const nextDay = t + 86400000
      const okNext = await h.pollDevice(mf, 'win-test-01', dev, nextDay + 1000)
      assert.equal(okNext.status, 200)
      const bs = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, nextDay + 2000)
      assert.equal(bs.data.budget.day_utc, '2026-12-21')
      assert.equal(bs.data.budget.totals.device, 1)
      assert.equal(bs.data.budget.totals.agent, 0)
    } finally { await mf.dispose() }
    // 3) 日总预算 + 管理员保留应急能力
    mf = h.openRelay({ adminKey: admin, bindings: { DAILY_TOTAL: '5', PER_MINUTE_TOTAL: '60', DAILY_DEVICE: '10', DAILY_AGENT: '10' } })
    try {
      const t = Date.UTC(2026, 11, 20, 19, 0, 0)
      await h.registerDevice(mf, admin, 'win-test-01', dev, t)          // 1
      await h.registerAgent(mf, admin, 'agent-a', agent, t + 100)       // 2
      assert.equal((await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-c-0001', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 300 }, t + 200)).status, 200) // 3
      assert.equal((await h.pollDevice(mf, 'win-test-01', dev, t + 300)).status, 200) // 4
      assert.equal((await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-c-0002', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 300 }, t + 400)).status, 200) // 5
      const limit = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-c-0003', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 300 }, t + 500)
      assert.equal(limit.status, 429); assert.equal(limit.data.error, 'DAILY_TOTAL_BUDGET')
      const adminBs = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, t + 600)
      assert.equal(adminBs.status, 200)
      assert.equal(adminBs.data.budget.pressure, 'critical')
      assert.equal(adminBs.data.budget.poll_after_ms, 120000)
      assert.ok(adminBs.data.budget.ratio >= 1)
      const devAlso = await h.pollDevice(mf, 'win-test-01', dev, t + 700)
      assert.equal(devAlso.status, 429)
    } finally { await mf.dispose() }
    // 4) UTC 日界/时钟回退（>5 分钟保守停止；<=5 分钟跨日不重置预算）
    mf = h.openRelay({ adminKey: admin, bindings: { DAILY_TOTAL: '1000', PER_MINUTE_TOTAL: '60' } })
    try {
      await h.registerDevice(mf, admin, 'win-test-01', dev, Date.UTC(2026, 11, 20, 23, 59, 30))
      await h.registerAgent(mf, admin, 'agent-a', agent, Date.UTC(2026, 11, 20, 23, 59, 31))
      const t0 = Date.UTC(2026, 11, 20, 23, 59, 30)
      const b0 = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, t0 + 1000)
      assert.equal(b0.data.budget.day_utc, '2026-12-20')
      const t1 = t0 + 61000 // 2026-12-21 00:00:31
      const b1 = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, t1)
      assert.equal(b1.data.budget.day_utc, '2026-12-21'); assert.equal(b1.data.budget.totals.admin, 1)
      const tSmallBack = t1 - 60000 // 23:59:31，回退 60 秒，不应重置日预算
      const b2 = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, tSmallBack)
      assert.equal(b2.status, 200); assert.equal(b2.data.budget.day_utc, '2026-12-21')
      assert.ok(b2.data.budget.totals.total >= 2)
      const tSevere = t1 - 600000 // 23:50:31，回退 10 分钟 → 停止
      const b3 = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, tSevere)
      assert.equal(b3.status, 503); assert.equal(b3.data.error, 'CLOCK_ROLLBACK')
      const b4 = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, t1 + 1000)
      assert.equal(b4.status, 200); assert.ok(b4.data.budget.totals.anomaly >= 1)
    } finally { await mf.dispose() }
    // 5) 紧急停用：非管理端停止，管理端可解除
    mf = h.openRelay({ adminKey: admin })
    try {
      const t = Date.UTC(2026, 11, 20, 20, 0, 0)
      await h.registerDevice(mf, admin, 'win-test-01', dev, t)
      await h.registerAgent(mf, admin, 'agent-a', agent, t + 100)
      assert.equal((await h.pollDevice(mf, 'win-test-01', dev, t + 1000)).status, 200)
      assert.equal((await h.adminCall(mf, admin, '/v1/admin/emergency-stop', { enabled: true, reason: 'TEST' }, t + 2000)).status, 200)
      const stoppedDev = await h.pollDevice(mf, 'win-test-01', dev, t + 3000)
      assert.equal(stoppedDev.status, 503); assert.equal(stoppedDev.data.error, 'EMERGENCY_STOP')
      const stoppedAg = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-e-0001', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 60 }, t + 4000)
      assert.equal(stoppedAg.status, 503); assert.equal(stoppedAg.data.error, 'EMERGENCY_STOP')
      const adminBs = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, t + 5000)
      assert.equal(adminBs.status, 200); assert.equal(adminBs.data.emergency_stop, true)
      assert.equal((await h.adminCall(mf, admin, '/v1/admin/emergency-stop', { enabled: false, reason: 'TEST_DONE' }, t + 6000)).status, 200)
      assert.equal((await h.pollDevice(mf, 'win-test-01', dev, t + 7000)).status, 200)
    } finally { await mf.dispose() }
    return 'minute/device/agent/daily limits, UTC rollover, clock rollback, emergency stop'
  })

  await suite('T6 撤销设备/Agent、任务状态处置、重新注册与回执错签', async () => {
    const admin = h.makeKey(), dev = h.makeKey(), devNew = h.makeKey(), devRe = h.makeKey(), agent = h.makeKey(), agentNew = h.makeKey(), agentRot = h.makeKey()
    const base = Date.UTC(2026, 11, 20, 21, 0, 0)
    const mf = h.openRelay({ adminKey: admin })
    try {
      await h.registerDevice(mf, admin, 'win-test-01', dev, base)
      await h.registerAgent(mf, admin, 'agent-a', agent, base + 100)
      // 轮换后旧 key 拒绝，新 key 运行
      const rot = await h.adminCall(mf, admin, '/v1/admin/register-device', { device_id: 'win-test-01', public_key: devNew.publicKeyHex, rotate: true }, base + 1000)
      assert.equal(rot.data.key_version, 2)
      assert.equal((await h.pollDevice(mf, 'win-test-01', devNew, base + 2000, 2)).status, 200)
      // 回执错签
      const s1 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-rev-0001', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 90 }, base + 3000)
      const p1 = await h.pollDevice(mf, 'win-test-01', devNew, base + 3100, 2)
      await h.startDevice(mf, 'win-test-01', devNew, p1.data.task.task_id, p1.data.task.lease_id, base + 3200, 2)
      const rcBad = await h.makeReceipt(p1.data.task, 'win-test-01', devNew)
      const bad = await h.sendReceipt(mf, 'win-test-01', devNew, p1.data.task.task_id, p1.data.task.lease_id, rcBad, { now: base + 3300, keyVersion: 2, signatureOverride: 'f'.repeat(128) })
      assert.equal(bad.status, 401); assert.equal(bad.data.error, 'BAD_RECEIPT_SIGNATURE')
      // 正式完成 s1
      const rc = await h.makeReceipt(p1.data.task, 'win-test-01', devNew)
      assert.equal((await h.sendReceipt(mf, 'win-test-01', devNew, p1.data.task.task_id, p1.data.task.lease_id, rc, { now: base + 3400, keyVersion: 2 })).status, 200)
      // 运行中任务 + 排队任务，然后撤销设备
      const s2 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-rev-0002', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 90 }, base + 4000)
      const p2 = await h.pollDevice(mf, 'win-test-01', devNew, base + 4100, 2)
      await h.startDevice(mf, 'win-test-01', devNew, p2.data.task.task_id, p2.data.task.lease_id, base + 4200, 2)
      const s3 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-rev-0003', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 90 }, base + 4300)
      const rev = await h.adminCall(mf, admin, '/v1/admin/revoke-device', { device_id: 'win-test-01', reason: 'TEST_REVOKE' }, base + 5000)
      assert.equal(rev.status, 200); assert.equal(rev.data.cancelled_queued, 1); assert.equal(rev.data.marked_unknown, 1)
      assert.equal((await h.taskStatus(mf, 'agent-a', agent, s2.data.task.task_id, base + 5100)).data.task.status, 'unknown')
      assert.equal((await h.taskStatus(mf, 'agent-a', agent, s3.data.task.task_id, base + 5200)).data.task.status, 'cancelled')
      const revokedPoll = await h.pollDevice(mf, 'win-test-01', devNew, base + 5300, 2)
      assert.equal(revokedPoll.status, 401); assert.equal(revokedPoll.data.reason, 'DEVICE_REVOKED')
      // 未显式 reregister 拒绝；reregister=true 用新 key 恢复
      const noRe = await h.adminCall(mf, admin, '/v1/admin/register-device', { device_id: 'win-test-01', public_key: devRe.publicKeyHex }, base + 6000)
      assert.equal(noRe.status, 409)
      const re = await h.adminCall(mf, admin, '/v1/admin/register-device', { device_id: 'win-test-01', public_key: devRe.publicKeyHex, reregister: true }, base + 6100)
      assert.equal(re.status, 200); assert.equal(re.data.reregistered, true); assert.equal(re.data.key_version, 3)
      assert.equal((await h.pollDevice(mf, 'win-test-01', devRe, base + 6200, 3)).status, 200)
      // 撤销 Agent
      assert.equal((await h.adminCall(mf, admin, '/v1/admin/revoke-agent', { agent_id: 'agent-a', reason: 'TEST' }, base + 7000)).status, 200)
      const agRevoked = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-rev-0004', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 60 }, base + 7100)
      assert.equal(agRevoked.status, 401); assert.equal(agRevoked.data.reason, 'AGENT_REVOKED')
      // 已撤销 Agent 不得被 rotate 悄悄改公钥并谎报 active；必须显式 reregister=true
      const agRotRevoked = await h.registerAgent(mf, admin, 'agent-a', agentNew, base + 7200, { rotate: true })
      assert.equal(agRotRevoked.status, 409); assert.equal(agRotRevoked.data.error, 'AGENT_REVOKED_REREGISTER_REQUIRED')
      const agRe = await h.registerAgent(mf, admin, 'agent-a', agentNew, base + 7300, { reregister: true })
      assert.equal(agRe.status, 200); assert.equal(agRe.data.status, 'active'); assert.equal(agRe.data.reregistered, true); assert.equal(agRe.data.key_version, 2)
      const agReCall = await h.call(mf, { role: 'agent', keyId: 'agent-a', key: agentNew, keyVersion: 2, path: '/v1/agent/task-latest', body: {}, now: base + 7400 })
      assert.equal(agReCall.status, 200)
      // 活跃 Agent rotate：版本递增、新 key 可用、旧 key 拒绝
      const agRot = await h.registerAgent(mf, admin, 'agent-a', agentRot, base + 7500, { rotate: true })
      assert.equal(agRot.status, 200); assert.equal(agRot.data.status, 'active'); assert.equal(agRot.data.rotated, true); assert.equal(agRot.data.key_version, 3)
      const agRotCall = await h.call(mf, { role: 'agent', keyId: 'agent-a', key: agentRot, keyVersion: 3, path: '/v1/agent/task-latest', body: {}, now: base + 7600 })
      assert.equal(agRotCall.status, 200)
      const agOldKey = await h.call(mf, { role: 'agent', keyId: 'agent-a', key: agentNew, keyVersion: 2, path: '/v1/agent/task-latest', body: {}, now: base + 7700 })
      assert.equal(agOldKey.status, 401); assert.equal(agOldKey.data.reason, 'KEY_ROTATED')
    } finally { await mf.dispose() }
    return 'rotation, revoked device/agent, queued cancelled/running unknown, reregister'
  })

  await suite('D1 设备端真实模块集成（本地本地队列，无公网）：backend_ping、回执重试、离线、安全停止', async () => {
    const admin = h.makeKey(), dev = h.makeKey(), agent = h.makeKey()
    const mf = h.openRelay({ adminKey: admin })
    const agentMod = await import(pathToFileURL(path.join(S3_ROOT, 'device-agent/agent.mjs')).href)
    try {
      await h.registerDevice(mf, admin, 'win-test-01', dev, Date.now())
      await h.registerAgent(mf, admin, 'agent-a', agent, Date.now())
      assert.throws(() => agentMod.executeBackendPing({ tool: 'shell', task_id: '00000000-0000-4000-8000-000000000000' }), /TOOL_NOT_ALLOWED/)
      const logs = []
      let receiptCalls = 0
      const flakyFetch = async (url, init) => {
        const p = h.pathOf(url)
        if (p === '/v1/device/receipt') {
          receiptCalls += 1
          if (receiptCalls === 1) throw new Error('SIMULATED_NETWORK_DROP')
        }
        return mf.dispatchFetch(url, init)
      }
      const d1 = new agentMod.DeviceAgent({
        relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex, keyVersion: 1,
        fetchImpl: flakyFetch, sleep: async () => {}, logger: line => logs.push(line), backoff: { baseMs: 1, maxMs: 2, maxAttempts: 3, maxElapsedMs: 1000 }
      })
      const sub = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-agent-int-01', device_id: 'win-test-01', tool: 'backend_ping', payload: { nonce: 'device-nonce' }, ttl_seconds: 90 }, Date.now())
      assert.equal(sub.status, 200)
      const out = await d1.pollOnce()
      assert.equal(out.executed, true); assert.equal(out.state, 'success'); assert.ok(receiptCalls >= 2)
      assert.ok(d1.stats.receipt_retries >= 1); assert.equal(d1.stats.receipts_ok, 1)
      const st = await h.taskStatus(mf, 'agent-a', agent, sub.data.task.task_id, Date.now() + 1000)
      assert.equal(st.data.task.status, 'success'); assert.equal(st.data.task.result.nonce, 'device-nonce')
      const logText = logs.join('\n')
      assert.ok(!logText.includes(dev.privateKeyHex)); assert.ok(!/receipt_signature/.test(logText))
      assert.equal(await d1.markOffline('SHUTDOWN'), true)
      const ds = await h.deviceStatus(mf, 'agent-a', agent, 'win-test-01', Date.now() + 2000)
      assert.equal(ds.data.device.state, 'offline')
      // 退避耗尽安全停止（不无限重试）
      const alwaysFail = async () => { throw new Error('NETWORK_DOWN') }
      const d2 = new agentMod.DeviceAgent({
        relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex, keyVersion: 1,
        fetchImpl: alwaysFail, sleep: async () => {}, backoff: { baseMs: 1, maxMs: 2, maxAttempts: 3, maxElapsedMs: 1000 }
      })
      const stop = await d2.runLoop({ maxCycles: 10 })
      assert.equal(stop.stopped, true); assert.equal(stop.reason, 'MAX_ATTEMPTS'); assert.equal(d2.stats.safe_stops, 1)
      // 网络恢复：第一次 poll 抛错，退避后成功
      let onceDown = true
      const recoverFetch = async (url, init) => {
        if (h.pathOf(url) === '/v1/device/poll' && onceDown) { onceDown = false; throw new Error('TEMP_OUTAGE') }
        return mf.dispatchFetch(url, init)
      }
      const d3 = new agentMod.DeviceAgent({
        relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex, keyVersion: 1,
        fetchImpl: recoverFetch, sleep: async () => {}, backoff: { baseMs: 1, maxMs: 2, maxAttempts: 3, maxElapsedMs: 1000 }
      })
      const sub2 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-agent-int-02', device_id: 'win-test-01', tool: 'backend_ping', payload: { nonce: 'recover' }, ttl_seconds: 90 }, Date.now())
      const loop = await d3.runLoop({ maxCycles: 2 })
      assert.equal(loop.cycles, 2); assert.equal(d3.stats.network_errors, 1); assert.equal(d3.stats.tasks, 1)
      const st2 = await h.taskStatus(mf, 'agent-a', agent, sub2.data.task.task_id, Date.now() + 1000)
      assert.equal(st2.data.task.status, 'success'); assert.equal(st2.data.task.result.nonce, 'recover')
    } finally { await mf.dispose() }
    return 'DeviceAgent real module: signed poll/start/receipt, receipt retry, offline, backoff safe stop, reconnect'
  })

  if (process.platform === 'win32') {
    await suite('D3 Windows DPAPI 身份生成/加载/签名验证（真实本机）', async () => {
      const idPath = path.join(h.tempDir('dpapi'), 'device-identity.json')
      const idScript = path.join(S3_ROOT, 'device-agent/identity.mjs')
      const gen = spawnSync(process.execPath, [idScript, 'generate', '--device-id', 'win-dpapi-test', '--out', idPath], { encoding: 'utf8', timeout: 30000 })
      assert.equal(gen.status, 0, gen.stderr)
      const genOut = JSON.parse(gen.stdout)
      assert.equal(genOut.ok, true); assert.equal(genOut.dpapi, true); assert.match(genOut.public_key_hex, /^[a-f0-9]{88}$/)
      assert.ok(!gen.stdout.includes('private_key_hex'))
      const fileText = fs.readFileSync(idPath, 'utf8')
      assert.ok(fileText.includes('S3-DPAPI-v1')); assert.ok(!fileText.includes('private_key_hex'))
      const pubRun = spawnSync(process.execPath, [idScript, 'public', '--file', idPath], { encoding: 'utf8', timeout: 30000 })
      assert.equal(pubRun.status, 0, pubRun.stderr)
      const pubOut = JSON.parse(pubRun.stdout)
      assert.equal(pubOut.public_key_hex, genOut.public_key_hex)
      const idMod = await import(pathToFileURL(idScript).href)
      const proto = await import(pathToFileURL(path.join(S3_ROOT, 'relay/protocol.mjs')).href)
      const loaded = idMod.loadIdentity(idPath)
      assert.equal(idMod.publicFromPrivate(loaded.private_key_hex), loaded.public_key_hex)
      const sig = await proto.signEd25519(loaded.private_key_hex, 'dpapi-sign-test')
      assert.equal(await proto.verifyEd25519(loaded.public_key_hex, 'dpapi-sign-test', sig), true)
      assert.equal(await proto.verifyEd25519(loaded.public_key_hex, 'tampered', sig), false)
      return 'DPAPI CurrentUser wrap/unwrap + Ed25519 sign/verify'
    })
  } else {
    results.push({ name: 'D3 Windows DPAPI 身份生成/加载/签名验证（真实本机）', status: 'SKIP', ms: 0, detail: 'Windows-only DPAPI test skipped on ' + process.platform + '; must be run on Windows' })
    console.log('SKIP D3 Windows DPAPI 身份生成/加载/签名验证（真实本机） :: skipped on ' + process.platform + '; not simulated')
  }

  // S3.1 P0 负向安全套件（独立报告 S3_p0_test_report.json）
  const t0p0 = Date.now()
  const p0Run = spawnSync(process.execPath, [path.join(__dirname, 'relay-security.test.cjs')], {
    encoding: 'utf8', timeout: 120000, env: process.env
  })
  let p0Summary = null
  try { p0Summary = JSON.parse(fs.readFileSync(path.join(h.REPORT_DIR, 'relay_security_report.json'), 'utf8')) } catch {}
  if (p0Run.status === 0 && p0Summary && p0Summary.failed === 0) {
    const detail = `P0 负向套件 ${p0Summary.passed}/${p0Summary.total} PASS（固定截止/禁用注册/畸形任务/独立截止与看门狗/HTTPS与禁重定向/预算跨重启）`
    results.push({ name: 'P0 S3.1 安全整改负向自动化套件', status: 'PASS', ms: Date.now() - t0p0, detail })
    console.log(`PASS P0 S3.1 安全整改负向自动化套件 (${Date.now() - t0p0} ms) :: ${detail}`)
  } else {
    const err = p0Run.stderr || p0Run.stdout || (p0Summary && p0Summary.error) || 'p0 suite failed'
    results.push({ name: 'P0 S3.1 安全整改负向自动化套件', status: 'FAIL', ms: Date.now() - t0p0, error: String(err).slice(-4000) })
    console.error('FAIL P0 S3.1 安全整改负向自动化套件: ' + String(err).slice(-1000))
    throw new Error('P0 suite failed')
  }

  // S3.1 P1 离线准备验证（回执持久化、审计保留策略；真实网络恢复不在此处伪造）
  const t0p1 = Date.now()
  const p1Run = spawnSync(process.execPath, [path.join(__dirname, 'relay-resilience.test.cjs')], {
    encoding: 'utf8', timeout: 120000, env: process.env
  })
  let p1Summary = null
  try { p1Summary = JSON.parse(fs.readFileSync(path.join(h.REPORT_DIR, 'relay_resilience_report.json'), 'utf8')) } catch {}
  if (p1Run.status === 0 && p1Summary && p1Summary.failed === 0) {
    const detail = `P1 离线准备套件 ${p1Summary.passed}/${p1Summary.total} PASS（回执持久化重启恢复/清除、审计行数与保留天数裁剪；真实网络恢复未实测）`
    results.push({ name: 'P1 S3.1 回执持久化与审计保留离线准备套件', status: 'PASS', ms: Date.now() - t0p1, detail })
    console.log(`PASS P1 S3.1 回执持久化与审计保留离线准备套件 (${Date.now() - t0p1} ms) :: ${detail}`)
  } else {
    const err = p1Run.stderr || p1Run.stdout || (p1Summary && p1Summary.error) || 'p1 suite failed'
    results.push({ name: 'P1 S3.1 回执持久化与审计保留离线准备套件', status: 'FAIL', ms: Date.now() - t0p1, error: String(err).slice(-4000) })
    console.error('FAIL P1 S3.1 回执持久化与审计保留离线准备套件: ' + String(err).slice(-1000))
    throw new Error('P1 suite failed')
  }

  const passed = results.filter(r => r.status === 'PASS').length
  const failed = results.filter(r => r.status === 'FAIL').length
  const skipped = results.filter(r => r.status === 'SKIP').length
  const report = {
    generated_at: new Date().toISOString(),
    test_type: '本地离线自动化（Miniflare + SQLite DO + 实际设备端模块 + Sites Worker）；其中 DPAPI 为真实 Windows 本机运行；无公网请求',
    node: process.version,
    duration_ms: Date.now() - startedAt,
    total: results.length,
    passed,
    failed,
    skipped,
    results
  }
  const out = path.join(h.REPORT_DIR, 'relay_core_report.json')
  fs.writeFileSync(out, JSON.stringify(report, null, 2), 'utf8')
  console.log(`\nSUMMARY passed=${passed} failed=${failed} skipped=${skipped} total=${results.length} duration_ms=${report.duration_ms}`)
  console.log('REPORT ' + out)
  console.log(JSON.stringify({ suite: 'relay-core', platform: process.platform, node: process.version, passed, failed, skipped, total: results.length }))
}

main().catch(e => {
  try {
    const out = path.join(h.REPORT_DIR, 'relay_core_report.json')
    fs.writeFileSync(out, JSON.stringify({ generated_at: new Date().toISOString(), error: e.stack || String(e), results }, null, 2), 'utf8')
  } catch {}
  h.cleanupTmp()
  process.exit(1)
}).finally(() => { h.cleanupTmp() })
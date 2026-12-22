// S3.1 P0 负向测试（离线：Miniflare + 本地设备模块 + Sites Worker 逻辑；无真实公网请求）。
// 覆盖：服务端固定绝对截止、截止后清理顺序、禁用态注册零写入、未配置截止 fail-closed、
//       签名任务/回执负向验证、设备独立截止与清理看门狗、固定 HTTPS/禁止重定向、
//       Sites 独立截止、请求预算与防重放跨重启持久化。
const path = require('node:path')
const fs = require('node:fs')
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

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json' } })
}

async function main() {
  await suite('P0-1 服务端固定绝对截止、截止后拒绝且不写预算、清理顺序', async () => {
    const admin = h.makeKey(), dev = h.makeKey(), agent = h.makeKey()
    const base = Date.UTC(2026, 11, 20, 12, 0, 0)
    const deadline = base + 20000
    const mf = h.openRelay({ adminKey: admin, bindings: { WINDOW_DEADLINE_MS: String(deadline) } })
    try {
      assert.equal((await h.registerDevice(mf, admin, 'win-test-01', dev, base)).status, 200)
      assert.equal((await h.registerAgent(mf, admin, 'agent-a', agent, base + 100)).status, 200)
      // 任务1：运行中；任务2：排队中（用于验证截止后清理顺序）
      const s1 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-p0-0001', device_id: 'win-test-01', tool: 'backend_ping', payload: { nonce: 'p0-a' }, ttl_seconds: 600 }, base + 200)
      assert.equal(s1.status, 200)
      const p1 = await h.pollDevice(mf, 'win-test-01', dev, base + 300)
      assert.ok(p1.data.task)
      assert.equal((await h.startDevice(mf, 'win-test-01', dev, p1.data.task.task_id, p1.data.task.lease_id, base + 400)).status, 200)
      const s2 = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-p0-0002', device_id: 'win-test-01', tool: 'backend_ping', payload: {}, ttl_seconds: 600 }, base + 500)
      assert.equal(s2.status, 200)
      // 截止前 1ms 仍可用
      assert.equal((await h.latestTask(mf, 'agent-a', agent, 'win-test-01', deadline - 1)).status, 200)
      const bsBefore = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, deadline - 1)
      const totalBefore = bsBefore.data.budget.totals.total
      // 截止时刻：非清理请求全部 503 WINDOW_CLOSED；管理员注册也被禁止；均不进入预算计数
      assert.equal((await h.pollDevice(mf, 'win-test-01', dev, deadline)).status, 503)
      assert.equal((await h.pollDevice(mf, 'win-test-01', dev, deadline + 10)).data.error, 'WINDOW_CLOSED')
      assert.equal((await h.latestTask(mf, 'agent-a', agent, 'win-test-01', deadline + 20)).status, 503)
      assert.equal((await h.registerDevice(mf, admin, 'win-other-01', h.makeKey(), deadline + 30)).status, 503)
      const closedHealth = await mf.dispatchFetch(h.RELAY_ORIGIN + '/health', { headers: { 'x-s3-test-now': String(deadline + 40) } })
      const health = await closedHealth.json()
      assert.equal(closedHealth.status, 200); assert.equal(health.window_configured, true); assert.equal(health.window_closed, true)
      // 管理员清理路径仍可用，且顺序：emergency-stop -> revoke-device -> revoke-agent -> overview/audit
      const bsAtDeadline = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, deadline + 50)
      assert.equal(bsAtDeadline.status, 200)
      // 只有这条 admin 请求增加了 total；被截止门拒绝的 4 条没有写预算
      assert.equal(bsAtDeadline.data.budget.totals.total, totalBefore + 1)
      assert.equal((await h.adminCall(mf, admin, '/v1/admin/emergency-stop', { enabled: true, reason: 'WINDOW_END' }, deadline + 60)).status, 200)
      const revDev = await h.adminCall(mf, admin, '/v1/admin/revoke-device', { device_id: 'win-test-01', reason: 'WINDOW_END' }, deadline + 70)
      assert.equal(revDev.status, 200)
      assert.equal(revDev.data.cancelled_queued, 1); assert.equal(revDev.data.marked_unknown, 1)
      assert.equal((await h.adminCall(mf, admin, '/v1/admin/revoke-agent', { agent_id: 'agent-a', reason: 'WINDOW_END' }, deadline + 80)).status, 200)
      const ov = await h.adminCall(mf, admin, '/v1/admin/overview', {}, deadline + 90)
      assert.equal(ov.status, 200)
      assert.deepEqual(ov.data.task_counts, { cancelled: 1, unknown: 1 })
      assert.equal(ov.data.emergency_stop, true)
      assert.equal(ov.data.devices[0].status, 'revoked'); assert.equal(ov.data.agents[0].status, 'revoked')
      const aud = await h.adminCall(mf, admin, '/v1/admin/audit', { limit: 50 }, deadline + 100)
      const actions = aud.data.entries.map(e => e.action)
      for (const a of ['system.emergency_stop_on', 'task.unknown_on_device_revoke', 'task.cancelled_on_device_revoke', 'device.revoke', 'agent.revoke']) {
        assert.ok(actions.includes(a), 'audit missing ' + a)
      }
      // 截止后注册类 admin 路径仍被拒绝（仅清理路径放行）
      assert.equal((await h.adminCall(mf, admin, '/v1/admin/register-agent', { agent_id: 'late-agent', public_key: h.makeKey().publicKeyHex }, deadline + 110)).status, 503)
    } finally { await mf.dispose() }
    return 'WINDOW_DEADLINE gate, no budget writes after deadline, cleanup order, audit'
  })

  await suite('P0-2 未配置截止 fail-closed 与禁用态注册零写入（重启后核对）', async () => {
    const admin = h.makeKey(), dev = h.makeKey()
    // 1) enabled 但 WINDOW_DEADLINE_MS=0：非清理路径 fail-closed；清理路径仍允许
    let mf = h.openRelay({ adminKey: admin, bindings: { WINDOW_DEADLINE_MS: '0' } })
    try {
      const t = Date.UTC(2026, 11, 20, 13, 0, 0)
      const reg = await h.adminCall(mf, admin, '/v1/admin/register-device', { device_id: 'win-test-01', public_key: dev.publicKeyHex, key_version: 1 }, t)
      assert.equal(reg.status, 503); assert.equal(reg.data.error, 'WINDOW_NOT_CONFIGURED')
      const poll = await h.pollDevice(mf, 'win-test-01', dev, t + 100)
      assert.equal(poll.status, 503); assert.equal(poll.data.error, 'WINDOW_NOT_CONFIGURED')
      assert.equal((await h.adminCall(mf, admin, '/v1/admin/overview', {}, t + 200)).status, 200)
      const health = await (await mf.dispatchFetch(h.RELAY_ORIGIN + '/health', { headers: { 'x-s3-test-now': String(t) } })).json()
      assert.equal(health.window_configured, false); assert.equal(health.window_closed, false)
    } finally { await mf.dispose() }
    // 2) 禁用态：注册/轮询全部 503 RELAY_DISABLED；复用同一持久目录启用后 devices 为空，证明未写入 DO
    const persist = h.tempDir('p0-disabled')
    mf = h.openRelay({ adminKey: admin, persist, bindings: { RELAY_ENABLED: 'no' } })
    const t = Date.UTC(2026, 11, 20, 14, 0, 0)
    try {
      const reg = await h.adminCall(mf, admin, '/v1/admin/register-device', { device_id: 'win-test-01', public_key: dev.publicKeyHex, key_version: 1 }, t)
      assert.equal(reg.status, 503); assert.equal(reg.data.error, 'RELAY_DISABLED')
      const regA = await h.adminCall(mf, admin, '/v1/admin/register-agent', { agent_id: 'agent-a', public_key: h.makeKey().publicKeyHex, key_version: 1 }, t + 1)
      assert.equal(regA.status, 503); assert.equal(regA.data.error, 'RELAY_DISABLED')
      assert.equal((await h.pollDevice(mf, 'win-test-01', dev, t + 2)).status, 503)
      const health = await mf.dispatchFetch(h.RELAY_ORIGIN + '/health')
      assert.equal(health.status, 200)
    } finally { await mf.dispose() }
    mf = h.openRelay({ adminKey: admin, persist })
    try {
      const ov = await h.adminCall(mf, admin, '/v1/admin/overview', {}, t + 10000)
      assert.equal(ov.status, 200); assert.equal(ov.data.devices.length, 0); assert.equal(ov.data.agents.length, 0)
      // 重新启用后可正常注册
      assert.equal((await h.registerDevice(mf, admin, 'win-test-01', dev, t + 10100)).status, 200)
    } finally { await mf.dispose() }
    return 'fail-closed when deadline missing; disabled relay rejects registration without DO writes'
  })

  await suite('P0-3 签名任务与回执负向验证（畸形任务不触发 start；错签回执拒绝）', async () => {
    const admin = h.makeKey(), dev = h.makeKey(), agent = h.makeKey()
    const mf = h.openRelay({ adminKey: admin })
    const agentMod = await import(pathToFileURL(path.join(S3_ROOT, 'device-agent/agent.mjs')).href)
    try {
      const now = Date.UTC(2026, 11, 20, 15, 0, 0)
      const validTask = {
        task_id: '11111111-1111-4111-8111-111111111111',
        tool: 'backend_ping',
        payload: { nonce: 'good-nonce' },
        lease_id: '22222222-2222-4222-8222-222222222222',
        lease_expires_at: now + 30000,
        expires_at: now + 90000
      }
      const cases = [
        ['tool-not-allowed', { ...validTask, tool: 'shell' }],
        ['payload-extra-field', { ...validTask, payload: { nonce: 'x', cmd: 'whoami' } }],
        ['bad-lease-id', { ...validTask, lease_id: 'not-a-uuid' }],
        ['expired-lease', { ...validTask, lease_expires_at: now - 1 }],
        ['bad-task-id', { ...validTask, task_id: 'not-a-uuid' }],
        ['device-mismatch', { ...validTask, device_id: 'win-other-01' }]
      ]
      for (const [label, task] of cases) {
        const paths = []
        let sawRedirect = null
        const fakeFetch = async (url, init) => {
          paths.push(h.pathOf(url)); sawRedirect = init.redirect
          if (h.pathOf(url) === '/v1/device/poll') return jsonResp({ ok: true, task, poll_after_ms: 15000, server_time: now })
          throw new Error('UNEXPECTED_ROUTE:' + label + ':' + h.pathOf(url))
        }
        const a = new agentMod.DeviceAgent({
          relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex,
          fetchImpl: fakeFetch, now: () => now, absoluteDeadlineMs: now + 60000, cleanupLeadMs: 5000
        })
        const out = await a.pollOnce()
        assert.equal(out.rejected, true, label); assert.equal(out.error, label === 'tool-not-allowed' ? 'TOOL_NOT_ALLOWED' : out.error)
        assert.equal(a.stats.tasks, 0, label)
        assert.deepEqual(paths, ['/v1/device/poll'], label + ' must not call start/receipt')
        assert.equal(sawRedirect, 'error')
      }
      // 回执错签：Worker 必须 401 BAD_RECEIPT_SIGNATURE 且任务保持 running
      await h.registerDevice(mf, admin, 'win-test-01', dev, now)
      await h.registerAgent(mf, admin, 'agent-a', agent, now)
      const sub = await h.submitTask(mf, 'agent-a', agent, { client_request_id: 'req-p0-sign-01', device_id: 'win-test-01', tool: 'backend_ping', payload: { nonce: 'sig' }, ttl_seconds: 300 }, now + 100)
      const poll = await h.pollDevice(mf, 'win-test-01', dev, now + 200)
      await h.startDevice(mf, 'win-test-01', dev, poll.data.task.task_id, poll.data.task.lease_id, now + 300)
      const rc = await h.makeReceipt(poll.data.task, 'win-test-01', dev)
      const bad = await h.sendReceipt(mf, 'win-test-01', dev, poll.data.task.task_id, poll.data.task.lease_id, rc, { now: now + 400, signatureOverride: '0'.repeat(128) })
      assert.equal(bad.status, 401); assert.equal(bad.data.error, 'BAD_RECEIPT_SIGNATURE')
      const st = await h.taskStatus(mf, 'agent-a', agent, sub.data.task.task_id, now + 500)
      assert.equal(st.data.task.status, 'running')
      // 错误任务的签名回执（换 task_id/lease）不能通过
      const rcWrong = await h.makeReceipt({ ...poll.data.task, task_id: '33333333-3333-4333-8333-333333333333' }, 'win-test-01', dev)
      const wrong = await h.sendReceipt(mf, 'win-test-01', dev, poll.data.task.task_id, poll.data.task.lease_id, rcWrong, { now: now + 600 })
      assert.equal(wrong.status, 400); assert.equal(wrong.data.error, 'RECEIPT_MESSAGE_MISMATCH')
    } finally { await mf.dispose() }
    return 'malformed polled tasks rejected locally before start; bad receipt signature/message rejected'
  })

  await suite('P0-4 设备独立截止、清理看门狗、固定 HTTPS 与禁重定向', async () => {
    const mod = await import(pathToFileURL(path.join(S3_ROOT, 'device-agent/agent.mjs')).href)
    const dev = h.makeKey()
    const base = Date.UTC(2026, 11, 20, 16, 0, 0)
    // URL 固定 HTTPS：拒绝 http、路径、查询、凭据
    assert.throws(() => new mod.DeviceAgent({ relayUrl: 'http://relay.example', deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex }), /RELAY_URL_MUST_BE_HTTPS/)
    for (const bad of ['https://relay.example/path', 'https://relay.example/?x=1', 'https://u:p@relay.example']) {
      assert.throws(() => new mod.DeviceAgent({ relayUrl: bad, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex }), /BAD_RELAY_URL/)
    }
    // 客户端独立截止（绝对截止 + cleanup lead）：到点前停止 poll 并自动 offline
    let clock = base
    const calls = []
    const fakeFetch = async (url, init) => {
      const p = h.pathOf(url); calls.push({ p, clock, redirect: init.redirect })
      if (p === '/v1/device/poll') return jsonResp({ ok: true, task: null, poll_after_ms: 5000, server_time: clock })
      if (p === '/v1/device/offline') return jsonResp({ ok: true, online: false })
      throw new Error('UNEXPECTED:' + p)
    }
    const d1 = new mod.DeviceAgent({
      relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex,
      fetchImpl: fakeFetch, now: () => clock, sleep: async ms => { clock += ms }, random: () => 0.5,
      absoluteDeadlineMs: base + 30000, maxRuntimeMs: 60000, cleanupLeadMs: 5000
    })
    const out1 = await d1.runLoop({ maxCycles: 100 })
    assert.equal(out1.stopped, true); assert.equal(out1.reason, 'WINDOW_DEADLINE'); assert.equal(out1.cleaned_up, true)
    const polls = calls.filter(c => c.p === '/v1/device/poll')
    const offlines = calls.filter(c => c.p === '/v1/device/offline')
    assert.equal(polls.length, 5); assert.equal(offlines.length, 1)
    assert.ok(polls.every(c => c.clock < base + 25000))
    assert.ok(polls.every(c => c.redirect === 'error'))
    assert.equal(offlines[0].clock, base + 25000)
    assert.equal(d1.stats.deadline_cleanups, 1)
    // maxRuntime 独立生效（无绝对截止）：base+10000，lead 2000 -> cleanupAt=base+8000
    clock = base; const calls2 = []
    const d2 = new mod.DeviceAgent({
      relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex,
      fetchImpl: async (url, init) => { const p = h.pathOf(url); calls2.push({ p, clock }); if (p === '/v1/device/poll') return jsonResp({ ok: true, task: null, poll_after_ms: 5000 }); if (p === '/v1/device/offline') return jsonResp({ ok: true }); throw new Error('UNEXPECTED') },
      now: () => clock, sleep: async ms => { clock += ms }, random: () => 0.5,
      absoluteDeadlineMs: null, maxRuntimeMs: 10000, cleanupLeadMs: 2000
    })
    const out2 = await d2.runLoop({ maxCycles: 100 })
    assert.equal(out2.reason, 'WINDOW_DEADLINE'); assert.equal(calls2.filter(c => c.p === '/v1/device/poll').length, 2)
    assert.equal(calls2[calls2.length - 1].p, '/v1/device/offline'); assert.equal(calls2[calls2.length - 1].clock, base + 8000)
    // 已过期截止：一次业务请求都不发，仅尝试 offline 清理
    clock = base; const calls3 = []
    const d3 = new mod.DeviceAgent({
      relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex,
      fetchImpl: async (url) => { const p = h.pathOf(url); calls3.push(p); return jsonResp({ ok: true }) },
      now: () => clock, absoluteDeadlineMs: base - 1000, cleanupLeadMs: 5000
    })
    const out3 = await d3.runLoop({ maxCycles: 5 })
    assert.equal(out3.stopped, true); assert.deepEqual(calls3, ['/v1/device/offline'])
    // 清理看门狗定时器：到点主动触发并offline，之后主循环停止
    clock = base; const calls4 = []; const timers = []; let releaseSleep; let tid = 0
    const sleepP = new Promise(r => { releaseSleep = r })
    const d4 = new mod.DeviceAgent({
      relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex,
      fetchImpl: async (url) => { const p = h.pathOf(url); calls4.push(p); if (p === '/v1/device/poll') return jsonResp({ ok: true, task: null, poll_after_ms: 15000 }); if (p === '/v1/device/offline') return jsonResp({ ok: true }); throw new Error('UNEXPECTED') },
      now: () => clock, sleep: () => sleepP, random: () => 0.5,
      absoluteDeadlineMs: base + 20000, maxRuntimeMs: 60000, cleanupLeadMs: 5000,
      setTimeoutImpl: (fn, ms) => { const id = ++tid; timers.push({ id, fn, ms, cleared: false }); return id },
      clearTimeoutImpl: id => { const t = timers.find(x => x.id === id); if (t) t.cleared = true }
    })
    const loopP = d4.runLoop({ maxCycles: 1 })
    await new Promise(r => setTimeout(r, 20))
    assert.ok(timers.length >= 1); assert.equal(timers[0].cleared, false)
    assert.equal(timers[0].ms, 15000)
    timers[0].fn()
    await new Promise(r => setTimeout(r, 20))
    assert.deepEqual(calls4, ['/v1/device/poll', '/v1/device/offline'])
    releaseSleep()
    const out4 = await loopP
    assert.equal(out4.stopped, true); assert.equal(out4.reason, 'WINDOW_DEADLINE')
    // 禁止重定向：3xx 或 redirected=true 必须拒绝
    let seenRedirectOpt = null
    const d5 = new mod.DeviceAgent({
      relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex,
      fetchImpl: async (url, init) => { seenRedirectOpt = init.redirect; return new Response(null, { status: 302, headers: { location: 'https://evil.example/' } }) },
      now: () => base, absoluteDeadlineMs: base + 60000
    })
    await assert.rejects(() => d5.pollOnce(), (e) => e.code === 'REDIRECT_REJECTED')
    assert.equal(seenRedirectOpt, 'error'); assert.equal(d5.stats.redirects_rejected, 1)
    return 'deadline stop before server cutoff, watchdog timer, offline cleanup, HTTPS-only and redirect rejection'
  })

  await suite('P0-5 MCP endpoint: owner gate, absolute deadline, fixed HTTPS endpoint, redirect rejection', async () => {
    const sitesMod = await import(pathToFileURL(path.join(h.MCP_DIR, 'src', 'index.js')).href)
    const sitesWorker = sitesMod.default
    const dev = h.makeKey(), sitesAgent = h.makeKey()
    const realFetch = globalThis.fetch
    let netCalls = 0; let seenInit = null
    const baseEnv = {
      S1_SITE_OWNER_ID: 'owner-test-123',
      S4_RELAY_URL: h.RELAY_ORIGIN,
      S4_AGENT_ID: 'sites-agent',
      S4_AGENT_PRIVATE_KEY: sitesAgent.privateKeyHex,
      S4_AGENT_KEY_VERSION: '1',
      S4_DEVICE_ID: 'win-test-01',
      S4_DEVICE_PUB: dev.publicKeyHex,
      S4_WINDOW_DEADLINE_MS: String(Date.now() + 3600000)
    }
    let rid = 0
    async function callTool(envOverride, name = 's4_device_status') {
      const r = await sitesWorker.fetch(new Request('https://site.invalid/mcp', {
        method: 'POST', headers: { 'content-type': 'application/json', 'oai-authenticated-user-id': 'owner-test-123' },
        body: JSON.stringify({ id: ++rid, jsonrpc: '2.0', method: 'tools/call', params: { name, arguments: {} } })
      }), envOverride)
      return await r.json()
    }
    globalThis.fetch = async (url, init) => { netCalls += 1; seenInit = init; return jsonResp({ ok: true, device: {} }) }
    try {
      // owner gate fail-closed: no S1_SITE_OWNER_ID configured -> 403 even with a matching header, no network call
      const noOwnerEnv = { ...baseEnv }; delete noOwnerEnv.S1_SITE_OWNER_ID
      const noOwnerResp = await sitesWorker.fetch(new Request('https://site.invalid/mcp', {
        method: 'POST', headers: { 'content-type': 'application/json', 'oai-authenticated-user-id': 'owner-test-123' },
        body: JSON.stringify({ id: ++rid, jsonrpc: '2.0', method: 'tools/list' })
      }), noOwnerEnv)
      assert.equal(noOwnerResp.status, 403); assert.equal(netCalls, 0)
      // missing deadline config -> rejected without network
      const noDeadline = { ...baseEnv }; delete noDeadline.S4_WINDOW_DEADLINE_MS
      let res = await callTool(noDeadline); assert.equal(res.result.isError, true); assert.match(res.result.content[0].text, /S4_WINDOW_DEADLINE_MS/); assert.equal(netCalls, 0)
      // expired deadline -> independently rejected without network
      res = await callTool({ ...baseEnv, S4_WINDOW_DEADLINE_MS: String(Date.now() - 1) })
      assert.equal(res.result.isError, true); assert.match(res.result.content[0].text, /S4_WINDOW_CLOSED/); assert.equal(netCalls, 0)
      // non-HTTPS or path-bearing relay URL -> rejected without network
      res = await callTool({ ...baseEnv, S4_RELAY_URL: 'http://relay.example' })
      assert.equal(res.result.isError, true); assert.match(res.result.content[0].text, /固定 HTTPS/); assert.equal(netCalls, 0)
      res = await callTool({ ...baseEnv, S4_RELAY_URL: 'https://relay.example/path' })
      assert.equal(res.result.isError, true); assert.equal(netCalls, 0)
      // normal path: redirect:'manual' (workerd rejects 'error'), URL exactly fixed origin + route
      let requestedUrl = null
      globalThis.fetch = async (url, init) => { netCalls += 1; seenInit = init; requestedUrl = String(url); return jsonResp({ ok: true, device: { device_id: 'win-test-01', state: 'offline', last_seen_at: null, last_poll_age_ms: null, budget_pressure: 'normal', poll_after_ms: 15000 } }) }
      res = await callTool(baseEnv)
      assert.equal(res.result.isError, undefined); assert.equal(seenInit.redirect, 'manual'); assert.equal(requestedUrl, h.RELAY_ORIGIN + '/v1/agent/device-status')
      assert.match(res.result.content[0].text, /S4_DEVICE_OFFLINE/)
      // redirect response: 3xx must be rejected even if fetch returns it
      globalThis.fetch = async (url, init) => { netCalls += 1; seenInit = init; return new Response(null, { status: 302, headers: { location: 'https://evil.example/x' } }) }
      const before = netCalls
      res = await callTool(baseEnv)
      assert.equal(res.result.isError, true); assert.match(res.result.content[0].text, /REDIRECT_REJECTED/)
      assert.equal(netCalls, before + 1); assert.equal(seenInit.redirect, 'manual')
    } finally { globalThis.fetch = realFetch }
    return 'MCP endpoint requires owner gate and absolute deadline, blocks expired, HTTPS-only fixed endpoint, redirect rejected'
  })

  await suite('P0-6 请求预算与防重放缓存跨 DO 重启持久化', async () => {
    const admin = h.makeKey(), dev = h.makeKey(), agent = h.makeKey()
    const persist = h.tempDir('p0-budget-persist')
    const base = Date.UTC(2026, 11, 20, 17, 0, 0)
    let mf = h.openRelay({ adminKey: admin, persist, bindings: { DAILY_TOTAL: '100', PER_MINUTE_TOTAL: '100', DAILY_DEVICE: '100', DAILY_AGENT: '100' } })
    let totalBefore, nonceReplay
    try {
      await h.registerDevice(mf, admin, 'win-test-01', dev, base)
      await h.registerAgent(mf, admin, 'agent-a', agent, base + 10)
      assert.equal((await h.pollDevice(mf, 'win-test-01', dev, base + 1000)).status, 200)
      // 固定 nonce 请求（之后跨重启重放必须识别）
      nonceReplay = 'a'.repeat(32)
      const first = await h.call(mf, { role: 'device', keyId: 'win-test-01', key: dev, keyVersion: 1, path: '/v1/device/poll', body: { device_id: 'win-test-01' }, now: base + 2000, nonce: nonceReplay })
      assert.equal(first.status, 200)
      const bs = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, base + 3000)
      totalBefore = bs.data.budget.totals.total
      assert.ok(totalBefore >= 4)
    } finally { await mf.dispose() }
    mf = h.openRelay({ adminKey: admin, persist, bindings: { DAILY_TOTAL: '100', PER_MINUTE_TOTAL: '100', DAILY_DEVICE: '100', DAILY_AGENT: '100' } })
    try {
      // 重启后：预算计数从旧值继续，不归零
      const bs1 = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, base + 4000)
      assert.equal(bs1.status, 200); assert.equal(bs1.data.budget.totals.total, totalBefore + 1)
      // 同 nonce 重放（新时间戳/新签名）识别为 REPLAY，且不会恢复旧 nonce
      const replay = await h.call(mf, { role: 'device', keyId: 'win-test-01', key: dev, keyVersion: 1, path: '/v1/device/poll', body: { device_id: 'win-test-01' }, now: base + 5000, nonce: nonceReplay })
      assert.equal(replay.status, 401); assert.equal(replay.data.error, 'REPLAY')
      const bs2 = await h.adminCall(mf, admin, '/v1/admin/budget-status', {}, base + 6000)
      // bs1 (admin) + replay (device anomaly counted) + bs2 (admin) = totalBefore + 3
      assert.equal(bs2.data.budget.totals.total, totalBefore + 3)
      assert.ok(bs2.data.budget.totals.anomaly >= 1)
      // 新 nonce 仍可正常轮询
      const okPoll = await h.pollDevice(mf, 'win-test-01', dev, base + 7000)
      assert.equal(okPoll.status, 200)
    } finally { await mf.dispose() }
    return 'budget totals and nonce replay cache persisted across DO dispose/recreate'
  })

  const passed = results.filter(r => r.status === 'PASS').length
  const failed = results.filter(r => r.status === 'FAIL').length
  const report = {
    generated_at: new Date().toISOString(),
    test_type: 'S3.1 P0 负向自动化（Miniflare + SQLite DO + 本地设备模块 + Sites Worker 逻辑；无公网请求）',
    platform: process.platform,
    node: process.version,
    duration_ms: Date.now() - startedAt,
    total: results.length,
    passed,
    failed,
    results
  }
  const out = path.join(h.REPORT_DIR, 'relay_security_report.json')
  fs.writeFileSync(out, JSON.stringify(report, null, 2), 'utf8')
  console.log(`\nSUMMARY passed=${passed} failed=${failed} total=${results.length} duration_ms=${report.duration_ms}`)
  console.log('REPORT ' + out)
  console.log(JSON.stringify({ suite: 'relay-security', platform: process.platform, node: process.version, passed, failed, total: results.length }))
}

main().catch(e => {
  try { fs.writeFileSync(path.join(h.REPORT_DIR, 'relay_security_report.json'), JSON.stringify({ generated_at: new Date().toISOString(), error: e.stack || String(e), results }, null, 2), 'utf8') } catch {}
  h.cleanupTmp()
  process.exit(1)
}).finally(() => { h.cleanupTmp() })

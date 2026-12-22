// S3.1 P1 离线准备验证（长期部署前验收项）：
// 1) 设备回执本地持久化：进程重启后恢复并重发，成功后清除；损坏文件安全清理；文件不含私钥。
// 2) Worker 审计保留策略：按最大行数与保留天数裁剪（虚拟时钟）。
// 注意：本套件不包含真实公网网络恢复测试；该项必须在批准的真实网络窗口/长期部署前实测。
const fs = require('node:fs')
const path = require('node:path')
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
function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json' } })
}

// 回执文件权限：POSIX 断言 0600；Windows 的 Node mode 参数不产生 POSIX 权限位，
// 因此改为检查真实 NTFS ACL 不授予 Everyone / BUILTIN\Users / Authenticated Users。
function assertPrivateReceiptFile(file) {
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync(file).mode & 0o777, 0o600, 'POSIX mode must be 0600')
    return 'posix-0600'
  }
  const escaped = file.replace(/'/g, "''")
  const ps = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    `(Get-Acl -LiteralPath '${escaped}' | Select-Object -ExpandProperty Access | ForEach-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }) -join ','`
  ], { encoding: 'utf8', windowsHide: true, env: { ...process.env, PSModulePath: '' } })
  assert.equal(ps.status, 0, 'ACL probe failed: ' + (ps.stderr || ''))
  const sids = (ps.stdout || '').trim().split(',').map(s => s.trim()).filter(Boolean)
  assert.ok(sids.length > 0, 'NTFS ACL must not be empty')
  const broad = ['S-1-1-0', 'S-1-5-32-545', 'S-1-5-11']
  assert.ok(!sids.some(s => broad.includes(s)), 'NTFS ACL must not grant broad access: ' + sids.join(','))
  return 'ntfs-acl-restricted'
}

async function main() {
  await suite('P1-1 设备回执持久化（重启恢复重发/成功清除/损坏清理/不含私钥）', async () => {
    const mod = await import(pathToFileURL(path.join(S3_ROOT, 'device-agent/agent.mjs')).href)
    const dev = h.makeKey()
    const base = Date.UTC(2026, 11, 20, 18, 0, 0)
    const dir = h.tempDir('p1-receipt')
    const file = path.join(dir, 'pending-receipt.json')
    const store = new mod.JsonFileReceiptStore(file)
    const task = {
      task_id: '44444444-4444-4444-8444-444444444444',
      tool: 'backend_ping', payload: { nonce: 'persist-1' },
      lease_id: '55555555-5555-4555-8555-555555555555',
      lease_expires_at: base + 30000, expires_at: base + 90000
    }
    // 第1个实例：poll -> start -> receipt 持续 503，回执必须落盘
    const paths1 = []
    const a1 = new mod.DeviceAgent({
      relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex,
      now: () => base, sleep: async () => {}, random: () => 0.5,
      absoluteDeadlineMs: base + 120000, cleanupLeadMs: 5000, receiptStore: store,
      fetchImpl: async (url) => {
        const p = h.pathOf(url); paths1.push(p)
        if (p === '/v1/device/poll') return jsonResp({ ok: true, task, poll_after_ms: 15000 })
        if (p === '/v1/device/start') return jsonResp({ ok: true, state: 'running' })
        if (p === '/v1/device/receipt') return jsonResp({ ok: false, error: 'UPSTREAM_DOWN' }, 503)
        throw new Error('UNEXPECTED:' + p)
      }
    })
    const r1 = await a1.pollOnce()
    assert.equal(r1.state, 'receipt_pending')
    assert.equal(a1.stats.receipt_retries, 3)
    assert.deepEqual(paths1, ['/v1/device/poll', '/v1/device/start', '/v1/device/receipt', '/v1/device/receipt', '/v1/device/receipt'])
    assert.ok(fs.existsSync(file), 'pending receipt file must exist')
    const raw = fs.readFileSync(file, 'utf8')
    assert.ok(!raw.includes(dev.privateKeyHex), 'receipt file must not contain private key')
    assert.ok(!raw.includes('receipt_signature') || JSON.parse(raw).receipt_signature.length === 128)
    const saved = JSON.parse(raw)
    assert.equal(saved.task_id, task.task_id); assert.equal(saved.status, 'success'); assert.equal(saved.result.marker, 'S3_BACKEND_PING_OK')
    const permCheck = assertPrivateReceiptFile(file)
    // 第2个实例：模拟进程重启，先重发持久回执成功并清除文件，再 poll
    const paths2 = []
    const a2 = new mod.DeviceAgent({
      relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex,
      now: () => base + 1000, sleep: async () => {}, random: () => 0.5,
      absoluteDeadlineMs: base + 120000, cleanupLeadMs: 5000, receiptStore: store,
      fetchImpl: async (url) => {
        const p = h.pathOf(url); paths2.push(p)
        if (p === '/v1/device/receipt') return jsonResp({ ok: true, state: 'success', duplicate: false, reconciled: false })
        if (p === '/v1/device/poll') return jsonResp({ ok: true, task: null, poll_after_ms: 15000 })
        throw new Error('UNEXPECTED:' + p)
      }
    })
    const r2 = await a2.pollOnce()
    assert.equal(r2.idle, true)
    assert.deepEqual(paths2, ['/v1/device/receipt', '/v1/device/poll'])
    assert.equal(a2.stats.receipts_ok, 1)
    assert.equal(fs.existsSync(file), false, 'pending receipt file must be cleared after success')
    // 损坏文件：安全清理且不阻塞 poll
    fs.mkdirSync(dir, { recursive: true })
    fs.writeFileSync(file, JSON.stringify({ task_id: task.task_id, bad: true }), 'utf8')
    const paths3 = []
    const a3 = new mod.DeviceAgent({
      relayUrl: h.RELAY_ORIGIN, deviceId: 'win-test-01', privateKeyHex: dev.privateKeyHex,
      now: () => base + 2000, sleep: async () => {}, random: () => 0.5,
      absoluteDeadlineMs: base + 120000, cleanupLeadMs: 5000, receiptStore: store,
      fetchImpl: async (url) => {
        const p = h.pathOf(url); paths3.push(p)
        if (p === '/v1/device/poll') return jsonResp({ ok: true, task: null, poll_after_ms: 15000 })
        throw new Error('UNEXPECTED:' + p)
      }
    })
    await a3.pollOnce()
    assert.deepEqual(paths3, ['/v1/device/poll'])
    assert.equal(fs.existsSync(file), false, 'corrupt receipt store must be cleared')
    h.cleanupTmp()
    return 'receipt persisted across restart, replayed then cleared; corrupt store cleared; no private key in file; perm=' + permCheck
  })

  await suite('P1-2 Worker 审计保留策略（最大行数 + 保留天数，虚拟时钟）', async () => {
    const admin = h.makeKey(), dev = h.makeKey()
    const base = Date.UTC(2026, 11, 20, 19, 0, 0)
    const mf = h.openRelay({ adminKey: admin, bindings: { AUDIT_RETENTION_DAYS: '1', AUDIT_MAX_ROWS: '5' } })
    try {
      assert.equal((await h.registerDevice(mf, admin, 'win-test-01', dev, base)).status, 200)
      for (let i = 1; i <= 20; i++) {
        const off = await h.offlineDevice(mf, 'win-test-01', dev, base + i * 1000)
        assert.equal(off.status, 200)
      }
      const aud1 = await h.adminCall(mf, admin, '/v1/admin/audit', { limit: 200 }, base + 30000)
      assert.equal(aud1.status, 200)
      assert.equal(aud1.data.entries.length, 5, 'max rows must cap audit to 5')
      assert.equal(aud1.data.retention.days, 1); assert.equal(aud1.data.retention.maxRows, 5)
      assert.equal(aud1.data.entries[0].ts, base + 20000, 'newest audit entry kept')
      // 时间推进 2 天后写入新审计并查询：旧条目全部按保留期裁剪
      const future = base + 2 * 86400000
      assert.equal((await h.adminCall(mf, admin, '/v1/admin/emergency-stop', { enabled: true, reason: 'P1_RETENTION' }, future)).status, 200)
      const aud2 = await h.adminCall(mf, admin, '/v1/admin/audit', { limit: 200 }, future + 1000)
      assert.equal(aud2.status, 200)
      assert.ok(aud2.data.entries.every(e => e.ts >= future - 86400000), 'entries older than retention days must be pruned')
      assert.ok(!aud2.data.entries.some(e => e.action === 'device.offline'))
      assert.ok(aud2.data.entries.some(e => e.action === 'system.emergency_stop_on'))
    } finally { await mf.dispose() }
    return 'audit rows and age pruned per AUDIT_MAX_ROWS/AUDIT_RETENTION_DAYS on query'
  })

  const passed = results.filter(r => r.status === 'PASS').length
  const failed = results.filter(r => r.status === 'FAIL').length
  const report = {
    generated_at: new Date().toISOString(),
    test_type: 'S3.1 P1 离线准备验证（本地回执持久化 + 审计保留策略；无公网请求，真实网络恢复未实测）',
    platform: process.platform, node: process.version, duration_ms: Date.now() - startedAt,
    total: results.length, passed, failed, results
  }
  const out = path.join(h.REPORT_DIR, 'relay_resilience_report.json')
  fs.writeFileSync(out, JSON.stringify(report, null, 2), 'utf8')
  console.log(`\nSUMMARY passed=${passed} failed=${failed} total=${results.length} duration_ms=${report.duration_ms}`)
  console.log('REPORT ' + out)
  console.log(JSON.stringify({ suite: 'relay-resilience', platform: process.platform, node: process.version, passed, failed, total: results.length }))
}
main().catch(e => {
  try { fs.writeFileSync(path.join(h.REPORT_DIR, 'relay_resilience_report.json'), JSON.stringify({ generated_at: new Date().toISOString(), error: e.stack || String(e), results }, null, 2), 'utf8') } catch {}
  h.cleanupTmp(); process.exit(1)
}).finally(() => { h.cleanupTmp() })

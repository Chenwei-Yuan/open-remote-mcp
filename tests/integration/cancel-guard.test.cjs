// S4.3 A组 · relay 取消任务显式标识纵深防御测试（D-1 整改）。
// 验证：启用 REQUIRE_EXPLICIT_TASK_CANCEL 时，relay /v1/agent/task-cancel 不带 task_id → 400 TASK_ID_REQUIRED，
// 任务未被取消；显式 task_id → 200 cancelled；未设置该变量的 relay 保持旧行为（S3 兼容）。
// 全部本地 Miniflare/DO 合成数据，无公网请求。
const path = require('node:path')
const ROOT = path.resolve(__dirname, '..', '..')
const H = require(path.join(ROOT, 'tests', 'helpers.cjs'))

const results = []
let failed = 0
const check = (name, ok, detail = '') => { if (!ok) failed++; results.push({ name, ok: !!ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`) }

;(async () => {
  const adminKey = H.makeKey()
  // Relay A：开关启用（S4 窗口部署形态）。
  const relayOn = H.openRelay({ adminKey, bindings: { REQUIRE_EXPLICIT_TASK_CANCEL: '1', S4_FILE_OPS_ENABLED: 'yes' } })
  // Relay B：开关未设置（S3 既有部署形态，行为必须保持不变）。
  const relayOff = H.openRelay({ adminKey, bindings: { S4_FILE_OPS_ENABLED: 'yes' } })
  const instances = [relayOn, relayOff]
  try {
    const now = Date.now()
    const devKey = H.makeKey()
    const agentOn = { id: 'agent-on-guard', key: H.makeKey() }
    const agentOff = { id: 'agent-off-guard', key: H.makeKey() }
    const rd1 = await H.registerDevice(relayOn, adminKey, 'dev-on', devKey, now)
    const ra1 = await H.registerAgent(relayOn, adminKey, agentOn.id, agentOn.key, now)
    const rd2 = await H.registerDevice(relayOff, adminKey, 'dev-off', devKey, now)
    const ra2 = await H.registerAgent(relayOff, adminKey, agentOff.id, agentOff.key, now)
    check('relay-register-actors', rd1.status === 200 && ra1.status === 200 && rd2.status === 200 && ra2.status === 200)

    const dir = H.tempDir('cancel-guard')
    const submitBody = (deviceId, reqId) => ({ device_id: deviceId, tool: 's4_list', payload: { op: 'list', args: { path: dir } }, client_request_id: reqId, ttl_seconds: 90 })

    // ---- Relay A：开关启用 ----
    const s1 = await H.submitTask(relayOn, agentOn.id, agentOn.key, submitBody('dev-on', 'site-on-001'), now)
    const s2 = await H.submitTask(relayOn, agentOn.id, agentOn.key, submitBody('dev-on', 'site-on-002'), now)
    check('on-submit-two-queued', s1.status === 200 && s2.status === 200 && s1.data.task.task_id !== s2.data.task.task_id, `t1=${s1.data.task?.task_id} t2=${s2.data.task?.task_id}`)

    // 空 body 取消 → 400 TASK_ID_REQUIRED；任务 1 仍 queued，未被误取消。
    const cancelEmpty = await H.cancelTask(relayOn, agentOn.id, agentOn.key, now)
    check('on-empty-cancel-rejected-400', cancelEmpty.status === 400 && cancelEmpty.data.error === 'TASK_ID_REQUIRED', `${cancelEmpty.status} ${cancelEmpty.data.error || ''}`)
    const st1 = await H.taskStatus(relayOn, agentOn.id, agentOn.key, s1.data.task.task_id, now)
    check('on-task1-still-queued', st1.status === 200 && st1.data.task.status === 'queued', st1.data.task?.status || '')

    // 显式 task_id 取消 → 200 cancelled；任务 2 不受影响。
    const cancel1 = await H.cancelTask(relayOn, agentOn.id, agentOn.key, now, s1.data.task.task_id)
    check('on-explicit-cancel-200', cancel1.status === 200 && cancel1.data.task.task_id === s1.data.task.task_id && cancel1.data.task.status === 'cancelled', cancel1.data.task?.status || '')
    const st2 = await H.taskStatus(relayOn, agentOn.id, agentOn.key, s2.data.task.task_id, now)
    check('on-task2-untouched-queued', st2.status === 200 && st2.data.task.status === 'queued', st2.data.task?.status || '')

    // ---- Relay B：开关未设置，旧行为保持（S3 兼容）----
    const s3 = await H.submitTask(relayOff, agentOff.id, agentOff.key, submitBody('dev-off', 'site-off-001'), now)
    check('off-submit-task', s3.status === 200 && !!s3.data.task?.task_id, `${s3.status} ${s3.data.error || ''}`)
    const cancelOffEmpty = await H.cancelTask(relayOff, agentOff.id, agentOff.key, now)
    check('off-empty-cancel-kept-legacy-200', cancelOffEmpty.status === 200 && cancelOffEmpty.data.task.task_id === s3.data.task.task_id, `${cancelOffEmpty.status} ${cancelOffEmpty.data.task?.status || ''}`)
    const st3 = await H.taskStatus(relayOff, agentOff.id, agentOff.key, s3.data.task.task_id, now)
    check('off-task-cancelled-legacy', st3.status === 200 && st3.data.task.status === 'cancelled', st3.data.task?.status || '')
  } catch (e) {
    check('relay-cancel-guard-uncaught', false, e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : String(e))
  } finally {
    for (const mf of instances) { try { await mf.dispose() } catch {} }
    H.cleanupTmp()
  }

  const summary = {
    suite: 'cancel-guard',
    runtime: 'Miniflare relay+DO; explicit task_id cancel guard; S3 legacy compatibility check',
    platform: process.platform, node: process.version,
    passed: results.filter(r => r.ok).length, failed, total: results.length, results
  }
  console.log(JSON.stringify(summary))
  process.exit(failed ? 1 : 0)
})()

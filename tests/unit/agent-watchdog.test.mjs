// S3 遗留回归：清理看门狗异常退出路径（offline 清理请求失败/网络异常时不得挂起或未处理拒绝）
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const agentPath = path.join(here, '..', '..', 'src', 'device-agent', 'agent.mjs')
const { DeviceAgent } = await import(pathToFileURL(agentPath).href)
const keys = crypto.generateKeyPairSync('ed25519')
const privateKeyHex = keys.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('hex')
const base = Date.UTC(2026, 11, 21, 8, 0, 0)
const jsonResp = o => new Response(JSON.stringify(o), { status: 200, headers: { 'content-type': 'application/json' } })
const results = []
let failed = 0
const check = (name, ok, detail = '') => { if (!ok) failed++; results.push({ name, ok: !!ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`) }
let unhandled = 0
process.on('unhandledRejection', () => { unhandled++ })

try {
  // 1) 截止已过，唯一 offline 清理请求网络失败：循环仍必须停止，不得抛未处理拒绝
  const calls1 = []
  const d1 = new DeviceAgent({
    relayUrl: 'https://relay-s4test.invalid', deviceId: 'win-test-01', privateKeyHex,
    fetchImpl: async url => { calls1.push(new URL(url).pathname); throw Object.assign(new Error('simulated network down'), { code: 'ECONNRESET' }) },
    now: () => base, absoluteDeadlineMs: base - 1000, cleanupLeadMs: 5000
  })
  let out1 = null, err1 = null
  try { out1 = await d1.runLoop({ maxCycles: 5 }) } catch (e) { err1 = e }
  await new Promise(r => setTimeout(r, 30))
  check('watchdog-offline-failure-stops-cleanly', out1 && out1.stopped === true && err1 === null && calls1.join(',') === '/v1/device/offline' && unhandled === 0, `out=${JSON.stringify(out1)} calls=${calls1.join(',')} err=${err1?.code || err1?.message || ''}`)

  // 2) 看门狗定时器在 sleep 期间触发，offline 清理失败；主循环被唤醒后必须停止且无未处理拒绝
  const calls2 = []; const timers = []; let tid = 0; let releaseSleep
  const sleepP = new Promise(r => { releaseSleep = r })
  const d2 = new DeviceAgent({
    relayUrl: 'https://relay-s4test.invalid', deviceId: 'win-test-01', privateKeyHex,
    fetchImpl: async url => {
      const p = new URL(url).pathname; calls2.push(p)
      if (p === '/v1/device/poll') return jsonResp({ ok: true, task: null, poll_after_ms: 15000 })
      if (p === '/v1/device/offline') throw new Error('simulated offline failure')
      throw new Error('UNEXPECTED')
    },
    now: () => base, sleep: () => sleepP, random: () => 0.5,
    absoluteDeadlineMs: base + 20000, maxRuntimeMs: 60000, cleanupLeadMs: 5000,
    setTimeoutImpl: (fn, ms) => { const id = ++tid; timers.push({ id, fn, ms }); return id },
    clearTimeoutImpl: () => {}
  })
  const loopP = d2.runLoop({ maxCycles: 1 })
  await new Promise(r => setTimeout(r, 20))
  timers[0].fn()
  await new Promise(r => setTimeout(r, 20))
  releaseSleep()
  let out2 = null, err2 = null
  try { out2 = await loopP } catch (e) { err2 = e }
  await new Promise(r => setTimeout(r, 30))
  check('watchdog-timer-offline-failure-no-hang', out2 && out2.stopped === true && err2 === null && calls2.join(',') === '/v1/device/poll,/v1/device/offline' && unhandled === 0, `out=${JSON.stringify(out2)} calls=${calls2.join(',')} err=${err2?.message || ''}`)
} catch (e) {
  check('watchdog-suite-uncaught', false, e?.stack?.split('\n')[0] || String(e))
}
console.log(JSON.stringify({ suite: 'agent-watchdog', platform: process.platform, node: process.version, passed: results.filter(r => r.ok).length, failed, total: results.length, unhandled, results }))
process.exit(failed ? 1 : 0)
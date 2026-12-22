// Open Remote MCP — S4 file executor worker_threads entry (persistent, reusable cache).
// 每个 worker 线程持有独立的 S4FileExecutor 实例，串行处理分配给它的只读任务；
// 不接收私钥/令牌，不改变任何安全边界（同一份 s4_executor.mjs 源码：授权根、禁止删除/移动/重命名/终端、SHA256 版本校验、历史备份）。
// 兼容单次消息（无 id）与 V1.4 池化消息（带 id）：每条消息返回 { ok, id, out }。
import { parentPort, workerData } from 'node:worker_threads'
import { S4FileExecutor } from './s4_executor.mjs'

let executor = null
try {
  executor = new S4FileExecutor(workerData?.executorConfig || {})
} catch (e) {
  parentPort.postMessage({ ok: false, error: { code: 'EXECUTOR_INIT_FAILED', message: String(e?.message || e).slice(0, 200) } })
  process.exit(0)
}

parentPort.on('message', msg => {
  let out
  try {
    out = executor.execute(msg?.op, msg?.args ?? {})
  } catch (e) {
    out = { ok: false, op: msg?.op, error: { code: 'EXECUTOR_CRASH', message: String(e?.message || e).slice(0, 200) } }
  }
  parentPort.postMessage({ ok: true, id: msg?.id ?? null, out })
})
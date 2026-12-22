// S3 设备端通信执行器：仅支持 backend_ping；出站 HTTPS 签名短轮询、回执重试与有界退避。
// 不提供文件访问、shell、任意命令、任意 URL 参数；不把私钥或签名写入日志。
import crypto from 'node:crypto'
import fsp from 'node:fs/promises'
import { existsSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { Worker as WorkerThread } from 'node:worker_threads'
import {
  sha256Hex, signEd25519, canonicalRequest, receiptMessage
} from '../relay/protocol.mjs'
import { loadIdentity } from './identity.mjs'
import { S4FileExecutor } from '../file-executor/s4_executor.mjs'
import { S4_TOOL_OPS, S4_LIMITS, validateS4TaskPayload, validateS4Result } from '../relay/s4_task_schema.mjs'

const VERSION = 's3-device-v1'
// V1.2：放宽到与 S4_LIMITS.maxBodyBytes/maxPayloadBytes 对齐，避免合法的 32KB 任务载荷（如 20 路径批量读取）在设备端读取轮询响应时被误判为 RESPONSE_TOO_LARGE；仍为 64KB 有界。
const MAX_RESPONSE_BYTES = 65536
const REQUEST_TIMEOUT_MS = 8000
const DEFAULT_MAX_RUNTIME_MS = 30 * 60 * 1000
const DEFAULT_CLEANUP_LEAD_MS = 15000
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const NONCE_ARG_RE = /^[A-Za-z0-9_-]{0,64}$/

export class Backoff {
  constructor({ baseMs = 1000, maxMs = 60000, jitter = 0.25, maxAttempts = 8, maxElapsedMs = 15 * 60 * 1000, random = Math.random, now = () => Date.now() } = {}) {
    this.baseMs = baseMs
    this.maxMs = maxMs
    this.jitter = jitter
    this.maxAttempts = maxAttempts
    this.maxElapsedMs = maxElapsedMs
    this.random = random
    this.now = now
    this.attempt = 0
    this.startedAt = null
  }
  reset() { this.attempt = 0; this.startedAt = null }
  canRetry() { return this.attempt < this.maxAttempts }
  // 指数退避 + 等抖动（50%~100% 区间），带明确次数/总时间预算。
  nextDelay() {
    if (this.startedAt === null) this.startedAt = this.now()
    if (!this.canRetry()) return { delay_ms: null, exhausted: true, reason: 'MAX_ATTEMPTS' }
    if (this.now() - this.startedAt >= this.maxElapsedMs) return { delay_ms: null, exhausted: true, reason: 'MAX_ELAPSED' }
    this.attempt += 1
    const exp = Math.min(this.maxMs, this.baseMs * Math.pow(2, this.attempt - 1))
    const low = exp * (1 - this.jitter)
    const high = exp * (1 + this.jitter)
    const ms = Math.max(1, Math.min(this.maxMs, Math.round(low + (high - low) * this.random())))
    return { delay_ms: ms, exhausted: false, attempt: this.attempt }
  }
}

function validateRelayUrl(raw, { allowInsecureLoopback = false } = {}) {
  const u = new URL(raw)
  if (u.username || u.password || u.search || u.hash || u.pathname !== '/') throw new Error('BAD_RELAY_URL')
  if (u.protocol === 'https:') return u.href.replace(/\/$/, '')
  if (allowInsecureLoopback && u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost')) return u.href.replace(/\/$/, '')
  throw new Error('RELAY_URL_MUST_BE_HTTPS')
}

async function readLimited(resp, maxBytes) {
  if (!resp.body) return new Uint8Array(0)
  const reader = resp.body.getReader()
  const chunks = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (value?.length) {
        total += value.length
        if (total > maxBytes) { try { await reader.cancel() } catch {} throw new Error('RESPONSE_TOO_LARGE') }
        chunks.push(value)
      }
    }
  } finally { try { reader.releaseLock() } catch {} }
  const out = new Uint8Array(total)
  let off = 0
  for (const c of chunks) { out.set(c, off); off += c.length }
  return out
}

export function executeBackendPing(task, { now = () => Date.now() } = {}) {
  if (!task || task.tool !== 'backend_ping') throw new Error('TOOL_NOT_ALLOWED')
  if (typeof task.task_id !== 'string') throw new Error('BAD_TASK')
  const payload = task.payload ?? {}
  const nonce = payload.nonce ?? null
  if (nonce !== null && (typeof nonce !== 'string' || !/^[A-Za-z0-9_-]{0,64}$/.test(nonce))) throw new Error('BAD_NONCE')
  // 固定合成动作：只返回固定标记与绑定字段；无文件、网络、进程或命令执行。
  return { marker: 'S3_BACKEND_PING_OK', task_id: task.task_id, nonce, executed_at: now(), runtime: VERSION }
}

// 与 Worker 相同的最小任务结构校验；不含任何文件/命令/URL 能力。
export function validatePolledTask(task, deviceId, now, { s4Enabled = false } = {}) {
  if (!task || typeof task !== 'object' || Array.isArray(task)) return 'BAD_TASK_OBJECT'
  if (typeof task.task_id !== 'string' || !UUID_V4_RE.test(task.task_id)) return 'BAD_TASK_ID'
  const isS4 = s4Enabled && Object.prototype.hasOwnProperty.call(S4_TOOL_OPS, task.tool)
  if (task.tool !== 'backend_ping' && !isS4) return 'TOOL_NOT_ALLOWED'
  if (typeof task.lease_id !== 'string' || !UUID_V4_RE.test(task.lease_id)) return 'BAD_LEASE_ID'
  if (!Number.isSafeInteger(task.lease_expires_at) || task.lease_expires_at <= now) return 'LEASE_EXPIRED'
  if (!Number.isSafeInteger(task.expires_at) || task.expires_at <= now) return 'TASK_EXPIRED'
  if (task.device_id !== undefined && task.device_id !== deviceId) return 'DEVICE_MISMATCH'
  if (!task.payload || typeof task.payload !== 'object' || Array.isArray(task.payload)) return 'BAD_PAYLOAD'
  if (isS4) {
    const v = validateS4TaskPayload(task.tool, task.payload)
    return v.ok ? null : v.error
  }
  for (const k of Object.keys(task.payload)) if (k !== 'nonce') return 'UNSUPPORTED_PAYLOAD_FIELD'
  if ('nonce' in task.payload && (typeof task.payload.nonce !== 'string' || !NONCE_ARG_RE.test(task.payload.nonce))) return 'BAD_NONCE'
  return null
}

function isValidStoredReceipt(r) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) return false
  if (typeof r.task_id !== 'string' || !UUID_V4_RE.test(r.task_id)) return false
  if (typeof r.lease_id !== 'string' || !UUID_V4_RE.test(r.lease_id)) return false
  if (r.status !== 'success' && r.status !== 'failed') return false
  if (typeof r.receipt_message !== 'string' || r.receipt_message.length < 20 || r.receipt_message.length > 2048) return false
  if (typeof r.receipt_signature !== 'string' || !/^[a-f0-9]{128}$/.test(r.receipt_signature)) return false
  if (r.status === 'success') {
    if (!r.result || typeof r.result !== 'object' || Array.isArray(r.result)) return false
    const keys = Object.keys(r.result).sort()
    if (keys.join(',') === 'executed_at,marker,nonce,runtime,task_id') {
      if (r.result.marker !== 'S3_BACKEND_PING_OK' || r.result.runtime !== 's3-device-v1' || r.result.task_id !== r.task_id) return false
    } else if (keys.join(',') === 'output,task_id,tool') {
      if (typeof r.result.tool !== 'string' || !Object.prototype.hasOwnProperty.call(S4_TOOL_OPS, r.result.tool)) return false
      const v = validateS4Result(r.result.tool, r.result, r.task_id)
      if (!v.ok) return false
    } else return false
  }
  return true
}

// P1 回执持久化：仅保存已签名回执体（不含私钥/Token），原子写入、权限 0600。
export class JsonFileReceiptStore {
  constructor(filePath) {
    if (typeof filePath !== 'string' || !filePath.trim()) throw new Error('BAD_RECEIPT_STORE_PATH')
    this.filePath = filePath
  }
  async load() {
    try {
      const txt = await fsp.readFile(this.filePath, 'utf8')
      return JSON.parse(txt)
    } catch (e) {
      if (e && e.code === 'ENOENT') return null
      throw e
    }
  }
  async save(receiptBody) {
    const dir = path.dirname(this.filePath)
    await fsp.mkdir(dir, { recursive: true })
    const tmp = this.filePath + '.tmp-' + process.pid + '-' + crypto.randomBytes(4).toString('hex')
    await fsp.writeFile(tmp, JSON.stringify(receiptBody), { encoding: 'utf8', mode: 0o600 })
    await fsp.rename(tmp, this.filePath)
  }
  async clear() {
    try { await fsp.unlink(this.filePath) } catch (e) { if (!e || e.code !== 'ENOENT') throw e }
  }
}

export class DeviceAgent {
  constructor({
    relayUrl, deviceId, privateKeyHex, keyVersion = 1,
    fetchImpl = globalThis.fetch, now = () => Date.now(), sleep = ms => new Promise(r => setTimeout(r, ms)),
    allowInsecureLoopback = false, random = Math.random, logger = () => {}, backoff = {}, receiptStore = null,
    absoluteDeadlineMs = null, maxRuntimeMs = DEFAULT_MAX_RUNTIME_MS, cleanupLeadMs = DEFAULT_CLEANUP_LEAD_MS,
    setTimeoutImpl = setTimeout, clearTimeoutImpl = clearTimeout,
    s4Enabled = false, s4ReadRoots = [], s4WriteRoots = [], s4Limits = {}, s4AuditFile = null,
    s4HistoryDir = null, s4ProtectedDirs = [],
    s4MaxConcurrency = 1, s4WorkerScript = null, s4TaskTimeoutMs = 20000, s3PollWaitMs = 0
  }) {
    if (typeof deviceId !== 'string' || !/^[a-z0-9][a-z0-9-]{2,39}$/.test(deviceId)) throw new Error('BAD_DEVICE_ID')
    if (typeof privateKeyHex !== 'string' || !/^[a-f0-9]+$/.test(privateKeyHex)) throw new Error('BAD_PRIVATE_KEY')
    if (typeof fetchImpl !== 'function') throw new Error('BAD_FETCH')
    if (absoluteDeadlineMs !== null && (!Number.isSafeInteger(absoluteDeadlineMs) || absoluteDeadlineMs <= 0)) throw new Error('BAD_ABSOLUTE_DEADLINE')
    if (!Number.isSafeInteger(maxRuntimeMs) || maxRuntimeMs <= 0) throw new Error('BAD_MAX_RUNTIME')
    if (!Number.isSafeInteger(cleanupLeadMs) || cleanupLeadMs < 0) throw new Error('BAD_CLEANUP_LEAD')
    // S4 文件操作默认关闭；启用时只绑定显式授权根目录，执行器自身仍是默认拒绝。
    this.s4Enabled = s4Enabled === true
    this.s4Executor = this.s4Enabled ? new S4FileExecutor({
      readRoots: Array.isArray(s4ReadRoots) ? s4ReadRoots : [],
      writeRoots: Array.isArray(s4WriteRoots) ? s4WriteRoots : [],
      maxReadBytes: s4Limits.maxReadBytes,
      maxWriteBytes: s4Limits.maxWriteBytes,
      maxSearchResults: s4Limits.maxSearchResults,
      maxScanBytes: s4Limits.maxScanBytes,
      maxPageBytes: s4Limits.maxPageBytes,
      maxPagedFileBytes: s4Limits.maxPagedFileBytes,
      maxBatchContentBytes: s4Limits.maxBatchContentBytes,
      batchDefaultBytesPerFile: s4Limits.batchDefaultBytesPerFile,
      auditFile: s4AuditFile,
      historyDir: s4HistoryDir || null,
      protectedDirs: Array.isArray(s4ProtectedDirs) ? s4ProtectedDirs : []
    }) : null
    // V1.1 多会话并发：1..8 个并行执行槽位；每个 S4 任务在独立 worker_thread 中同步执行（不共享 JS 堆栈）。
    const conc = Number(s4MaxConcurrency)
    this.s4MaxConcurrency = Number.isSafeInteger(conc) && conc >= 1 && conc <= 8 ? conc : 1
    this.s4WorkerScript = (typeof s4WorkerScript === 'string' && s4WorkerScript.length > 0 && existsSync(s4WorkerScript)) ? s4WorkerScript : null
    this.s4TaskTimeoutMs = Number.isSafeInteger(s4TaskTimeoutMs) && s4TaskTimeoutMs >= 1000 ? s4TaskTimeoutMs : 20000
    // V1.4 低延迟：设备端长轮询等待秒数（0 关闭，保持旧行为；最大 25s，单次请求只计一次免费额度）。
    const pollWait = Number(s3PollWaitMs)
    this.s3PollWaitMs = Number.isSafeInteger(pollWait) && pollWait >= 0 && pollWait <= 25000 ? pollWait : 0
    // V1.4 常驻 worker 池：每个 worker 持有独立执行器与缓存，任务串行复用，避免每页重复启动线程与全文件哈希。
    this._s4Pool = []
    this._s4Waiters = []
    this._s4JobSeq = 0
    this._s4PoolClosed = false
    this._s4PoolScript = this.s4WorkerScript
    this.s4ExecutorConfig = this.s4Enabled ? {
      readRoots: Array.isArray(s4ReadRoots) ? s4ReadRoots : [],
      writeRoots: Array.isArray(s4WriteRoots) ? s4WriteRoots : [],
      maxReadBytes: s4Limits.maxReadBytes,
      maxWriteBytes: s4Limits.maxWriteBytes,
      maxSearchResults: s4Limits.maxSearchResults,
      maxScanBytes: s4Limits.maxScanBytes,
      maxPageBytes: s4Limits.maxPageBytes,
      maxPagedFileBytes: s4Limits.maxPagedFileBytes,
      maxBatchContentBytes: s4Limits.maxBatchContentBytes,
      batchDefaultBytesPerFile: s4Limits.batchDefaultBytesPerFile,
      auditFile: s4AuditFile || null,
      historyDir: s4HistoryDir || null,
      protectedDirs: Array.isArray(s4ProtectedDirs) ? s4ProtectedDirs : []
    } : null
    this.relayUrl = validateRelayUrl(relayUrl, { allowInsecureLoopback })
    this.deviceId = deviceId
    this.privateKeyHex = privateKeyHex
    this.keyVersion = keyVersion
    this.fetchImpl = fetchImpl
    this.now = now
    this.sleep = sleep
    this.random = random
    this.logger = logger
    this._setTimeout = setTimeoutImpl
    this._clearTimeout = clearTimeoutImpl
    this.pendingReceipt = null
    this.pendingReceipts = new Map()
    this.receiptStore = receiptStore
    this._receiptRestored = false
    this.backoff = new Backoff({ random, now: () => this.now(), ...backoff })
    // S3.1 客户端独立截止：即使服务端未截止或网络异常，客户端也在自身硬截止前 lead 秒停止业务请求并清理。
    this.startedAtMs = this.now()
    this.absoluteDeadlineMs = absoluteDeadlineMs
    this.maxRuntimeMs = maxRuntimeMs
    this.cleanupLeadMs = cleanupLeadMs
    this.deadlineAtMs = Math.min(this.startedAtMs + maxRuntimeMs, absoluteDeadlineMs ?? Infinity)
    this.cleanupAtMs = Math.max(this.startedAtMs, this.deadlineAtMs - cleanupLeadMs)
    this.deadlineHit = false
    this.cleanedUp = false
    this._abortController = new AbortController()
    this._cleanupPromise = null
    this.stats = {
      polls: 0, tasks: 0, receipts_ok: 0, receipt_retries: 0, network_errors: 0, safe_stops: 0,
      deadline_cleanups: 0, rejected_tasks: 0, redirects_rejected: 0
    }
  }

  deadlineReached() {
    return this.deadlineHit || this.now() >= this.cleanupAtMs
  }

  timeUntilCleanupMs() {
    return Math.max(0, this.cleanupAtMs - this.now())
  }

  async _cleanupOnce(reason) {
    if (this._cleanupPromise) return this._cleanupPromise
    this._cleanupPromise = (async () => {
      const ok = await this.markOffline(reason)
      this.cleanedUp = true
      return ok
    })()
    return this._cleanupPromise
  }

  async cleanupOnDeadline(reason = 'WINDOW_DEADLINE') {
    if (!this.deadlineHit) {
      this.deadlineHit = true
      this.stats.deadline_cleanups += 1
      this.log('watchdog.cleanup_start', { reason, deadline_at_ms: this.deadlineAtMs, cleanup_at_ms: this.cleanupAtMs })
      try { this._abortController.abort() } catch {}
    }
    this.shutdownS4Workers()
    const ok = await this._cleanupOnce(reason)
    this.log('watchdog.cleanup_done', { reason, offline_ok: ok })
    return ok
  }

  log(event, fields = {}) {
    // 仅记录非敏感运行信息：不打印私钥、请求签名或回执签名。
    this.logger(JSON.stringify({ ts: this.now(), component: 's3-device', event, ...fields }))
  }

  async signedPost(routePath, bodyObj, { timeoutMs = REQUEST_TIMEOUT_MS, cleanup = false } = {}) {
    if (!cleanup && this.deadlineReached()) {
      const err = new Error('CLIENT_DEADLINE'); err.code = 'CLIENT_DEADLINE'; throw err
    }
    const body = JSON.stringify(bodyObj)
    const timestamp = this.now()
    const nonce = crypto.randomBytes(16).toString('hex')
    const bodySha = await sha256Hex(body)
    const canonical = canonicalRequest({ role: 'device', keyId: this.deviceId, method: 'POST', path: routePath, timestamp, nonce, bodySha256: bodySha })
    const signature = await signEd25519(this.privateKeyHex, canonical)
    const ctrl = new AbortController()
    let timedOut = false
    const timer = this._setTimeout(() => { timedOut = true; try { ctrl.abort() } catch {} }, timeoutMs)
    const onWatchdogAbort = () => { try { ctrl.abort() } catch {} }
    if (!cleanup) this._abortController.signal.addEventListener('abort', onWatchdogAbort, { once: true })
    let resp
    try {
      resp = await this.fetchImpl(this.relayUrl + routePath, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-s3-role': 'device',
          'x-s3-key-id': this.deviceId,
          'x-s3-key-version': String(this.keyVersion),
          'x-s3-timestamp': String(timestamp),
          'x-s3-nonce': nonce,
          'x-s3-signature': signature
        },
        body,
        // 固定 HTTPS 源；禁止跟随任何重定向。
        redirect: 'error',
        signal: ctrl.signal
      })
    } catch (e) {
      if (!cleanup && this._abortController.signal.aborted) {
        const de = new Error('CLIENT_DEADLINE'); de.code = 'CLIENT_DEADLINE'; throw de
      }
      if (timedOut) { const te = new Error('REQUEST_TIMEOUT'); te.code = 'REQUEST_TIMEOUT'; throw te }
      throw e
    } finally {
      this._clearTimeout(timer)
      if (!cleanup) this._abortController.signal.removeEventListener('abort', onWatchdogAbort)
    }
    if (resp && (resp.redirected === true || (resp.status >= 300 && resp.status < 400))) {
      this.stats.redirects_rejected += 1
      const err = new Error('REDIRECT_REJECTED'); err.code = 'REDIRECT_REJECTED'; throw err
    }
    const bytes = await readLimited(resp, MAX_RESPONSE_BYTES)
    let data = null
    try { data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) } catch { data = null }
    if (!resp.ok) {
      const err = new Error('HTTP_' + resp.status + '_' + (data?.error || 'UNKNOWN'))
      err.status = resp.status
      err.body = data
      err.retryAfterSec = Number(resp.headers.get('retry-after')) || null
      throw err
    }
    if (!data || typeof data !== 'object') throw new Error('BAD_JSON_RESPONSE')
    return data
  }

  // V1.1：并发任务下可同时存在多条待发送回执（按 task_id 索引）；落盘为单条或数组（兼容 V1.0 单条文件）。
  async _persistPendingReceipts() {
    const values = [...this.pendingReceipts.values()]
    this.pendingReceipt = values.length === 1 ? values[0] : null
    if (!this.receiptStore) return
    const persist = async () => {
      try {
        if (values.length === 0) await this.receiptStore.clear()
        else if (values.length === 1) await this.receiptStore.save(values[0])
        else await this.receiptStore.save(values)
      } catch (e) { this.log('receipt_store.error', { error: e.message }) }
    }
    this._receiptPersist = (this._receiptPersist || Promise.resolve()).then(persist, persist)
    await this._receiptPersist
  }

  async _setPendingReceipt(receiptBody) {
    this.pendingReceipts.clear()
    if (receiptBody) this.pendingReceipts.set(receiptBody.task_id, receiptBody)
    await this._persistPendingReceipts()
  }

  async _addPendingReceipt(receiptBody) {
    if (receiptBody && typeof receiptBody.task_id === 'string') this.pendingReceipts.set(receiptBody.task_id, receiptBody)
    await this._persistPendingReceipts()
  }

  async _removePendingReceipt(taskId) {
    if (taskId) this.pendingReceipts.delete(taskId)
    await this._persistPendingReceipts()
  }

  async restorePendingReceipt() {
    if (this._receiptRestored || !this.receiptStore) return
    this._receiptRestored = true
    try {
      const saved = await this.receiptStore.load()
      if (!saved) return
      const list = Array.isArray(saved) ? saved : [saved]
      let restored = 0
      for (const r of list) {
        if (!isValidStoredReceipt(r)) continue
        if (!this.pendingReceipts.has(r.task_id)) { this.pendingReceipts.set(r.task_id, r); restored += 1 }
      }
      if (restored === 0) {
        this.log('receipt_store.corrupt_cleared', {})
        await this.receiptStore.clear()
        return
      }
      this.pendingReceipt = this.pendingReceipts.size === 1 ? [...this.pendingReceipts.values()][0] : null
      this.log('receipt_store.restored', { task_id: list.length === 1 ? list[0].task_id : undefined, count: restored })
    } catch (e) {
      this.log('receipt_store.load_failed', { error: e.message })
    }
  }

  async buildReceipt(task, status, result, errorCode = null) {
    const resultStr = status === 'success' ? JSON.stringify(result) : 'null'
    const resultSha = await sha256Hex(resultStr)
    const message = receiptMessage({ taskId: task.task_id, leaseId: task.lease_id, deviceId: this.deviceId, status, resultSha256: resultSha, errorCode: status === 'failed' && Object.prototype.hasOwnProperty.call(S4_TOOL_OPS, task.tool) ? (errorCode || 'EXECUTION_FAILED') : undefined })
    const signature = await signEd25519(this.privateKeyHex, message)
    const body = { task_id: task.task_id, lease_id: task.lease_id, status, receipt_message: message, receipt_signature: signature }
    if (status === 'success') body.result = result
    else body.error_code = errorCode || 'EXECUTION_FAILED'
    return body
  }

  async sendReceiptWithRetry(receiptBody, { attempts = 3 } = {}) {
    let lastErr = null
    for (let i = 1; i <= attempts; i++) {
      try {
        const r = await this.signedPost('/v1/device/receipt', receiptBody, { timeoutMs: 8000 })
        await this._removePendingReceipt(receiptBody?.task_id)
        this.stats.receipts_ok += 1
        return r
      } catch (e) {
        lastErr = e
        // 4xx（除 429）表示签名/状态冲突，重试无意义；同时清除本地持久回执，避免阻塞后续任务。
        if (e.status && e.status !== 429 && e.status < 500) {
          await this._removePendingReceipt(receiptBody?.task_id)
          this.log('receipt.permanent_reject', { status: e.status, error: e.message })
          throw e
        }
        this.stats.receipt_retries += 1
        if (i < attempts) {
          const delay = Math.min(5000, 500 * Math.pow(2, i - 1)) + Math.floor(this.random() * 200)
          await this.sleep(delay)
        }
      }
    }
    await this._addPendingReceipt(receiptBody)
    throw lastErr || new Error('RECEIPT_SEND_FAILED')
  }

  async flushPendingReceipt() {
    if (this.pendingReceipts.size === 0) {
      if (!this.pendingReceipt) return { flushed: false }
      this.pendingReceipts.set(this.pendingReceipt.task_id, this.pendingReceipt)
    }
    let flushed = 0; let lastResponse = null
    for (const body of [...this.pendingReceipts.values()]) {
      try {
        lastResponse = await this.sendReceiptWithRetry(body, { attempts: 2 })
        flushed += 1
      } catch (e) {
        this.log('receipt.flush_failed', { task_id: body.task_id, error: e.message })
      }
    }
    return { flushed: flushed > 0, response: lastResponse }
  }

  // V1.1：S4 任务在独立 worker_thread 中执行（同步执行器不阻塞其它任务的回执/轮询）。
  // V1.3：写操作（create/update/append）在主线程同步执行，绝不由超时终止打断提交临界区。
  // V1.4：读/搜索使用最多 N 个常驻 worker（每个执行器保留有界哈希/行索引缓存），任务串行复用；
  // 超时只终止该只读 worker 并替换，不会影响文件；写入仍绝不自动重试。
  _spawnS4Worker() {
    const worker = new WorkerThread(this.s4WorkerScript, { workerData: { executorConfig: this.s4ExecutorConfig }, resourceLimits: { maxOldGenerationSizeMb: 128 } })
    const entry = { worker, busy: true, job: null, alive: true, removed: false }
    worker.on('message', m => {
      if (!entry.alive) return
      const job = entry.job
      if (!job || job.settled) {
        if (m && m.ok === false && m.error?.code === 'EXECUTOR_INIT_FAILED') this._dropS4Worker(entry)
        return
      }
      if (m && m.id !== undefined && m.id !== job.id) return
      let out
      if (m && m.ok === true) out = m.out
      else out = { ok: false, op: job.op, error: (m && m.error) || { code: 'EXECUTOR_ERROR', message: 'worker returned invalid result' } }
      this._settleS4Job(entry, out)
    })
    worker.once('error', () => this._failS4Worker(entry, 'EXECUTOR_WORKER_ERROR'))
    worker.once('exit', code => {
      entry.alive = false
      this._removeS4Entry(entry)
      if (entry.job && !entry.job.settled) this._failS4Worker(entry, code === 0 ? 'EXECUTOR_EXITED' : 'EXECUTOR_EXITED', true)
      else this._serveS4Waiter()
    })
    try { worker.unref() } catch {}
    return entry
  }

  _removeS4Entry(entry) {
    if (entry.removed) return
    entry.removed = true
    const i = this._s4Pool.indexOf(entry)
    if (i >= 0) this._s4Pool.splice(i, 1)
  }

  _dropS4Worker(entry) {
    entry.alive = false
    this._removeS4Entry(entry)
    try { entry.worker.terminate().catch(() => {}) } catch {}
    this._serveS4Waiter()
  }

  _failS4Worker(entry, code, alreadyRemoved = false) {
    const job = entry.job
    entry.alive = false
    if (job && !job.settled) {
      job.settled = true
      if (job.timer) { try { clearTimeout(job.timer) } catch {} }
      entry.job = null
      job.resolve({ ok: false, op: job.op, error: { code, message: 'worker thread failed' } })
    }
    entry.busy = false
    if (!alreadyRemoved) {
      this._removeS4Entry(entry)
      try { entry.worker.terminate().catch(() => {}) } catch {}
    }
    this._serveS4Waiter()
  }

  _settleS4Job(entry, out) {
    const job = entry.job
    if (!job || job.settled) return
    job.settled = true
    if (job.timer) { try { clearTimeout(job.timer) } catch {} }
    entry.job = null
    entry.busy = false
    if (entry.alive) this._releaseS4Worker(entry)
    job.resolve(out)
  }

  _releaseS4Worker(entry) {
    if (this._s4PoolClosed || !entry.alive) return
    entry.busy = false
    // 放到数组尾部，下一次优先复用最近使用过的 worker（提高分页缓存命中率）。
    const i = this._s4Pool.indexOf(entry)
    if (i >= 0) { this._s4Pool.splice(i, 1); this._s4Pool.push(entry) }
    this._serveS4Waiter()
  }

  _serveS4Waiter() {
    if (this._s4PoolClosed) return
    while (this._s4Waiters.length > 0) {
      let entry = this._s4Pool.find(e => e.alive && !e.busy)
      if (!entry && this._s4Pool.length < this.s4MaxConcurrency) {
        try { entry = this._spawnS4Worker(); this._s4Pool.push(entry) } catch { entry = null }
      }
      if (!entry) return
      const waiter = this._s4Waiters.shift()
      entry.busy = true
      waiter(entry)
    }
  }

  _resetS4PoolIfScriptChanged() {
    if (this._s4PoolScript === this.s4WorkerScript) return
    const old = [...this._s4Pool]
    for (const e of old) {
      e.alive = false
      this._removeS4Entry(e)
      try { e.worker.terminate().catch(() => {}) } catch {}
    }
    this._s4Pool = []
    this._s4PoolClosed = false
    this._s4PoolScript = this.s4WorkerScript
  }

  _acquireS4Worker() {
    this._resetS4PoolIfScriptChanged()
    return new Promise((resolve, reject) => {
      if (this._s4PoolClosed) return reject(new Error('S4_POOL_CLOSED'))
      const idle = this._s4Pool.find(e => e.alive && !e.busy)
      if (idle) {
        idle.busy = true
        const i = this._s4Pool.indexOf(idle)
        if (i >= 0) { this._s4Pool.splice(i, 1); this._s4Pool.push(idle) }
        return resolve(idle)
      }
      if (this._s4Pool.length < this.s4MaxConcurrency) {
        try {
          const entry = this._spawnS4Worker()
          this._s4Pool.push(entry)
          return resolve(entry)
        } catch (e) {
          return reject(e)
        }
      }
      this._s4Waiters.push(resolve)
    })
  }

  async _runS4WorkerJob(op, args) {
    let entry
    try { entry = await this._acquireS4Worker() } catch { return this.s4Executor.execute(op, args) }
    return await new Promise(resolve => {
      const job = { id: ++this._s4JobSeq, op, settled: false, resolve, timer: null }
      entry.job = job
      entry.busy = true
      job.timer = setTimeout(() => {
        if (job.settled) return
        job.settled = true
        entry.job = null
        entry.busy = false
        this._dropS4Worker(entry)
        resolve({ ok: false, op, error: { code: 'EXECUTOR_TIMEOUT', message: 'task execution timed out' } })
      }, this.s4TaskTimeoutMs)
      try {
        entry.worker.postMessage({ id: job.id, op, args })
      } catch {
        if (!job.settled) {
          job.settled = true
          if (job.timer) { try { clearTimeout(job.timer) } catch {} }
          entry.job = null
          entry.busy = false
          this._dropS4Worker(entry)
          resolve({ ok: false, op, error: { code: 'EXECUTOR_POST_FAILED', message: 'worker postMessage failed' } })
        }
      }
    })
  }

  shutdownS4Workers() {
    this._s4PoolClosed = true
    for (const e of [...this._s4Pool]) {
      e.alive = false
      if (e.job && !e.job.settled) {
        e.job.settled = true
        if (e.job.timer) { try { clearTimeout(e.job.timer) } catch {} }
        e.job.resolve({ ok: false, op: e.job.op, error: { code: 'EXECUTOR_SHUTDOWN', message: 'agent shutting down' } })
      }
      try { e.worker.terminate().catch(() => {}) } catch {}
    }
    this._s4Pool = []
    this._s4Waiters = []
  }

  async _executeS4(op, args) {
    if (!this.s4Executor) throw new Error('S4_NOT_ENABLED')
    // 写入绝不由 worker 超时或异常终止打断：固定在主线程同步完成。
    if (op === 'create' || op === 'update' || op === 'append') return this.s4Executor.execute(op, args)
    if (!this.s4WorkerScript || this.s4MaxConcurrency <= 1) return this.s4Executor.execute(op, args)
    return await this._runS4WorkerJob(op, args)
  }

  async pollOnce() {
    if (this.deadlineReached()) {
      this.log('poll.skipped_deadline', { deadline_at_ms: this.deadlineAtMs, cleanup_at_ms: this.cleanupAtMs })
      return { stopped: true, reason: 'WINDOW_DEADLINE', deadline_reached: true }
    }
    this.stats.polls += 1
    await this.restorePendingReceipt()
    await this.flushPendingReceipt()
    const pollBody = { device_id: this.deviceId }
    if (this.s3PollWaitMs > 0) pollBody.wait_ms = this.s3PollWaitMs
    const poll = await this.signedPost('/v1/device/poll', pollBody, { timeoutMs: this.s3PollWaitMs > 0 ? this.s3PollWaitMs + 8000 : REQUEST_TIMEOUT_MS })
    this.backoff.reset()
    if (!poll.task) {
      this.log('poll.idle', { in_flight: !!poll.in_flight, poll_after_ms: poll.poll_after_ms, long_poll_ms: poll.long_poll_ms || 0 })
      return { idle: true, in_flight: !!poll.in_flight, pollAfterMs: poll.poll_after_ms || 15000, longPollMs: Number(poll.long_poll_ms) || 0 }
    }
    const task = poll.task
    // 本地任务结构校验：只有合法 backend_ping 任务才允许 enter start/receipt 流程；
    // 防止畸形/被篡改的响应诱导设备对非授权任务调用 start 或执行。
    const rejected = validatePolledTask(task, this.deviceId, this.now(), { s4Enabled: this.s4Enabled })
    if (rejected) {
      this.stats.rejected_tasks += 1
      this.log('task.rejected_local', { task_id: typeof task?.task_id === 'string' ? task.task_id : null, reason: rejected })
      return { idle: true, rejected: true, error: rejected, pollAfterMs: poll.poll_after_ms || 15000 }
    }
    if (this.deadlineReached()) {
      this.log('task.abandoned_at_deadline', { task_id: task.task_id })
      return { stopped: true, reason: 'WINDOW_DEADLINE', executed: false, taskId: task.task_id, pollAfterMs: poll.poll_after_ms || 15000 }
    }
    this.stats.tasks += 1
    this.log('task.received', { task_id: task.task_id, tool: task.tool, lease_expires_at: task.lease_expires_at })
    try {
      await this.signedPost('/v1/device/start', { task_id: task.task_id, lease_id: task.lease_id })
    } catch (e) {
      // 未成功进入 running：不执行任务，等待租约过期转 unknown 或服务端状态裁决。
      this.log('task.start_rejected', { task_id: task.task_id, error: e.message })
      return { idle: false, executed: false, error: e.message, pollAfterMs: poll.poll_after_ms || 15000 }
    }
    let receipt
    try {
      if (task.tool === 'backend_ping') {
        const result = executeBackendPing(task, { now: this.now })
        receipt = await this.buildReceipt(task, 'success', result)
      } else {
        const pv = validateS4TaskPayload(task.tool, task.payload)
        if (!pv.ok) throw new Error(pv.error)
        const out = this.s4Executor.execute(pv.normalized.op, pv.normalized.args)
        if (!out.ok) {
          const code = ('S4_' + String(out.error?.code || 'REJECTED')).replace(/[^A-Z0-9_]/g, '_').slice(0, 64)
          receipt = await this.buildReceipt(task, 'failed', null, code)
        } else {
          const result = { task_id: task.task_id, tool: task.tool, output: out }
          const rv = validateS4Result(task.tool, result, task.task_id)
          if (!rv.ok) throw new Error(rv.error)
          receipt = await this.buildReceipt(task, 'success', result)
        }
      }
    } catch (e) {
      const fallback = task.tool === 'backend_ping' ? 'BACKEND_PING_FAILED' : 'S4_EXECUTION_FAILED'
      receipt = await this.buildReceipt(task, 'failed', null, fallback)
    }
    try {
      const res = await this.sendReceiptWithRetry(receipt)
      this.log('task.receipt_accepted', { task_id: task.task_id, state: res.state, duplicate: !!res.duplicate, reconciled: !!res.reconciled })
      return { idle: false, executed: true, state: res.state, taskId: task.task_id, pollAfterMs: poll.poll_after_ms || 15000, longPollMs: Number(poll.long_poll_ms) || 0 }
    } catch (e) {
      this.log('task.receipt_pending', { task_id: task.task_id, error: e.message })
      return { idle: false, executed: true, state: 'receipt_pending', taskId: task.task_id, error: e.message, pollAfterMs: poll.poll_after_ms || 15000, longPollMs: Number(poll.long_poll_ms) || 0 }
    }
  }

  // V1.1：并发执行单个任务（独立开始/执行/回执，互不共享状态）。
  async _runTaskConcurrent(task) {
    let receipt
    try {
      await this.signedPost('/v1/device/start', { task_id: task.task_id, lease_id: task.lease_id })
    } catch (e) {
      // 未成功进入 running：不执行任务，等待租约过期转 unknown 或服务端状态裁决。
      this.log('task.start_rejected', { task_id: task.task_id, error: e.message })
      return { state: 'start_rejected', taskId: task.task_id, error: e.message }
    }
    try {
      if (task.tool === 'backend_ping') {
        receipt = await this.buildReceipt(task, 'success', executeBackendPing(task, { now: this.now }))
      } else {
        const pv = validateS4TaskPayload(task.tool, task.payload)
        if (!pv.ok) throw new Error(pv.error)
        const out = await this._executeS4(pv.normalized.op, pv.normalized.args)
        if (!out.ok) {
          const code = ('S4_' + String(out.error?.code || 'REJECTED')).replace(/[^A-Z0-9_]/g, '_').slice(0, 64)
          receipt = await this.buildReceipt(task, 'failed', null, code)
        } else {
          const result = { task_id: task.task_id, tool: task.tool, output: out }
          const rv = validateS4Result(task.tool, result, task.task_id)
          if (!rv.ok) throw new Error(rv.error)
          receipt = await this.buildReceipt(task, 'success', result)
        }
      }
    } catch (e) {
      const fallback = task.tool === 'backend_ping' ? 'BACKEND_PING_FAILED' : 'S4_EXECUTION_FAILED'
      receipt = await this.buildReceipt(task, 'failed', null, fallback)
    }
    try {
      const res = await this.sendReceiptWithRetry(receipt)
      this.log('task.receipt_accepted', { task_id: task.task_id, state: res.state, duplicate: !!res.duplicate, reconciled: !!res.reconciled })
      return { state: res.state, taskId: task.task_id }
    } catch (e) {
      this.log('task.receipt_pending', { task_id: task.task_id, error: e.message })
      return { state: 'receipt_pending', taskId: task.task_id, error: e.message }
    }
  }

  // V1.1 多会话并发主循环：
  // - 每次轮询上报自身槽位数 concurrency；服务端按剩余槽位一次下发多个独立任务。
  // - 槽位已满时不向服务端发轮询，仅等待任一任务结束释放槽位（不增加请求频率/免费额度消耗）。
  // - 空闲时仍按服务端 poll_after_ms（默认 30s）退避，与 V1.0 请求量一致。
  async runLoopConcurrent({ signal, maxCycles = Infinity } = {}) {
    const N = this.s4MaxConcurrency
    let cycles = 0
    let timer = null
    const active = new Map()
    const armWatchdog = () => {
      if (timer) return
      const wait = Math.min(this.timeUntilCleanupMs(), 0x7fffffff)
      timer = this._setTimeout(() => {
        timer = null
        this.cleanupOnDeadline('WINDOW_DEADLINE').catch(() => {})
      }, wait)
    }
    const launch = task => {
      const p = this._runTaskConcurrent(task).catch(e => ({ state: 'error', taskId: task.task_id, error: e.message })).finally(() => { active.delete(task.task_id) })
      active.set(task.task_id, p)
    }
    try {
      while (cycles < maxCycles && !signal?.aborted) {
        if (this.deadlineReached()) {
          await this.cleanupOnDeadline('WINDOW_DEADLINE')
          return { stopped: true, reason: 'WINDOW_DEADLINE', cycles, cleaned_up: true, stats: this.stats }
        }
        armWatchdog()
        cycles += 1
        try {
          if (active.size < N) {
            await this.restorePendingReceipt()
            await this.flushPendingReceipt()
            this.stats.polls += 1
            const pollBody = { device_id: this.deviceId, concurrency: N }
            if (this.s3PollWaitMs > 0) pollBody.wait_ms = this.s3PollWaitMs
            const poll = await this.signedPost('/v1/device/poll', pollBody, { timeoutMs: this.s3PollWaitMs > 0 ? this.s3PollWaitMs + 8000 : REQUEST_TIMEOUT_MS })
            this.backoff.reset()
            const longPollActive = Number(poll.long_poll_ms) > 0
            const batch = Array.isArray(poll.tasks) ? poll.tasks : (poll.task ? [poll.task] : [])
            let accepted = 0
            for (const task of batch) {
              if (active.size >= N) break
              const rejected = validatePolledTask(task, this.deviceId, this.now(), { s4Enabled: this.s4Enabled })
              if (rejected) {
                this.stats.rejected_tasks += 1
                this.log('task.rejected_local', { task_id: typeof task?.task_id === 'string' ? task.task_id : null, reason: rejected })
                continue
              }
              if (this.deadlineReached()) {
                this.log('task.abandoned_at_deadline', { task_id: task.task_id })
                continue
              }
              this.stats.tasks += 1
              this.log('task.received', { task_id: task.task_id, tool: task.tool, lease_expires_at: task.lease_expires_at, concurrency: N })
              launch(task)
              accepted += 1
            }
            if (batch.length === 0) {
              this.log('poll.idle', { in_flight: !!poll.in_flight, active: active.size, queued: Number.isSafeInteger(poll.queued_tasks) ? poll.queued_tasks : null, poll_after_ms: poll.poll_after_ms, long_poll_ms: poll.long_poll_ms || 0 })
            }
            let base
            if (longPollActive) {
              // 服务端支持长轮询：空返回后立即重新进入下一次长轮询（单次请求已占用等待窗口，不增加请求数）。
              base = active.size >= N ? 100 : 80
            } else if (active.size >= N) base = 1000
            else if (accepted > 0) base = 800
            else if (poll.in_flight === true) base = Math.max(1000, Math.min(5000, poll.poll_after_ms || 1500))
            else base = Math.max(5000, Math.min(120000, poll.poll_after_ms || 15000))
            const jittered = Math.round(base * (0.9 + 0.2 * this.random()))
            const wait = Math.min(jittered, this.timeUntilCleanupMs())
            if (wait > 0) await this.sleep(wait)
          } else {
            // 槽位已满：不访问服务端，等任一任务完成或最多 1s 后再检查。
            await Promise.race([...active.values(), this.sleep(1000)])
          }
        } catch (e) {
          if (this.deadlineReached() || e.code === 'CLIENT_DEADLINE') {
            await this.cleanupOnDeadline('WINDOW_DEADLINE')
            return { stopped: true, reason: 'WINDOW_DEADLINE', cycles, cleaned_up: true, stats: this.stats }
          }
          this.stats.network_errors += 1
          const b = this.backoff.nextDelay()
          if (b.exhausted) {
            // 先等待已在执行任务发送回执（有界 10s），再由 runner 重启恢复连接。
            if (active.size > 0) await Promise.race([Promise.allSettled([...active.values()]), this.sleep(10000)])
            this.stats.safe_stops += 1
            this.log('safe_stop', { reason: b.reason, attempts: this.backoff.attempt })
            await this._cleanupOnce('SAFE_STOP')
            return { stopped: true, reason: b.reason, cycles, cleaned_up: true, stats: this.stats }
          }
          this.log('poll.retry', { attempt: b.attempt, delay_ms: b.delay_ms, error: e.message, status: e.status || null })
          const wait = Math.min(b.delay_ms, this.timeUntilCleanupMs())
          if (wait > 0) await this.sleep(wait)
        }
      }
      if (active.size > 0) await Promise.race([Promise.allSettled([...active.values()]), this.sleep(10000)])
      if (this.deadlineHit || this.deadlineReached()) {
        if (!this.cleanedUp) await this.cleanupOnDeadline('WINDOW_DEADLINE')
        return { stopped: true, reason: 'WINDOW_DEADLINE', cycles, cleaned_up: true, stats: this.stats }
      }
      return { stopped: !!signal?.aborted, cycles, stats: this.stats }
    } finally {
      if (timer) { try { this._clearTimeout(timer) } catch {} }
    }
  }

  async markOffline(reason = 'SHUTDOWN') {
    try {
      await this.signedPost('/v1/device/offline', { device_id: this.deviceId, reason }, { timeoutMs: 2500, cleanup: true })
      this.log('device.offline_reported', { reason })
      return true
    } catch (e) {
      this.log('device.offline_report_failed', { error: e.message })
      return false
    }
  }

  async runLoop({ signal, maxCycles = Infinity } = {}) {
    if (this.s4MaxConcurrency > 1) return this.runLoopConcurrent({ signal, maxCycles })
    let cycles = 0
    let timer = null
    const armWatchdog = () => {
      if (timer) return
      const wait = Math.min(this.timeUntilCleanupMs(), 0x7fffffff)
      timer = this._setTimeout(() => {
        timer = null
        this.cleanupOnDeadline('WINDOW_DEADLINE').catch(() => {})
      }, wait)
    }
    try {
      while (cycles < maxCycles && !signal?.aborted) {
        if (this.deadlineReached()) {
          await this.cleanupOnDeadline('WINDOW_DEADLINE')
          return { stopped: true, reason: 'WINDOW_DEADLINE', cycles, cleaned_up: true, stats: this.stats }
        }
        armWatchdog()
        cycles += 1
        try {
          const r = await this.pollOnce()
          if (r?.stopped && r.reason === 'WINDOW_DEADLINE') {
            await this.cleanupOnDeadline('WINDOW_DEADLINE')
            return { stopped: true, reason: 'WINDOW_DEADLINE', cycles, cleaned_up: true, stats: this.stats }
          }
          // V1.0：刚执行完一个任务时立即快速再轮询（~1.2s），使排队任务快速排空；
          // V1.4：服务端支持长轮询时空返回后立即重新进入长轮询（单次请求等待窗口，不增加空闲请求数）。
          const busy = r?.executed === true
          const longPollActive = Number(r?.longPollMs) > 0
          const base = longPollActive ? 80 : (busy ? 1200 : Math.max(5000, Math.min(120000, r.pollAfterMs || 15000)))
          // 正常轮询加 ±10% 抖动，避免多设备同步尖峰；预算紧张时服务端已提高基准间隔。
          const jittered = Math.round(base * (0.9 + 0.2 * this.random()))
          // 等待时间不得超过客户端清理截止，防止在截止后仍在 sleep。
          const wait = Math.min(jittered, this.timeUntilCleanupMs())
          if (wait > 0) await this.sleep(wait)
        } catch (e) {
          if (this.deadlineReached() || e.code === 'CLIENT_DEADLINE') {
            await this.cleanupOnDeadline('WINDOW_DEADLINE')
            return { stopped: true, reason: 'WINDOW_DEADLINE', cycles, cleaned_up: true, stats: this.stats }
          }
          this.stats.network_errors += 1
          const b = this.backoff.nextDelay()
          if (b.exhausted) {
            this.stats.safe_stops += 1
            this.log('safe_stop', { reason: b.reason, attempts: this.backoff.attempt })
            await this._cleanupOnce('SAFE_STOP')
            return { stopped: true, reason: b.reason, cycles, cleaned_up: true, stats: this.stats }
          }
          this.log('poll.retry', { attempt: b.attempt, delay_ms: b.delay_ms, error: e.message, status: e.status || null })
          const wait = Math.min(b.delay_ms, this.timeUntilCleanupMs())
          if (wait > 0) await this.sleep(wait)
        }
      }
      if (this.deadlineHit || this.deadlineReached()) {
        if (!this.cleanedUp) await this.cleanupOnDeadline('WINDOW_DEADLINE')
        return { stopped: true, reason: 'WINDOW_DEADLINE', cycles, cleaned_up: true, stats: this.stats }
      }
      return { stopped: !!signal?.aborted, cycles, stats: this.stats }
    } finally {
      if (timer) { try { this._clearTimeout(timer) } catch {} }
    }
  }
}

async function main() {
  const argv = process.argv.slice(2)
  const once = argv.includes('--once')
  const allowLoopback = argv.includes('--allow-insecure-loopback')
  const relayUrl = process.env.S3_RELAY_URL
  const deviceId = process.env.S3_DEVICE_ID
  const keyFile = process.env.S3_PRIVATE_KEY_FILE
  let privateKeyHex = process.env.S3_PRIVATE_KEY_HEX
  let keyVersion = Number(process.env.S3_KEY_VERSION || 1)
  if (!relayUrl || !deviceId) throw new Error('S3_RELAY_URL and S3_DEVICE_ID are required')
  if (keyFile) {
    const id = loadIdentity(keyFile)
    if (id.device_id !== deviceId) throw new Error('IDENTITY_DEVICE_MISMATCH')
    privateKeyHex = id.private_key_hex
    keyVersion = Number(id.key_version || keyVersion)
  }
  if (!privateKeyHex) throw new Error('S3_PRIVATE_KEY_FILE or S3_PRIVATE_KEY_HEX is required')
  const rawDeadline = process.env.S3_WINDOW_DEADLINE_MS
  // V1.0：S3_WINDOW_DEADLINE_MS=0 表示长期常驻运行（无窗口截止）；非零仍为绝对 Unix 毫秒截止。
  let absoluteDeadlineMs
  if (String(rawDeadline) === '0') {
    absoluteDeadlineMs = Number.MAX_SAFE_INTEGER
  } else {
    absoluteDeadlineMs = Number(rawDeadline)
    if (!rawDeadline || !Number.isSafeInteger(absoluteDeadlineMs) || absoluteDeadlineMs <= 0) {
      throw new Error('S3_WINDOW_DEADLINE_MS is required (Unix epoch milliseconds, or 0 for long-running mode)')
    }
  }
  const maxRuntimeMs = process.env.S3_MAX_RUNTIME_MS === undefined
    ? (String(rawDeadline) === '0' ? 10 * 365 * 24 * 3600 * 1000 : DEFAULT_MAX_RUNTIME_MS)
    : Number(process.env.S3_MAX_RUNTIME_MS)
  const cleanupLeadMs = process.env.S3_CLEANUP_LEAD_MS === undefined ? DEFAULT_CLEANUP_LEAD_MS : Number(process.env.S3_CLEANUP_LEAD_MS)
  const receiptFile = process.env.S3_PENDING_RECEIPT_FILE
  const receiptStore = receiptFile ? new JsonFileReceiptStore(receiptFile) : null
  const s4Enabled = process.env.S4_FILE_OPS_ENABLED === 'yes'
  const splitRoots = v => typeof v === 'string' && v.length ? v.split(';').filter(Boolean) : []
  const s4ReadRoots = splitRoots(process.env.S4_READ_ROOTS)
  const s4WriteRoots = splitRoots(process.env.S4_WRITE_ROOTS)
  const s4Limits = {
    maxReadBytes: Number(process.env.S4_MAX_READ_BYTES || S4_LIMITS.maxReadBytes),
    maxWriteBytes: Number(process.env.S4_MAX_WRITE_BYTES || S4_LIMITS.maxTextBytes),
    maxSearchResults: Number(process.env.S4_MAX_SEARCH_RESULTS || 50),
    maxScanBytes: Number(process.env.S4_MAX_SCAN_BYTES || 1048576),
    maxPageBytes: Number(process.env.S4_MAX_PAGE_BYTES || S4_LIMITS.maxPageBytes),
    maxPagedFileBytes: Number(process.env.S4_MAX_PAGED_FILE_BYTES || S4_LIMITS.maxPagedFileBytes),
    maxBatchContentBytes: Number(process.env.S4_MAX_BATCH_CONTENT_BYTES || S4_LIMITS.maxBatchContentBytes),
    batchDefaultBytesPerFile: Number(process.env.S4_BATCH_DEFAULT_BYTES_PER_FILE || S4_LIMITS.batchDefaultBytesPerFile)
  }
  const s4AuditFile = process.env.S4_AUDIT_FILE || null
  const s4HistoryDir = process.env.S4_HISTORY_DIR || null
  const s4ProtectedDirs = splitRoots(process.env.S4_PROTECTED_DIRS)
  // V1.1：并发槽位（1..8；默认 1 保持 V1.0 串行行为）；S4 任务在独立 worker_thread 中执行。
  const s4MaxConcurrency = Number(process.env.S4_MAX_CONCURRENCY || 1)
  const s4WorkerScript = process.env.S4_EXECUTOR_WORKER || null
  const s4TaskTimeoutMs = Number(process.env.S4_TASK_TIMEOUT_MS || 20000)
  // V1.4 长轮询：默认 25s（与 Relay MAX_DEVICE_WAIT_MS 一致，空闲约 3456 次/日，给设备 5000/日留出任务余量）；
  // 旧 Relay 不识别 wait_ms 时会立刻返回且不回传 long_poll_ms，设备端自动退回原 30s 退避，不会高频空转。
  const rawPollWait = process.env.S3_POLL_WAIT_MS
  const s3PollWaitMs = rawPollWait === undefined || rawPollWait === '' ? 25000 : Number(rawPollWait)
  const agent = new DeviceAgent({
    relayUrl, deviceId, privateKeyHex, keyVersion, allowInsecureLoopback: allowLoopback,
    absoluteDeadlineMs, maxRuntimeMs, cleanupLeadMs, receiptStore,
    s4Enabled, s4ReadRoots, s4WriteRoots, s4Limits, s4AuditFile, s4HistoryDir, s4ProtectedDirs,
    s4MaxConcurrency, s4WorkerScript, s4TaskTimeoutMs, s3PollWaitMs,
    logger: line => console.log(line)
  })
  if (once) {
    try {
      const r = await agent.pollOnce()
      if (r?.stopped) await agent.cleanupOnDeadline('WINDOW_DEADLINE')
      else await agent.markOffline('ONCE_DONE')
      console.log(JSON.stringify({ ok: true, once: true, result: r }))
    } catch (e) {
      const b = agent.backoff.nextDelay()
      console.log(JSON.stringify({ ok: false, once: true, error: e.message, retry_delay_ms: b.delay_ms, exhausted: b.exhausted }))
      process.exitCode = 2
    }
    return
  }
  const ac = new AbortController()
  const stop = async sig => {
    if (ac.signal.aborted) return
    ac.abort()
    agent.shutdownS4Workers()
    await agent.markOffline('SIG_' + sig).catch(() => {})
    process.exit(0)
  }
  process.on('SIGINT', () => stop('INT'))
  process.on('SIGTERM', () => stop('TERM'))
  const r = await agent.runLoop({ signal: ac.signal })
  if (!agent.cleanedUp) await agent.markOffline('LOOP_EXIT')
  console.log(JSON.stringify({ ok: true, loop_result: r }))
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(e => { console.error(JSON.stringify({ ok: false, error: e.message })); process.exit(1) })
}
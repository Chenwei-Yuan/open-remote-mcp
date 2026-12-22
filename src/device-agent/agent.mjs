// Device agent: signed outbound HTTPS polling, lease/receipt handling, bounded backoff.
// Executes backend_ping and the allow-listed structured file operations (s4_*).
// No shell, no arbitrary commands, no arbitrary URL input; never logs keys or signatures.
import crypto from 'node:crypto'
import fsp from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  sha256Hex, signEd25519, canonicalRequest, receiptMessage
} from '../relay/protocol.mjs'
import { loadIdentity } from './identity.mjs'
import { S4FileExecutor } from '../file-executor/s4_executor.mjs'
import { S4_TOOL_OPS, validateS4TaskPayload, validateS4Result } from '../relay/s4_task_schema.mjs'

const VERSION = 's3-device-v1'
const MAX_RESPONSE_BYTES = 16384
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
    s4HistoryDir = null, s4ProtectedDirs = []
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
      auditFile: s4AuditFile,
      historyDir: s4HistoryDir || null,
      protectedDirs: Array.isArray(s4ProtectedDirs) ? s4ProtectedDirs : []
    }) : null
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

  async _setPendingReceipt(receiptBody) {
    this.pendingReceipt = receiptBody
    if (!this.receiptStore) return
    try {
      if (receiptBody) await this.receiptStore.save(receiptBody)
      else await this.receiptStore.clear()
    } catch (e) {
      this.log('receipt_store.error', { error: e.message })
    }
  }

  async restorePendingReceipt() {
    if (this._receiptRestored || !this.receiptStore) return
    this._receiptRestored = true
    try {
      const saved = await this.receiptStore.load()
      if (!saved) return
      if (!isValidStoredReceipt(saved)) {
        this.log('receipt_store.corrupt_cleared', {})
        await this.receiptStore.clear()
        return
      }
      if (!this.pendingReceipt) {
        this.pendingReceipt = saved
        this.log('receipt_store.restored', { task_id: saved.task_id })
      }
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
        await this._setPendingReceipt(null)
        this.stats.receipts_ok += 1
        return r
      } catch (e) {
        lastErr = e
        // 4xx（除 429）表示签名/状态冲突，重试无意义；同时清除本地持久回执，避免阻塞后续任务。
        if (e.status && e.status !== 429 && e.status < 500) {
          await this._setPendingReceipt(null)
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
    await this._setPendingReceipt(receiptBody)
    throw lastErr || new Error('RECEIPT_SEND_FAILED')
  }

  async flushPendingReceipt() {
    if (!this.pendingReceipt) return { flushed: false }
    const r = await this.sendReceiptWithRetry(this.pendingReceipt, { attempts: 2 })
    return { flushed: true, response: r }
  }

  async pollOnce() {
    if (this.deadlineReached()) {
      this.log('poll.skipped_deadline', { deadline_at_ms: this.deadlineAtMs, cleanup_at_ms: this.cleanupAtMs })
      return { stopped: true, reason: 'WINDOW_DEADLINE', deadline_reached: true }
    }
    this.stats.polls += 1
    await this.restorePendingReceipt()
    await this.flushPendingReceipt()
    const poll = await this.signedPost('/v1/device/poll', { device_id: this.deviceId })
    this.backoff.reset()
    if (!poll.task) {
      this.log('poll.idle', { in_flight: !!poll.in_flight, poll_after_ms: poll.poll_after_ms })
      return { idle: true, in_flight: !!poll.in_flight, pollAfterMs: poll.poll_after_ms || 15000 }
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
      return { idle: false, executed: true, state: res.state, taskId: task.task_id, pollAfterMs: poll.poll_after_ms || 15000 }
    } catch (e) {
      this.log('task.receipt_pending', { task_id: task.task_id, error: e.message })
      return { idle: false, executed: true, state: 'receipt_pending', taskId: task.task_id, error: e.message, pollAfterMs: poll.poll_after_ms || 15000 }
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
          // V1.0：刚执行完一个任务时立即快速再轮询（~1.2s），使排队任务快速排空；空闲时仍按服务端 poll_after_ms（默认 30s）退避。
          const busy = r?.executed === true
          const base = busy ? 1200 : Math.max(5000, Math.min(120000, r.pollAfterMs || 15000))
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
    maxReadBytes: Number(process.env.S4_MAX_READ_BYTES || 16384),
    maxWriteBytes: Number(process.env.S4_MAX_WRITE_BYTES || 16384),
    maxSearchResults: Number(process.env.S4_MAX_SEARCH_RESULTS || 50),
    maxScanBytes: Number(process.env.S4_MAX_SCAN_BYTES || 1048576)
  }
  const s4AuditFile = process.env.S4_AUDIT_FILE || null
  const s4HistoryDir = process.env.S4_HISTORY_DIR || null
  const s4ProtectedDirs = splitRoots(process.env.S4_PROTECTED_DIRS)
  const agent = new DeviceAgent({
    relayUrl, deviceId, privateKeyHex, keyVersion, allowInsecureLoopback: allowLoopback,
    absoluteDeadlineMs, maxRuntimeMs, cleanupLeadMs, receiptStore,
    s4Enabled, s4ReadRoots, s4WriteRoots, s4Limits, s4AuditFile, s4HistoryDir, s4ProtectedDirs,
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
// S3 长期通信 Worker + SQLite Durable Object（单协调器、持久任务状态机、预算与身份）。
// 安全边界：本 Worker 只接受 backend_ping 合成任务；不提供文件、shell、URL 参数。
// 部署前默认关闭：wrangler.toml 中 RELAY_ENABLED="no"；经董事长批准后才可改为 "yes"。

import { DurableObject } from 'cloudflare:workers'
import {
  STATES, isState, isTerminal, canTransition, receiptSourceAllowed, leaseExpiryTarget
} from './state_machine.mjs'
import {
  bytesToHex, hexToBytes, sha256Hex, canonicalRequest, receiptMessage, verifyEd25519
} from './protocol.mjs'
import { limitsFromEnv, utcDay, utcMinute, adaptivePollMs, budgetRatio, pressureFromRatio, FREE_PLATFORM } from './budget_rules.mjs'
import { S4_TOOL_OPS, S4_LIMITS, validateS4TaskPayload, validateS4Result } from './s4_task_schema.mjs'

const VERSION = '1.5.1'
const MAX_BODY_BYTES = 8192
const MAX_TASK_TTL_SECONDS = 900
const DEFAULT_TASK_TTL_SECONDS = 90
const LEASE_MS = 30000
const ONLINE_WINDOW_MS_DEFAULT = 180000
const MAX_INFLIGHT_PER_AGENT = 50
const MAX_INFLIGHT_PER_DEVICE = 20
// V1.1 多会话并发：单台设备同时执行的任务上限（受部署环境变量与设备上报槽位双重限制）。
const MAX_DEVICE_CONCURRENCY_CAP = 8
const POLL_BATCH_MAX = 8
// V1.4：单轮同步等待与设备长轮询的上限（每次请求只计一次预算；等待循环不重复消耗额度）。
const MAX_AGENT_WAIT_MS = 15000
const MAX_DEVICE_WAIT_MS = 25000
const CLOCK_TOLERANCE_MS = 120000
const CLOCK_ROLLBACK_MS = 300000
const HEX88_RE = /^[a-f0-9]{88}$/
const HEX128_RE = /^[a-f0-9]{128}$/
const NONCE_RE = /^[a-f0-9]{16,64}$/
const DEVICE_ID_RE = /^[a-z0-9][a-z0-9-]{2,39}$/
const AGENT_ID_RE = /^[a-z0-9][a-z0-9-]{2,39}$/
const TASK_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const REQ_ID_RE = /^[A-Za-z0-9_-]{8,64}$/
const NONCE_ARG_RE = /^[A-Za-z0-9_-]{0,64}$/
const ERROR_CODE_RE = /^[A-Z0-9_]{1,64}$/

const enc = new TextEncoder()

function json(status, obj, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...headers
    }
  })
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

function safeInt(v) {
  return Number.isSafeInteger(v) && v >= 0
}

function byteLength(str) {
  return enc.encode(str).length
}

// S3.1 固定绝对截止：服务端按自己的时钟拒绝截止后的所有业务请求；管理员仅保留清理路径。
const CLEANUP_ADMIN_PATHS = new Set([
  '/v1/admin/revoke-device',
  '/v1/admin/revoke-agent',
  '/v1/admin/emergency-stop',
  '/v1/admin/budget-status',
  '/v1/admin/overview',
  '/v1/admin/audit'
])

function isCleanupAdminPath(path) {
  return CLEANUP_ADMIN_PATHS.has(path)
}

function parseWindowDeadline(env) {
  const n = Number(env.WINDOW_DEADLINE_MS)
  return Number.isSafeInteger(n) && n > 0 ? n : null
}

function resolveRequestNow(request, env) {
  if (env.TEST_MODE === 'yes') {
    const h = request.headers.get('x-s3-test-now')
    if (h !== null && /^\d{10,16}$/.test(h)) {
      const n = Number(h)
      if (Number.isSafeInteger(n)) return n
    }
  }
  return Date.now()
}

function windowGate(env, path, now) {
  const deadline = parseWindowDeadline(env)
  const cleanup = isCleanupAdminPath(path)
  if (deadline === null) {
    if (cleanup) return { ok: true, deadline: null }
    return { ok: false, status: 503, body: { ok: false, error: 'WINDOW_NOT_CONFIGURED', message: 'Fixed absolute test window deadline is not configured' } }
  }
  if (now >= deadline) {
    if (cleanup) return { ok: true, deadline, closed: true }
    return { ok: false, status: 503, body: { ok: false, error: 'WINDOW_CLOSED', message: 'Approved short public window has ended', deadline_ms: deadline, server_time: now } }
  }
  return { ok: true, deadline, closed: false }
}

function classifyRelayLayer(status, code) {
  if (/BUDGET|RATE_LIMIT/.test(code)) return 'relay.budget'
  if (/UNAUTHORIZED|REPLAY|BAD_RECEIPT|ROLE_MISMATCH/.test(code)) return 'relay.auth'
  if (/^DEVICE_|DEVICE_NOT/.test(code)) return 'relay.device'
  if (/^TASK_|CANCEL_|RECEIPT_|LEASE_|RESULT_|ILLEGAL_TRANSITION/.test(code)) return 'relay.task'
  if (status >= 500) return 'relay.internal'
  return 'relay.request'
}

function classifyDoException(err) {
  const msg = String(err?.message || err || '')
  if (/Exceeded allowed rows read/i.test(msg)) {
    return {
      status: 503, error: 'RELAY_DO_ROWS_READ_LIMIT', error_code: 'DO_ROWS_READ_LIMIT',
      layer: 'relay.durable_object', retryable: true, retry_after_ms: 60000,
      message: 'Relay Durable Object free-tier rows-read quota is exhausted; retry after the UTC daily reset'
    }
  }
  if (/Durable Object|storage|SQLITE|internal error/i.test(msg)) {
    return {
      status: 503, error: 'RELAY_DO_UNAVAILABLE', error_code: 'DO_PLATFORM_ERROR',
      layer: 'relay.durable_object', retryable: true, retry_after_ms: 5000,
      message: 'Relay Durable Object is temporarily unavailable'
    }
  }
  return {
    status: 500, error: 'RELAY_INTERNAL_ERROR', error_code: 'RELAY_INTERNAL_ERROR',
    layer: 'relay.durable_object', retryable: true, retry_after_ms: 5000,
    message: 'Relay internal error'
  }
}

function structuredErrorJson(status, code, layer, requestId, headers = {}, extra = {}) {
  const { compact_diagnostic: compactDiagnostic, ...restExtra } = extra
  const retryable = restExtra.retryable !== undefined ? restExtra.retryable : (status === 429 || status === 408 || status >= 500)
  const retryAfterMs = restExtra.retry_after_ms !== undefined ? restExtra.retry_after_ms
    : retryable ? (status === 429 ? 60000 : 5000) : 0
  const errorText = compactDiagnostic === true
    ? `${code} layer=${layer} error_code=${code} http_status=${status} request_id=${requestId} retryable=${retryable} retry_after_ms=${retryAfterMs}`
    : (restExtra.error || code)
  const body = {
    ok: false,
    ...restExtra,
    error: errorText,
    error_code: code,
    layer,
    http_status: status,
    request_id: requestId,
    retryable,
    retry_after_ms: retryAfterMs
  }
  const outHeaders = { ...headers, 'x-request-id': requestId }
  if (retryable && retryAfterMs > 0) outHeaders['retry-after'] = String(Math.max(1, Math.ceil(retryAfterMs / 1000)))
  return json(status, body, outHeaders)
}

export default {
  async fetch(request, env) {
    const requestId = crypto.randomUUID()
    const url = new URL(request.url)
    if (request.method === 'GET' && url.pathname === '/health') {
      const now = resolveRequestNow(request, env)
      const deadline = parseWindowDeadline(env)
      return json(200, { ok: true, service: 's3-mcp-relay', version: VERSION, time: now, relay_enabled: env.RELAY_ENABLED === 'yes', window_configured: deadline !== null, window_closed: deadline !== null && now >= deadline }, { 'x-request-id': requestId })
    }
    // 部署防误触开关：未审批前 Worker 不转发到 Durable Object。
    if (env.RELAY_ENABLED !== 'yes') {
      return structuredErrorJson(503, 'RELAY_DISABLED', 'relay.worker', requestId, {}, { message: 'S3 relay is disabled until approved deployment', retryable: false, retry_after_ms: 0 })
    }
    // S3.1 固定绝对截止在 Worker 入口拦截，避免截止后的请求写入 DO/预算行。
    const now = resolveRequestNow(request, env)
    const gate = windowGate(env, url.pathname, now)
    if (!gate.ok) {
      return structuredErrorJson(gate.status, gate.body.error || 'WINDOW_REJECTED', 'relay.worker', requestId, {}, { ...gate.body, retryable: false, retry_after_ms: 0 })
    }
    const id = env.COORDINATOR.idFromName('s3-global-v1')
    const doRequest = new Request(request, { headers: (() => { const h = new Headers(request.headers); h.set('x-s3-request-id', requestId); return h })() })
    // V1.5.1：DO 构造/平台异常在 Worker 边界转成脱敏结构化 JSON，避免客户端只看到无信息的 HTTP 500 HTML。
    try {
      const upstream = await env.COORDINATOR.get(id).fetch(doRequest)
      const headers = new Headers(upstream.headers)
      headers.set('x-request-id', requestId)
      return new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers })
    } catch (err) {
      const info = classifyDoException(err)
      console.error('relay_do_exception', JSON.stringify({ request_id: requestId, path: url.pathname, error_code: info.error_code, message: String(err?.message || '').slice(0, 300) }))
      return structuredErrorJson(info.status, info.error_code, info.layer, requestId, {}, { ...info, compact_diagnostic: true })
    }
  }
}

export class Coordinator extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env)
    this.ctx = ctx
    this.env = env
    this.sql = ctx.storage.sql
    // V1.4：当前持有长轮询 /device/poll 的等待者；仅进程内状态，不写存储、不额外消耗预算。
    this._waitingPollers = new Map()
    // V1.5.1：事件驱动等待队列（仅内存）。任务提交/终态时唤醒等待者，替代 120ms 高频 SQL 轮询。
    this._pollWaiters = new Map()
    this._taskWaiters = new Map()
    // V1.5.1：设备最近发起/结束长轮询的内存时间戳，用于并发提交瞬间仍保持单轮同步等待。
    this._lastDevicePollAt = new Map()
    // V1.4：设备最近一次 /device/poll 自报的并发槽位数（旧设备未上报按 1 处理），仅进程内状态。
    this._deviceConcurrency = new Map()
    this.initSchema()
  }

  initSchema() {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS devices (
        device_id TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        previous_public_key TEXT,
        previous_key_expires_at INTEGER,
        key_version INTEGER NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        expires_at INTEGER,
        revoked_at INTEGER,
        revoke_reason TEXT,
        last_poll_at INTEGER,
        online INTEGER NOT NULL DEFAULT 0,
        offline_at INTEGER
      );
      CREATE TABLE IF NOT EXISTS agents (
        agent_id TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        key_version INTEGER NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        expires_at INTEGER,
        revoked_at INTEGER,
        revoke_reason TEXT
      );
      CREATE TABLE IF NOT EXISTS tasks (
        task_id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        client_request_id TEXT,
        device_id TEXT NOT NULL,
        tool TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        claimed_at INTEGER,
        lease_id TEXT,
        lease_expires_at INTEGER,
        started_at INTEGER,
        completed_at INTEGER,
        result_json TEXT,
        error_code TEXT,
        receipt_message TEXT,
        receipt_signature TEXT,
        UNIQUE(agent_id, client_request_id)
      );
      CREATE INDEX IF NOT EXISTS idx_tasks_device_status ON tasks(device_id, status, created_at);
      CREATE INDEX IF NOT EXISTS idx_tasks_agent_created ON tasks(agent_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_tasks_status_expires ON tasks(status, expires_at);
      CREATE INDEX IF NOT EXISTS idx_tasks_status_lease ON tasks(status, lease_expires_at);
      CREATE TABLE IF NOT EXISTS audit (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        task_id TEXT,
        detail TEXT NOT NULL
      );
    `)
  }

  resolveNow(request) {
    return resolveRequestNow(request, this.env)
  }

  // V1.5.1：内存事件等待。无任务/无终态时不执行 SQL 轮询，避免长轮询把 DO rows read 放大到日免费额度。
  _waitSignal(map, key, ms) {
    return new Promise(resolve => {
      let set = map.get(key)
      if (!set) { set = new Set(); map.set(key, set) }
      let done = false
      const wake = () => {
        if (done) return
        done = true
        clearTimeout(timer)
        const current = map.get(key)
        if (current) {
          current.delete(wake)
          if (current.size === 0) map.delete(key)
        }
        resolve()
      }
      const timer = setTimeout(wake, Math.max(1, ms))
      set.add(wake)
    })
  }

  _notifySignal(map, key) {
    const set = map.get(key)
    if (!set || set.size === 0) return 0
    let n = 0
    for (const wake of [...set]) { wake(); n += 1 }
    return n
  }

  _notifyTaskWaiters(taskId) {
    return this._notifySignal(this._taskWaiters, taskId)
  }

  getMeta(key) {
    const rows = this.sql.exec('SELECT value FROM meta WHERE key = ?', key).toArray()
    return rows.length ? rows[0].value : null
  }

  setMeta(key, value) {
    this.sql.exec(
      'INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      key, value
    )
  }

  auditRetentionConfig() {
    const dRaw = Number(this.env.AUDIT_RETENTION_DAYS)
    const mRaw = Number(this.env.AUDIT_MAX_ROWS)
    const days = Number.isSafeInteger(dRaw) && dRaw > 0 ? dRaw : 30
    const maxRows = Number.isSafeInteger(mRaw) && mRaw > 0 ? mRaw : 5000
    return { days, maxRows }
  }

  // P1 审计保留策略：按天数（默认 30 天）与最大行数（默认 5000）清理；每 100 次写入或查询审计时强制执行。
  maybePruneAudit(now, force = false) {
    if (!force) {
      this._auditSincePrune = (this._auditSincePrune || 0) + 1
      if (this._auditSincePrune < 100) return null
      this._auditSincePrune = 0
    }
    const cfg = this.auditRetentionConfig()
    const cutoff = now - cfg.days * 86400000
    this.sql.exec('DELETE FROM audit WHERE ts < ?', cutoff)
    this.sql.exec('DELETE FROM audit WHERE seq NOT IN (SELECT seq FROM audit ORDER BY seq DESC LIMIT ?)', cfg.maxRows)
    this.setMeta('audit_pruned_at', String(now))
    return cfg
  }

  audit(now, actor, action, taskId, detail) {
    this.sql.exec(
      'INSERT INTO audit(ts, actor, action, task_id, detail) VALUES(?, ?, ?, ?, ?)',
      now, actor, action, taskId ?? null, JSON.stringify(detail ?? {})
    )
    this.maybePruneAudit(now, false)
  }

  // ---------- 认证 ----------
  async authenticate(request, raw, role, keyId, now) {
    const ts = Number(request.headers.get('x-s3-timestamp'))
    const nonce = request.headers.get('x-s3-nonce') || ''
    const sig = request.headers.get('x-s3-signature') || ''
    const kvHeader = request.headers.get('x-s3-key-version')
    if (!safeInt(ts) || ts <= 0) return { ok: false, reason: 'BAD_TIMESTAMP' }
    if (Math.abs(now - ts) > CLOCK_TOLERANCE_MS) return { ok: false, reason: 'STALE_TIMESTAMP' }
    if (!NONCE_RE.test(nonce)) return { ok: false, reason: 'BAD_NONCE' }
    if (!HEX128_RE.test(sig)) return { ok: false, reason: 'BAD_SIGNATURE_FORMAT' }
    if (!keyId || (role === 'device' && !DEVICE_ID_RE.test(keyId)) || (role === 'agent' && !AGENT_ID_RE.test(keyId))) {
      return { ok: false, reason: 'BAD_KEY_ID' }
    }

    const bodySha = await sha256Hex(raw)
    const canonical = canonicalRequest({ role, keyId, method: 'POST', path: new URL(request.url).pathname, timestamp: ts, nonce, bodySha256: bodySha })
    let publicKey = null
    let previousPublicKey = null
    let previousKeyExpiresAt = null
    let record = null

    if (role === 'admin') {
      const expectedId = this.env.ADMIN_KEY_ID || 'admin-bootstrap'
      if (keyId !== expectedId) return { ok: false, reason: 'UNKNOWN_ADMIN_KEY' }
      if (typeof this.env.ADMIN_PUBLIC_KEY !== 'string' || !HEX88_RE.test(this.env.ADMIN_PUBLIC_KEY)) {
        return { ok: false, reason: 'ADMIN_KEY_NOT_CONFIGURED' }
      }
      publicKey = this.env.ADMIN_PUBLIC_KEY
    } else if (role === 'device') {
      const rows = this.sql.exec('SELECT * FROM devices WHERE device_id = ?', keyId).toArray()
      if (!rows.length) return { ok: false, reason: 'UNKNOWN_DEVICE' }
      record = rows[0]
      if (record.status !== 'active') return { ok: false, reason: 'DEVICE_REVOKED' }
      if (record.expires_at !== null && now > record.expires_at) return { ok: false, reason: 'DEVICE_KEY_EXPIRED' }
      if (kvHeader !== null && Number(kvHeader) !== record.key_version) return { ok: false, reason: 'KEY_ROTATED' }
      publicKey = record.public_key
      previousPublicKey = record.previous_public_key
      previousKeyExpiresAt = record.previous_key_expires_at
    } else if (role === 'agent') {
      const rows = this.sql.exec('SELECT * FROM agents WHERE agent_id = ?', keyId).toArray()
      if (!rows.length) return { ok: false, reason: 'UNKNOWN_AGENT' }
      record = rows[0]
      if (record.status !== 'active') return { ok: false, reason: 'AGENT_REVOKED' }
      if (record.expires_at !== null && now > record.expires_at) return { ok: false, reason: 'AGENT_KEY_EXPIRED' }
      if (kvHeader !== null && Number(kvHeader) !== record.key_version) return { ok: false, reason: 'KEY_ROTATED' }
      publicKey = record.public_key
    } else {
      return { ok: false, reason: 'BAD_ROLE' }
    }

    const valid = await verifyEd25519(publicKey, canonical, sig)
    if (!valid) return { ok: false, reason: 'BAD_SIGNATURE' }
    return { ok: true, role, keyId, nonce, publicKey, previousPublicKey, previousKeyExpiresAt, record }
  }

  // 验证设备内层回执签名（优先当前公钥，轮换宽限期内可接受上一把）。
  async verifyReceiptInner(publicKey, previousPublicKey, previousKeyExpiresAt, now, message, signature) {
    if (await verifyEd25519(publicKey, message, signature)) return true
    if (previousPublicKey && previousKeyExpiresAt && now <= previousKeyExpiresAt) {
      return verifyEd25519(previousPublicKey, message, signature)
    }
    return false
  }

  // ---------- 预算与时钟（单行 JSON，单次写，重启可恢复） ----------
  loadBudgetState(now) {
    const raw = this.getMeta('budget_v1')
    let state = null
    if (raw) {
      try { state = JSON.parse(raw) } catch { state = null }
    }
    if (!state || state.version !== 1 || typeof state.day !== 'string' || !state.totals || !state.keys) {
      state = {
        version: 1,
        day: utcDay(now),
        high_water_ms: now,
        totals: { total: 0, device: 0, agent: 0, admin: 0, anomaly: 0 },
        minute_bucket: utcMinute(now),
        minute_total: 0,
        keys: { device: {}, agent: {}, admin: {} },
        nonces: {}
      }
      return { state, fresh: true, severeRollback: false, daySwitched: false }
    }
    const severeRollback = now + CLOCK_ROLLBACK_MS < state.high_water_ms
    let daySwitched = false
    const today = utcDay(now)
    if (!severeRollback && today > state.day) {
      state.day = today
      state.totals = { total: 0, device: 0, agent: 0, admin: 0, anomaly: 0 }
      state.keys = { device: {}, agent: {}, admin: {} }
      state.minute_bucket = utcMinute(now)
      state.minute_total = 0
      daySwitched = true
    }
    // 时钟回退不超过容忍区间：沿用原 UTC 日预算桶，不重置额度。
    if (!severeRollback && today < state.day) {
      state.minute_bucket = utcMinute(now)
      state.minute_total = 0
    }
    const minute = utcMinute(now)
    if (minute !== state.minute_bucket && minute > state.minute_bucket) {
      state.minute_bucket = minute
      state.minute_total = 0
    }
    // 清理 10 分钟以前的 nonce 防重放缓存
    const cutoff = now - 600000
    for (const [k, map] of Object.entries(state.nonces || {})) {
      for (const [n, t] of Object.entries(map)) {
        if (t < cutoff) delete map[n]
      }
      if (Object.keys(map).length === 0) delete state.nonces[k]
    }
    if (!severeRollback && now > state.high_water_ms) state.high_water_ms = now
    return { state, fresh: false, severeRollback, daySwitched }
  }

  saveBudgetState(state) {
    this.setMeta('budget_v1', JSON.stringify(state))
  }

  // 返回 {ok:true, pressure, pollAfter} 或 {ok:false, status, body, headers}
  async applyBudget({ role, keyId, nonce, now, authOk, authReason = 'UNAUTHORIZED' }) {
    const limits = limitsFromEnv(this.env)
    const loaded = this.loadBudgetState(now)
    const state = loaded.state
    const emergency = this.getMeta('emergency_stop') === '1'

    if (loaded.severeRollback) {
      state.totals.total += 1
      state.totals.anomaly += 1
      this.saveBudgetState(state)
      return { ok: false, status: 503, body: { ok: false, error: 'CLOCK_ROLLBACK', message: 'Server clock rollback detected; communication stopped for safety' } }
    }

    if (!authOk) {
      if (state.totals.total >= limits.dailyTotal || state.minute_total >= limits.perMinuteTotal) {
        return { ok: false, status: 429, body: { ok: false, error: 'BUDGET_EXHAUSTED' }, headers: { 'retry-after': '60' } }
      }
      state.totals.total += 1
      state.totals.anomaly += 1
      state.minute_total += 1
      this.saveBudgetState(state)
      return { ok: false, status: 401, body: { ok: false, error: 'UNAUTHORIZED', reason: authReason } }
    }

    if (emergency && role !== 'admin') {
      state.totals.total += 1
      state.minute_total += 1
      this.saveBudgetState(state)
      return { ok: false, status: 503, body: { ok: false, error: 'EMERGENCY_STOP', message: 'Relay is stopped by administrator' } }
    }

    // 防重放：nonce 缓存持久化在预算 JSON 中（不额外写行）。
    state.nonces ||= {}
    if (state.nonces[keyId]?.[nonce] !== undefined) {
      state.totals.total += 1
      state.totals.anomaly += 1
      state.minute_total += 1
      this.saveBudgetState(state)
      return { ok: false, status: 401, body: { ok: false, error: 'REPLAY' } }
    }

    if (role !== 'admin') {
      if (state.totals.total >= limits.dailyTotal) {
        return { ok: false, status: 429, body: { ok: false, error: 'DAILY_TOTAL_BUDGET' }, headers: { 'retry-after': '60' } }
      }
      if (state.minute_total >= limits.perMinuteTotal) {
        const waitSec = Math.max(1, 60 - Math.floor((now % 60000) / 1000))
        return { ok: false, status: 429, body: { ok: false, error: 'MINUTE_BUDGET' }, headers: { 'retry-after': String(waitSec) } }
      }
      if (role === 'device') {
        const keyUsed = state.keys.device[keyId] || 0
        if (state.totals.device >= limits.dailyDevice || keyUsed >= limits.dailyDevice) {
          return { ok: false, status: 429, body: { ok: false, error: 'DEVICE_BUDGET' }, headers: { 'retry-after': '60' } }
        }
      } else if (role === 'agent') {
        const keyUsed = state.keys.agent[keyId] || 0
        if (state.totals.agent >= limits.dailyAgent || keyUsed >= limits.dailyAgent) {
          return { ok: false, status: 429, body: { ok: false, error: 'AGENT_BUDGET' }, headers: { 'retry-after': '60' } }
        }
      }
    }

    // 记录本次请求
    state.totals.total += 1
    state.minute_total += 1
    state.keys[role] ||= {}
    if (role !== 'admin') {
      state.totals[role] += 1
      state.keys[role][keyId] = (state.keys[role][keyId] || 0) + 1
    } else {
      // 管理端独立预算：始终保留应急控制能力，但仍计数用于审计与成本观测。
      state.totals.admin += 1
      state.keys.admin[keyId] = (state.keys.admin[keyId] || 0) + 1
    }
    state.nonces[keyId] ||= {}
    state.nonces[keyId][nonce] = now
    // 控制 nonce map 大小
    const nonceKeys = Object.keys(state.nonces[keyId])
    if (nonceKeys.length > 200) {
      nonceKeys.sort((a, b) => state.nonces[keyId][a] - state.nonces[keyId][b])
      for (const k of nonceKeys.slice(0, nonceKeys.length - 150)) delete state.nonces[keyId][k]
    }
    if (now > state.high_water_ms) state.high_water_ms = now
    this.saveBudgetState(state)
    if (loaded.daySwitched) this.audit(now, 'system', 'budget.day_rollover', null, { day: state.day })

    const ratio = budgetRatio(state.totals.total, limits.dailyTotal)
    const pressure = pressureFromRatio(ratio)
    const baseMs = Number(this.env.BASE_POLL_MS) > 0 ? Number(this.env.BASE_POLL_MS) : 15000
    const pollAfter = adaptivePollMs({ ratio, baseMs, maxMs: 120000 })
    return { ok: true, pressure, ratio, pollAfter }
  }

  currentBudgetView(now) {
    const limits = limitsFromEnv(this.env)
    const loaded = this.loadBudgetState(now)
    const s = loaded.state
    const ratio = budgetRatio(s.totals.total, limits.dailyTotal)
    const pressure = pressureFromRatio(ratio)
    const baseMs = Number(this.env.BASE_POLL_MS) > 0 ? Number(this.env.BASE_POLL_MS) : 15000
    return {
      day_utc: s.day,
      limits,
      totals: { ...s.totals },
      minute: { bucket: s.minute_bucket, used: s.minute_total, limit: limits.perMinuteTotal },
      keys: s.keys,
      high_water_ms: s.high_water_ms,
      ratio,
      pressure,
      poll_after_ms: adaptivePollMs({ ratio, baseMs, maxMs: 120000 }),
      free_platform_reference: FREE_PLATFORM,
      accounting_note: '应用层请求预算仅限制本 Worker/DO 业务处理；无法阻止第三方无效请求先消耗 Cloudflare 平台 100,000 次/日 Workers 配额。'
    }
  }

  // ---------- 路由 ----------
  // V1.5.1：统一为 DO 业务错误补充脱敏结构字段（layer/error_code/http_status/request_id/retryable/retry_after_ms）。
  async fetch(request) {
    const requestId = request.headers.get('x-s3-request-id') || crypto.randomUUID()
    try {
      const resp = await this._handleRequest(request)
      const headers = new Headers(resp.headers)
      headers.set('x-request-id', requestId)
      if (resp.status >= 400) {
        const text = await resp.text()
        let data = null
        try { data = JSON.parse(text) } catch { data = null }
        if (isPlainObject(data) && data.ok === false) {
          const code = String(data.error_code || data.error || 'REQUEST_REJECTED')
          const layer = data.layer || classifyRelayLayer(resp.status, code)
          const retryable = data.retryable !== undefined ? data.retryable === true : (resp.status === 429 || resp.status === 408 || resp.status >= 500)
          const retryHeader = Number(headers.get('retry-after'))
          const retryAfterMs = Number.isFinite(data.retry_after_ms) ? data.retry_after_ms
            : retryable ? (resp.status === 429 ? (Number.isFinite(retryHeader) && retryHeader > 0 ? retryHeader * 1000 : 60000) : 5000) : 0
          const body = {
            ...data,
            error_code: code,
            layer,
            http_status: resp.status,
            request_id: requestId,
            retryable,
            retry_after_ms: retryAfterMs
          }
          if (retryable && retryAfterMs > 0) headers.set('retry-after', String(Math.max(1, Math.ceil(retryAfterMs / 1000))))
          return json(resp.status, body, Object.fromEntries(headers))
        }
        return new Response(text, { status: resp.status, statusText: resp.statusText, headers })
      }
      return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers })
    } catch (err) {
      console.error('relay_do_handler_exception', JSON.stringify({ request_id: requestId, error_code: err?.code || 'RELAY_INTERNAL_ERROR', message: String(err?.message || '').slice(0, 300) }))
      const headers = { 'x-request-id': requestId, 'retry-after': '5' }
      return structuredErrorJson(500, 'RELAY_INTERNAL_ERROR', 'relay.durable_object', requestId, headers, { message: 'Relay internal error', retryable: true, retry_after_ms: 5000, compact_diagnostic: true })
    }
  }

  async _handleRequest(request) {
    if (request.method !== 'POST') return json(405, { ok: false, error: 'METHOD_NOT_ALLOWED' }, { allow: 'POST' })
    const url = new URL(request.url)
    const path = url.pathname
    const routeRole = path.startsWith('/v1/admin/') ? 'admin' : path.startsWith('/v1/agent/') ? 'agent' : path.startsWith('/v1/device/') ? 'device' : null
    if (!routeRole) return json(404, { ok: false, error: 'NOT_FOUND' })

    const now = this.resolveNow(request)
    // 纵深防御：即使请求绕过 Worker 入口直接抵达 DO，仍执行同一固定截止策略。
    const gate = windowGate(this.env, path, now)
    if (!gate.ok) return json(gate.status, gate.body)
    let raw
    try { raw = await request.text() } catch { return json(400, { ok: false, error: 'BODY_READ_FAILED' }) }
    const s4BodyPath = this.env.S4_FILE_OPS_ENABLED === 'yes' && (path === '/v1/agent/task-submit' || path === '/v1/device/receipt')
    if (byteLength(raw) > (s4BodyPath ? S4_LIMITS.maxBodyBytes : MAX_BODY_BYTES)) return json(413, { ok: false, error: 'BODY_TOO_LARGE' })

    const role = request.headers.get('x-s3-role') || ''
    const keyId = request.headers.get('x-s3-key-id') || ''
    const nonce = request.headers.get('x-s3-nonce') || ''
    if (role && role !== routeRole) {
      // 错误角色凭据：明确拒绝，不进入业务路由。
      await this.applyBudget({ role: null, keyId: null, nonce: '', now, authOk: false })
      return json(403, { ok: false, error: 'ROLE_MISMATCH' })
    }

    const auth = await this.authenticate(request, raw, routeRole, keyId, now)
    const admission = await this.applyBudget({ role: routeRole, keyId, nonce, now, authOk: auth.ok, authReason: auth.reason })
    if (!admission.ok) {
      if (auth.ok) this.audit(now, `${routeRole}:${keyId}`, 'request.rejected', null, { error: admission.body.error })
      return json(admission.status, admission.body, admission.headers || {})
    }
    if (!auth.ok) return json(401, { ok: false, error: 'UNAUTHORIZED', reason: auth.reason })

    let body
    try { body = JSON.parse(raw) } catch { return json(400, { ok: false, error: 'BAD_JSON' }) }
    if (!isPlainObject(body)) return json(400, { ok: false, error: 'BODY_MUST_BE_OBJECT' })

    const responseHeaders = {
      'x-s3-pressure': admission.pressure,
      'x-s3-budget-ratio': admission.ratio.toFixed(4)
    }
    try {
      const result = await this.dispatch({ path, role: routeRole, keyId, auth, body, now, admission })
      return json(result.status ?? 200, result.body, { ...responseHeaders, ...(result.headers || {}) })
    } catch (err) {
      // 不把内部异常细节（可能含 DB 信息）返回给客户端。
      this.audit(now, `${routeRole}:${keyId}`, 'request.internal_error', null, { path, code: err?.code || 'ERR' })
      return json(500, { ok: false, error: 'INTERNAL_ERROR' }, responseHeaders)
    }
  }

  async dispatch({ path, role, keyId, auth, body, now, admission }) {
    switch (path) {
      // ----- admin -----
      case '/v1/admin/register-device': return this.adminRegisterDevice(body, keyId, now)
      case '/v1/admin/register-agent': return this.adminRegisterAgent(body, keyId, now)
      case '/v1/admin/revoke-device': return this.adminRevokeDevice(body, keyId, now)
      case '/v1/admin/revoke-agent': return this.adminRevokeAgent(body, keyId, now)
      case '/v1/admin/emergency-stop': return this.adminEmergencyStop(body, keyId, now)
      case '/v1/admin/budget-status': return { status: 200, body: { ok: true, budget: this.currentBudgetView(now), emergency_stop: this.getMeta('emergency_stop') === '1' } }
      case '/v1/admin/overview': return this.adminOverview(now)
      case '/v1/admin/audit': return this.adminAudit(body, now)
      // ----- agent -----
      case '/v1/agent/task-submit': return this.agentTaskSubmit(body, keyId, now, admission)
      case '/v1/agent/task-status': return this.agentTaskStatus(body, keyId, now)
      case '/v1/agent/task-wait': return await this.agentTaskWait(body, keyId, now)
      case '/v1/agent/task-latest': return this.agentTaskLatest(body, keyId, now)
      case '/v1/agent/task-cancel': return this.agentTaskCancel(body, keyId, now)
      case '/v1/agent/device-status': return this.agentDeviceStatus(body, now)
      // ----- device -----
      case '/v1/device/poll': return await this.devicePoll(body, keyId, now, admission)
      case '/v1/device/start': return this.deviceStart(body, keyId, now)
      case '/v1/device/receipt': return this.deviceReceipt(body, keyId, auth, now)
      case '/v1/device/offline': return this.deviceOffline(body, keyId, now)
      default: return { status: 404, body: { ok: false, error: 'NOT_FOUND' } }
    }
  }

  // ---------- admin handlers ----------
  adminRegisterDevice(body, adminId, now) {
    const { device_id, public_key, key_version, expires_at, rotate, reregister } = body
    if (typeof device_id !== 'string' || !DEVICE_ID_RE.test(device_id)) return { status: 400, body: { ok: false, error: 'BAD_DEVICE_ID' } }
    if (typeof public_key !== 'string' || !HEX88_RE.test(public_key)) return { status: 400, body: { ok: false, error: 'BAD_PUBLIC_KEY' } }
    if (expires_at !== undefined && expires_at !== null && !safeInt(expires_at)) return { status: 400, body: { ok: false, error: 'BAD_EXPIRES_AT' } }
    const rows = this.sql.exec('SELECT * FROM devices WHERE device_id = ?', device_id).toArray()
    if (!rows.length) {
      const kv = safeInt(key_version) && key_version >= 1 ? key_version : 1
      this.sql.exec(
        `INSERT INTO devices(device_id, public_key, key_version, status, created_at, updated_at, expires_at, online, offline_at)
         VALUES(?, ?, ?, 'active', ?, ?, ?, 0, NULL)`,
        device_id, public_key, kv, now, now, expires_at ?? null
      )
      this.audit(now, `admin:${adminId}`, 'device.register', null, { device_id, key_version: kv })
      return { status: 200, body: { ok: true, device_id, key_version: kv, status: 'active' } }
    }
    const prev = rows[0]
    if (prev.status === 'revoked') {
      if (reregister !== true) return { status: 409, body: { ok: false, error: 'DEVICE_REVOKED_REREGISTER_REQUIRED' } }
      const kv = prev.key_version + 1
      this.sql.exec(
        `UPDATE devices SET public_key=?, previous_public_key=NULL, previous_key_expires_at=NULL, key_version=?,
         status='active', updated_at=?, expires_at=?, revoked_at=NULL, revoke_reason=NULL, online=0, offline_at=NULL, last_poll_at=NULL
         WHERE device_id=?`,
        public_key, kv, now, expires_at ?? null, device_id
      )
      this.audit(now, `admin:${adminId}`, 'device.reregister', null, { device_id, key_version: kv })
      return { status: 200, body: { ok: true, device_id, key_version: kv, status: 'active', reregistered: true } }
    }
    if (rotate === true) {
      const kv = prev.key_version + 1
      const graceMs = Number(this.env.ROTATION_GRACE_MS) > 0 ? Number(this.env.ROTATION_GRACE_MS) : 86400000
      this.sql.exec(
        `UPDATE devices SET public_key=?, previous_public_key=?, previous_key_expires_at=?, key_version=?,
         updated_at=?, expires_at=? WHERE device_id=?`,
        public_key, prev.public_key, now + graceMs, kv, now, expires_at ?? prev.expires_at, device_id
      )
      this.audit(now, `admin:${adminId}`, 'device.rotate', null, { device_id, key_version: kv })
      return { status: 200, body: { ok: true, device_id, key_version: kv, status: 'active', rotated: true, previous_key_grace_until: now + graceMs } }
    }
    if (prev.public_key === public_key) {
      return { status: 200, body: { ok: true, device_id, key_version: prev.key_version, status: prev.status, duplicate: true } }
    }
    return { status: 409, body: { ok: false, error: 'ALREADY_REGISTERED_USE_ROTATE' } }
  }

  adminRegisterAgent(body, adminId, now) {
    const { agent_id, public_key, key_version, expires_at, rotate, reregister } = body
    if (typeof agent_id !== 'string' || !AGENT_ID_RE.test(agent_id)) return { status: 400, body: { ok: false, error: 'BAD_AGENT_ID' } }
    if (typeof public_key !== 'string' || !HEX88_RE.test(public_key)) return { status: 400, body: { ok: false, error: 'BAD_PUBLIC_KEY' } }
    if (expires_at !== undefined && expires_at !== null && !safeInt(expires_at)) return { status: 400, body: { ok: false, error: 'BAD_EXPIRES_AT' } }
    const rows = this.sql.exec('SELECT * FROM agents WHERE agent_id = ?', agent_id).toArray()
    if (!rows.length) {
      const kv = safeInt(key_version) && key_version >= 1 ? key_version : 1
      this.sql.exec(
        `INSERT INTO agents(agent_id, public_key, key_version, status, created_at, updated_at, expires_at)
         VALUES(?, ?, ?, 'active', ?, ?, ?)`,
        agent_id, public_key, kv, now, now, expires_at ?? null
      )
      this.audit(now, `admin:${adminId}`, 'agent.register', null, { agent_id, key_version: kv })
      return { status: 200, body: { ok: true, agent_id, key_version: kv, status: 'active' } }
    }
    const prev = rows[0]
    if (prev.status === 'revoked') {
      if (reregister !== true) return { status: 409, body: { ok: false, error: 'AGENT_REVOKED_REREGISTER_REQUIRED' } }
      const kv = prev.key_version + 1
      this.sql.exec(
        `UPDATE agents SET public_key=?, key_version=?, status='active', updated_at=?, expires_at=?,
         revoked_at=NULL, revoke_reason=NULL WHERE agent_id=?`,
        public_key, kv, now, expires_at ?? null, agent_id
      )
      this.audit(now, `admin:${adminId}`, 'agent.reregister', null, { agent_id, key_version: kv })
      return { status: 200, body: { ok: true, agent_id, key_version: kv, status: 'active', reregistered: true } }
    }
    if (rotate === true) {
      const kv = prev.key_version + 1
      this.sql.exec(
        'UPDATE agents SET public_key=?, key_version=?, updated_at=?, expires_at=? WHERE agent_id=?',
        public_key, kv, now, expires_at ?? prev.expires_at, agent_id
      )
      this.audit(now, `admin:${adminId}`, 'agent.rotate', null, { agent_id, key_version: kv })
      return { status: 200, body: { ok: true, agent_id, key_version: kv, status: 'active', rotated: true } }
    }
    if (prev.public_key === public_key) {
      return { status: 200, body: { ok: true, agent_id, key_version: prev.key_version, status: prev.status, duplicate: true } }
    }
    return { status: 409, body: { ok: false, error: 'ALREADY_REGISTERED_USE_ROTATE' } }
  }

  adminRevokeDevice(body, adminId, now) {
    const { device_id, reason } = body
    if (typeof device_id !== 'string' || !DEVICE_ID_RE.test(device_id)) return { status: 400, body: { ok: false, error: 'BAD_DEVICE_ID' } }
    const rows = this.sql.exec('SELECT * FROM devices WHERE device_id = ?', device_id).toArray()
    if (!rows.length) return { status: 404, body: { ok: false, error: 'DEVICE_NOT_FOUND' } }
    const why = typeof reason === 'string' ? reason.slice(0, 120) : 'revoked'
    this.sql.exec(
      `UPDATE devices SET status='revoked', revoked_at=?, revoke_reason=?, updated_at=?, online=0 WHERE device_id=?`,
      now, why, now, device_id
    )
    // 排队任务取消；已领取/运行任务转 unknown，不自动重派。
    const queued = this.sql.exec("SELECT task_id FROM tasks WHERE device_id=? AND status='queued'", device_id).toArray()
    for (const r of queued) {
      this.sql.exec("UPDATE tasks SET status='cancelled', completed_at=? WHERE task_id=? AND status='queued'", now, r.task_id)
      this.audit(now, `admin:${adminId}`, 'task.cancelled_on_device_revoke', r.task_id, { device_id })
      this._notifyTaskWaiters(r.task_id)
    }
    const active = this.sql.exec("SELECT task_id FROM tasks WHERE device_id=? AND status IN ('claimed','running')", device_id).toArray()
    for (const r of active) {
      this.sql.exec("UPDATE tasks SET status='unknown', completed_at=? WHERE task_id=? AND status IN ('claimed','running')", now, r.task_id)
      this.audit(now, `admin:${adminId}`, 'task.unknown_on_device_revoke', r.task_id, { device_id })
      this._notifyTaskWaiters(r.task_id)
    }
    this.audit(now, `admin:${adminId}`, 'device.revoke', null, { device_id, reason: why })
    this._notifySignal(this._pollWaiters, device_id)
    this._lastDevicePollAt.delete(device_id)
    return { status: 200, body: { ok: true, device_id, status: 'revoked', cancelled_queued: queued.length, marked_unknown: active.length } }
  }

  adminRevokeAgent(body, adminId, now) {
    const { agent_id, reason } = body
    if (typeof agent_id !== 'string' || !AGENT_ID_RE.test(agent_id)) return { status: 400, body: { ok: false, error: 'BAD_AGENT_ID' } }
    const rows = this.sql.exec('SELECT * FROM agents WHERE agent_id = ?', agent_id).toArray()
    if (!rows.length) return { status: 404, body: { ok: false, error: 'AGENT_NOT_FOUND' } }
    const why = typeof reason === 'string' ? reason.slice(0, 120) : 'revoked'
    this.sql.exec("UPDATE agents SET status='revoked', revoked_at=?, revoke_reason=?, updated_at=? WHERE agent_id=?", now, why, now, agent_id)
    this.audit(now, `admin:${adminId}`, 'agent.revoke', null, { agent_id, reason: why })
    return { status: 200, body: { ok: true, agent_id, status: 'revoked' } }
  }

  adminEmergencyStop(body, adminId, now) {
    const { enabled, reason } = body
    if (typeof enabled !== 'boolean') return { status: 400, body: { ok: false, error: 'ENABLED_MUST_BE_BOOLEAN' } }
    this.setMeta('emergency_stop', enabled ? '1' : '0')
    this.audit(now, `admin:${adminId}`, enabled ? 'system.emergency_stop_on' : 'system.emergency_stop_off', null, {
      reason: typeof reason === 'string' ? reason.slice(0, 120) : ''
    })
    return { status: 200, body: { ok: true, emergency_stop: enabled } }
  }

  adminOverview(now) {
    const devices = this.sql.exec('SELECT device_id, key_version, status, updated_at, last_poll_at, online, offline_at FROM devices ORDER BY device_id').toArray()
    const agents = this.sql.exec('SELECT agent_id, key_version, status, updated_at FROM agents ORDER BY agent_id').toArray()
    const counts = this.sql.exec('SELECT status, COUNT(*) AS n FROM tasks GROUP BY status').toArray()
    const auditCount = this.sql.exec('SELECT COUNT(*) AS n FROM audit').toArray()[0]?.n ?? 0
    const onlineWindow = Number(this.env.ONLINE_WINDOW_MS) > 0 ? Number(this.env.ONLINE_WINDOW_MS) : ONLINE_WINDOW_MS_DEFAULT
    return {
      status: 200,
      body: {
        ok: true,
        now,
        emergency_stop: this.getMeta('emergency_stop') === '1',
        devices: devices.map(d => ({ ...d, derived_online: d.status === 'active' && d.online === 1 && d.last_poll_at !== null && now - d.last_poll_at <= onlineWindow })),
        agents,
        task_counts: Object.fromEntries(counts.map(r => [r.status, r.n])),
        audit_count: auditCount
      }
    }
  }

  adminAudit(body, now) {
    const limit = Math.min(200, Math.max(1, Number(body.limit) || 50))
    const retention = this.maybePruneAudit(now, true)
    const rows = this.sql.exec('SELECT seq, ts, actor, action, task_id, detail FROM audit ORDER BY seq DESC LIMIT ?', limit).toArray()
    return { status: 200, body: { ok: true, entries: rows.map(r => ({ ...r, detail: JSON.parse(r.detail) })), retention } }
  }

  // ---------- agent handlers ----------
  validateBackendPingPayload(payload) {
    if (!isPlainObject(payload)) return { ok: false, error: 'PAYLOAD_MUST_BE_OBJECT' }
    const keys = Object.keys(payload)
    for (const k of keys) if (k !== 'nonce') return { ok: false, error: 'UNSUPPORTED_PAYLOAD_FIELD' }
    if (payload.nonce !== undefined && (typeof payload.nonce !== 'string' || !NONCE_ARG_RE.test(payload.nonce))) {
      return { ok: false, error: 'BAD_NONCE_ARG' }
    }
    return { ok: true, normalized: payload.nonce === undefined ? {} : { nonce: payload.nonce } }
  }

  taskView(row, now, { includePayload = true } = {}) {
    const out = {
      task_id: row.task_id,
      client_request_id: row.client_request_id,
      device_id: row.device_id,
      tool: row.tool,
      status: row.status,
      created_at: row.created_at,
      expires_at: row.expires_at,
      claimed_at: row.claimed_at,
      started_at: row.started_at,
      completed_at: row.completed_at
    }
    // 状态/等待响应不需要回显任务入参（最大 32KB，且与结果无关）；设备 poll 仍返回完整 payload。
    if (includePayload) out.payload = JSON.parse(row.payload_json)
    if (row.status === 'success' || row.status === 'failed') {
      out.result = row.result_json ? JSON.parse(row.result_json) : null
      out.error_code = row.error_code
      out.receipt = { message: row.receipt_message, signature: row.receipt_signature }
    }
    out.receipt_verified_by_relay = row.status === 'success' ? true : false
    return out
  }

  expireDue(now) {
    const q = this.sql.exec("SELECT task_id FROM tasks WHERE status='queued' AND expires_at <= ?", now).toArray()
    for (const r of q) {
      this.sql.exec("UPDATE tasks SET status='expired', completed_at=? WHERE task_id=? AND status='queued'", now, r.task_id)
      this.audit(now, 'system', 'task.expired', r.task_id, {})
      this._notifyTaskWaiters(r.task_id)
    }
    const l = this.sql.exec("SELECT task_id, status FROM tasks WHERE status IN ('claimed','running') AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?", now).toArray()
    for (const r of l) {
      const target = leaseExpiryTarget(r.status)
      if (target && canTransition(r.status, target)) {
        this.sql.exec('UPDATE tasks SET status=?, completed_at=? WHERE task_id=? AND status=?', target, now, r.task_id, r.status)
        this.audit(now, 'system', 'task.lease_expired_unknown', r.task_id, { from: r.status })
        this._notifyTaskWaiters(r.task_id)
      }
    }
    return q.length + l.length
  }

  agentTaskSubmit(body, agentId, now, admission) {
    this.expireDue(now)
    const { task_id, client_request_id, device_id, tool, payload, ttl_seconds } = body
    if (typeof device_id !== 'string' || !DEVICE_ID_RE.test(device_id)) return { status: 400, body: { ok: false, error: 'BAD_DEVICE_ID' } }
    let pv
    if (tool === 'backend_ping') {
      pv = this.validateBackendPingPayload(payload ?? {})
      if (!pv.ok) return { status: 400, body: { ok: false, error: pv.error } }
    } else if (this.env.S4_FILE_OPS_ENABLED === 'yes' && Object.prototype.hasOwnProperty.call(S4_TOOL_OPS, tool)) {
      pv = validateS4TaskPayload(tool, payload)
      if (!pv.ok) return { status: 400, body: { ok: false, error: pv.error } }
    } else {
      return { status: 400, body: { ok: false, error: 'TOOL_NOT_ALLOWED' } }
    }
    if (task_id !== undefined && (typeof task_id !== 'string' || !TASK_ID_RE.test(task_id))) return { status: 400, body: { ok: false, error: 'BAD_TASK_ID' } }
    if (client_request_id !== undefined && (typeof client_request_id !== 'string' || !REQ_ID_RE.test(client_request_id))) {
      return { status: 400, body: { ok: false, error: 'BAD_CLIENT_REQUEST_ID' } }
    }
    const ttl = ttl_seconds === undefined ? DEFAULT_TASK_TTL_SECONDS : ttl_seconds
    if (!Number.isSafeInteger(ttl) || ttl < 1 || ttl > MAX_TASK_TTL_SECONDS) return { status: 400, body: { ok: false, error: 'BAD_TTL' } }

    const dev = this.sql.exec('SELECT * FROM devices WHERE device_id = ?', device_id).toArray()[0]
    if (!dev || dev.status !== 'active') return { status: 404, body: { ok: false, error: 'DEVICE_NOT_ACTIVE' } }

    const payloadStr = JSON.stringify(pv.normalized)
    if (client_request_id !== undefined) {
      const ex = this.sql.exec('SELECT * FROM tasks WHERE agent_id=? AND client_request_id=?', agentId, client_request_id).toArray()[0]
      if (ex) {
        const same = ex.device_id === device_id && ex.tool === tool && ex.payload_json === payloadStr
        if (!same) return { status: 409, body: { ok: false, error: 'IDEMPOTENCY_CONFLICT' } }
        return { status: 200, body: { ok: true, task: this.taskView(ex, now), duplicate: true } }
      }
    }
    if (task_id !== undefined) {
      const ex = this.sql.exec('SELECT * FROM tasks WHERE task_id=?', task_id).toArray()[0]
      if (ex) {
        if (ex.agent_id !== agentId) return { status: 409, body: { ok: false, error: 'TASK_ID_CONFLICT' } }
        return { status: 200, body: { ok: true, task: this.taskView(ex, now), duplicate: true } }
      }
    }
    const inflightAgent = this.sql.exec("SELECT COUNT(*) AS n FROM tasks WHERE agent_id=? AND status IN ('queued','claimed','running')", agentId).toArray()[0].n
    if (inflightAgent >= MAX_INFLIGHT_PER_AGENT) return { status: 429, body: { ok: false, error: 'AGENT_INFLIGHT_LIMIT' } }
    const inflightDevice = this.sql.exec("SELECT COUNT(*) AS n FROM tasks WHERE device_id=? AND status IN ('queued','claimed','running')", device_id).toArray()[0].n
    if (inflightDevice >= MAX_INFLIGHT_PER_DEVICE) return { status: 429, body: { ok: false, error: 'DEVICE_INFLIGHT_LIMIT' } }

    const id = task_id ?? crypto.randomUUID()
    const expiresAt = now + ttl * 1000
    this.sql.exec(
      `INSERT INTO tasks(task_id, agent_id, client_request_id, device_id, tool, payload_json, status, created_at, expires_at)
       VALUES(?, ?, ?, ?, ?, ?, 'queued', ?, ?)`,
      id, agentId, client_request_id ?? null, device_id, tool, payloadStr, now, expiresAt
    )
    this.audit(now, `agent:${agentId}`, 'task.submit', id, { device_id, tool, client_request_id: client_request_id ?? null, ttl_seconds: ttl })
    this._notifySignal(this._pollWaiters, device_id)
    const row = this.sql.exec('SELECT * FROM tasks WHERE task_id=?', id).toArray()[0]
    const devOnline = dev.online === 1 && dev.last_poll_at !== null && now - dev.last_poll_at <= (Number(this.env.ONLINE_WINDOW_MS) > 0 ? Number(this.env.ONLINE_WINDOW_MS) : ONLINE_WINDOW_MS_DEFAULT)
    // V1.4：告诉 Sites 设备端当前是否有活跃长轮询等待者；有则可安全做单轮同步等待。
    // V1.5.1：唤醒瞬间等待计数短暂归零时，以最近 30 秒设备长轮询活动作为兼容判定，避免并发提交退化为异步。
    const lastPollSeen = this._lastDevicePollAt.get(device_id) || 0
    const deviceWaiting = (this._waitingPollers.get(device_id) || 0) > 0 || (devOnline && Date.now() - lastPollSeen <= 30000)
    return { status: 200, body: { ok: true, task: this.taskView(row, now), device_online: devOnline, device_waiting: deviceWaiting, poll_after_ms: admission.pollAfter } }
  }

  agentTaskStatus(body, agentId, now) {
    this.expireDue(now)
    const { task_id } = body
    if (typeof task_id !== 'string' || !TASK_ID_RE.test(task_id)) return { status: 400, body: { ok: false, error: 'BAD_TASK_ID' } }
    const row = this.sql.exec('SELECT * FROM tasks WHERE task_id=?', task_id).toArray()[0]
    if (!row || row.agent_id !== agentId) return { status: 404, body: { ok: false, error: 'TASK_NOT_FOUND' } }
    return { status: 200, body: { ok: true, task: this.taskView(row, now, { includePayload: false }) } }
  }

  // V1.4：单轮调用闭环——Sites 在同一个 tool call 内等待任务终态（有界 wait_ms），只消耗 1 次 Agent 请求预算。
  async agentTaskWait(body, agentId, now) {
    this.expireDue(now)
    const { task_id, wait_ms } = body
    if (typeof task_id !== 'string' || !TASK_ID_RE.test(task_id)) return { status: 400, body: { ok: false, error: 'BAD_TASK_ID' } }
    let waitMs = 0
    if (wait_ms !== undefined) {
      if (!Number.isSafeInteger(wait_ms) || wait_ms < 0 || wait_ms > MAX_AGENT_WAIT_MS) return { status: 400, body: { ok: false, error: 'BAD_WAIT_MS' } }
      waitMs = wait_ms
    }
    let row = this.sql.exec('SELECT * FROM tasks WHERE task_id=?', task_id).toArray()[0]
    if (!row || row.agent_id !== agentId) return { status: 404, body: { ok: false, error: 'TASK_NOT_FOUND' } }
    const started = Date.now()
    let t = now
    if (waitMs > 0 && !isTerminal(row.status)) {
      const remaining = waitMs - (Date.now() - started)
      if (remaining > 0) await this._waitSignal(this._taskWaiters, task_id, remaining)
      const e2 = Date.now() - started
      t = now + e2
      this.expireDue(t)
      row = this.sql.exec('SELECT * FROM tasks WHERE task_id=?', task_id).toArray()[0]
    }
    const waited = Math.max(0, Date.now() - started)
    const terminal = !!row && isTerminal(row.status)
    return { status: 200, body: { ok: true, task: this.taskView(row, t, { includePayload: false }), waited_ms: waited, timed_out: !terminal } }
  }

  agentTaskLatest(body, agentId, now) {
    this.expireDue(now)
    const { device_id } = body
    if (device_id !== undefined && (typeof device_id !== 'string' || !DEVICE_ID_RE.test(device_id))) return { status: 400, body: { ok: false, error: 'BAD_DEVICE_ID' } }
    const row = device_id
      ? this.sql.exec('SELECT * FROM tasks WHERE agent_id=? AND device_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1', agentId, device_id).toArray()[0]
      : this.sql.exec('SELECT * FROM tasks WHERE agent_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1', agentId).toArray()[0]
    if (!row) return { status: 200, body: { ok: true, task: null } }
    return { status: 200, body: { ok: true, task: this.taskView(row, now) } }
  }

  agentTaskCancel(body, agentId, now) {
    this.expireDue(now)
    const { task_id } = body
    let row = null
    if (task_id !== undefined) {
      if (typeof task_id !== 'string' || !TASK_ID_RE.test(task_id)) return { status: 400, body: { ok: false, error: 'BAD_TASK_ID' } }
      row = this.sql.exec('SELECT * FROM tasks WHERE task_id=?', task_id).toArray()[0]
    } else if (String(this.env.REQUIRE_EXPLICIT_TASK_CANCEL || '') === '1') {
      // S4.3 纵深防御：启用开关后，取消必须显式传 task_id；不回退“取消本 agent 最新 queued/claimed 任务”，
      // 避免误取消其他聊天框/会话的任务。S3 既有部署不设置该变量，行为保持不变。
      return { status: 400, body: { ok: false, error: 'TASK_ID_REQUIRED' } }
    } else {
      row = this.sql.exec("SELECT * FROM tasks WHERE agent_id=? AND status IN ('queued','claimed') ORDER BY created_at DESC, rowid DESC LIMIT 1", agentId).toArray()[0]
    }
    if (!row || row.agent_id !== agentId) return { status: 404, body: { ok: false, error: 'TASK_NOT_FOUND' } }
    if (row.status === 'cancelled') return { status: 200, body: { ok: true, task: this.taskView(row, now), duplicate: true } }
    if (row.status === 'running') return { status: 409, body: { ok: false, error: 'CANCEL_NOT_SAFE_RUNNING' } }
    if (!['queued', 'claimed'].includes(row.status)) return { status: 409, body: { ok: false, error: 'TASK_NOT_CANCELLABLE', state: row.status } }
    if (!canTransition(row.status, 'cancelled')) return { status: 409, body: { ok: false, error: 'ILLEGAL_TRANSITION' } }
    this.sql.exec("UPDATE tasks SET status='cancelled', completed_at=? WHERE task_id=? AND status=?", now, row.task_id, row.status)
    this.audit(now, `agent:${agentId}`, 'task.cancel', row.task_id, { from: row.status })
    this._notifyTaskWaiters(row.task_id)
    const updated = this.sql.exec('SELECT * FROM tasks WHERE task_id=?', row.task_id).toArray()[0]
    return { status: 200, body: { ok: true, task: this.taskView(updated, now) } }
  }

  deviceMaxConcurrent() {
    const n = Number(this.env.DEVICE_MAX_CONCURRENT)
    return Number.isFinite(n) && n >= 1 ? Math.min(MAX_DEVICE_CONCURRENCY_CAP, Math.floor(n)) : 1
  }

  deviceQueueCounts(deviceId, now) {
    const rows = this.sql.exec("SELECT status, lease_expires_at FROM tasks WHERE device_id=? AND status IN ('queued','claimed','running')", deviceId).toArray()
    let queued = 0; let active = 0; let abnormal = 0
    for (const r of rows) {
      if (r.status === 'queued') queued += 1
      else {
        active += 1
        if (r.lease_expires_at !== null && r.lease_expires_at <= now) abnormal += 1
      }
    }
    return { queued, active, abnormal }
  }

  deviceStatusObject(dev, now) {
    const onlineWindow = Number(this.env.ONLINE_WINDOW_MS) > 0 ? Number(this.env.ONLINE_WINDOW_MS) : ONLINE_WINDOW_MS_DEFAULT
    const explicitOffline = dev.offline_at !== null && (dev.last_poll_at === null || dev.offline_at >= dev.last_poll_at)
    const online = dev.status === 'active' && dev.online === 1 && !explicitOffline && dev.last_poll_at !== null && now - dev.last_poll_at <= onlineWindow
    const budget = this.currentBudgetView(now)
    const counts = this.deviceQueueCounts(dev.device_id, now)
    const maxConcurrent = this.deviceMaxConcurrent()
    // 仅聚合计数，绝不返回其它会话的任务内容/路径/结果。
    const serviceState = !online ? 'offline' : (budget.pressure !== 'normal' ? 'limited' : counts.queued > 0 ? 'queued' : counts.active > 0 ? 'busy' : 'idle')
    const lastRejected = this.sql.exec("SELECT ts, detail FROM audit WHERE actor=? AND action IN ('request.rejected','request.internal_error') ORDER BY seq DESC LIMIT 1", `device:${dev.device_id}`).toArray()[0]
    let lastError = null; let lastErrorAt = null
    if (lastRejected) {
      lastErrorAt = lastRejected.ts
      try { lastError = JSON.parse(lastRejected.detail)?.error || JSON.parse(lastRejected.detail)?.code || null } catch { lastError = null }
    }
    return {
      device_id: dev.device_id,
      configured: true,
      status: dev.status,
      online,
      state: online ? 'online' : 'offline',
      service_state: serviceState,
      last_seen_at: dev.last_poll_at,
      last_poll_age_ms: dev.last_poll_at === null ? null : now - dev.last_poll_at,
      explicit_offline: explicitOffline,
      key_version: dev.key_version,
      budget_pressure: budget.pressure,
      poll_after_ms: budget.poll_after_ms,
      queued_tasks: counts.queued,
      active_tasks: counts.active,
      max_concurrent: maxConcurrent,
      device_concurrency: this._deviceConcurrency.get(dev.device_id) || 1,
      waiting_pollers: this._waitingPollers.get(dev.device_id) || 0,
      abnormal_leases: counts.abnormal,
      last_error_at: lastErrorAt,
      last_error: lastError
    }
  }

  agentDeviceStatus(body, now) {
    const { device_id } = body
    if (typeof device_id !== 'string' || !DEVICE_ID_RE.test(device_id)) return { status: 400, body: { ok: false, error: 'BAD_DEVICE_ID' } }
    const dev = this.sql.exec('SELECT * FROM devices WHERE device_id=?', device_id).toArray()[0]
    if (!dev) return { status: 404, body: { ok: false, error: 'DEVICE_NOT_FOUND' } }
    return { status: 200, body: { ok: true, device: this.deviceStatusObject(dev, now) } }
  }

  // ---------- device handlers ----------
  _claimDeviceTasks(deviceId, now, maxConc) {
    const before = this.deviceQueueCounts(deviceId, now)
    const slots = Math.max(0, maxConc - before.active)
    const tasks = []
    if (slots > 0) {
      const candidates = this.sql.exec("SELECT * FROM tasks WHERE device_id=? AND status='queued' AND expires_at > ? ORDER BY created_at ASC, rowid ASC LIMIT ?", deviceId, now, Math.min(slots, POLL_BATCH_MAX)).toArray()
      for (const candidate of candidates) {
        const leaseId = crypto.randomUUID()
        const leaseExpiresAt = now + LEASE_MS
        this.sql.exec(
          "UPDATE tasks SET status='claimed', lease_id=?, lease_expires_at=?, claimed_at=? WHERE task_id=? AND status='queued' AND expires_at > ?",
          leaseId, leaseExpiresAt, now, candidate.task_id, now
        )
        const claimed = this.sql.exec('SELECT * FROM tasks WHERE task_id=?', candidate.task_id).toArray()[0]
        if (!claimed || claimed.status !== 'claimed' || claimed.lease_id !== leaseId) continue
        this.audit(now, `device:${deviceId}`, 'task.claimed', claimed.task_id, { lease_expires_at: leaseExpiresAt })
        tasks.push({
          task_id: claimed.task_id,
          tool: claimed.tool,
          payload: JSON.parse(claimed.payload_json),
          lease_id: leaseId,
          lease_expires_at: leaseExpiresAt,
          expires_at: claimed.expires_at
        })
      }
    }
    return { tasks, counts: this.deviceQueueCounts(deviceId, now) }
  }

  async devicePoll(body, deviceId, now, admission) {
    if (body.device_id !== undefined && body.device_id !== deviceId) return { status: 403, body: { ok: false, error: 'DEVICE_MISMATCH' } }
    let waitMs = 0
    if (body.wait_ms !== undefined) {
      if (!Number.isSafeInteger(body.wait_ms) || body.wait_ms < 0 || body.wait_ms > MAX_DEVICE_WAIT_MS) return { status: 400, body: { ok: false, error: 'BAD_WAIT_MS' } }
      waitMs = body.wait_ms
    }
    this.expireDue(now)
    // 标记在线并更新最后通信时间（设备行写入；预算行写入另计 1 行，保留余量）。
    this.sql.exec('UPDATE devices SET last_poll_at=?, online=1, offline_at=NULL, updated_at=? WHERE device_id=?', now, now, deviceId)

    // V1.1：允许设备在一次轮询中按自身并发槽位领取多个独立任务（逐任务独立租约，租约过期只影响对应任务）。
    // 旧版 V1.0 设备不上报 concurrency → 上限按 1 处理，保持原行为（不重复下发已领取任务）。
    // V1.4：新设备可带 wait_ms 做长轮询；有任务立即领取，空闲时最多挂起 25s（单次请求只计一次预算）。
    // 旧设备不带 wait_ms → 立即返回，保持 V1.0/V1.1 行为。
    const envMax = this.deviceMaxConcurrent()
    const reqConc = Number.isSafeInteger(body.concurrency) && body.concurrency >= 1 ? Math.min(MAX_DEVICE_CONCURRENCY_CAP, body.concurrency) : 1
    this._deviceConcurrency.set(deviceId, reqConc)
    const maxConc = Math.min(envMax, reqConc)
    if (waitMs > 0) this._lastDevicePollAt.set(deviceId, Date.now())
    const started = Date.now()
    let t = now
    let res = this._claimDeviceTasks(deviceId, t, maxConc)
    if (res.tasks.length === 0 && waitMs > 0) {
      this._waitingPollers.set(deviceId, (this._waitingPollers.get(deviceId) || 0) + 1)
      try {
        while (true) {
          const elapsed = Date.now() - started
          if (elapsed >= waitMs) break
          const dev = this.sql.exec('SELECT status FROM devices WHERE device_id=?', deviceId).toArray()[0]
          if (!dev || dev.status !== 'active') break
          if (this.getMeta('emergency_stop') === '1') break
          // V1.5.1：空闲期间只挂起内存等待，不发 SQL 轮询；新任务提交或超时后只查询一次。
          await this._waitSignal(this._pollWaiters, deviceId, waitMs - elapsed)
          t = now + (Date.now() - started)
          this.expireDue(t)
          res = this._claimDeviceTasks(deviceId, t, maxConc)
          if (res.tasks.length > 0) break
        }
      } finally {
        const n = (this._waitingPollers.get(deviceId) || 1) - 1
        if (n > 0) this._waitingPollers.set(deviceId, n)
        else this._waitingPollers.delete(deviceId)
      }
      if (res.tasks.length === 0) t = now + (Date.now() - started)
    }
    if (res.tasks.length > 0) t = now + (Date.now() - started)
    if (waitMs > 0) this._lastDevicePollAt.set(deviceId, Date.now())
    // 长轮询返回时刷新最后通信时间，避免在线窗口因挂起而老化。
    this.sql.exec('UPDATE devices SET last_poll_at=?, online=1, offline_at=NULL, updated_at=? WHERE device_id=?', t, t, deviceId)
    return {
      status: 200,
      body: {
        ok: true,
        // task 字段保留给 V1.0 设备端；tasks 为 V1.1 批量字段（可能为空数组）。
        task: res.tasks.length > 0 ? res.tasks[0] : null,
        tasks: res.tasks,
        in_flight: res.counts.active > 0,
        active_tasks: res.counts.active,
        queued_tasks: res.counts.queued,
        max_concurrent: maxConc,
        poll_after_ms: admission.pollAfter,
        long_poll_ms: waitMs,
        server_time: t
      }
    }
  }

  deviceStart(body, deviceId, now) {
    const { task_id, lease_id } = body
    if (typeof task_id !== 'string' || !TASK_ID_RE.test(task_id)) return { status: 400, body: { ok: false, error: 'BAD_TASK_ID' } }
    if (typeof lease_id !== 'string' || !TASK_ID_RE.test(lease_id)) return { status: 400, body: { ok: false, error: 'BAD_LEASE_ID' } }
    this.expireDue(now)
    const t = this.sql.exec('SELECT * FROM tasks WHERE task_id=?', task_id).toArray()[0]
    if (!t) return { status: 404, body: { ok: false, error: 'TASK_NOT_FOUND' } }
    if (t.device_id !== deviceId) return { status: 403, body: { ok: false, error: 'DEVICE_MISMATCH' } }
    if (t.lease_id !== lease_id) return { status: 409, body: { ok: false, error: 'LEASE_MISMATCH' } }
    if (t.status === 'running') return { status: 200, body: { ok: true, task_id, state: 'running', duplicate: true } }
    if (t.status !== 'claimed') return { status: 409, body: { ok: false, error: 'TASK_NOT_STARTABLE', state: t.status } }
    if (t.lease_expires_at === null || now >= t.lease_expires_at) return { status: 409, body: { ok: false, error: 'LEASE_EXPIRED' } }
    if (!canTransition('claimed', 'running')) return { status: 409, body: { ok: false, error: 'ILLEGAL_TRANSITION' } }
    this.sql.exec("UPDATE tasks SET status='running', started_at=? WHERE task_id=? AND status='claimed' AND lease_id=?", now, task_id, lease_id)
    this.audit(now, `device:${deviceId}`, 'task.started', task_id, {})
    return { status: 200, body: { ok: true, task_id, state: 'running' } }
  }

  async deviceReceipt(body, deviceId, auth, now) {
    const { task_id, lease_id, status, result, error_code, receipt_message, receipt_signature } = body
    if (typeof task_id !== 'string' || !TASK_ID_RE.test(task_id)) return { status: 400, body: { ok: false, error: 'BAD_TASK_ID' } }
    if (typeof lease_id !== 'string' || !TASK_ID_RE.test(lease_id)) return { status: 400, body: { ok: false, error: 'BAD_LEASE_ID' } }
    if (status !== 'success' && status !== 'failed') return { status: 400, body: { ok: false, error: 'BAD_RECEIPT_STATUS' } }
    if (typeof receipt_message !== 'string' || receipt_message.length > 1024) return { status: 400, body: { ok: false, error: 'BAD_RECEIPT_MESSAGE' } }
    if (typeof receipt_signature !== 'string' || !HEX128_RE.test(receipt_signature)) return { status: 400, body: { ok: false, error: 'BAD_RECEIPT_SIGNATURE_FORMAT' } }
    if (status === 'failed' && (typeof error_code !== 'string' || !ERROR_CODE_RE.test(error_code))) {
      return { status: 400, body: { ok: false, error: 'BAD_ERROR_CODE' } }
    }
    if (status === 'success' && !isPlainObject(result)) return { status: 400, body: { ok: false, error: 'BAD_RESULT' } }
    if (status === 'success' && error_code !== undefined) return { status: 400, body: { ok: false, error: 'UNEXPECTED_ERROR_CODE' } }
    if (status === 'failed' && result !== undefined) return { status: 400, body: { ok: false, error: 'UNEXPECTED_RESULT' } }

    this.expireDue(now)
    const t = this.sql.exec('SELECT * FROM tasks WHERE task_id=?', task_id).toArray()[0]
    if (!t) return { status: 404, body: { ok: false, error: 'TASK_NOT_FOUND' } }
    if (t.device_id !== deviceId) return { status: 403, body: { ok: false, error: 'DEVICE_MISMATCH' } }
    if (t.lease_id !== lease_id) return { status: 409, body: { ok: false, error: 'LEASE_MISMATCH' } }

    const resultStr = status === 'success' ? JSON.stringify(result) : 'null'
    const resultSha = await sha256Hex(resultStr)
    const expectedMsg = receiptMessage({ taskId: task_id, leaseId: lease_id, deviceId, status, resultSha256: resultSha, errorCode: status === 'failed' && Object.prototype.hasOwnProperty.call(S4_TOOL_OPS, t.tool) ? error_code : undefined })
    if (receipt_message !== expectedMsg) return { status: 400, body: { ok: false, error: 'RECEIPT_MESSAGE_MISMATCH' } }
    const innerOk = await this.verifyReceiptInner(auth.publicKey, auth.previousPublicKey, auth.previousKeyExpiresAt, now, expectedMsg, receipt_signature)
    if (!innerOk) return { status: 401, body: { ok: false, error: 'BAD_RECEIPT_SIGNATURE' } }

    if (status === 'success') {
      if (t.tool === 'backend_ping') {
        try { this.validateBackendPingResult(result, t) } catch (e) {
          return { status: 400, body: { ok: false, error: e.code || 'BAD_PING_RESULT' } }
        }
        if (result.task_id !== task_id) return { status: 400, body: { ok: false, error: 'RESULT_TASK_MISMATCH' } }
        const payload = JSON.parse(t.payload_json)
        if ((result.nonce ?? null) !== (payload.nonce ?? null)) return { status: 400, body: { ok: false, error: 'RESULT_NONCE_MISMATCH' } }
      } else if (this.env.S4_FILE_OPS_ENABLED === 'yes' && Object.prototype.hasOwnProperty.call(S4_TOOL_OPS, t.tool)) {
        const rv = validateS4Result(t.tool, result, task_id)
        if (!rv.ok) return { status: 400, body: { ok: false, error: rv.error } }
      } else {
        return { status: 400, body: { ok: false, error: 'TOOL_NOT_ALLOWED' } }
      }
    }

    if (t.status === 'success' || t.status === 'failed') {
      // 重复回执安全处理：完全一致 → 幂等成功；任何差异 → 冲突，不改状态。
      const same = t.status === status && t.lease_id === lease_id && t.receipt_message === receipt_message && t.receipt_signature === receipt_signature &&
        (status === 'success' ? t.result_json === resultStr : t.error_code === error_code)
      if (same) return { status: 200, body: { ok: true, task_id, state: t.status, duplicate: true } }
      return { status: 409, body: { ok: false, error: 'RECEIPT_CONFLICT', state: t.status } }
    }
    if (!receiptSourceAllowed(t.status)) {
      return { status: 409, body: { ok: false, error: 'RECEIPT_NOT_ALLOWED_IN_STATE', state: t.status } }
    }
    if (!canTransition(t.status, status)) return { status: 409, body: { ok: false, error: 'ILLEGAL_TRANSITION' } }

    this.sql.exec(
      `UPDATE tasks SET status=?, completed_at=?, result_json=?, error_code=?, receipt_message=?, receipt_signature=?
       WHERE task_id=? AND status=? AND lease_id=?`,
      status, now, status === 'success' ? resultStr : null, status === 'failed' ? error_code : null,
      receipt_message, receipt_signature, task_id, t.status, lease_id
    )
    this.audit(now, `device:${deviceId}`, t.status === 'unknown' ? 'task.reconciled_from_unknown' : 'task.completed', task_id, { state: status })
    this._notifyTaskWaiters(task_id)
    return { status: 200, body: { ok: true, task_id, state: status, duplicate: false, reconciled: t.status === 'unknown' } }
  }

  validateBackendPingResult(result, task) {
    const keys = Object.keys(result).sort().join(',')
    if (keys !== 'executed_at,marker,nonce,runtime,task_id') {
      const e = new Error('BAD_PING_RESULT_KEYS'); e.code = 'BAD_PING_RESULT'; throw e
    }
    if (result.marker !== 'S3_BACKEND_PING_OK') { const e = new Error('BAD_PING_MARKER'); e.code = 'BAD_PING_RESULT'; throw e }
    if (!safeInt(result.executed_at) || result.executed_at <= 0) { const e = new Error('BAD_PING_TIME'); e.code = 'BAD_PING_RESULT'; throw e }
    if (result.runtime !== 's3-device-v1') { const e = new Error('BAD_PING_RUNTIME'); e.code = 'BAD_PING_RESULT'; throw e }
    if (typeof result.task_id !== 'string') { const e = new Error('BAD_PING_TASK'); e.code = 'BAD_PING_RESULT'; throw e }
  }

  deviceOffline(body, deviceId, now) {
    if (body.device_id !== undefined && body.device_id !== deviceId) return { status: 403, body: { ok: false, error: 'DEVICE_MISMATCH' } }
    const reason = typeof body.reason === 'string' && /^[A-Z0-9_]{1,40}$/.test(body.reason) ? body.reason : 'SHUTDOWN'
    this.sql.exec('UPDATE devices SET online=0, offline_at=?, updated_at=? WHERE device_id=?', now, now, deviceId)
    this.audit(now, `device:${deviceId}`, 'device.offline', null, { reason })
    this._notifySignal(this._pollWaiters, deviceId)
    this._lastDevicePollAt.delete(deviceId)
    return { status: 200, body: { ok: true, device_id: deviceId, online: false, explicit_offline: true } }
  }
}
// Open Remote MCP — MCP endpoint worker (ChatGPT Sites). Exposes 11 s4_* structured file tools.
// 仅暴露结构化文件操作工具；无删除、无终端、无 Python、无任意 URL。
// 凭据来自 Sites Secret：S4_RELAY_URL、S4_AGENT_ID、S4_AGENT_PRIVATE_KEY、S4_DEVICE_ID、
// S4_DEVICE_PUB、S4_WINDOW_DEADLINE_MS；owner 门禁 S1_SITE_OWNER_ID（fail-closed）。
const TIMEOUT_MS = 4000
const MAX_RESP_BYTES = 32768
import { S4_TOOL_OPS, validateS4TaskPayload } from '../../relay/s4_task_schema.mjs'
const HEX64 = /^[a-f0-9]{64}$/
const HEX88 = /^[a-f0-9]{88}$/
const HEX128 = /^[a-f0-9]{128}$/
const PRIV_RE = /^[a-f0-9]{64,200}$/
const ID_RE = /^[a-z0-9][a-z0-9-]{2,39}$/
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const TOOL_TO_OP = {
  s4_list: 'list', s4_read: 'read', s4_search_name: 'search_name', s4_search_content: 'search_content',
  s4_create: 'create', s4_update: 'update', s4_append: 'append', s4_batch_read: 'batch_read'
}
const enc = new TextEncoder()

const json = (status, obj) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } })
const ok = text => ({ content: [{ type: 'text', text }] })
const err = text => ({ isError: true, content: [{ type: 'text', text }] })
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const hexToBytes = h => {
  if (typeof h !== 'string' || h.length % 2 !== 0 || !/^[a-f0-9]*$/.test(h)) return null
  const o = new Uint8Array(h.length / 2)
  for (let i = 0; i < o.length; i++) o[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16)
  return o
}
const toHex = b => Array.from(new Uint8Array(b), x => x.toString(16).padStart(2, '0')).join('')
const sha256Hex = async s => toHex(await crypto.subtle.digest('SHA-256', enc.encode(s)))
const randomHex = () => toHex(crypto.getRandomValues(new Uint8Array(16)))
async function signHex(priv, msg) {
  const key = await crypto.subtle.importKey('pkcs8', hexToBytes(priv), { name: 'Ed25519' }, false, ['sign'])
  return toHex(await crypto.subtle.sign({ name: 'Ed25519' }, key, enc.encode(msg)))
}
async function verifyHex(pub, msg, sig) {
  const s = hexToBytes(sig); const k = hexToBytes(pub)
  if (!s || !k) return false
  try {
    const key = await crypto.subtle.importKey('spki', k, { name: 'Ed25519' }, false, ['verify'])
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, s, enc.encode(msg))
  } catch { return false }
}
async function readLimited(resp, max) {
  const len = resp.headers.get('content-length')
  if (len && /^\d+$/.test(len) && Number(len) > max) return { tooLarge: true }
  const r = resp.body?.getReader()
  if (!r) return { bytes: new Uint8Array(0), tooLarge: false }
  const chunks = []; let total = 0
  while (true) {
    const { done, value } = await r.read()
    if (done) break
    total += value.byteLength
    if (total > max) { try { await r.cancel() } catch {} ; return { tooLarge: true } }
    chunks.push(value)
  }
  const out = new Uint8Array(total); let off = 0
  for (const c of chunks) { out.set(c, off); off += c.length }
  return { bytes: out, tooLarge: false }
}

const tool = (name, description, properties, required = []) => ({
  name, description,
  inputSchema: { type: 'object', properties, required, additionalProperties: false },
  annotations: { readOnlyHint: /^s4_(list|read|search_name|search_content|batch_read|device_status|task_status)$/.test(name), openWorldHint: true, destructiveHint: false, idempotentHint: !/^s4_(create|update|append|task_cancel)$/.test(name) }
})
const STR = { type: 'string', minLength: 1, maxLength: 1024 }
const INT = { type: 'integer', minimum: 1, maximum: 1048576 }
const TOOLS = [
  tool('s4_device_status', '查询固定 Windows 设备在线状态；无参数，不读写文件。', {}),
  tool('s4_list', '列出显式授权目录内的条目（不跟随链接）。', { path: STR, limit: { type: 'integer', minimum: 1, maximum: 1000 } }, ['path']),
  tool('s4_read', '读取显式授权目录内单个文件；返回 base64 与 UTF-8 标记。', { path: STR, max_bytes: INT }, ['path']),
  tool('s4_search_name', '在授权目录内按字面量搜索文件名（不跟随链接/硬链接）。', { root: STR, query: { type: 'string', minLength: 1, maxLength: 200 } }, ['root', 'query']),
  tool('s4_search_content', '在授权目录内按字面量搜索文本内容（有字节与结果上限）。', { root: STR, query: { type: 'string', minLength: 1, maxLength: 200 }, max_file_bytes: INT }, ['root', 'query']),
  tool('s4_create', '原子创建新文件；目标必须不存在且必须显式 expected_version:null。', { path: STR, text: { type: 'string', maxLength: 1048576 }, content_base64: { type: 'string', maxLength: 1400000 }, expected_version: { type: 'null' } }, ['path', 'expected_version']),
  tool('s4_update', '按 expected_sha256 版本校验后原子替换文件；版本冲突拒绝覆盖。', { path: STR, text: { type: 'string', maxLength: 1048576 }, content_base64: { type: 'string', maxLength: 1400000 }, expected_sha256: { type: 'string', pattern: '^[a-f0-9]{64}$' } }, ['path', 'expected_sha256']),
  tool('s4_append', '按 expected_sha256 版本校验后原子追加内容；版本冲突拒绝覆盖。', { path: STR, text: { type: 'string', maxLength: 1048576 }, content_base64: { type: 'string', maxLength: 1400000 }, expected_sha256: { type: 'string', pattern: '^[a-f0-9]{64}$' } }, ['path', 'expected_sha256']),
  tool('s4_batch_read', '批量读取 1..20 个授权文件；单个失败不返回敏感细节。', { paths: { type: 'array', minItems: 1, maxItems: 20, items: STR } }, ['paths']),
  tool('s4_task_status', '按显式 task_id 查询指定 S4 任务；归属/关联/操作类型/回执逐层校验，成功与失败回执均独立验证设备 Ed25519 签名。', {
    task_id: { type: 'string', minLength: 36, maxLength: 36, pattern: UUID_V4.source },
    tool: { type: 'string', enum: Object.keys(TOOL_TO_OP) }
  }, ['task_id']),
  tool('s4_task_cancel', '取消指定 task_id 且尚未开始运行的 S4 任务；运行中不强行取消。', {
    task_id: { type: 'string', minLength: 36, maxLength: 36, pattern: UUID_V4.source }
  }, ['task_id'])
]
const PAGE = '<!doctype html><html lang="en"><meta charset="utf-8"><title>Open Remote MCP</title><body><h1>Open Remote MCP</h1><p>Owner-only endpoint. MCP endpoint: POST /mcp (11 s4_* structured file tools; no delete, terminal or Python execution).</p></body></html>'

function cfg(env) {
  const relay = env?.S4_RELAY_URL, agentId = env?.S4_AGENT_ID, priv = env?.S4_AGENT_PRIVATE_KEY
  const deviceId = env?.S4_DEVICE_ID, devicePub = env?.S4_DEVICE_PUB
  if (typeof relay !== 'string') return { ok: false, error: 'S4_RELAY_URL 未配置' }
  let u; try { u = new URL(relay) } catch { return { ok: false, error: 'S4_RELAY_URL 格式错误' } }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash || u.pathname !== '/' || !u.hostname) return { ok: false, error: 'S4_RELAY_URL 必须是无路径无查询的固定 HTTPS 源' }
  if (typeof agentId !== 'string' || !ID_RE.test(agentId)) return { ok: false, error: 'S4_AGENT_ID 未配置或格式不符' }
  if (typeof priv !== 'string' || !PRIV_RE.test(priv) || priv.length % 2 !== 0) return { ok: false, error: 'S4_AGENT_PRIVATE_KEY 未配置或格式不符' }
  if (typeof deviceId !== 'string' || !ID_RE.test(deviceId)) return { ok: false, error: 'S4_DEVICE_ID 未配置或格式不符' }
  if (typeof devicePub !== 'string' || !HEX88.test(devicePub)) return { ok: false, error: 'S4_DEVICE_PUB 未配置或格式不符' }
  const kv = Number(env?.S4_AGENT_KEY_VERSION || 1)
  if (!Number.isSafeInteger(kv) || kv < 1) return { ok: false, error: 'S4_AGENT_KEY_VERSION 格式不符' }
  const deadlineRaw = env?.S4_WINDOW_DEADLINE_MS, deadlineMs = Number(deadlineRaw)
  if (deadlineRaw === undefined || deadlineRaw === null || deadlineRaw === '' || !Number.isSafeInteger(deadlineMs) || deadlineMs < 0) return { ok: false, error: 'S4_WINDOW_DEADLINE_MS 未配置或格式不符' }
  // V1.0 长期模式：显式配置 '0' 表示无窗口截止；任何正整数仍为绝对 Unix 毫秒截止，过期即 S4_WINDOW_CLOSED。
  const effectiveDeadlineMs = deadlineMs === 0 ? Number.MAX_SAFE_INTEGER : deadlineMs
  return { ok: true, relay: u.origin, agentId, privateKeyHex: priv, keyVersion: kv, deviceId, devicePub, deadlineMs: effectiveDeadlineMs }
}

async function signed(env, route, bodyObj) {
  const c = cfg(env)
  if (!c.ok) return { ok: false, error: c.error }
  if (!/^\/v1\/agent\/[a-z-]+$/.test(route)) return { ok: false, error: 'S4 路由不允许' }
  if (Date.now() >= c.deadlineMs) return { ok: false, error: 'S4_WINDOW_CLOSED', code: 'S4_WINDOW_CLOSED' }
  const body = JSON.stringify(bodyObj), ts = Date.now(), nonce = randomHex(), bsha = await sha256Hex(body)
  const canonical = ['S3REQ1', 'agent', c.agentId, 'POST', route, String(ts), nonce, bsha].join('\n')
  let sig; try { sig = await signHex(c.privateKeyHex, canonical) } catch { return { ok: false, error: 'S4 服务端签名失败' } }
  const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), TIMEOUT_MS)
  let resp, read
  try {
    resp = await fetch(c.relay + route, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-s3-role': 'agent', 'x-s3-key-id': c.agentId, 'x-s3-key-version': String(c.keyVersion), 'x-s3-timestamp': String(ts), 'x-s3-nonce': nonce, 'x-s3-signature': sig },
      body, redirect: 'manual', signal: ctl.signal
    })
    if (resp.redirected === true || (resp.status >= 300 && resp.status < 400)) return { ok: false, error: 'S4 请求失败：REDIRECT_REJECTED' }
    if (typeof resp.url === 'string' && resp.url.length > 0 && resp.url !== c.relay + route) return { ok: false, error: 'S4 请求失败：FINAL_ENDPOINT_MISMATCH' }
    read = await readLimited(resp, MAX_RESP_BYTES)
  } catch { return { ok: false, error: `S4 请求失败：${ctl.signal.aborted ? 'timeout' : 'network'}` } } finally { clearTimeout(timer) }
  if (read.tooLarge) return { ok: false, error: 'S4 请求失败：响应超过上限' }
  let data = null; try { data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(read.bytes)) } catch {}
  if (resp.status !== 200) return { ok: false, error: `S4 请求失败：HTTP ${resp.status}${data?.error ? ' ' + data.error : ''}`, status: resp.status }
  if (!isObj(data) || data.ok !== true) return { ok: false, error: 'S4 请求失败：响应内容不符' }
  return { ok: true, data, cfg: c }
}

function validateToolArgs(name, args) {
  if (!isObj(args)) return { ok: false, error: '参数必须为对象' }
  const op = TOOL_TO_OP[name]
  if (!op) return { ok: false, error: '工具不允许' }
  // 与 relay/设备端共用同一份严格 schema，避免 Sites 校验与后端不一致。
  const v = validateS4TaskPayload(name, { op, args })
  return v.ok ? { ok: true } : { ok: false, error: v.error }
}

async function submitTool(env, name, args) {
  const v = validateToolArgs(name, args)
  if (!v.ok) return err(`S4 参数拒绝：${v.error}`)
  const op = TOOL_TO_OP[name]
  if (!op) return err('S4 工具不允许')
  const clean = { ...args }
  const r = await signed(env, '/v1/agent/task-submit', {
    client_request_id: 'site-' + randomHex(), device_id: cfg(env).deviceId, tool: name, payload: { op, args: clean }, ttl_seconds: 90
  })
  if (!r.ok) return err(r.error)
  const t = r.data.task
  if (!isObj(t) || !UUID_V4.test(t.task_id || '') || t.tool !== name || t.device_id !== r.cfg.deviceId) return err('S4 任务响应格式不符')
  return ok(`S4_TASK_SUBMITTED task_id=${t.task_id} tool=${name} state=${t.status} device_online=${r.data.device_online === true}`)
}

// 回执独立验签：success 与 failed 分别校验消息字段绑定 task_id/lease_uuid/device_id/status 与结果哈希。
// success：result 形状固定为 { output, task_id, tool }，哈希绑定 JSON.stringify(result)；
// failed：无 result（relay 侧为 null），哈希绑定 'null'。
async function verifyS4Receipt(task, pubHex, deviceId, status) {
  if (!isObj(task.receipt)) return false
  const { message, signature } = task.receipt
  if (typeof message !== 'string' || message.length > 1024 || typeof signature !== 'string' || !HEX128.test(signature)) return false
  let parsed; try { parsed = JSON.parse(message) } catch { return false }
  if (!Array.isArray(parsed) || parsed.length !== (status === 'failed' ? 7 : 6) || parsed[0] !== (status === 'failed' ? 'S4-RCPT2' : 'S3-RCPT1') || parsed[1] !== task.task_id || !UUID_V4.test(parsed[2] || '') || parsed[3] !== deviceId || parsed[4] !== status) return false
  if (status === 'success') {
    if (!isObj(task.result) || task.result.task_id !== task.task_id || task.result.tool !== task.tool || !isObj(task.result.output)) return false
    if (Object.keys(task.result).sort().join(',') !== 'output,task_id,tool') return false
    if (parsed[5] !== await sha256Hex(JSON.stringify(task.result))) return false
  } else {
    if (task.result !== null && task.result !== undefined) return false
    if (parsed[5] !== await sha256Hex('null') || typeof task.error_code !== 'string' || !task.error_code || parsed[6] !== task.error_code) return false
  }
  return verifyHex(pubHex, message, signature)
}

// 入参解析：仅允许 task_id（必填，UUID v4）与可选 tool（8 个文件操作工具之一）；未知参数拒绝。
function parseStatusArgs(args) {
  if (!isObj(args)) return { ok: false, error: 'S4_BAD_ARGS' }
  const extra = Object.keys(args).filter(k => k !== 'task_id' && k !== 'tool')
  if (extra.length) return { ok: false, error: 'S4_UNKNOWN_PARAM' }
  if (typeof args.task_id !== 'string' || !UUID_V4.test(args.task_id)) return { ok: false, error: 'S4_TASK_ID_REQUIRED' }
  if (args.tool !== undefined && !TOOL_TO_OP[args.tool]) return { ok: false, error: 'S4_TOOL_NOT_ALLOWED' }
  return { ok: true, taskId: args.task_id, tool: args.tool }
}

function parseCancelArgs(args) {
  if (!isObj(args)) return { ok: false, error: 'S4_BAD_ARGS' }
  const extra = Object.keys(args).filter(k => k !== 'task_id')
  if (extra.length) return { ok: false, error: 'S4_UNKNOWN_PARAM' }
  if (typeof args.task_id !== 'string' || !UUID_V4.test(args.task_id)) return { ok: false, error: 'S4_TASK_ID_REQUIRED' }
  return { ok: true, taskId: args.task_id }
}

async function taskStatus(env, args) {
  const c = cfg(env); if (!c.ok) return err(c.error)
  const p = parseStatusArgs(args)
  if (!p.ok) return err(p.error)
  // 只调用按 task_id 精确查询的 /v1/agent/task-status；不再调用 task-latest，避免串到其他会话任务。
  const r = await signed(env, '/v1/agent/task-status', { task_id: p.taskId })
  if (!r.ok) return err(r.status === 404 ? 'S4_TASK_NOT_FOUND' : r.error)
  const t = r.data.task
  if (!isObj(t) || !UUID_V4.test(t.task_id || '') || typeof t.status !== 'string') return err('S4 任务状态格式不符')
  // 请求关联：返回 task_id 必须等于请求 task_id。
  if (t.task_id !== p.taskId) return err('S4_TASK_MISMATCH')
  // 归属校验：设备绑定；client_request_id 必须为本 Sites 提交链路（site- 前缀），运营/自动测试任务不可查询。
  if (t.device_id !== c.deviceId) return err('S4_DEVICE_MISMATCH')
  if (typeof t.client_request_id !== 'string' || !t.client_request_id.startsWith('site-')) return err('S4_TASK_NOT_SITE_SUBMITTED')
  // 操作类型：task.tool 必须在文件操作白名单；入参 tool 给定时必须与 task.tool 相等，否则拒绝且不泄露结果。
  if (!TOOL_TO_OP[t.tool]) return err('S4_TOOL_NOT_ALLOWED')
  if (p.tool !== undefined && t.tool !== p.tool) return err('S4_TOOL_MISMATCH')

  if (t.status === 'success') {
    if (!await verifyS4Receipt(t, c.devicePub, c.deviceId, 'success')) return err(`S4_RECEIPT_INVALID task_id=${t.task_id}`)
    return ok(`S4_TASK_SUCCESS task_id=${t.task_id} tool=${t.tool} receipt_verified=true result=${JSON.stringify(t.result.output)}`)
  }
  if (t.status === 'failed') {
    if (!await verifyS4Receipt(t, c.devicePub, c.deviceId, 'failed')) return err(`S4_RECEIPT_INVALID task_id=${t.task_id}`)
    const code = typeof t.error_code === 'string' && t.error_code ? t.error_code : 'UNKNOWN'
    return ok(`S4_TASK_FAILED task_id=${t.task_id} tool=${t.tool} receipt_verified=true error_code=${code}`)
  }
  return ok(`S4_TASK_${String(t.status).toUpperCase()} task_id=${t.task_id} tool=${t.tool}`)
}

async function taskCancel(env, args) {
  const c = cfg(env); if (!c.ok) return err(c.error)
  const p = parseCancelArgs(args)
  if (!p.ok) return err(p.error)
  // 必须显式 task_id；不提供“取消最新”默认路径，避免误取消其他聊天框的任务。
  const r = await signed(env, '/v1/agent/task-cancel', { task_id: p.taskId })
  if (!r.ok) return err(r.status === 404 ? 'S4_TASK_NOT_FOUND' : r.error)
  const t = r.data.task
  if (!isObj(t) || !UUID_V4.test(t.task_id || '') || t.task_id !== p.taskId || t.device_id !== c.deviceId) return err('S4 取消响应格式不符')
  return ok(`S4_TASK_${String(t.status || '').toUpperCase()} task_id=${t.task_id}`)
}

// owner 门禁（fail-closed）：
// - Sites 文档说明 `oai-authenticated-user-id` 为“站点作用域用户 ID”（每个 Site 取值不同），`oai-authenticated-user-email` 为已验证邮箱；
//   二者均由 Sites 网关在校验调用者可访问该私有站点后注入；匿名外部请求在到达 worker 前即被网关拒绝（401）。
// - 任一已配置的 owner 凭据（S1_SITE_OWNER_ID 精确匹配，可逗号分隔多个；或 S1_SITE_OWNER_EMAIL 邮箱精确匹配）命中才放行；
//   两项都未配置、头缺失或不匹配一律 403 fail-closed。
function ownerAllowed(req, env) {
  const rawIds = env?.S1_SITE_OWNER_ID
  const ids = (typeof rawIds === 'string' ? rawIds.split(',') : []).map(s => s.trim()).filter(Boolean)
  const uid = req.headers.get('oai-authenticated-user-id')
  if (typeof uid === 'string' && uid.length > 0 && ids.includes(uid)) return true
  const wantEmail = typeof env?.S1_SITE_OWNER_EMAIL === 'string' ? env.S1_SITE_OWNER_EMAIL.trim().toLowerCase() : ''
  const gotEmail = req.headers.get('oai-authenticated-user-email')
  if (wantEmail.length > 0 && typeof gotEmail === 'string' && gotEmail.trim().toLowerCase() === wantEmail) return true
  return false
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url)
    if (u.pathname !== '/mcp') {
      if (req.method === 'GET' || req.method === 'HEAD') return new Response(req.method === 'HEAD' ? null : PAGE, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } })
      return new Response(null, { status: 405, headers: { Allow: 'GET, HEAD' } })
    }
    if (req.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'POST' } })
    if (!ownerAllowed(req, env)) return json(403, { jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Forbidden' } })
    let msg; try { msg = await req.json() } catch { return json(200, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) }
    const { id, method, params } = msg ?? {}
    const reply = result => json(200, { jsonrpc: '2.0', id, result })
    if (method === 'server/discover') return reply({ supportedVersions: ['2026-07-28'], capabilities: { tools: {} } })
    if (method === 'initialize') {
      const pv = typeof params?.protocolVersion === 'string' ? params.protocolVersion : ''
      const supported = ['2025-03-26', '2025-06-18', '2025-11-25', '2026-07-28']
      return reply({ protocolVersion: supported.includes(pv) ? pv : '2026-07-28', capabilities: { tools: {} }, serverInfo: { name: 'open-remote-mcp', version: '1.0.0' } })
    }
    if (method === 'ping') return reply({})
    if (method === 'tools/list') return reply({ tools: TOOLS })
    if (method === 'tools/call') {
      const name = params?.name, args = params?.arguments ?? {}
      if (name === 'ping') {
        // 旧版 ping 兼容：仅返回连通标记 + 平台注入的站点作用域用户 ID 的不可逆指纹（长度:sha256 前 16 位），绝不回显原文。
        const uid = req.headers.get('oai-authenticated-user-id')
        const fp = typeof uid === 'string' && uid.length > 0 ? `${uid.length}:${(await sha256Hex(uid)).slice(0, 16)}` : 'none'
        return reply(ok(`OPEN_REMOTE_MCP_OK owner_id_fp=${fp}`))
      }
      if (name === 's4_device_status') {
        const c = cfg(env); if (!c.ok) return reply(err(c.error))
        const r = await signed(env, '/v1/agent/device-status', { device_id: c.deviceId })
        if (!r.ok) return reply(err(r.error))
        const d = r.data.device
        if (!isObj(d) || d.device_id !== c.deviceId) return reply(err('S4 设备状态格式不符'))
        return reply(ok(`S4_DEVICE_${String(d.state || '').toUpperCase()} device_id=${d.device_id} pressure=${d.budget_pressure} poll_after_ms=${d.poll_after_ms}`))
      }
      if (name === 's4_task_status') return reply(await taskStatus(env, args))
      if (name === 's4_task_cancel') return reply(await taskCancel(env, args))
      if (name in TOOL_TO_OP) return reply(await submitTool(env, name, args))
      return reply(err('未知工具或参数不允许'))
    }
    return json(200, { jsonrpc: '2.0', id: id ?? null, error: { code: -32601, message: 'Method not found' } })
  }
}
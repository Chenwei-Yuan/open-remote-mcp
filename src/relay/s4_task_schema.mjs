// S4.1 集成共享校验：relay Worker 与 Windows DeviceAgent 共用；默认关闭，严格白名单。
export const S4_TOOL_OPS = Object.freeze({
  s4_list: 'list',
  s4_read: 'read',
  s4_search_name: 'search_name',
  s4_search_content: 'search_content',
  s4_create: 'create',
  s4_update: 'update',
  s4_append: 'append',
  s4_batch_read: 'batch_read'
})

export const S4_LIMITS = Object.freeze({
  maxBodyBytes: 65536,
  maxPayloadBytes: 32768,
  maxResultBytes: 24576,
  maxTextBytes: 16384,
  maxReadBytes: 16384,
  maxBatch: 20,
  maxQueryChars: 200,
  maxPathChars: 1024
})

const HEX64 = /^[a-f0-9]{64}$/
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const enc = new TextEncoder()
const byteLen = s => enc.encode(s).length
const goodPath = p => typeof p === 'string' && p.length > 0 && p.length <= S4_LIMITS.maxPathChars && !/[\u0000-\u001f\u007f]/.test(p) && !p.includes('/')
const goodQuery = q => typeof q === 'string' && q.length > 0 && q.length <= S4_LIMITS.maxQueryChars && !/[\u0000-\u001f\u007f]/.test(q)
const goodContent = (a) => {
  const hasText = typeof a.text === 'string'
  const hasB64 = typeof a.content_base64 === 'string'
  if (hasText === hasB64) return false
  if (hasText && byteLen(a.text) > S4_LIMITS.maxTextBytes) return false
  if (hasB64) {
    const b = a.content_base64
    if (b.length > Math.ceil(S4_LIMITS.maxTextBytes / 3) * 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(b) || b.length % 4 !== 0) return false
    const pad = b.endsWith('==') ? 2 : b.endsWith('=') ? 1 : 0
    if ((b.length / 4) * 3 - pad > S4_LIMITS.maxTextBytes) return false
  }
  return true
}

export function validateS4TaskPayload(tool, payload) {
  if (!Object.prototype.hasOwnProperty.call(S4_TOOL_OPS, tool)) return { ok: false, error: 'TOOL_NOT_ALLOWED' }
  if (!isObj(payload)) return { ok: false, error: 'S4_BAD_PAYLOAD' }
  const keys = Object.keys(payload)
  if (keys.length !== 2 || !keys.includes('op') || !keys.includes('args')) return { ok: false, error: 'S4_PAYLOAD_SHAPE' }
  if (payload.op !== S4_TOOL_OPS[tool] || !isObj(payload.args)) return { ok: false, error: 'S4_OP_MISMATCH' }
  const a = payload.args
  const name = tool
  const allow = {
    s4_list: ['path', 'limit'], s4_read: ['path', 'max_bytes'],
    s4_search_name: ['root', 'query'], s4_search_content: ['root', 'query', 'max_file_bytes'],
    s4_create: ['path', 'text', 'content_base64', 'expected_version'],
    s4_update: ['path', 'text', 'content_base64', 'expected_sha256'],
    s4_append: ['path', 'text', 'content_base64', 'expected_sha256'],
    s4_batch_read: ['paths']
  }[name]
  if (Object.keys(a).some(k => !allow.includes(k))) return { ok: false, error: 'S4_ARG_NOT_ALLOWED' }
  if ('path' in a && !goodPath(a.path)) return { ok: false, error: 'S4_BAD_PATH_ARG' }
  if ('root' in a && !goodPath(a.root)) return { ok: false, error: 'S4_BAD_ROOT_ARG' }
  if ('query' in a && !goodQuery(a.query)) return { ok: false, error: 'S4_BAD_QUERY_ARG' }
  if ('limit' in a && (!Number.isSafeInteger(a.limit) || a.limit < 1 || a.limit > 200)) return { ok: false, error: 'S4_BAD_LIMIT' }
  if ('max_bytes' in a && (!Number.isSafeInteger(a.max_bytes) || a.max_bytes < 1 || a.max_bytes > S4_LIMITS.maxReadBytes)) return { ok: false, error: 'S4_BAD_MAX_BYTES' }
  if ('max_file_bytes' in a && (!Number.isSafeInteger(a.max_file_bytes) || a.max_file_bytes < 1 || a.max_file_bytes > S4_LIMITS.maxReadBytes)) return { ok: false, error: 'S4_BAD_MAX_FILE_BYTES' }
  if (name === 's4_create') {
    if (!('expected_version' in a) || a.expected_version !== null) return { ok: false, error: 'S4_CREATE_REQUIRES_NULL_VERSION' }
    if (!goodContent(a)) return { ok: false, error: 'S4_BAD_CONTENT' }
  }
  if (name === 's4_update' || name === 's4_append') {
    if (typeof a.expected_sha256 !== 'string' || !HEX64.test(a.expected_sha256)) return { ok: false, error: 'S4_BAD_EXPECTED_SHA256' }
    if (!goodContent(a)) return { ok: false, error: 'S4_BAD_CONTENT' }
  }
  if (name === 's4_batch_read') {
    if (!Array.isArray(a.paths) || a.paths.length < 1 || a.paths.length > S4_LIMITS.maxBatch || a.paths.some(p => !goodPath(p))) return { ok: false, error: 'S4_BAD_BATCH' }
  }
  const normalized = { op: S4_TOOL_OPS[tool], args: a }
  if (byteLen(JSON.stringify(normalized)) > S4_LIMITS.maxPayloadBytes) return { ok: false, error: 'S4_PAYLOAD_TOO_LARGE' }
  return { ok: true, normalized }
}

export function validateS4Result(tool, result, expectedTaskId) {
  if (!Object.prototype.hasOwnProperty.call(S4_TOOL_OPS, tool)) return { ok: false, error: 'TOOL_NOT_ALLOWED' }
  if (!isObj(result)) return { ok: false, error: 'S4_RESULT_NOT_OBJECT' }
  if (Object.keys(result).sort().join(',') !== 'output,task_id,tool') return { ok: false, error: 'S4_RESULT_SHAPE' }
  if (typeof result.task_id !== 'string' || (expectedTaskId && result.task_id !== expectedTaskId)) return { ok: false, error: 'S4_RESULT_TASK_MISMATCH' }
  if (result.tool !== tool) return { ok: false, error: 'S4_RESULT_TOOL_MISMATCH' }
  if (!isObj(result.output) || result.output.ok !== true) return { ok: false, error: 'S4_RESULT_OUTPUT_INVALID' }
  if (byteLen(JSON.stringify(result)) > S4_LIMITS.maxResultBytes) return { ok: false, error: 'S4_RESULT_TOO_LARGE' }
  return { ok: true }
}
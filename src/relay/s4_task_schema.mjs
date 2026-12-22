// S4.1 集成共享校验：relay Worker、Windows DeviceAgent、Sites MCP 工具声明共用同一份限制与校验。
// V1.4：所有对外工具 JSON Schema 由本文件 S4_LIMITS 生成，避免 Sites 声明与 Relay/Agent/Executor 实际限制漂移。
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
  maxPageBytes: 8192,
  maxLinesPerPage: 1000,
  maxOffsetBytes: 1099511627776,
  maxStartLine: 100000000,
  maxBatch: 20,
  maxQueryChars: 200,
  maxPathChars: 1024,
  maxListLimit: 200,
  maxPagedFileBytes: 67108864,
  maxBatchContentBytes: 6144,
  batchDefaultBytesPerFile: 2048,
  maxBatchResultBytes: 24000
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

// 对外 MCP 工具参数 JSON Schema（Sites tools/list 直接使用；范围必须与 validateS4TaskPayload 完全一致）。
// s4_read：无分页参数为整文件读取（max_bytes 1..16384）；字节分页 max_bytes 4..8192；行分页禁止 max_bytes。
const S4_PATH = { type: 'string', minLength: 1, maxLength: S4_LIMITS.maxPathChars }
const S4_QUERY = { type: 'string', minLength: 1, maxLength: S4_LIMITS.maxQueryChars }
const S4_UUID_V4 = { type: 'string', minLength: 36, maxLength: 36, pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' }
const S4_CONTENT_TEXT = { type: 'string', maxLength: S4_LIMITS.maxTextBytes }
const S4_CONTENT_B64 = { type: 'string', maxLength: Math.ceil(S4_LIMITS.maxTextBytes / 3) * 4 }
const S4_SHA64 = { type: 'string', pattern: '^[a-f0-9]{64}$' }
const S4_FILE_TOOL_NAMES = Object.freeze(Object.keys(S4_TOOL_OPS))

export const S4_TOOL_SCHEMAS = Object.freeze({
  s4_device_status: Object.freeze({ type: 'object', properties: Object.freeze({}), required: Object.freeze([]), additionalProperties: false }),
  s4_list: Object.freeze({
    type: 'object',
    properties: Object.freeze({
      path: S4_PATH,
      limit: { type: 'integer', minimum: 1, maximum: S4_LIMITS.maxListLimit }
    }),
    required: ['path'],
    additionalProperties: false
  }),
  s4_read: Object.freeze({
    type: 'object',
    properties: Object.freeze({
      path: S4_PATH,
      max_bytes: {
        type: 'integer', minimum: 1, maximum: S4_LIMITS.maxReadBytes,
        description: `整文件读取：文件允许的最大字节数（1..${S4_LIMITS.maxReadBytes}，默认 ${S4_LIMITS.maxReadBytes}）；超限返回 FILE_TOO_LARGE，不截断。字节分页：每页最大字节数（${4}..${S4_LIMITS.maxPageBytes}，默认 ${S4_LIMITS.maxPageBytes}）。`
      },
      offset_bytes: { type: 'integer', minimum: 0, maximum: S4_LIMITS.maxOffsetBytes },
      start_line: { type: 'integer', minimum: 1, maximum: S4_LIMITS.maxStartLine },
      max_lines: { type: 'integer', minimum: 1, maximum: S4_LIMITS.maxLinesPerPage },
      expected_sha256: S4_SHA64
    }),
    required: ['path'],
    additionalProperties: false,
    allOf: [
      {
        if: { required: ['offset_bytes'] },
        then: { properties: { max_bytes: { type: 'integer', minimum: 4, maximum: S4_LIMITS.maxPageBytes } } }
      },
      {
        if: { anyOf: [{ required: ['start_line'] }, { required: ['max_lines'] }] },
        then: { not: { required: ['max_bytes'] } }
      }
    ]
  }),
  s4_search_name: Object.freeze({
    type: 'object',
    properties: Object.freeze({ root: S4_PATH, query: S4_QUERY }),
    required: ['root', 'query'],
    additionalProperties: false
  }),
  s4_search_content: Object.freeze({
    type: 'object',
    properties: Object.freeze({
      root: S4_PATH,
      query: S4_QUERY,
      max_file_bytes: { type: 'integer', minimum: 1, maximum: S4_LIMITS.maxReadBytes }
    }),
    required: ['root', 'query'],
    additionalProperties: false
  }),
  s4_create: Object.freeze({
    type: 'object',
    properties: Object.freeze({ path: S4_PATH, text: S4_CONTENT_TEXT, content_base64: S4_CONTENT_B64, expected_version: { type: 'null' } }),
    required: ['path', 'expected_version'],
    additionalProperties: false
  }),
  s4_update: Object.freeze({
    type: 'object',
    properties: Object.freeze({ path: S4_PATH, text: S4_CONTENT_TEXT, content_base64: S4_CONTENT_B64, expected_sha256: S4_SHA64 }),
    required: ['path', 'expected_sha256'],
    additionalProperties: false
  }),
  s4_append: Object.freeze({
    type: 'object',
    properties: Object.freeze({ path: S4_PATH, text: S4_CONTENT_TEXT, content_base64: S4_CONTENT_B64, expected_sha256: S4_SHA64 }),
    required: ['path', 'expected_sha256'],
    additionalProperties: false
  }),
  s4_batch_read: Object.freeze({
    type: 'object',
    properties: Object.freeze({
      paths: { type: 'array', minItems: 1, maxItems: S4_LIMITS.maxBatch, items: S4_PATH },
      max_bytes_per_file: { type: 'integer', minimum: 4, maximum: S4_LIMITS.maxPageBytes }
    }),
    required: ['paths'],
    additionalProperties: false
  }),
  s4_task_status: Object.freeze({
    type: 'object',
    properties: Object.freeze({ task_id: S4_UUID_V4, tool: { type: 'string', enum: S4_FILE_TOOL_NAMES } }),
    required: ['task_id'],
    additionalProperties: false
  }),
  s4_task_cancel: Object.freeze({
    type: 'object',
    properties: Object.freeze({ task_id: S4_UUID_V4 }),
    required: ['task_id'],
    additionalProperties: false
  })
})

export function validateS4TaskPayload(tool, payload) {
  if (!Object.prototype.hasOwnProperty.call(S4_TOOL_OPS, tool)) return { ok: false, error: 'TOOL_NOT_ALLOWED' }
  if (!isObj(payload)) return { ok: false, error: 'S4_BAD_PAYLOAD' }
  const keys = Object.keys(payload)
  if (keys.length !== 2 || !keys.includes('op') || !keys.includes('args')) return { ok: false, error: 'S4_PAYLOAD_SHAPE' }
  if (payload.op !== S4_TOOL_OPS[tool] || !isObj(payload.args)) return { ok: false, error: 'S4_OP_MISMATCH' }
  const a = payload.args
  const name = tool
  const allow = {
    s4_list: ['path', 'limit'], s4_read: ['path', 'max_bytes', 'offset_bytes', 'start_line', 'max_lines', 'expected_sha256'],
    s4_search_name: ['root', 'query'], s4_search_content: ['root', 'query', 'max_file_bytes'],
    s4_create: ['path', 'text', 'content_base64', 'expected_version'],
    s4_update: ['path', 'text', 'content_base64', 'expected_sha256'],
    s4_append: ['path', 'text', 'content_base64', 'expected_sha256'],
    s4_batch_read: ['paths', 'max_bytes_per_file']
  }[name]
  if (Object.keys(a).some(k => !allow.includes(k))) return { ok: false, error: 'S4_ARG_NOT_ALLOWED' }
  const required = { s4_list: ['path'], s4_read: ['path'], s4_search_name: ['root', 'query'], s4_search_content: ['root', 'query'], s4_create: ['path'], s4_update: ['path'], s4_append: ['path'], s4_batch_read: ['paths'] }[name]
  if (required.some(k => !(k in a))) return { ok: false, error: 'S4_BAD_ARGS' }
  if ('path' in a && !goodPath(a.path)) return { ok: false, error: 'S4_BAD_PATH_ARG' }
  if ('root' in a && !goodPath(a.root)) return { ok: false, error: 'S4_BAD_ROOT_ARG' }
  if ('query' in a && !goodQuery(a.query)) return { ok: false, error: 'S4_BAD_QUERY_ARG' }
  if ('limit' in a && (!Number.isSafeInteger(a.limit) || a.limit < 1 || a.limit > S4_LIMITS.maxListLimit)) return { ok: false, error: 'S4_BAD_LIMIT' }
  if ('max_file_bytes' in a && (!Number.isSafeInteger(a.max_file_bytes) || a.max_file_bytes < 1 || a.max_file_bytes > S4_LIMITS.maxReadBytes)) return { ok: false, error: 'S4_BAD_MAX_FILE_BYTES' }
  // V1.2 分页读取参数：两种分页模式互斥，且与原有整文件读取（仅 path/max_bytes）保持兼容。
  if (name === 's4_read') {
    const hasOffset = 'offset_bytes' in a
    const hasMaxBytes = 'max_bytes' in a
    const hasStartLine = 'start_line' in a
    const hasMaxLines = 'max_lines' in a
    const hasExpected = 'expected_sha256' in a
    const lineMode = hasStartLine || hasMaxLines
    const paged = hasOffset || lineMode || hasExpected
    if (hasOffset && lineMode) return { ok: false, error: 'S4_BAD_PAGINATION_ARGS' }
    if (hasMaxLines && !hasStartLine) return { ok: false, error: 'S4_BAD_PAGINATION_ARGS' }
    if (lineMode && hasMaxBytes) return { ok: false, error: 'S4_BAD_PAGINATION_ARGS' }
    if (hasExpected && !hasOffset && !lineMode) return { ok: false, error: 'S4_BAD_PAGINATION_ARGS' }
    if (hasOffset && (!Number.isSafeInteger(a.offset_bytes) || a.offset_bytes < 0 || a.offset_bytes > S4_LIMITS.maxOffsetBytes)) return { ok: false, error: 'S4_BAD_OFFSET_BYTES' }
    if (hasStartLine && (!Number.isSafeInteger(a.start_line) || a.start_line < 1 || a.start_line > S4_LIMITS.maxStartLine)) return { ok: false, error: 'S4_BAD_START_LINE' }
    if (hasMaxLines && (!Number.isSafeInteger(a.max_lines) || a.max_lines < 1 || a.max_lines > S4_LIMITS.maxLinesPerPage)) return { ok: false, error: 'S4_BAD_MAX_LINES' }
    if (hasMaxBytes) {
      if (hasOffset) {
        if (!Number.isSafeInteger(a.max_bytes) || a.max_bytes < 4 || a.max_bytes > S4_LIMITS.maxPageBytes) return { ok: false, error: 'S4_BAD_MAX_BYTES' }
      } else if (!paged) {
        if (!Number.isSafeInteger(a.max_bytes) || a.max_bytes < 1 || a.max_bytes > S4_LIMITS.maxReadBytes) return { ok: false, error: 'S4_BAD_MAX_BYTES' }
      }
    }
    if (hasExpected && (typeof a.expected_sha256 !== 'string' || !HEX64.test(a.expected_sha256))) return { ok: false, error: 'S4_BAD_EXPECTED_SHA256' }
  }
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
    if ('max_bytes_per_file' in a && (!Number.isSafeInteger(a.max_bytes_per_file) || a.max_bytes_per_file < 4 || a.max_bytes_per_file > S4_LIMITS.maxPageBytes)) return { ok: false, error: 'S4_BAD_MAX_BYTES_PER_FILE' }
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
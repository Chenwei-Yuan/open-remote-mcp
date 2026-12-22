// S3 持久任务状态机（纯函数，无 I/O）。
// 目标：状态迁移显式、可审计、可单测；不宣称绝对 exactly-once，
// 只保证单 DO 串行事务下“同一租约不被重领”、终态幂等回执与迟到签名回执对账。

export const STATES = Object.freeze([
  'queued', 'claimed', 'running', 'success', 'failed', 'expired', 'unknown', 'cancelled'
])

export const TERMINAL_STATES = Object.freeze(new Set(['success', 'failed', 'expired', 'cancelled']))

// 显式允许迁移表。未列出的迁移一律拒绝。
const ALLOWED = Object.freeze({
  queued: new Set(['claimed', 'expired', 'cancelled']),
  claimed: new Set(['running', 'unknown', 'cancelled']),
  running: new Set(['success', 'failed', 'unknown']),
  // unknown 表示设备可能已执行但未确认；只允许用同一租约的有效签名回执对账为终态。
  unknown: new Set(['success', 'failed']),
  success: new Set(),
  failed: new Set(),
  expired: new Set(),
  cancelled: new Set()
})

export function isState(value) {
  return typeof value === 'string' && STATES.includes(value)
}

export function isTerminal(state) {
  return TERMINAL_STATES.has(state)
}

export function canTransition(from, to) {
  if (!isState(from) || !isState(to)) return false
  return ALLOWED[from].has(to)
}

export function assertTransition(from, to) {
  if (!canTransition(from, to)) {
    const err = new Error(`ILLEGAL_TRANSITION:${from}->${to}`)
    err.code = 'ILLEGAL_TRANSITION'
    throw err
  }
}

// 设备回执允许的源状态：running 正常完成；unknown 迟到回执对账。
// claimed 不允许直接成功，必须设备先上报 running，避免设备在开始前伪造完成状态。
export function receiptSourceAllowed(state) {
  return state === 'running' || state === 'unknown'
}

// 租约到期：claimed / running 都不能自动回到 queued（避免未知状态下重复执行）。
export function leaseExpiryTarget(state) {
  return (state === 'claimed' || state === 'running') ? 'unknown' : null
}
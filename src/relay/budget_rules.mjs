// 预算辅助纯函数：UTC 日界、免费额度压力与自适应轮询。
// 重要边界：这里只是“应用层请求预算”，不能阻止第三方请求先消耗 Cloudflare 平台
// 的 Workers 请求额度；平台额度必须在 Cloudflare 控制台/账单侧观察。

export const FREE_PLATFORM = Object.freeze({
  workerRequestsPerDay: 100000,
  workerCpuMsPerRequest: 10,
  doRequestsPerDay: 100000,
  doDurationGbSecPerDay: 13000,
  doRowsReadPerDay: 5000000,
  doRowsWrittenPerDay: 100000,
  doStorageGb: 5
})

export function utcDay(ms) {
  return new Date(ms).toISOString().slice(0, 10)
}

export function utcMinute(ms) {
  return Math.floor(ms / 60000)
}

export function limitsFromEnv(env = {}) {
  const read = (name, fallback) => {
    const n = Number(env[name])
    return Number.isSafeInteger(n) && n > 0 ? n : fallback
  }
  return {
    dailyTotal: read('DAILY_TOTAL', 80000),
    dailyDevice: read('DAILY_DEVICE', 45000),
    dailyAgent: read('DAILY_AGENT', 20000),
    dailyAdmin: read('DAILY_ADMIN', 2000),
    perMinuteTotal: read('PER_MINUTE_TOTAL', 120),
    anomalyWarn: read('ANOMALY_WARN', 500)
  }
}

// 返回 normal / warn / slow / critical，用于费用异常保护。
export function pressureFromRatio(ratio) {
  if (!Number.isFinite(ratio) || ratio < 0) return 'critical'
  if (ratio >= 0.95) return 'critical'
  if (ratio >= 0.85) return 'slow'
  if (ratio >= 0.70) return 'warn'
  return 'normal'
}

// 接近预算时主动降低设备轮询频率（仍保留任务提交/回执路径）。
export function adaptivePollMs({ ratio, baseMs = 15000, maxMs = 120000 }) {
  const pressure = pressureFromRatio(ratio)
  const factor = pressure === 'normal' ? 1 : pressure === 'warn' ? 2 : pressure === 'slow' ? 4 : 8
  return Math.min(maxMs, Math.max(5000, baseMs * factor))
}

export function budgetRatio(used, limit) {
  if (!Number.isFinite(limit) || limit <= 0) return 1
  return Math.max(0, used / limit)
}
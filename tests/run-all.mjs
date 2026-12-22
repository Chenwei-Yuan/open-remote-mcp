// Open Remote MCP — offline acceptance test runner.
// Usage:
//   node tests/run-all.mjs                 # unit + integration (offline, no public network)
//   node tests/run-all.mjs --unit
//   node tests/run-all.mjs --integration
//   node tests/run-all.mjs --only executor
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '..')
const REPORT_DIR = process.env.ORMCP_REPORT_DIR || path.join(HERE, '.reports')
fs.mkdirSync(REPORT_DIR, { recursive: true })

const SUITES = [
  { group: 'unit', label: 'executor', file: 'unit/executor.test.mjs' },
  { group: 'unit', label: 'executor-security', file: 'unit/executor-security.test.mjs' },
  { group: 'unit', label: 'executor-hardening', file: 'unit/executor-hardening.test.mjs' },
  { group: 'unit', label: 'relay-core', file: 'unit/relay-core.test.cjs' },
  { group: 'unit', label: 'relay-security', file: 'unit/relay-security.test.cjs' },
  { group: 'unit', label: 'relay-resilience', file: 'unit/relay-resilience.test.cjs' },
  { group: 'unit', label: 'agent-limits', file: 'unit/agent-limits.test.cjs' },
  { group: 'unit', label: 'agent-watchdog', file: 'unit/agent-watchdog.test.mjs' },
  { group: 'integration', label: 'mcp-server-workerd', file: 'integration/mcp-server.test.cjs' },
  { group: 'integration', label: 'local-e2e', file: 'integration/e2e.test.cjs' },
  { group: 'integration', label: 'task-isolation', file: 'integration/task-isolation.test.cjs' },
  { group: 'integration', label: 'receipt-verify', file: 'integration/receipt-verify.test.cjs' },
  { group: 'integration', label: 'cancel-guard', file: 'integration/cancel-guard.test.cjs' },
  { group: 'integration', label: 'config-and-verify-tools', file: 'integration/tools.test.mjs' }
]

const args = process.argv.slice(2)
const only = args.includes('--only') ? args[args.indexOf('--only') + 1] : null
const group = args.includes('--unit') ? 'unit' : args.includes('--integration') ? 'integration' : null
const selected = SUITES.filter(s => (!group || s.group === group) && (!only || s.label === only))
if (selected.length === 0) {
  console.error('No suites selected.')
  process.exit(2)
}

function parseSummary(stdout) {
  const lines = String(stdout || '').split(/\r?\n/).filter(l => l.trim().startsWith('{'))
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      const j = JSON.parse(lines[i])
      if (typeof j.passed === 'number' && typeof j.failed === 'number') return j
    } catch {}
  }
  return null
}

const manifest = { started_at: new Date().toISOString(), node: process.version, platform: process.platform, suites: [] }
let totalPassed = 0
let totalFailed = 0
let allOk = true

for (const s of selected) {
  const full = path.join(HERE, s.file)
  const t0 = Date.now()
  const res = spawnSync(process.execPath, [full], { cwd: ROOT, encoding: 'utf8', maxBuffer: 20 * 1024 * 1024, env: { ...process.env, ORMCP_REPORT_DIR: REPORT_DIR } })
  const ms = Date.now() - t0
  const summary = parseSummary(res.stdout || '')
  const ok = res.status === 0 && summary && summary.failed === 0
  const passed = summary?.passed ?? 0
  const failed = summary ? summary.failed : 1
  totalPassed += passed
  totalFailed += failed
  if (!ok) allOk = false
  manifest.suites.push({ label: s.label, group: s.group, file: `tests/${s.file}`, exit: res.status, ms, passed, failed, total: summary?.total ?? null, ok: !!ok })
  const suffix = summary ? `${passed} passed, ${failed} failed` : 'no summary'
  console.log(`${ok ? 'PASS' : 'FAIL'} ${s.group}/${s.label} (${ms} ms) :: ${suffix}`)
  if (!ok) {
    const out = `${res.stdout || ''}\n${res.stderr || ''}`.trim()
    console.error(out.slice(-3000))
    fs.writeFileSync(path.join(REPORT_DIR, `fail-${s.label}.log`), out, 'utf8')
  }
}

manifest.total_passed = totalPassed
manifest.total_failed = totalFailed
manifest.all_ok = allOk
manifest.finished_at = new Date().toISOString()
fs.writeFileSync(path.join(REPORT_DIR, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8')
console.log(`\nTOTAL suites=${selected.length} passed=${totalPassed} failed=${totalFailed} all_ok=${allOk}`)
console.log(JSON.stringify({ suite: 'all', platform: process.platform, node: process.version, suites: selected.length, passed: totalPassed, failed: totalFailed, all_ok: allOk }))
process.exit(allOk ? 0 : 1)
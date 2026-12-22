// Offline acceptance runner (no public network, synthetic data only):
//   1. MCP endpoint bundle is reproducible from source (build.mjs --check)
//   2. MCP endpoint artifact validation (static checks + workerd/Miniflare smoke)
//   3. Full offline unit + integration test suites (tests/run-all.mjs)
// Usage: node scripts/verify/verify-local.mjs
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '..', '..')
const REPORT_DIR = process.env.ORMCP_REPORT_DIR || path.join(ROOT, 'tests', '.reports')
fs.mkdirSync(REPORT_DIR, { recursive: true })

const steps = [
  { name: 'mcp-bundle-reproducible', args: [path.join(ROOT, 'src', 'mcp-server', 'build.mjs'), '--check'] },
  { name: 'mcp-artifact-validate', args: [path.join(ROOT, 'src', 'mcp-server', 'validate-artifact.mjs')] },
  { name: 'offline-tests', args: [path.join(ROOT, 'tests', 'run-all.mjs')] }
]

let ok = true
const results = []
for (const s of steps) {
  const t0 = Date.now()
  const res = spawnSync(process.execPath, s.args, { cwd: ROOT, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, env: { ...process.env, ORMCP_REPORT_DIR: REPORT_DIR } })
  const pass = res.status === 0
  if (!pass) ok = false
  results.push({ name: s.name, ok: pass, exit: res.status, ms: Date.now() - t0 })
  console.log(`${pass ? 'PASS' : 'FAIL'} ${s.name} (${Date.now() - t0} ms)`)
  if (s.name === 'offline-tests') {
    for (const line of String(res.stdout || '').split(/\r?\n/)) if (/^(PASS|FAIL|TOTAL) /.test(line)) console.log('  ' + line)
  }
  if (!pass) console.error((String(res.stderr || '') + '\n' + String(res.stdout || '')).trim().slice(-2500))
}
console.log(JSON.stringify({ suite: 'verify-local', ok, steps: results }))
process.exit(ok ? 0 : 1)
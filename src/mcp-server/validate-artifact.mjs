// Open Remote MCP — MCP endpoint artifact validator.
// Static checks + real workerd/Miniflare smoke test on the single-file bundle produced by build.mjs.
// Usage: node src/mcp-server/validate-artifact.mjs [path-to-bundle] [--strict-project-id]
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createRequire } from 'node:module'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '..', '..')
const DEFAULT_WORKER = path.join(HERE, 'worker', 'index.js')
const MANIFEST = path.join(HERE, '.openai', 'hosting.json')

const EXPECT_TOOLS = [
  's4_device_status', 's4_list', 's4_read', 's4_search_name', 's4_search_content',
  's4_create', 's4_update', 's4_append', 's4_batch_read', 's4_task_status', 's4_task_cancel'
]

export async function validateArtifact(workerPath = DEFAULT_WORKER, { strictProjectId = false } = {}) {
  const [sourceRaw, manifestText] = await Promise.all([readFile(workerPath, 'utf8'), readFile(MANIFEST, 'utf8')])
  const source = sourceRaw.replace(/\r\n/g, '\n')
  const manifest = JSON.parse(manifestText)
  assert.deepEqual(manifest.capabilities, ['mcp'], 'capabilities must be exactly [mcp]')
  assert.equal(typeof manifest.project_id, 'string', 'project_id must be a string')
  const isPlaceholder = manifest.project_id === 'appgprj_REPLACE_WITH_YOUR_SITE_PROJECT_ID'
  assert.ok(/^appgprj_[A-Za-z0-9_]{8,}$/.test(manifest.project_id), 'project_id must look like appgprj_<your site project id>')
  if (strictProjectId) assert.equal(isPlaceholder, false, '.openai/hosting.json project_id is still the placeholder')
  assert.equal(manifest.static, undefined, 'Worker build must not declare static output')
  assert.equal(manifest.d1 ?? null, null, 'd1 binding must stay unused')
  assert.equal(manifest.r2 ?? null, null, 'r2 binding must stay unused')

  // No external ESM/CJS dependencies, no Node built-ins, no eval.
  const forbidden = [/\bimport\s+[^;]*\bfrom\b/, /\bimport\s*\(/, /\brequire\s*\(/, /node:fs|node:child_process|node:net|node:http|node:https/, /\beval\s*\(/]
  for (const pattern of forbidden) assert.equal(pattern.test(source), false, `worker source must not match ${pattern}`)

  const codeOnly = source.split('\n').filter((line) => !line.trim().startsWith('//')).join('\n')

  // Exactly one outbound fetch: fixed relay origin + validated route.
  const fetchCallSites = (codeOnly.replace(/async fetch\(req, env\)/g, '').match(/\bfetch\s*\(/g) ?? [])
  assert.equal(fetchCallSites.length, 1, 'exactly one outbound fetch call is allowed (fixed relay origin + validated route)')
  assert.ok(codeOnly.includes('await fetch(c.relay + route, {'), 'outbound fetch must target fixed relay origin + validated route')
  assert.ok(codeOnly.includes("redirect: 'manual'"), 'must use redirect: manual (workerd rejects error mode)')
  assert.ok(codeOnly.includes('resp.redirected === true || (resp.status >= 300 && resp.status < 400)'), 'must explicitly reject 3xx/redirected responses')
  assert.ok(codeOnly.includes('TIMEOUT_MS = 4000'), 'timeout must be 4000 ms')
  assert.ok(codeOnly.includes('MAX_RESP_BYTES = 32768'), 'response cap must be 32768 bytes')
  assert.ok(codeOnly.includes('oai-authenticated-user-id'), 'owner identity header must be checked')
  assert.ok(codeOnly.includes('S1_SITE_OWNER_ID'), 'owner env gate must be present')
  for (const key of ['S4_RELAY_URL', 'S4_AGENT_ID', 'S4_AGENT_PRIVATE_KEY', 'S4_DEVICE_ID', 'S4_DEVICE_PUB', 'S4_WINDOW_DEADLINE_MS']) {
    assert.ok(codeOnly.includes(key), `env key ${key} must be referenced`)
  }

  // 11 tools present; no delete/terminal/python tools.
  for (const tool of EXPECT_TOOLS) assert.ok(codeOnly.includes(`tool('${tool}'`), `tool ${tool} must be declared`)
  for (const bad of ['s4_delete', 's4_exec', 's4_shell', 's4_python', 's4_remove', 'delete', 'exec', 'python']) {
    assert.equal(codeOnly.includes(`tool('${bad}'`), false, `forbidden tool ${bad} must not be declared`)
  }

  // Inlined shared schema validators must be present.
  assert.ok(codeOnly.includes('validateS4TaskPayload'), 'bundled shared payload validator must be present')
  assert.ok(codeOnly.includes('validateS4Result'), 'bundled shared result validator must be present')

  // Task isolation invariants:
  // 1) task-latest must not be referenced; status queries use explicit task_id via /v1/agent/task-status.
  assert.equal(codeOnly.includes('task-latest'), false, 'task-latest route must not be referenced (cross-session mix-up root cause)')
  assert.ok(codeOnly.includes('/v1/agent/task-status'), 'must call /v1/agent/task-status with explicit task_id')
  assert.ok(codeOnly.includes('/v1/agent/task-cancel'), 'must call /v1/agent/task-cancel with explicit task_id')
  // 2) Missing task_id fails closed; unknown / other-agent / non-site tasks are rejected without leaking.
  assert.ok(codeOnly.includes('S4_TASK_ID_REQUIRED'), 'missing/invalid task_id must fail closed with S4_TASK_ID_REQUIRED')
  assert.ok(codeOnly.includes('S4_TASK_NOT_FOUND'), 'unknown/other-agent task must map to S4_TASK_NOT_FOUND')
  assert.ok(codeOnly.includes("startsWith('site-')"), 'client_request_id must be restricted to site- submit chain')
  assert.ok(codeOnly.includes('S4_UNKNOWN_PARAM'), 'unknown arguments must be rejected')
  // 3) success and failed receipts are both verified independently.
  assert.ok(codeOnly.includes("'failed'"), 'failed receipt must be independently verified')
  assert.ok(codeOnly.includes('S4_RECEIPT_INVALID'), 'tampered receipt must be rejected with S4_RECEIPT_INVALID')

  // Load via data URL: default export fetch must be callable.
  const moduleUrl = `data:text/javascript;base64,${Buffer.from(source).toString('base64')}`
  const workerModule = await import(moduleUrl)
  assert.equal(typeof workerModule.default?.fetch, 'function', 'must export default.fetch')

  // Real workerd/Miniflare smoke: list 11 tools, enforce owner gate.
  const require = createRequire(path.join(ROOT, 'package.json'))
  const { Miniflare } = require('miniflare')
  const mf = new Miniflare({ modules: true, modulesRoot: path.dirname(workerPath), scriptPath: workerPath, compatibilityDate: '2026-07-01', bindings: { S1_SITE_OWNER_ID: 'owner-offline-check' } })
  let toolNames = []
  try {
    const denied = await mf.dispatchFetch('http://site.local/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })
    })
    assert.equal(denied.status, 403, 'requests without an owner identity header must be rejected (403)')

    const r = await mf.dispatchFetch('http://site.local/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'oai-authenticated-user-id': 'owner-offline-check' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} })
    })
    assert.equal(r.status, 200, 'tools/list must return 200')
    const j = await r.json()
    toolNames = (j.result?.tools || []).map(t => t.name)
  } finally {
    await mf.dispose()
  }
  assert.equal(toolNames.length, 11, 'workerd smoke must list exactly 11 tools')
  for (const tool of EXPECT_TOOLS) assert.ok(toolNames.includes(tool), `workerd smoke missing tool ${tool}`)
  assert.ok(!toolNames.some(n => /delete|exec|shell|python|remove/.test(n)), 'no delete/terminal/python tools in workerd smoke')

  return { ok: true, workerPath, toolCount: toolNames.length, tools: toolNames, project_id_placeholder: isPlaceholder }
}

const invokedDirectly = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url
if (invokedDirectly) {
  try {
    const args = process.argv.slice(2)
    const strict = args.includes('--strict-project-id')
    const target = args.find(a => !a.startsWith('--'))
    const result = await validateArtifact(target || DEFAULT_WORKER, { strictProjectId: strict })
    console.log('Open Remote MCP artifact valid: 11 s4_* tools, owner gate, 1 fixed outbound fetch site, redirect rejection, bounded timeout/bytes, no delete/terminal tools, task-latest removed, explicit task_id isolation')
    if (result.project_id_placeholder) console.log('NOTE: src/mcp-server/.openai/hosting.json still holds the placeholder project_id. Replace it with your ChatGPT Sites project id before deploying (use --strict-project-id to enforce).')
    console.log(JSON.stringify(result, null, 2))
    process.exit(0)
  } catch (e) {
    console.error('MCP endpoint artifact INVALID:', e && e.message ? e.message : String(e))
    process.exit(1)
  }
}
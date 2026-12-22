// workerd (Miniflare) runtime regression for the bundled MCP endpoint worker.
// Local Miniflare outboundService simulates the relay; no public network requests.
const path = require('node:path')
const crypto = require('node:crypto')

const ROOT = path.resolve(__dirname, '..', '..')
const H = require(path.join(ROOT, 'tests', 'helpers.cjs'))
const SITES_SCRIPT = H.SITES_BUNDLE

const results = []
let failed = 0
const check = (name, ok, detail = '') => { if (!ok) failed++; results.push({ name, ok: !!ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`) }
const sha256 = s => crypto.createHash('sha256').update(s).digest('hex')
const sign = (privKey, msg) => crypto.sign(null, Buffer.from(msg), privKey).toString('hex')

const agent = (() => { const d = crypto.generateKeyPairSync('ed25519'); return { pub: d.publicKey.export({ type: 'spki', format: 'der' }).toString('hex'), priv: d.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('hex'), key: d.privateKey } })()
const device = (() => { const d = crypto.generateKeyPairSync('ed25519'); return { pub: d.publicKey.export({ type: 'spki', format: 'der' }).toString('hex'), key: d.privateKey } })()
const OWNER = 'owner-workerd-test'
const DEADLINE = Date.now() + 10 * 60 * 1000

function receipt(taskId, resultObj) {
  const lease = '11111111-1111-4111-8111-111111111111'
  const resultSha = sha256(JSON.stringify(resultObj))
  const msg = JSON.stringify(['S3-RCPT1', taskId, lease, 'win-test-s4', 'success', resultSha])
  return { message: msg, signature: sign(device.key, msg) }
}
async function call(mf, method, params, withOwner = true) {
  const headers = { 'content-type': 'application/json' }
  if (withOwner) headers['oai-authenticated-user-id'] = OWNER
  const r = await mf.dispatchFetch('http://site.local/mcp', { method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })
  const j = await r.json().catch(() => null)
  return { status: r.status, json: j }
}
const toolText = r => r.json?.result?.content?.[0]?.text || ''

async function make(scriptPath, outbound) {
  const bindings = {
    S1_SITE_OWNER_ID: OWNER,
    S4_RELAY_URL: 'https://relay-s4test.invalid',
    S4_AGENT_ID: 'sites-agent-s4test',
    S4_AGENT_PRIVATE_KEY: agent.priv,
    S4_DEVICE_ID: 'win-test-s4',
    S4_DEVICE_PUB: device.pub,
    S4_WINDOW_DEADLINE_MS: String(DEADLINE)
  }
  return new H.Miniflare({ modules: true, scriptPath, compatibilityDate: '2026-07-01', bindings, outboundService: outbound })
}

;(async () => {
  try {
    let s4Seen = []
    let s4Resp = null
    const s4 = await make(SITES_SCRIPT, async req => {
      const body = await req.json()
      s4Seen.push({ url: req.url, body, headers: Object.fromEntries(req.headers) })
      if (s4Resp) return s4Resp(req, new URL(req.url), body)
      return new Response(JSON.stringify({ ok: true, device_online: true, task: { task_id: '33333333-3333-4333-8333-333333333333', tool: body.tool, device_id: 'win-test-s4', status: 'queued' } }), { status: 200, headers: { 'content-type': 'application/json' } })
    })
    try {
      const page = await s4.dispatchFetch('http://site.local/', { method: 'GET' })
      const html = await page.text()
      check('workerd-landing-page', page.status === 200 && !/https?:\/\//i.test(html) && !/<script/i.test(html), html.slice(0, 80))

      const init = await call(s4, 'initialize', { protocolVersion: '2025-06-18' })
      check('workerd-initialize', init.status === 200 && init.json?.result?.serverInfo?.name === 'open-remote-mcp', JSON.stringify(init.json?.result?.serverInfo || {}))

      const tl = await call(s4, 'tools/list', {})
      const names = (tl.json?.result?.tools || []).map(t => t.name)
      check('workerd-tools-list', tl.status === 200 && names.includes('s4_read') && names.includes('s4_create') && names.includes('s4_task_status') && names.length === 11 && !names.some(n => /delete|exec|python|shell/.test(n)), names.join(','))

      const rd = await call(s4, 'tools/call', { name: 's4_read', arguments: { path: 'C:\\S4Synth\\readable.txt', max_bytes: 100 } })
      const last = s4Seen[s4Seen.length - 1]
      check('workerd-submit-signed-request', rd.status === 200 && toolText(rd).includes('S4_TASK_SUBMITTED') && last.body.tool === 's4_read' && last.body.payload.op === 'read' && /^[a-f0-9]{128}$/.test(last.headers['x-s3-signature'] || ''), toolText(rd))

      const before = s4Seen.length
      const badCreate = await call(s4, 'tools/call', { name: 's4_create', arguments: { path: 'C:\\S4Synth\\x.txt', text: 'x' } })
      check('workerd-create-requires-explicit-null-version', toolText(badCreate).includes('参数拒绝') && s4Seen.length === before, toolText(badCreate))
      const badDelete = await call(s4, 'tools/call', { name: 's4_delete', arguments: { path: 'C:\\S4Synth\\x.txt' } })
      check('workerd-delete-not-exposed', toolText(badDelete).includes('未知工具') && s4Seen.length === before, toolText(badDelete))

      const tid = '44444444-4444-4444-8444-444444444444'
      const output = { path: 'C:\\S4Synth\\readable.txt', size: 2, sha256: 'a'.repeat(64), encoding: 'base64', content_base64: 'aGk=', utf8_valid: true, text: 'hi' }
      const resObj = { task_id: tid, tool: 's4_read', output }
      const rcp = receipt(tid, resObj)
      s4Resp = (req, url) => {
        // Status queries use /v1/agent/task-status with an explicit task_id; mock task carries the site- submit marker.
        if (url.pathname === '/v1/agent/task-status') return new Response(JSON.stringify({ ok: true, task: { task_id: tid, client_request_id: 'site-regression-001', device_id: 'win-test-s4', tool: 's4_read', status: 'success', result: resObj, receipt: rcp } }), { status: 200, headers: { 'content-type': 'application/json' } })
        return new Response('{}', { status: 200 })
      }
      const st = await call(s4, 'tools/call', { name: 's4_task_status', arguments: { task_id: tid } })
      check('workerd-receipt-verified', toolText(st).includes('S4_TASK_SUCCESS') && toolText(st).includes('receipt_verified=true') && toolText(st).includes('content_base64'), toolText(st).slice(0, 200))
      s4Resp = (req, url) => new Response(JSON.stringify({ ok: true, task: { task_id: tid, client_request_id: 'site-regression-001', device_id: 'win-test-s4', tool: 's4_read', status: 'success', result: resObj, receipt: { message: rcp.message, signature: 'f'.repeat(128) } } }), { status: 200, headers: { 'content-type': 'application/json' } })
      const bad = await call(s4, 'tools/call', { name: 's4_task_status', arguments: { task_id: tid } })
      check('workerd-tampered-receipt-rejected', toolText(bad).includes('S4_RECEIPT_INVALID'), toolText(bad))
      s4Resp = () => new Response(null, { status: 307, headers: { Location: 'https://evil.invalid/' } })
      const red = await call(s4, 'tools/call', { name: 's4_device_status', arguments: {} })
      check('workerd-redirect-rejected', toolText(red).includes('REDIRECT_REJECTED'), toolText(red))
      const before2 = s4Seen.length
      const f = await call(s4, 'tools/list', {}, false)
      check('workerd-owner-gate-403-no-relay', f.status === 403 && s4Seen.length === before2)
    } finally { await s4.dispose() }
  } catch (e) {
    check('workerd-suite-uncaught', false, e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : String(e))
  }
  H.cleanupTmp()
  const summary = { suite: 'mcp-server-workerd', runtime: 'workerd via Miniflare', platform: process.platform, node: process.version, passed: results.filter(r => r.ok).length, failed, total: results.length, results }
  console.log(JSON.stringify(summary))
  process.exit(failed ? 1 : 0)
})()
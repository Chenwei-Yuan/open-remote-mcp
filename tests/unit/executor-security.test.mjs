// V1.0 定向测试：执行器强制敏感路径拒绝 + 可恢复历史版本（合成目录，真实 Windows 文件操作）。
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const EXEC_DIR = path.join(here, '..', '..', 'src', 'file-executor')
const { S4FileExecutor } = await import(pathToFileURL(path.join(EXEC_DIR, 's4_executor.mjs')).href)
const HISTORY_CLI = path.join(EXEC_DIR, 's4_history_cli.mjs')
const NODE = process.execPath
const sha = b => crypto.createHash('sha256').update(b).digest('hex')
const results = []
let failed = 0
function check(name, cond, detail = '') {
  if (!cond) failed++
  results.push({ name, ok: !!cond, detail })
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`)
}
const E = (r, code) => r && r.ok === false && r.error && r.error.code === code

// Canonicalise the temp root: an 8.3 short-path TEMP (a RUNNER~1-style directory) would otherwise be rejected by the executor's short-name policy
const canonTmp = p => { const r = fs.realpathSync.native(p); return r.startsWith('\\\\?\\') ? r.slice(4) : r };
const base = canonTmp(fs.mkdtempSync(path.join(os.tmpdir(), 'v10-synth-')))
const allowed = path.join(base, 'allowed')
const writable = path.join(allowed, 'writable')
const protectedDir = path.join(writable, 'protected-mcp')
const historyDir = path.join(base, 'history')
for (const d of [allowed, writable, protectedDir, historyDir]) fs.mkdirSync(d, { recursive: true })
const ex = new S4FileExecutor({ readRoots: [allowed], writeRoots: [writable], historyDir, protectedDirs: [protectedDir], maxReadBytes: 16384, maxWriteBytes: 16384 })

try {
  // ---------- A. 敏感路径强制拒绝（create） ----------
  const blockedCreate = [
    ['git-internal', 'writable\\.git\\config'],
    ['id_rsa', 'writable\\id_rsa'],
    ['id_ed25519', 'writable\\id_ed25519'],
    ['pem', 'writable\\server.pem'],
    ['key', 'writable\\app.key'],
    ['env', 'writable\\.env'],
    ['env-local', 'writable\\.env.local'],
    ['credentials', 'writable\\credentials.json'],
    ['token', 'writable\\token.json'],
    ['tokens', 'writable\\tokens.json'],
    ['client_secret', 'writable\\client_secret.json'],
    ['api_key', 'writable\\api_key.txt'],
    ['password', 'writable\\password.txt'],
    ['s42-secrets', 'writable\\.s42-secrets\\admin-key.dpapi'],
    ['dpapi-cipher', 'writable\\device.dpapi'],
    ['audit-jsonl', 'writable\\s4_audit.jsonl'],
    ['local-json', 'writable\\tool.local.json'],
    ['wrangler-toml', 'writable\\wrangler.toml'],
    ['mcp-repo-seg', 'writable\\open-remote-mcp\\x.txt'],
    ['workdir-seg', 'writable\\s43-work\\x.txt'],
    ['protected-dir', 'writable\\protected-mcp\\readme.txt']
  ]
  for (const [name, rel] of blockedCreate) {
    const r = ex.execute('create', { path: path.join(allowed, rel), text: 'x', expected_version: null })
    check(`sensitive-create-blocked-${name}`, E(r, 'SENSITIVE_PATH_BLOCKED'), `got=${r.error?.code || 'ok'}`)
  }
  check('blocked-create-no-file-written', !fs.existsSync(path.join(writable, '.env')) && !fs.existsSync(path.join(writable, '.git')))

  // 正常文件允许
  const okCreate = ex.execute('create', { path: path.join(writable, 'notes.txt'), text: 'V10_NORMAL_OK', expected_version: null })
  check('normal-create-ok', okCreate.ok === true, JSON.stringify(okCreate.error || ''))

  // ---------- B. 真实存在的敏感文件：读/列/搜 全部排除 ----------
  fs.mkdirSync(path.join(allowed, '.git'), { recursive: true })
  fs.writeFileSync(path.join(allowed, '.git', 'config'), 'V10_LEAK_MARKER_GIT\n')
  fs.writeFileSync(path.join(allowed, 'credentials.json'), '{"V10_LEAK_MARKER_CRED":true}')
  fs.writeFileSync(path.join(allowed, 'private.pem'), 'V10_LEAK_MARKER_PEM')
  fs.writeFileSync(path.join(allowed, 'notes.txt'), 'V10_PUBLIC_MARKER normal notes\n')
  for (const [name, rel] of [['git', '.git\\config'], ['cred', 'credentials.json'], ['pem', 'private.pem']]) {
    const r = ex.execute('read', { path: path.join(allowed, rel) })
    check(`sensitive-read-blocked-${name}`, E(r, 'SENSITIVE_PATH_BLOCKED'), `got=${r.error?.code || 'ok'}`)
  }
  const lst = ex.execute('list', { path: allowed, limit: 200 })
  const listed = (lst.entries || lst.items || []).map(x => x.name)
  check('list-hides-sensitive', lst.ok && listed.includes('notes.txt') && !listed.includes('.git') && !listed.includes('credentials.json') && !listed.includes('private.pem'), `listed=${listed.join(',')}`)
  const sn = ex.execute('search_name', { root: allowed, query: 'cred' })
  check('search-name-skips-sensitive', sn.ok && !JSON.stringify(sn).includes('credentials.json'))
  const sc = ex.execute('search_content', { root: allowed, query: 'V10_LEAK_MARKER' })
  check('search-content-skips-sensitive', sc.ok && (sc.matches || sc.results || sc.items || []).length === 0 && !JSON.stringify(sc.matches || sc.results || sc.items || []).includes('V10_LEAK_MARKER'), JSON.stringify(Object.keys(sc)))
  const br = ex.execute('batch_read', { paths: [path.join(allowed, 'notes.txt'), path.join(allowed, '.git\\config'), path.join(allowed, 'credentials.json')] })
  const brText = JSON.stringify(br)
  const brItems = br.items || br.results || []; check('batch-read-blocks-sensitive-no-leak', brItems.length === 3 && brItems.filter(x => x.ok === false).length === 2 && brItems.some(x => x.ok === true && String(x.path).includes('notes.txt')), JSON.stringify(brItems.map(x => ({ ok: x.ok, code: x.error && x.error.code }))))
  check('batch-read-no-leak-marker', !brText.includes('V10_LEAK_MARKER'))

  // ---------- C. 历史版本快照 + 校验 + 恢复 ----------
  const doc = path.join(writable, 'doc.txt')
  const c1 = ex.execute('create', { path: doc, text: 'V1-CONTENT', expected_version: null })
  check('history-create-ok', c1.ok === true)
  const h1 = sha(Buffer.from('V1-CONTENT'))
  const u1 = ex.execute('update', { path: doc, text: 'V2-CONTENT', expected_sha256: h1 })
  check('history-update-ok', u1.ok === true && u1.history_saved === true, JSON.stringify(u1.error || ''))
  const h2 = sha(Buffer.from('V2-CONTENT'))
  const u2 = ex.execute('update', { path: doc, text: 'V3-CONTENT', expected_sha256: h2 })
  check('history-update2-ok', u2.ok === true && u2.history_saved === true)
  const stale = ex.execute('update', { path: doc, text: 'STALE', expected_sha256: h1 })
  check('history-stale-conflict', E(stale, 'VERSION_CONFLICT'))
  const h3 = sha(Buffer.from('V3-CONTENT'))
  const ap = ex.execute('append', { path: doc, text: '+V4', expected_sha256: h3 })
  check('history-append-ok', ap.ok === true && ap.history_saved === true && fs.readFileSync(doc, 'utf8') === 'V3-CONTENT+V4')

  const list = spawnSync(NODE, [HISTORY_CLI, 'list', '--history-dir', historyDir], { encoding: 'utf8' })
  const listJson = JSON.parse(list.stdout.trim())
  const recs = (listJson.items || []).filter(x => x.path === doc)
  check('history-records-3', listJson.ok === true && recs.length === 3, `count=${recs.length}`)
  const contents = recs.map(r => {
    const f = fs.readdirSync(path.join(historyDir, sha(Buffer.from(doc.toLowerCase())).slice(0, 24))).find(n => n === r.record)
    const full = path.join(historyDir, sha(Buffer.from(doc.toLowerCase())).slice(0, 24), f)
    const rec = JSON.parse(fs.readFileSync(full, 'utf8'))
    return { record: r.record, text: Buffer.from(rec.content_base64, 'base64').toString('utf8'), prev: rec.previous_sha256 }
  })
  check('history-records-are-v1-v2-v3', contents.map(x => x.text).join('|') === 'V1-CONTENT|V2-CONTENT|V3-CONTENT', contents.map(x => x.text).join('|'))
  const v1rec = contents.find(x => x.text === 'V1-CONTENT')
  const verify = spawnSync(NODE, [HISTORY_CLI, 'verify', '--history-dir', historyDir, '--record', v1rec.record], { encoding: 'utf8' })
  check('history-verify-ok', verify.status === 0 && JSON.parse(verify.stdout).integrity === 'ok')
  const h4 = sha(fs.readFileSync(doc))
  const restoreStale = spawnSync(NODE, [HISTORY_CLI, 'restore', '--history-dir', historyDir, '--record', v1rec.record, '--expected-sha256', h1], { encoding: 'utf8' })
  check('history-restore-stale-refused', restoreStale.status !== 0 && JSON.parse(restoreStale.stdout).error === 'VERSION_CONFLICT' && fs.readFileSync(doc, 'utf8') === 'V3-CONTENT+V4')
  const restore = spawnSync(NODE, [HISTORY_CLI, 'restore', '--history-dir', historyDir, '--record', v1rec.record, '--expected-sha256', h4], { encoding: 'utf8' })
  check('history-restore-ok', restore.status === 0 && JSON.parse(restore.stdout).ok === true && fs.readFileSync(doc, 'utf8') === 'V1-CONTENT')

  // ---------- D. 历史写失败则中止提交（fail-closed） ----------
  const hist2 = path.join(base, 'history2')
  fs.mkdirSync(hist2)
  const ex2 = new S4FileExecutor({ readRoots: [allowed], writeRoots: [writable], historyDir: hist2 })
  const doc2 = path.join(writable, 'doc2.txt')
  ex2.execute('create', { path: doc2, text: 'KEEP-1', expected_version: null })
  fs.writeFileSync(path.join(hist2, sha(Buffer.from(doc2.toLowerCase())).slice(0, 24)), 'blocker') // 占位文件阻止创建桶目录
  const blocked = ex2.execute('update', { path: doc2, text: 'KEEP-2', expected_sha256: sha(Buffer.from('KEEP-1')) })
  check('history-write-failure-aborts-commit', E(blocked, 'HISTORY_WRITE_FAILED') && fs.readFileSync(doc2, 'utf8') === 'KEEP-1', `got=${blocked.error?.code || 'ok'}`)
  let insideRejected = false
  try { new S4FileExecutor({ readRoots: [allowed], writeRoots: [writable], historyDir: path.join(allowed, 'hist-inside') }) } catch (e) { insideRejected = e.code === 'BAD_HISTORY_DIR' }
  check('history-inside-read-root-rejected', insideRejected)
} catch (e) {
  check('unexpected-exception', false, e.stack || String(e))
} finally {
  try { fs.rmSync(base, { recursive: true, force: true }) } catch {}
}
console.log(JSON.stringify({ suite: 'executor-security', platform: process.platform, node: process.version, passed: results.filter(r => r.ok).length, failed, total: results.length }))
process.exit(failed === 0 ? 0 : 1)
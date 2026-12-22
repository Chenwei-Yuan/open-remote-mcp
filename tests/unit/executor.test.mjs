// S4 安全文件操作自动化测试（真实 Windows 执行；仅使用合成临时目录）
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawn } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const SRC = path.resolve(here, '..', '..', 'src')
const { S4FileExecutor } = await import(pathToFileURL(path.join(SRC, 'file-executor', 's4_executor.mjs')).href)
const CLI = path.join(SRC, 'file-executor', 's4_executor_cli.mjs')

const results = []
let failed = 0
function check(name, cond, detail = '') {
  const ok = !!cond
  if (!ok) failed++
  results.push({ name, ok, detail })
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`)
}
const sha = b => crypto.createHash('sha256').update(b).digest('hex')
const lstatSafe = p => { try { return fs.lstatSync(p) } catch { return null } }
// Canonicalise the temp root: an 8.3 short-path TEMP (a RUNNER~1-style directory) would otherwise be rejected by the executor's short-name policy
const canonTmp = p => { const r = fs.realpathSync.native(p); return r.startsWith('\\\\?\\') ? r.slice(4) : r };
const base = canonTmp(fs.mkdtempSync(path.join(os.tmpdir(), 's4-synth-')))
const allowed = path.join(base, 'allowed')
const writable = path.join(allowed, 'writable')
const outside = path.join(base, 'outside')
for (const d of [allowed, writable, outside]) fs.mkdirSync(d, { recursive: true })
const outsideFile = path.join(outside, 'secret.txt')
fs.writeFileSync(outsideFile, 'OUTSIDE_SECRET_SYNTHETIC')
const readable = path.join(allowed, 'readable.txt')
fs.writeFileSync(readable, 'hello 中文 synthetic\nsecond line\n')
const ex = new S4FileExecutor({ readRoots: [allowed], writeRoots: [writable], maxReadBytes: 4096, maxWriteBytes: 4096, maxSearchResults: 50, maxScanBytes: 1024 * 1024 })
const E = (r, code) => r && r.ok === false && r.error && r.error.code === code
const run = (op, args) => ex.execute(op, args)

try {
  // 1 default deny
  const deny = new S4FileExecutor({})
  check('default-deny-list', E(deny.execute('list', { path: allowed }), 'PATH_OUTSIDE_ALLOWED_ROOTS'))
  check('default-deny-read', E(deny.execute('read', { path: readable }), 'PATH_OUTSIDE_ALLOWED_ROOTS'))
  check('default-deny-create', E(deny.execute('create', { path: path.join(writable, 'x.txt'), text: 'x', expected_version: null }), 'PATH_OUTSIDE_ALLOWED_WRITE_ROOTS'))

  // 2 forbidden operations
  for (const op of ['delete', 'remove', 'exec', 'shell', 'python']) check(`op-not-allowed-${op}`, E(run(op, { path: readable }), 'OP_NOT_ALLOWED'))

  // 3 path-string attacks
  const attacks = [
    ['traversal', `${allowed}\\..\\outside\\secret.txt`, 'PATH_TRAVERSAL_REJECTED'],
    ['traversal-dot', `${allowed}\\.\\readable.txt`, 'PATH_TRAVERSAL_REJECTED'],
    ['unc', '\\\\server\\share\\x.txt', 'BAD_PATH'],
    ['device-extended', `\\\\?\\${readable}`, 'BAD_PATH'],
    ['ads', `${readable}:secret`, 'NTFS_ADS_REJECTED'],
    ['ads-data', `${readable}::$DATA`, 'NTFS_ADS_REJECTED'],
    ['forward-slash', readable.replace(/\\/g, '/'), 'BAD_PATH'],
    ['relative', 'allowed\\readable.txt', 'BAD_PATH'],
    ['reserved-con', `${allowed}\\CON.txt`, 'RESERVED_DEVICE_REJECTED'],
    ['dos-shortname', `${allowed}\\PROGRA~1.txt`, 'DOS_SHORTNAME_REJECTED'],
    ['trailing-dot', `${allowed}\\evil.\\x.txt`, 'BAD_PATH'],
    ['control-char', `${allowed}\\evil\u0001.txt`, 'BAD_PATH']
  ]
  for (const [n, p, code] of attacks) {
    const r = run('read', { path: p })
    check(`path-${n}`, E(r, code), `got=${r.error?.code}`)
  }
  check('outside-root-existing', E(run('read', { path: outsideFile }), 'PATH_OUTSIDE_ALLOWED_ROOTS'))
  check('write-root-separation-create-in-readonly-root', E(run('create', { path: path.join(allowed, 'nope.txt'), text: 'x', expected_version: null }), 'PATH_OUTSIDE_ALLOWED_WRITE_ROOTS'))

  // 4 list / read / search
  const lst = run('list', { path: allowed })
  check('list-root', lst.ok && lst.entries.some(e => e.name === 'readable.txt' && e.type === 'file') && lst.entries.some(e => e.name === 'writable' && e.type === 'dir'))
  const rd = run('read', { path: readable })
  check('read-utf8', rd.ok && rd.utf8_valid && rd.text.includes('中文') && rd.sha256 === sha(Buffer.from('hello 中文 synthetic\nsecond line\n')))
  check('batch-read', (() => { const b = run('batch_read', { paths: [readable, outsideFile] }); return b.ok && b.items.length === 2 && b.items[0].ok && !b.items[1].ok && b.items[1].error.code === 'PATH_OUTSIDE_ALLOWED_ROOTS' })())

  // 5 encoding: invalid UTF-8 and NUL
  const bin = Buffer.from([0xff, 0xfe, 0x00, 0x80, 0x41])
  const binPath = path.join(allowed, 'binary.bin')
  fs.writeFileSync(binPath, bin)
  const rb = run('read', { path: binPath })
  check('read-invalid-utf8-safe', rb.ok && rb.utf8_valid === false && rb.text === null && Buffer.from(rb.content_base64, 'base64').equals(bin))

  // 6 create/update/append/version conflict/atomicity
  const f = path.join(writable, 'note.txt')
  const c1 = run('create', { path: f, text: 'v1', expected_version: null })
  check('create-ok', c1.ok && c1.sha256 === sha(Buffer.from('v1')) && fs.readFileSync(f, 'utf8') === 'v1')
  check('create-existing-refused', E(run('create', { path: f, text: 'overwrite', expected_version: null }), 'ALREADY_EXISTS'))
  check('create-missing-version-refused', E(run('create', { path: path.join(writable, 'nov.txt'), text: 'x' }), 'VERSION_PRECONDITION_REQUIRED'))
  const u1 = run('update', { path: f, text: 'v2', expected_sha256: c1.sha256 })
  check('update-ok', u1.ok && fs.readFileSync(f, 'utf8') === 'v2')
  const stale = run('update', { path: f, text: 'EVIL', expected_sha256: c1.sha256 })
  check('update-stale-refused', E(stale, 'VERSION_CONFLICT') && fs.readFileSync(f, 'utf8') === 'v2')
  const a1 = run('append', { path: f, text: '!', expected_sha256: u1.sha256 })
  check('append-ok', a1.ok && fs.readFileSync(f, 'utf8') === 'v2!')
  const big = run('update', { path: f, content_base64: Buffer.alloc(5000, 0x41).toString('base64'), expected_sha256: a1.sha256 })
  check('oversize-write-refused', E(big, 'CONTENT_TOO_LARGE') && fs.readFileSync(f, 'utf8') === 'v2!')
  check('no-temp-left', fs.readdirSync(writable).filter(n => n.startsWith('.s4tmp-')).length === 0)
  const bigRead = path.join(allowed, 'big.txt')
  fs.writeFileSync(bigRead, 'A'.repeat(5000))
  check('oversize-read-refused', E(run('read', { path: bigRead }), 'FILE_TOO_LARGE'))

  // 7 search name/content (and no traversal through junction)
  const sdir = path.join(allowed, 'search')
  fs.mkdirSync(sdir)
  fs.writeFileSync(path.join(sdir, 'alpha-needle.md'), 'line one\nNEEDLE content here\n')
  fs.writeFileSync(path.join(sdir, 'beta.txt'), 'nothing')
  const sn = run('search_name', { root: allowed, query: 'needle' })
  check('search-name', sn.ok && sn.results.some(x => x.path.endsWith('alpha-needle.md')))
  const sc = run('search_content', { root: allowed, query: 'needle content' })
  check('search-content', sc.ok && sc.results.length === 1 && sc.results[0].line === 2 && sc.results[0].snippet.includes('NEEDLE'))

  // 8 junction rejection + search no-follow
  const junc = path.join(allowed, 'junc-out')
  let juncOk = false
  try { fs.symlinkSync(outside, junc, 'junction'); juncOk = true } catch (e) { check('junction-create-prereq', false, e.code) }
  if (juncOk) {
    const rj = run('read', { path: path.join(junc, 'secret.txt') })
    check('junction-read-rejected', E(rj, 'REPARSE_REJECTED'), `got=${rj.error?.code}`)
    const lj = run('list', { path: allowed })
    check('list-marks-reparse', lj.ok && lj.entries.some(e => e.name === 'junc-out' && e.type === 'reparse' && e.reparse === true))
    const s1 = run('search_name', { root: allowed, query: 'secret' })
    const s2 = run('search_content', { root: allowed, query: 'OUTSIDE_SECRET' })
    check('search-no-follow-junction', s1.ok && !s1.results.some(x => x.path.includes('junc-out')) && s2.ok && !s2.results.some(x => x.path.includes('junc-out')))
    const cj = run('read', { path: junc })
    check('junction-dir-not-file', E(cj, 'REPARSE_REJECTED') || E(cj, 'NOT_REGULAR_FILE'))
  }

  // 9 file symlink (may require privilege; record honestly)
  const flink = path.join(allowed, 'link-secret.txt')
  let fLinkOk = false
  try { fs.symlinkSync(outsideFile, flink, 'file'); fLinkOk = true } catch (e) { console.log(`SKIP file-symlink prerequisite: ${e.code}`) }
  if (fLinkOk) {
    check('symlink-read-rejected', E(run('read', { path: flink }), 'REPARSE_REJECTED'))
    const wlink = path.join(writable, 'link-write.txt')
    try { fs.symlinkSync(outsideFile, wlink, 'file') } catch {}
    const wl = lstatSafe(wlink) ? run('create', { path: wlink, text: 'x', expected_version: null }) : null
    check('symlink-create-rejected', wl && E(wl, 'REPARSE_REJECTED'))
  }

  // 10 hardlink rejection
  const hlink = path.join(allowed, 'hardlink-secret.txt')
  let hardOk = false
  try { fs.linkSync(outsideFile, hlink); hardOk = true } catch (e) { check('hardlink-create-prereq', false, e.code) }
  if (hardOk) {
    check('hardlink-read-rejected', E(run('read', { path: hlink }), 'HARDLINK_REJECTED'))
    const wh = path.join(writable, 'hardlink-write.txt')
    fs.writeFileSync(wh, 'orig'); const whHash = sha(fs.readFileSync(wh)); fs.linkSync(wh, path.join(writable, 'hardlink-write-2.txt'))
    const hu = run('update', { path: wh, text: 'new', expected_sha256: whHash })
    check('hardlink-write-rejected', E(hu, 'HARDLINK_REJECTED') && fs.readFileSync(wh, 'utf8') === 'orig')
    const hs = run('search_content', { root: allowed, query: 'OUTSIDE_SECRET' })
    check('search-skips-hardlink', hs.ok && !hs.results.some(x => x.path.includes('hardlink-secret')))
  }

  // 11 TOCTOU injected identity swap (test hook via fs.openSync monkeypatch)
  const target = path.join(allowed, 'swap.txt')
  const replacement = path.join(allowed, 'swap-replacement.txt')
  fs.writeFileSync(target, 'AAAA'); fs.writeFileSync(replacement, 'BBBBBB')
  const origOpen = fs.openSync
  let swapped = false
  fs.openSync = function (p, flags, mode) {
    if (!swapped && p === target) { swapped = true; origOpen(replacement, 'r'); fs.renameSync(replacement, target) }
    return origOpen.apply(fs, arguments)
  }
  let swapRes
  try { swapRes = run('read', { path: target }) } finally { fs.openSync = origOpen }
  check('toctou-identity-mismatch-rejected', E(swapRes, 'TOCTOU_IDENTITY_MISMATCH'), `got=${swapRes.error?.code}`)

  // 12 concurrent updates: exactly one succeeds, other refused, no corruption
  const cf = path.join(writable, 'concurrent.txt')
  fs.writeFileSync(cf, 'BASE')
  const baseHash = sha(Buffer.from('BASE'))
  const cli = (payload, extraArgs = ['--read-root', allowed, '--write-root', writable]) => new Promise(resolve => {
    const p = spawn(process.execPath, [CLI, ...extraArgs], { stdio: ['pipe', 'pipe', 'pipe'] })
    let out = ''; p.stdout.on('data', d => out += d); p.on('close', code => { try { resolve({ code, ...JSON.parse(out.trim()) }) } catch { resolve({ code, ok: false, raw: out }) } })
    p.stdin.end(JSON.stringify(payload))
  })
  const [c1r, c2r] = await Promise.all([
    cli({ op: 'update', args: { path: cf, text: 'FROM_A', expected_sha256: baseHash } }),
    cli({ op: 'update', args: { path: cf, text: 'FROM_B', expected_sha256: baseHash } })
  ])
  const okCount = [c1r, c2r].filter(r => r.ok).length
  const failOne = [c1r, c2r].find(r => !r.ok)
  const finalTxt = fs.readFileSync(cf, 'utf8')
  check('concurrent-update-one-wins', okCount === 1 && finalTxt === (c1r.ok ? 'FROM_A' : 'FROM_B') && ['VERSION_CONFLICT', 'CONCURRENT_MODIFICATION'].includes(failOne?.error?.code), `ok=${okCount} fail=${failOne?.error?.code} final=${finalTxt}`)
  check('concurrent-no-temp-or-lock-left', fs.readdirSync(writable).filter(n => n.startsWith('.s4tmp-') || n.startsWith('.s4lock-')).length === 0)

  // 13 CLI structured request works and rejects non-JSON
  const cliRead = await cli({ op: 'read', args: { path: readable } })
  check('cli-read-ok', cliRead.ok && cliRead.text.includes('中文'))
  const bad = await new Promise(resolve => {
    const p = spawn(process.execPath, [CLI, '--read-root', allowed], { stdio: ['pipe', 'pipe', 'pipe'] })
    let out = ''; p.stdout.on('data', d => out += d); p.on('close', code => resolve({ code, out }))
    p.stdin.end('not json')
  })
  check('cli-bad-json-rejected', bad.code === 2 && bad.out.includes('BAD_JSON'))
  check('cli-empty-roots-default-deny', (await cli({ op: 'read', args: { path: readable } }, [])).error?.code === 'PATH_OUTSIDE_ALLOWED_ROOTS')

  // 14 audit log contains no file content
  check('audit-no-content', ex.audit.length > 0 && !ex.audit.join('\n').includes('中文') && !ex.audit.join('\n').includes('OUTSIDE_SECRET'))
} catch (e) {
  check('suite-uncaught-exception', false, e && e.stack ? e.stack.split('\n')[0] : String(e))
} finally {
  try { fs.rmSync(base, { recursive: true, force: true }) } catch {}
}

const summary = { suite: 'executor', platform: process.platform, node: process.version, passed: results.filter(r => r.ok).length, failed, total: results.length, results }
console.log(JSON.stringify(summary))
process.exit(failed ? 1 : 0)
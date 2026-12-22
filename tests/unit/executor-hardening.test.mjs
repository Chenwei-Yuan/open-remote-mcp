// S4.1 安全加强专项测试：审计持久化脱敏、陈旧锁恢复、活跃锁拒绝、身份变化 fail-closed、外部并发修改、崩溃残留临时文件、真实 NTFS ACL 继承与拒写
// 仅使用合成临时目录；ACL 用例仅在本机 Windows 运行并只修改临时目录 ACL，用后恢复。
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const { S4FileExecutor } = await import(pathToFileURL(path.join(here, '..', '..', 'src', 'file-executor', 's4_executor.mjs')).href)
const sha = b => crypto.createHash('sha256').update(b).digest('hex')
const results = []
let failed = 0, skipped = 0
const check = (name, ok, detail = '') => { if (!ok) failed++; results.push({ name, ok: !!ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' :: ' + detail : ''}`) }
const skip = (name, detail = '') => { skipped++; results.push({ name, ok: true, skipped: true, detail }); console.log(`SKIP ${name}${detail ? ' :: ' + detail : ''}`) }
const alive = pid => { try { process.kill(pid, 0); return true } catch (e) { return e && e.code === 'EPERM' } }
const lockPath = (target) => path.join(path.dirname(target), `.s4lock-${sha(Buffer.from(path.basename(target).toLowerCase())).slice(0, 24)}`)

// Canonicalise the temp root: an 8.3 short-path TEMP (a RUNNER~1-style directory) would otherwise be rejected by the executor's short-name policy
const canonTmp = p => { const r = fs.realpathSync.native(p); return r.startsWith('\\\\?\\') ? r.slice(4) : r };
const base = canonTmp(fs.mkdtempSync(path.join(os.tmpdir(), 's41-hard-')))
const allowed = path.join(base, 'allowed')
const writable = path.join(allowed, 'writable')
fs.mkdirSync(writable, { recursive: true })
const auditFile = path.join(base, 'audit', 's4_audit.jsonl')
fs.mkdirSync(path.dirname(auditFile), { recursive: true })
let aclDir = null, who = null
const icacls = (args) => spawnSync('icacls.exe', args, { encoding: 'utf8', windowsHide: true })

try {
  const ex = new S4FileExecutor({ readRoots: [allowed], writeRoots: [writable], maxReadBytes: 65536, maxWriteBytes: 65536, auditFile, lockStaleMs: 1500 })

  // 1 审计持久化 + 脱敏（仅哈希路径，无内容）
  const f1 = path.join(writable, 'audit.txt')
  const c = ex.execute('create', { path: f1, text: 'SECRET_AUDIT_CONTENT_一', expected_version: null })
  const r = ex.execute('read', { path: f1 })
  const u = ex.execute('update', { path: f1, text: 'SECRET_AUDIT_CONTENT_二', expected_sha256: r.sha256 })
  const lines = fs.readFileSync(auditFile, 'utf8').trim().split('\n').map(x => JSON.parse(x))
  const ops = lines.map(x => x.op)
  check('audit-persisted-ops', c.ok && r.ok && u.ok && ops.join(',') === 'create,read,update', ops.join(','))
  check('audit-redacted-no-content-no-path', !fs.readFileSync(auditFile, 'utf8').includes('SECRET_AUDIT_CONTENT') && !fs.readFileSync(auditFile, 'utf8').includes(writable) && lines.every(x => typeof x.path_sha256 === 'string' && x.path_sha256.length === 16), `path_sha=${lines[0].path_sha256}`)
  check('audit-fields', lines.every(x => typeof x.t === 'string' && typeof x.ok === 'boolean' && 'op' in x && 'code' in x), JSON.stringify(lines[0]))

  // 2 崩溃恢复：陈旧锁（已死亡 PID + 超时）自动隔离清理并允许写入
  const f2 = path.join(writable, 'stale-lock.txt')
  const c2 = ex.execute('create', { path: f2, text: 'v1', expected_version: null })
  const lock2 = lockPath(f2)
  fs.writeFileSync(lock2, '999999\n1\n')
  const old = new Date(Date.now() - 60000); fs.utimesSync(lock2, old, old)
  const u2 = ex.execute('update', { path: f2, text: 'v2', expected_sha256: c2.sha256 })
  const left2 = fs.readdirSync(writable).filter(n => n.startsWith('.s4lock') || n.includes('.stale-'))
  check('stale-lock-recovered', u2.ok && fs.readFileSync(f2, 'utf8') === 'v2' && left2.length === 0, `ok=${u2.ok} code=${u2.error?.code || ''} left=${left2.join(',')}`)

  // 3 活跃锁（当前存活 PID，即使已超时）拒绝覆盖
  const lock3 = lockPath(f2)
  fs.writeFileSync(lock3, `${process.pid}\n1\n`)
  fs.utimesSync(lock3, old, old)
  const u3 = ex.execute('update', { path: f2, text: 'HACK', expected_sha256: u2.sha256 })
  check('active-lock-refused', !u3.ok && u3.error.code === 'CONCURRENT_MODIFICATION' && fs.readFileSync(f2, 'utf8') === 'v2' && fs.existsSync(lock3), `code=${u3.error?.code}`)
  const lock4 = lockPath(f2)
  fs.writeFileSync(lock4, 'not-a-pid\n')
  fs.utimesSync(lock4, old, old)
  const u4 = ex.execute('update', { path: f2, text: 'v3', expected_sha256: u2.sha256 })
  check('malformed-old-lock-quarantined', u4.ok && fs.readFileSync(f2, 'utf8') === 'v3' && !fs.existsSync(lock4), `ok=${u4.ok}`)
  // 新鲜锁（未超时、死 PID）拒绝，防止误抢活跃写入
  fs.writeFileSync(lock4, '999999\n1\n')
  const u5 = ex.execute('update', { path: f2, text: 'HACK', expected_sha256: u4.sha256 })
  check('fresh-lock-not-stolen', !u5.ok && u5.error.code === 'CONCURRENT_MODIFICATION' && fs.readFileSync(f2, 'utf8') === 'v3', `code=${u5.error?.code}`)
  fs.unlinkSync(lock4)
  // 锁路径是目录：拒绝而不是崩溃/误删
  fs.mkdirSync(lock4)
  fs.utimesSync(lock4, old, old)
  const u6 = ex.execute('update', { path: f2, text: 'HACK', expected_sha256: u4.sha256 })
  check('lock-directory-refused', !u6.ok && u6.error.code === 'CONCURRENT_MODIFICATION' && fs.readFileSync(f2, 'utf8') === 'v3', `code=${u6.error?.code}`)
  fs.rmdirSync(lock4)

  // 4 外部程序并发修改：版本不符拒绝，保留外部内容
  fs.writeFileSync(f2, 'EXTERNAL_WRITER_WINS')
  const extHash = sha(Buffer.from('EXTERNAL_WRITER_WINS'))
  const u7 = ex.execute('update', { path: f2, text: 'LOST_UPDATE', expected_sha256: u4.sha256 })
  check('external-concurrent-change-refused', !u7.ok && u7.error.code === 'VERSION_CONFLICT' && fs.readFileSync(f2, 'utf8') === 'EXTERNAL_WRITER_WINS', `code=${u7.error?.code}`)
  const u8 = ex.execute('update', { path: f2, text: 'AFTER_EXT', expected_sha256: extHash })
  check('update-after-refresh-version-ok', u8.ok && fs.readFileSync(f2, 'utf8') === 'AFTER_EXT')

  // 5 崩溃残留临时文件不阻塞后续提交；失败写不损坏原文件
  const orphan = path.join(writable, '.s4tmp-orphan-crash')
  fs.writeFileSync(orphan, 'orphan')
  const u9 = ex.execute('update', { path: f2, text: 'AFTER_ORPHAN', expected_sha256: u8.sha256 })
  check('orphan-temp-does-not-block', u9.ok && fs.readFileSync(f2, 'utf8') === 'AFTER_ORPHAN', `ok=${u9.ok}`)
  const failWrite = ex.execute('update', { path: f2, text: 'X'.repeat(70000), expected_sha256: u9.sha256 })
  const noTmp = fs.readdirSync(writable).filter(n => n.startsWith('.s4tmp-') && n !== '.s4tmp-orphan-crash')
  check('failed-oversize-write-preserves-original', !failWrite.ok && fs.readFileSync(f2, 'utf8') === 'AFTER_ORPHAN' && noTmp.length === 0 && !fs.existsSync(lockPath(f2)), `code=${failWrite.error?.code}`)
  fs.unlinkSync(orphan)

  // 6 确定性注入：在已验证路径后身份变化（模拟目录项被替换）必须 fail-closed，不返回内容
  const origLstat = fs.lstatSync
  let targetCalls = 0
  const fakeTarget = f2
  fs.lstatSync = function (p, ...rest) {
    const st = origLstat.call(fs, p, ...rest)
    if (typeof p === 'string' && p.toLowerCase() === fakeTarget.toLowerCase()) {
      targetCalls++
      if (targetCalls === 2) { const o = Object.create(st); Object.defineProperty(o, 'ino', { value: st.ino + 12345 }); return o }
    }
    return st
  }
  let inj
  try { inj = ex.execute('read', { path: fakeTarget }) } finally { fs.lstatSync = origLstat }
  check('injected-identity-change-fail-closed', !inj.ok && ['TOCTOU_DIRECTORY_SWAP', 'TOCTOU_IDENTITY_MISMATCH'].includes(inj.error.code) && !('text' in inj), `code=${inj.error?.code} calls=${targetCalls}`)

  // 7 Windows NTFS ACL：继承给执行器创建的文件；显式拒绝写入时 OS 阻断写入且原文件保持
  if (process.platform === 'win32') {
    aclDir = path.join(base, 'acl')
    fs.mkdirSync(aclDir, { recursive: true })
    const aclFile = path.join(aclDir, 'base.txt')
    fs.writeFileSync(aclFile, 'acl-base')
    who = (spawnSync('whoami.exe', [], { encoding: 'utf8', windowsHide: true }).stdout || '').trim()
    if (!who) { skip('acl-tests', 'whoami unavailable') } else {
      let p = icacls([aclDir, '/inheritance:r', '/grant:r', `${who}:(OI)(CI)(RX)`])
      const exAcl = new S4FileExecutor({ readRoots: [allowed, aclDir], writeRoots: [writable, aclDir] })
      const rdAcl = exAcl.execute('read', { path: aclFile })
      check('acl-readonly-dir-read-allowed', p.status === 0 && rdAcl.ok && rdAcl.text === 'acl-base', `icacls=${p.status} read=${rdAcl.ok}`)
      // 若宿主账户持有备份/还原特权（如部分托管 CI 的管理员令牌），OS 不会执行该目录 ACL：先直接写入探测，OS 不拦截则跳过此断言（执行器自身的路径策略由其它用例覆盖）
      let osEnforcesAcl = false
      try { const probe = path.join(aclDir, 'probe-write.txt'); fs.writeFileSync(probe, 'p'); fs.unlinkSync(probe) } catch { osEnforcesAcl = true }
      if (!osEnforcesAcl) skip('acl-write-denied-by-os', 'host token bypasses the directory ACL')
      else {
        const crAcl = exAcl.execute('create', { path: path.join(aclDir, 'denied.txt'), text: 'x', expected_version: null })
        const upAcl = exAcl.execute('update', { path: aclFile, text: 'hack', expected_sha256: sha(Buffer.from('acl-base')) })
        check('acl-write-denied-by-os', !crAcl.ok && !fs.existsSync(path.join(aclDir, 'denied.txt')) && !upAcl.ok && fs.readFileSync(aclFile, 'utf8') === 'acl-base', `create=${crAcl.error?.code} update=${upAcl.error?.code}`)
      }
      // 重置为可写并验证新文件继承显式 ACE（含继承标志）
      p = icacls([aclDir, '/grant:r', `${who}:(OI)(CI)F`])
      const cr2 = exAcl.execute('create', { path: path.join(aclDir, 'inherited.txt'), text: 'inh', expected_version: null })
      const show = icacls([path.join(aclDir, 'inherited.txt')])
      check('acl-inherited-ace-on-created-file', p.status === 0 && cr2.ok && /\(I\)/i.test(show.stdout) && show.stdout.includes(who.split('\\').pop()), `icacls=${show.status} inheritedFlag=${/\(I\)/i.test(show.stdout)}`)
      if (aclDir) { icacls([aclDir, '/grant:r', `${who}:(OI)(CI)F`]) }
    }
  } else skip('acl-tests', 'not Windows')
} catch (e) {
  check('hardening-suite-uncaught', false, e && e.stack ? e.stack.split('\n').slice(0, 2).join(' | ') : String(e))
} finally {
  if (aclDir && who) { try { icacls([aclDir, '/grant:r', `${who}:(OI)(CI)F`]) } catch {} }
  try { fs.rmSync(base, { recursive: true, force: true }) } catch {}
}
console.log(JSON.stringify({ suite: 's4.1-hardening', platform: process.platform, node: process.version, passed: results.filter(x => x.ok && !x.skipped).length, failed, skipped, total: results.length, results }))
process.exit(failed ? 1 : 0)
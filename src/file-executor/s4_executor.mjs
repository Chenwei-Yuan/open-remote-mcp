// S4 安全文件操作执行器（离线开发，Node.js 内置模块，无第三方依赖）
// 安全边界：默认拒绝；显式授权根目录；读写根目录分离；禁止删除；禁止命令/Python；
// 不跟随符号链接/junction；拒绝硬链接；句柄读取并校验身份/版本；临时文件 + 原子提交。
// 说明：本执行器自身不做“操作系统级隔离”的替代；生产隔离由受限 Windows 账户 + NTFS ACL 提供。
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { S4_LIMITS } from '../relay/s4_task_schema.mjs'

const MAX_PATH = S4_LIMITS.maxPathChars
const RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i
const HEX64 = /^[a-f0-9]{64}$/
// V1.0 强制敏感路径拒绝（由执行器代码执行，不依赖 AI 提示词）。
// 规则：私钥/证书容器、凭据/令牌/密码文件、.git 等版本库内部目录、DPAPI 密文、
// MCP 自身安全配置/审计/本地密钥文件，以及 MCP 仓库自身与工作目录（protectedDirs 可追加）。
const SENSITIVE_SEGMENT = /^(\.git|\.svn|\.hg|\.wrangler|\.s42-secrets|\.s43-secrets|\.s44-secrets|\.s4-secrets|\.s43-launch|\.ssh|\.gnupg|\.aws|\.azure|\.kube|open-remote-mcp|s4[0-9]?-(work|retest))$/i
const SENSITIVE_EXT = /\.(pem|key|pfx|p12|ppk|keystore|jks|kdbx|psafe3|ovpn|dpapi|cipher|ciphertext|secret|secrets)$/i
const SENSITIVE_EXACT = /^(\.env(\..*)?|\.envrc|id_rsa.*|id_ed25519.*|id_ecdsa.*|id_dsa.*|authorized_keys|known_hosts|\.netrc|\.npmrc|\.pypirc|shadow|sam|owner-id\.local|wrangler\.toml|wrangler\.jsonc?|\.dev\.vars)$/i
const SENSITIVE_WORD = /(^|[^a-z0-9])(tokens?|secrets|credentials?|passw(or)?ds?|api[-_]?keys?|private[-_]?keys?|client[-_]?secret|secret[-_]?keys?|access[-_]?keys?)([^a-z0-9]|$)/i
const SENSITIVE_MCP = /^(s4[234]_.*|S4\.[234]_.*|s42_.*|s43_.*|s44_.*|.*\.local\.json|.*audit.*\.(jsonl|log|json))$/i
const isSensitiveRel = rel => {
  if (!rel) return false
  const segs = rel.split('\\')
  for (const s of segs) if (SENSITIVE_SEGMENT.test(s)) return true
  const base = segs[segs.length - 1]
  return SENSITIVE_EXACT.test(base) || SENSITIVE_EXT.test(base) || SENSITIVE_WORD.test(base) || SENSITIVE_MCP.test(base)
}

export class S4Error extends Error {
  constructor(code, message = code) { super(message); this.code = code }
}
const fail = (code, message) => { throw new S4Error(code, message) }
const sha256 = buf => crypto.createHash('sha256').update(buf).digest('hex')

// V1.2：字节分页时若页尾截断了 UTF-8 多字节字符，回退到该字符首字节之前，保证页边界落在字符边界。
// 仅在已确认文件为有效 UTF-8 文本时使用；遇到非法字节返回原长度，由后续 fatal 解码判定。
function utf8TrimTail(buf) {
  const end = buf.length
  if (end === 0) return 0
  let i = end - 1
  let cont = 0
  while (i >= 0 && cont < 3 && (buf[i] & 0xC0) === 0x80) { cont++; i-- }
  if (i < 0) return end
  const b = buf[i]
  let need
  if (b < 0x80) need = 1
  else if ((b & 0xE0) === 0xC0) need = 2
  else if ((b & 0xF0) === 0xE0) need = 3
  else if ((b & 0xF8) === 0xF0) need = 4
  else return end
  return (end - i) < need ? i : end
}

function isInside(root, candidate) {
  const rel = path.win32.relative(root.toLowerCase(), candidate.toLowerCase())
  return rel === '' || (!rel.startsWith('..') && !path.win32.isAbsolute(rel))
}

function validatePathString(p) {
  if (typeof p !== 'string' || p.length === 0 || p.length > MAX_PATH) fail('BAD_PATH', 'path must be a non-empty string')
  if (/[\u0000-\u001f\u007f]/.test(p)) fail('BAD_PATH', 'control characters are not allowed')
  if (!/^[A-Za-z]:\\/.test(p)) fail('BAD_PATH', 'only absolute drive paths are allowed')
  if (p.includes('/')) fail('BAD_PATH', 'forward slash is not allowed')
  if (/[*?"<>|]/.test(p)) fail('BAD_PATH', 'wildcard or invalid path character')
  const rest = p.slice(3)
  const segs = rest === '' ? [] : rest.split('\\')
  for (const s of segs) {
    if (s === '' || s === '.' || s === '..') fail('PATH_TRAVERSAL_REJECTED', 'empty/dot segment is not allowed')
    if (/[. ]$/.test(s)) fail('BAD_PATH', 'trailing dot/space segment is not allowed')
    if (s.includes(':')) fail('NTFS_ADS_REJECTED', 'NTFS ADS is not allowed')
    if (/~\d/.test(s)) fail('DOS_SHORTNAME_REJECTED', 'DOS 8.3 short name is not allowed')
    if (RESERVED.test(s)) fail('RESERVED_DEVICE_REJECTED', 'reserved device name is not allowed')
  }
  const norm = path.win32.normalize(p)
  if (norm.length < 3 || norm.slice(-1) === '\\' && norm.length > 3) fail('BAD_PATH', 'non-canonical path')
  return norm
}

function lstatOrNull(p) {
  try { return fs.lstatSync(p) } catch (e) { if (e && e.code === 'ENOENT') return null; throw e }
}
function realpathStrict(p) {
  try { return fs.realpathSync.native(p) } catch { fail('PATH_UNRESOLVED', 'path cannot be resolved') }
}

export class S4FileExecutor {
  constructor(config = {}) {
    const read = Array.isArray(config.readRoots) ? config.readRoots : []
    const write = Array.isArray(config.writeRoots) ? config.writeRoots : []
    this.readRoots = read.map(r => this.#root(r))
    this.writeRoots = write.map(r => this.#root(r))
    this.maxReadBytes = Number.isSafeInteger(config.maxReadBytes) && config.maxReadBytes > 0 ? config.maxReadBytes : S4_LIMITS.maxReadBytes
    this.maxWriteBytes = Number.isSafeInteger(config.maxWriteBytes) && config.maxWriteBytes > 0 ? config.maxWriteBytes : S4_LIMITS.maxTextBytes
    this.maxResults = Number.isSafeInteger(config.maxSearchResults) && config.maxSearchResults > 0 ? config.maxSearchResults : 100
    this.maxScanBytes = Number.isSafeInteger(config.maxScanBytes) && config.maxScanBytes > 0 ? config.maxScanBytes : 8 * 1024 * 1024
    // V1.2 分页读取上限：单页内容有界（默认 8KB），分页可读文件总大小有界（默认 64MB），批量内容总预算有界（默认 6144B）。
    this.maxPageBytes = Number.isSafeInteger(config.maxPageBytes) && config.maxPageBytes >= 4 ? config.maxPageBytes : S4_LIMITS.maxPageBytes
    this.maxPagedFileBytes = Number.isSafeInteger(config.maxPagedFileBytes) && config.maxPagedFileBytes > 0 ? config.maxPagedFileBytes : S4_LIMITS.maxPagedFileBytes
    this.maxBatchContentBytes = Number.isSafeInteger(config.maxBatchContentBytes) && config.maxBatchContentBytes > 0 ? config.maxBatchContentBytes : S4_LIMITS.maxBatchContentBytes
    // 批量结果最终字节护栏（小于共享协议 maxResultBytes=24576，预留 task_id/tool 包装开销）。
    this.maxBatchResultBytes = Number.isSafeInteger(config.maxBatchResultBytes) && config.maxBatchResultBytes > 0 ? config.maxBatchResultBytes : S4_LIMITS.maxBatchResultBytes
    this.batchDefaultBytesPerFile = Number.isSafeInteger(config.batchDefaultBytesPerFile) && config.batchDefaultBytesPerFile >= 4
      ? Math.min(config.batchDefaultBytesPerFile, this.maxPageBytes) : Math.min(2048, this.maxPageBytes)
    // 版本哈希/文本分类缓存与行偏移索引缓存（仅保存元数据与小整数偏移，不保存文件内容；键含 stat 版本令牌）。
    this._inspectCache = new Map()
    this._lineOffsetCache = new Map()
    this.auditFile = typeof config.auditFile === 'string' && config.auditFile.length > 0 ? config.auditFile : null
    this.lockStaleMs = Number.isSafeInteger(config.lockStaleMs) && config.lockStaleMs > 0 ? config.lockStaleMs : 30000
    // V1.0：更新/追加前把旧版本写入受保护的版本库（默认必须显式配置；生产 runner 设 S4_HISTORY_DIR）。
    this.historyDir = typeof config.historyDir === 'string' && config.historyDir.length > 0 ? path.win32.resolve(config.historyDir) : null
    if (this.historyDir) {
      for (const r of [...this.readRoots, ...this.writeRoots]) {
        if (isInside(r.toLowerCase(), this.historyDir.toLowerCase())) fail('BAD_HISTORY_DIR', 'history directory must be outside allowed data roots')
      }
      try { fs.mkdirSync(this.historyDir, { recursive: true }) } catch { fail('BAD_HISTORY_DIR', 'history directory cannot be created') }
      const hs = lstatOrNull(this.historyDir)
      if (!hs || !hs.isDirectory() || hs.isSymbolicLink()) fail('BAD_HISTORY_DIR', 'history directory invalid')
    }
    this.protectedDirs = (Array.isArray(config.protectedDirs) ? config.protectedDirs : [])
      .filter(d => typeof d === 'string' && d.length > 0).map(d => path.win32.resolve(d).toLowerCase())
    this.audit = []
  }

  #root(r) {
    const n = validatePathString(r)
    const st = lstatOrNull(n)
    if (!st || !st.isDirectory()) fail('BAD_ROOT', 'allowed root must be an existing directory')
    if (st.isSymbolicLink()) fail('REPARSE_REJECTED', 'allowed root must not be a reparse point')
    const rp = realpathStrict(n)
    if (rp.toLowerCase() !== n.toLowerCase()) fail('REPARSE_REJECTED', 'allowed root must not resolve through a link')
    return rp
  }

  #auditOp(op, args, result) {
    const p = typeof args?.path === 'string' ? args.path : (typeof args?.root === 'string' ? args.root : null)
    const line = JSON.stringify({ t: new Date().toISOString(), op, path_sha256: p ? sha256(Buffer.from(p)).slice(0, 16) : null, ok: result.ok, code: result.error?.code ?? null })
    this.audit.push(line)
    if (this.audit.length > 500) this.audit.splice(0, this.audit.length - 500)
    if (this.auditFile) {
      try { fs.appendFileSync(this.auditFile, line + '\n', { encoding: 'utf8', mode: 0o600 }) } catch { /* 审计持久化失败不改变已发生操作的结果；由上层监控告警 */ }
    }
  }

  execute(op, args = {}) {
    try {
      if (!['list', 'read', 'search_name', 'search_content', 'create', 'update', 'append', 'batch_read'].includes(op)) {
        fail('OP_NOT_ALLOWED', 'operation is not allowed')
      }
      const out = this.#run(op, args)
      this.#auditOp(op, args, { ok: true })
      return { ok: true, op, ...out }
    } catch (e) {
      const code = e instanceof S4Error ? e.code : 'INTERNAL_ERROR'
      const res = { ok: false, op, error: { code, message: e instanceof S4Error ? e.message : 'internal error' } }
      this.#auditOp(op, args, res)
      return res
    }
  }

  #run(op, args) {
    switch (op) {
      case 'list': return this.#list(args)
      case 'read': return this.#read(args)
      case 'search_name': return this.#searchName(args)
      case 'search_content': return this.#searchContent(args)
      case 'create': return this.#create(args)
      case 'update': return this.#commitWrite(args, false)
      case 'append': return this.#commitWrite(args, true)
      case 'batch_read': return this.#batchRead(args)
      default: fail('OP_NOT_ALLOWED')
    }
  }

  // 返回 { lexical, root, rel }；校验路径字符串、根目录、逐段无重解析点、realpath 一致。
  #isProtected(lex) {
    const l = lex.toLowerCase()
    for (const d of this.protectedDirs) if (l === d || l.startsWith(d + '\\')) return true
    return false
  }
  // 敏感/受保护路径：显式读写一律拒绝；目录列举与搜索中静默跳过。
  #assertNotSensitive(lex, root) {
    const rel = path.win32.relative(root, lex)
    if (isSensitiveRel(rel) || this.#isProtected(lex)) fail('SENSITIVE_PATH_BLOCKED', 'sensitive or protected path is denied by executor policy')
  }
  #isSkippedEntry(full, name) {
    if (SENSITIVE_SEGMENT.test(name)) return true
    // 目录本身按段判断；文件按文件名/扩展名判断。
    let st = null
    try { st = fs.lstatSync(full) } catch { return true }
    if (st.isDirectory()) return this.#isProtected(full)
    return isSensitiveRel(name) || this.#isProtected(full)
  }

  #resolveExisting(p, roots, kind) {
    const lex = validatePathString(p)
    const root = roots.find(r => isInside(r, lex))
    if (!root) fail('PATH_OUTSIDE_ALLOWED_ROOTS', 'path is outside explicitly allowed roots')
    this.#assertNotSensitive(lex, root)
    if (lex.toLowerCase() === root.toLowerCase()) {
      if (kind !== 'dir') fail('ROOT_ITSELF_NOT_OPERAND', 'the allowed root itself is not a valid file operand')
      const rst = lstatOrNull(root)
      if (!rst || !rst.isDirectory() || rst.isSymbolicLink()) fail('BAD_ROOT', 'allowed root is not a directory')
      return { lex: root, root, rel: '', st: rst, chain: [{ path: root, dev: rst.dev, ino: rst.ino }] }
    }
    const rootSt = lstatOrNull(root)
    if (!rootSt || !rootSt.isDirectory() || rootSt.isSymbolicLink()) fail('BAD_ROOT', 'allowed root is not a directory')
    const chain = [{ path: root, dev: rootSt.dev, ino: rootSt.ino }]
    const rel = path.win32.relative(root, lex)
    const segs = rel.split('\\')
    let cur = root
    for (const s of segs) {
      cur = path.win32.join(cur, s)
      const st = lstatOrNull(cur)
      if (!st) fail('NOT_FOUND', 'path does not exist')
      if (st.isSymbolicLink()) fail('REPARSE_REJECTED', 'symbolic link/junction is not followed')
      chain.push({ path: cur, dev: st.dev, ino: st.ino })
    }
    const rp = realpathStrict(lex)
    if (rp.toLowerCase() !== lex.toLowerCase()) fail('REPARSE_REJECTED', 'path resolves through a reparse point or alias')
    const st = lstatOrNull(lex)
    if (!st) fail('NOT_FOUND', 'path does not exist')
    if (st.isSymbolicLink()) fail('REPARSE_REJECTED', 'reparse point is not allowed')
    if (kind === 'dir' && !st.isDirectory()) fail('NOT_DIRECTORY', 'path is not a directory')
    if (kind === 'file' && !st.isFile()) fail('NOT_REGULAR_FILE', 'path is not a regular file')
    return { lex, root, rel, st, chain }
  }

  #verifyChain(res) {
    if (!res || !Array.isArray(res.chain)) return
    for (const c of res.chain) {
      const s = lstatOrNull(c.path)
      if (!s || s.isSymbolicLink() || s.dev !== c.dev || s.ino !== c.ino) fail('TOCTOU_DIRECTORY_SWAP', 'directory/file identity changed in validated path chain')
    }
  }

  #resolveCreateTarget(p) {
    const lex = validatePathString(p)
    const root = this.writeRoots.find(r => isInside(r, lex))
    if (!root) fail('PATH_OUTSIDE_ALLOWED_WRITE_ROOTS', 'write path is outside allowed write roots')
    this.#assertNotSensitive(lex, root)
    if (lex.toLowerCase() === root.toLowerCase()) fail('ROOT_ITSELF_NOT_OPERAND', 'root is not a file operand')
    const parent = path.win32.dirname(lex)
    const pst = this.#resolveExisting(parent, [root], 'dir')
    if (lex.toLowerCase() === parent.toLowerCase()) fail('BAD_PATH')
    const st = lstatOrNull(lex)
    if (st) fail(st.isSymbolicLink() ? 'REPARSE_REJECTED' : 'ALREADY_EXISTS', 'create target already exists')
    const rpParent = realpathStrict(parent)
    if (rpParent.toLowerCase() !== parent.toLowerCase()) fail('REPARSE_REJECTED', 'parent resolves through a reparse point')
    return { lex, root, parent, parentStat: pst.st, chain: pst.chain }
  }

  #resolveWriteExisting(p) {
    const lex = validatePathString(p)
    const root = this.writeRoots.find(r => isInside(r, lex))
    if (!root) fail('PATH_OUTSIDE_ALLOWED_WRITE_ROOTS', 'write path is outside allowed write roots')
    const r = this.#resolveExisting(lex, [root], 'file')
    if (r.st.nlink > 1) fail('HARDLINK_REJECTED', 'hard-linked files are not allowed for write')
    return r
  }

  // 打开句柄后校验 inode/dev/nlink，并再次确认路径身份，降低 TOCTOU。
  #openVerified(res) {
    if (res.st.nlink > 1) fail('HARDLINK_REJECTED', 'hard-linked files are not allowed')
    this.#verifyChain(res)
    let fd
    try { fd = fs.openSync(res.lex, 'r') } catch (e) { fail('OPEN_FAILED', 'file cannot be opened') }
    try {
      const fst = fs.fstatSync(fd)
      const fstBig = fs.fstatSync(fd, { bigint: true })
      const lst = lstatOrNull(res.lex)
      if (!fst.isFile() || fst.nlink > 1) fail('HARDLINK_REJECTED', 'hard-linked or non-regular file')
      if (fst.dev !== res.st.dev || fst.ino !== res.st.ino || fst.size !== res.st.size) fail('TOCTOU_IDENTITY_MISMATCH', 'opened file differs from validated file identity')
      if (!lst || lst.isSymbolicLink() || lst.dev !== fst.dev || lst.ino !== fst.ino || lst.size !== fst.size) fail('TOCTOU_IDENTITY_MISMATCH', 'file identity changed during open')
      this.#verifyChain(res)
      return { fd, fst, fstBig }
    } catch (e) { try { fs.closeSync(fd) } catch {} ; throw e }
  }

  #readFd(res, maxBytes) {
    const { fd, fst } = this.#openVerified(res)
    try {
      if (fst.size > maxBytes) fail('FILE_TOO_LARGE', `file size ${fst.size} exceeds read byte limit ${maxBytes}; use offset_bytes/start_line pagination for partial reads`)
      const buf = Buffer.alloc(fst.size)
      let off = 0
      while (off < fst.size) {
        const n = fs.readSync(fd, buf, off, fst.size - off, off)
        if (n <= 0) break
        off += n
      }
      const after = fs.fstatSync(fd)
      if (after.size !== fst.size || after.mtimeMs !== fst.mtimeMs || off !== fst.size) fail('CONCURRENT_MODIFICATION', 'file changed while reading')
      const lst = lstatOrNull(res.lex)
      if (!lst || lst.isSymbolicLink() || lst.dev !== fst.dev || lst.ino !== fst.ino) fail('TOCTOU_IDENTITY_MISMATCH', 'path identity changed after read')
      return buf
    } finally { try { fs.closeSync(fd) } catch {} }
  }

  // V1.4：UTF-8 有效文本只返回 text（不再重复返回同内容的 content_base64）；二进制返回 content_base64。
  // 整文件读取结果若因 JSON 转义超过协议上限，明确返回 RESULT_TOO_LARGE_USE_PAGINATION，避免被上层笼统记为 EXECUTION_FAILED。
  #readResult(res, buf) {
    let text = null
    const dec = new TextDecoder('utf-8', { fatal: true })
    try { text = dec.decode(buf) } catch { text = null }
    const out = text !== null
      ? { path: res.lex, size: buf.length, sha256: sha256(buf), encoding: 'utf8', utf8_valid: true, text, eof: true, has_more: false, truncated: false }
      : { path: res.lex, size: buf.length, sha256: sha256(buf), encoding: 'base64', utf8_valid: false, text: null, content_base64: buf.toString('base64'), eof: true, has_more: false, truncated: false }
    const probe = { task_id: '00000000-0000-4000-8000-000000000000', tool: 's4_read', output: { ok: true, op: 'read', ...out } }
    if (Buffer.byteLength(JSON.stringify(probe)) > S4_LIMITS.maxResultBytes) {
      fail('RESULT_TOO_LARGE_USE_PAGINATION', 'complete read result exceeds protocol result limit; use offset_bytes or start_line pagination')
    }
    return out
  }

  #list(args) {
    const res = this.#resolveExisting(args.path, this.readRoots, 'dir')
    const limit = Number.isSafeInteger(args.limit) && args.limit > 0 ? Math.min(args.limit, 1000) : 200
    const entries = []
    for (const name of fs.readdirSync(res.lex).slice(0, limit)) {
      if (name === '.' || name === '..' || name.includes(':')) continue
      const full = path.win32.join(res.lex, name)
      if (this.#isSkippedEntry(full, name)) continue
      const st = lstatOrNull(full)
      if (!st) continue
      entries.push({ name, type: st.isSymbolicLink() ? 'reparse' : st.isDirectory() ? 'dir' : st.isFile() ? 'file' : 'other', size: st.isFile() ? st.size : null, mtime_ms: st.mtimeMs, reparse: st.isSymbolicLink(), nlink: st.nlink })
    }
    return { root: res.root, path: res.lex, entries, truncated: entries.length === limit }
  }

  #read(args) {
    // V1.2：带分页参数进入分页读取；不带分页参数保持 V1.0 整文件读取语义（超 maxReadBytes 仍返回 FILE_TOO_LARGE）。
    const paged = ('offset_bytes' in args) || ('start_line' in args) || ('max_lines' in args) || ('expected_sha256' in args)
    if (paged) return this.#readPaged(args)
    const res = this.#resolveExisting(args.path, this.readRoots, 'file')
    const max = Number.isSafeInteger(args.max_bytes) && args.max_bytes > 0 ? Math.min(args.max_bytes, this.maxReadBytes) : this.maxReadBytes
    const buf = this.#readFd(res, max)
    return this.#readResult(res, buf)
  }

  // ---------- V1.2 分页读取 ----------
  // 版本令牌：NTFS stat 身份（dev/ino/size/mtimeNs/ctimeNs）的 SHA-256 前缀；普通写入/原子替换都会改变令牌。
  #versionToken(fstBig) {
    const s = `${fstBig.dev}|${fstBig.ino}|${fstBig.size}|${fstBig.mtimeNs}|${fstBig.ctimeNs}`
    return sha256(Buffer.from(s)).slice(0, 32)
  }

  #verifyUnchanged(fd, fstBig) {
    const after = fs.fstatSync(fd, { bigint: true })
    if (after.size !== fstBig.size || after.mtimeNs !== fstBig.mtimeNs || after.ctimeNs !== fstBig.ctimeNs || after.ino !== fstBig.ino) {
      fail('CONCURRENT_MODIFICATION', 'file changed while reading')
    }
  }

  // 单次流式扫描：同时计算整文件 SHA-256 与判定是否 UTF-8 文本（含 NUL 或非法 UTF-8 视为二进制）。
  // 结果按 stat 版本令牌缓存：同一版本的后续页不再重复全文件扫描。
  #inspectFd(fd, res, fstBig, version) {
    const key = res.lex.toLowerCase() + '|' + version
    const hit = this._inspectCache.get(key)
    if (hit) {
      this._inspectCache.delete(key)
      this._inspectCache.set(key, hit)
      return hit
    }
    const size = Number(fstBig.size)
    const hash = crypto.createHash('sha256')
    const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
    const buf = Buffer.allocUnsafe(64 * 1024)
    let pos = 0
    let isText = true
    while (pos < size) {
      const n = fs.readSync(fd, buf, 0, Math.min(buf.length, size - pos), pos)
      if (n <= 0) fail('CONCURRENT_MODIFICATION', 'file changed while reading')
      const chunk = buf.subarray(0, n)
      hash.update(chunk)
      if (isText) {
        if (chunk.includes(0)) isText = false
        else { try { dec.decode(chunk, { stream: true }) } catch { isText = false } }
      }
      pos += n
    }
    if (isText) { try { dec.decode() } catch { isText = false } }
    this.#verifyUnchanged(fd, fstBig)
    const info = { sha256: hash.digest('hex'), isText }
    if (this._inspectCache.size >= 64) {
      const oldest = this._inspectCache.keys().next().value
      this._inspectCache.delete(oldest)
    }
    this._inspectCache.set(key, info)
    return info
  }

  #readRange(fd, offset, length, size) {
    if (length === 0) return Buffer.alloc(0)
    const buf = Buffer.allocUnsafe(length)
    let got = 0
    while (got < length) {
      const n = fs.readSync(fd, buf, got, length - got, offset + got)
      if (n <= 0) break
      got += n
    }
    if (got !== length) fail('CONCURRENT_MODIFICATION', 'file changed while reading')
    return buf
  }

  #bytePage(res, fd, fstBig, info, offset, maxBytes) {
    const size = Number(fstBig.size)
    if (!Number.isSafeInteger(offset) || offset < 0) fail('BAD_PAGE_OFFSET', 'offset_bytes must be a non-negative safe integer')
    if (offset > size) fail('OFFSET_OUT_OF_RANGE', `offset_bytes exceeds file size (${size})`)
    const want = Math.min(maxBytes, size - offset)
    let pageBytes
    let text = null
    let contentBase64 = null
    let encoding
    if (info.isText) {
      encoding = 'utf8'
      if (want === 0) {
        text = ''
        pageBytes = 0
      } else {
        const raw = this.#readRange(fd, offset, want, size)
        // 非文件末尾才需要回退页尾可能被截断的多字节字符；文件末尾若本身非法会归类为二进制。
        const use = (offset + want < size) ? utf8TrimTail(raw) : want
        if (use <= 0) fail('BAD_PAGE_OFFSET', 'offset_bytes is inside a multi-byte UTF-8 character or max_bytes is too small; use next_offset_bytes')
        try {
          text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw.subarray(0, use))
        } catch {
          fail('BAD_PAGE_OFFSET', 'offset_bytes is not on a UTF-8 character boundary; use next_offset_bytes from the previous page')
        }
        pageBytes = use
      }
    } else {
      encoding = 'base64'
      if (want === 0) {
        contentBase64 = ''
        pageBytes = 0
      } else {
        const raw = this.#readRange(fd, offset, want, size)
        contentBase64 = raw.toString('base64')
        pageBytes = want
      }
    }
    this.#verifyUnchanged(fd, fstBig)
    const end = offset + pageBytes
    const eof = end >= size
    return {
      offset_bytes: offset, page_bytes: pageBytes, next_offset_bytes: eof ? null : end,
      has_more: !eof, eof, truncated: !eof, encoding, utf8_valid: info.isText, text, content_base64: contentBase64
    }
  }

  // 行索引缓存：offsets[i] 为第 i+1 行起始字节偏移；含行数上限，超限时不缓存并改为按需扫描。
  #lineInfo(res, fd, fstBig, info, version) {
    const size = Number(fstBig.size)
    const key = res.lex.toLowerCase() + '|' + version
    const hit = this._lineOffsetCache.get(key)
    if (hit) {
      this._lineOffsetCache.delete(key)
      this._lineOffsetCache.set(key, hit)
      return hit
    }
    // 行索引上限 200k 行（约 1.6MB/文件），避免并发大文件把 4 个 worker 的堆内存推高；超限退回按需扫描。
    const MAX_INDEXED_LINES = 200000
    const offsets = []
    if (size > 0) offsets.push(0)
    const buf = Buffer.allocUnsafe(256 * 1024)
    let pos = 0
    let totalLines = size > 0 ? 1 : 0
    let overflow = false
    while (pos < size) {
      const n = fs.readSync(fd, buf, 0, Math.min(buf.length, size - pos), pos)
      if (n <= 0) fail('CONCURRENT_MODIFICATION', 'file changed while reading')
      const chunk = buf.subarray(0, n)
      let from = 0
      while (true) {
        const nl = chunk.indexOf(0x0A, from)
        if (nl < 0) break
        const nextStart = pos + nl + 1
        if (nextStart < size) {
          totalLines += 1
          if (!overflow) {
            offsets.push(nextStart)
            if (offsets.length > MAX_INDEXED_LINES) overflow = true
          }
        }
        from = nl + 1
      }
      pos += n
    }
    this.#verifyUnchanged(fd, fstBig)
    const result = { offsets: overflow ? null : offsets, totalLines }
    if (!overflow) {
      if (this._lineOffsetCache.size >= 4) {
        const oldest = this._lineOffsetCache.keys().next().value
        this._lineOffsetCache.delete(oldest)
      }
      this._lineOffsetCache.set(key, result)
    }
    return result
  }

  #scanLineStart(fd, size, startLine) {
    const buf = Buffer.allocUnsafe(256 * 1024)
    let pos = 0
    let lineNo = 1
    let lineStart = 0
    while (pos < size) {
      const n = fs.readSync(fd, buf, 0, Math.min(buf.length, size - pos), pos)
      if (n <= 0) fail('CONCURRENT_MODIFICATION', 'file changed while reading')
      const chunk = buf.subarray(0, n)
      let from = 0
      while (true) {
        const nl = chunk.indexOf(0x0A, from)
        if (nl < 0) break
        if (pos + nl + 1 < size) {
          lineNo += 1
          if (lineNo === startLine) return pos + nl + 1
        }
        from = nl + 1
      }
      pos += n
    }
    return lineStart
  }

  #linePage(res, fd, fstBig, info, startLine, maxLines) {
    if (!info.isText) fail('BINARY_FILE', 'line pagination is not supported for binary files; use offset_bytes')
    const size = Number(fstBig.size)
    if (size === 0) {
      if (startLine !== 1) fail('LINE_OUT_OF_RANGE', 'start_line is beyond the end of file (total_lines=0)')
      return {
        offset_bytes: 0, page_bytes: 0, next_offset_bytes: null, has_more: false, eof: true, truncated: false,
        encoding: 'utf8', utf8_valid: true, text: '', content_base64: null,
        start_line: 1, lines_returned: 0, next_start_line: null, total_lines: 0
      }
    }
    const version = this.#versionToken(fstBig)
    const li = this.#lineInfo(res, fd, fstBig, info, version)
    if (startLine > li.totalLines) fail('LINE_OUT_OF_RANGE', `start_line exceeds total_lines (${li.totalLines})`)
    const startOffset = li.offsets ? li.offsets[startLine - 1] : this.#scanLineStart(fd, size, startLine)
    const regionLen = Math.min(this.maxPageBytes, size - startOffset)
    const raw = this.#readRange(fd, startOffset, regionLen, size)
    let pageBytes = 0
    let linesReturned = 0
    let cursor = 0
    while (cursor < raw.length && linesReturned < maxLines) {
      const nl = raw.indexOf(0x0A, cursor)
      if (nl >= 0) {
        pageBytes += (nl - cursor + 1)
        linesReturned += 1
        cursor = nl + 1
        continue
      }
      // 剩余区域无换行：若已到文件末尾则是最后一行（无末尾换行符）；否则该行超出页字节上限。
      if (startOffset + raw.length >= size) {
        pageBytes += (raw.length - cursor)
        linesReturned += 1
        cursor = raw.length
        break
      }
      break
    }
    if (linesReturned === 0) fail('LINE_TOO_LONG', `single line exceeds page byte limit (${this.maxPageBytes} bytes); use offset_bytes pagination`)
    if (pageBytes > 0 && raw[pageBytes - 1] !== 0x0A && startOffset + pageBytes < size) {
      // 不应发生：仅在完整行/文件末尾切页。
      fail('INTERNAL_PAGE_ERROR', 'line page boundary invalid')
    }
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw.subarray(0, pageBytes))
    this.#verifyUnchanged(fd, fstBig)
    const end = startOffset + pageBytes
    const eof = end >= size
    return {
      offset_bytes: startOffset, page_bytes: pageBytes, next_offset_bytes: eof ? null : end,
      has_more: !eof, eof, truncated: !eof, encoding: 'utf8', utf8_valid: true, text, content_base64: null,
      start_line: startLine, lines_returned: linesReturned,
      next_start_line: eof ? null : startLine + linesReturned, total_lines: li.totalLines
    }
  }

  // 在已解析且已验证的路径上执行一次分页读取（打开句柄 → 版本/分类 → 校验 expected → 读页 → 关闭）。
  #readPagedAt(res, { mode, offset, maxBytes, startLine, maxLines, expectedSha256 }) {
    const { fd, fst, fstBig } = this.#openVerified(res)
    try {
      if (fstBig.size > BigInt(this.maxPagedFileBytes)) fail('FILE_TOO_LARGE', `file exceeds paged read size limit (${this.maxPagedFileBytes} bytes)`)
      const version = this.#versionToken(fstBig)
      const info = this.#inspectFd(fd, res, fstBig, version)
      if (typeof expectedSha256 === 'string' && expectedSha256 !== info.sha256) {
        fail('VERSION_CONFLICT', 'file version does not match expected_sha256; pagination aborted')
      }
      const page = mode === 'lines'
        ? this.#linePage(res, fd, fstBig, info, startLine, maxLines)
        : this.#bytePage(res, fd, fstBig, info, offset, maxBytes)
      const lst = lstatOrNull(res.lex)
      if (!lst || lst.isSymbolicLink() || lst.dev !== fst.dev || lst.ino !== fst.ino) fail('TOCTOU_IDENTITY_MISMATCH', 'path identity changed after read')
      return { paged: true, size: Number(fstBig.size), sha256: info.sha256, version, mode, ...page }
    } finally { try { fs.closeSync(fd) } catch {} }
  }

  #readPaged(args) {
    const byteMode = 'offset_bytes' in args
    const lineMode = ('start_line' in args) || ('max_lines' in args)
    if (byteMode && lineMode) fail('BAD_PAGINATION_ARGS', 'offset_bytes and start_line are mutually exclusive')
    if (!byteMode && !lineMode) fail('BAD_PAGINATION_ARGS', 'expected_sha256 requires offset_bytes or start_line')
    if ('max_lines' in args && !('start_line' in args)) fail('BAD_PAGINATION_ARGS', 'max_lines requires start_line')
    if (lineMode && 'max_bytes' in args) fail('BAD_PAGINATION_ARGS', 'max_bytes is only valid in byte pagination mode')
    const expected = args.expected_sha256
    if (expected !== undefined && (typeof expected !== 'string' || !HEX64.test(expected))) fail('BAD_EXPECTED_SHA256', 'expected_sha256 must be 64 lowercase hex')
    let opts
    if (byteMode) {
      const off = args.offset_bytes
      if (!Number.isSafeInteger(off) || off < 0) fail('BAD_PAGE_OFFSET', 'offset_bytes must be a non-negative safe integer')
      const maxBytes = args.max_bytes === undefined ? this.maxPageBytes : args.max_bytes
      if (!Number.isSafeInteger(maxBytes) || maxBytes < 4 || maxBytes > this.maxPageBytes) fail('BAD_MAX_BYTES', `max_bytes must be 4..${this.maxPageBytes} in paged mode`)
      opts = { mode: 'bytes', offset: off, maxBytes, expectedSha256: expected }
    } else {
      const startLine = args.start_line
      if (!Number.isSafeInteger(startLine) || startLine < 1) fail('BAD_START_LINE', 'start_line must be a positive safe integer')
      const maxLines = args.max_lines === undefined ? 200 : args.max_lines
      if (!Number.isSafeInteger(maxLines) || maxLines < 1 || maxLines > 1000) fail('BAD_MAX_LINES', 'max_lines must be 1..1000')
      opts = { mode: 'lines', startLine, maxLines, expectedSha256: expected }
    }
    const res = this.#resolveExisting(args.path, this.readRoots, 'file')
    return this.#readPagedAt(res, opts)
  }

  #batchRead(args) {
    if (!Array.isArray(args.paths) || args.paths.length === 0 || args.paths.length > 20) fail('BAD_BATCH', 'paths must be an array of 1..20 items')
    let perFile = this.batchDefaultBytesPerFile
    if (args.max_bytes_per_file !== undefined) {
      if (!Number.isSafeInteger(args.max_bytes_per_file) || args.max_bytes_per_file < 4 || args.max_bytes_per_file > this.maxPageBytes) {
        fail('BAD_MAX_BYTES_PER_FILE', `max_bytes_per_file must be 4..${this.maxPageBytes}`)
      }
      perFile = args.max_bytes_per_file
    }
    let total = 0
    let success = 0
    let failed = 0
    const items = []
    for (let i = 0; i < args.paths.length; i++) {
      const p = args.paths[i]
      try {
        const res = this.#resolveExisting(p, this.readRoots, 'file')
        const remaining = this.maxBatchContentBytes - total
        if (remaining < 4) {
          // 内容预算已用尽（不足最小页 4 字节）：仍返回元数据与分页起点，避免把可读文件误报为失败。
          const { fd, fst, fstBig } = this.#openVerified(res)
          try {
            if (fstBig.size > BigInt(this.maxPagedFileBytes)) fail('FILE_TOO_LARGE', `file exceeds paged read size limit (${this.maxPagedFileBytes} bytes)`)
            const size = Number(fstBig.size)
            const version = this.#versionToken(fstBig)
            const info = this.#inspectFd(fd, res, fstBig, version)
            const lst = lstatOrNull(res.lex)
            if (!lst || lst.isSymbolicLink() || lst.dev !== fst.dev || lst.ino !== fst.ino) fail('TOCTOU_IDENTITY_MISMATCH', 'path identity changed after read')
            items.push({
              path: p, index: i, ok: true, size, sha256: info.sha256, version, mode: 'bytes',
              offset_bytes: 0, page_bytes: 0, next_offset_bytes: size > 0 ? 0 : null,
              has_more: size > 0, eof: size === 0, truncated: size > 0, encoding: info.isText ? 'utf8' : 'base64',
              content_omitted: true, text: null, content_base64: null
            })
          } finally { try { fs.closeSync(fd) } catch {} }
        } else {
          const page = this.#readPagedAt(res, { mode: 'bytes', offset: 0, maxBytes: Math.min(perFile, remaining) })
          total += page.page_bytes
          items.push({ path: p, index: i, ok: true, ...page, truncated: page.has_more === true, content_omitted: page.page_bytes === 0 && page.size > 0 })
        }
        success += 1
      } catch (e) {
        failed += 1
        items.push({
          path: p, index: i, ok: false,
          error: { code: e instanceof S4Error ? e.code : 'INTERNAL_ERROR', message: e instanceof S4Error ? e.message : 'internal error' }
        })
      }
    }
    const batchStatus = failed === 0 ? 'ALL_SUCCESS' : success === 0 ? 'ALL_FAILED' : 'PARTIAL_SUCCESS'
    const out = {
      preview_only: true,
      total_count: args.paths.length, success_count: success, failed_count: failed,
      batch_status: batchStatus, total_bytes: total, items
    }
    if (Buffer.byteLength(JSON.stringify(out)) > this.maxBatchResultBytes) {
      fail('BATCH_RESULT_TOO_LARGE', `batch response exceeds ${this.maxBatchResultBytes} bytes; request fewer files or shorter paths`)
    }
    return out
  }

  #walkFiles(rootRes, onFile) {
    const stack = [rootRes.lex]
    let visited = 0
    while (stack.length) {
      const dir = stack.pop()
      let names
      try { names = fs.readdirSync(dir).sort() } catch { continue }
      for (const name of names) {
        if (++visited > 5000) return true
        if (name.includes(':')) continue
        const full = path.win32.join(dir, name)
        if (SENSITIVE_SEGMENT.test(name) || this.#isProtected(full)) continue
        const st = lstatOrNull(full)
        if (!st) continue
        if (st.isSymbolicLink()) continue
        if (st.isDirectory()) { stack.push(full); continue }
        if (!st.isFile()) continue
        if (isSensitiveRel(name)) continue
        if (onFile(full, st) === true) return true
      }
    }
    return false
  }

  #searchName(args) {
    const res = this.#resolveExisting(args.root, this.readRoots, 'dir')
    const q = args.query
    if (typeof q !== 'string' || q.length === 0 || q.length > 200 || /[\u0000-\u001f*?"<>:|]/.test(q)) fail('BAD_QUERY', 'query must be a short literal substring')
    const needle = q.toLowerCase()
    const out = []
    const truncated = this.#walkFiles(res, full => {
      if (path.win32.basename(full).toLowerCase().includes(needle)) {
        out.push({ path: full, relative: path.win32.relative(res.root, full), size: lstatOrNull(full)?.size ?? null })
        if (out.length >= this.maxResults) return true
      }
      return false
    })
    return { root: res.root, query: q, results: out, truncated }
  }

  #searchContent(args) {
    const res = this.#resolveExisting(args.root, this.readRoots, 'dir')
    const q = args.query
    if (typeof q !== 'string' || q.length === 0 || q.length > 200 || /[\u0000-\u001f]/.test(q)) fail('BAD_QUERY', 'query must be a short literal substring')
    const needle = q.toLowerCase()
    const maxFile = Number.isSafeInteger(args.max_file_bytes) && args.max_file_bytes > 0 ? Math.min(args.max_file_bytes, this.maxReadBytes) : Math.min(this.maxReadBytes, 256 * 1024)
    let scanned = 0
    const out = []
    const truncated = this.#walkFiles(res, (full, st) => {
      if (st.size > maxFile || st.nlink > 1) return false
      if (scanned + st.size > this.maxScanBytes) return true
      try {
        const r = { lex: full, st, root: res.root }
        const buf = this.#readFd(r, maxFile)
        scanned += buf.length
        if (buf.includes(0)) return false
        const text = buf.toString('utf8')
        const lower = text.toLowerCase()
        const idx = lower.indexOf(needle)
        if (idx >= 0) {
          const line = text.slice(0, idx).split('\n').length
          const snippet = text.slice(Math.max(0, idx - 60), Math.min(text.length, idx + q.length + 100)).replace(/[\r\n]+/g, ' ')
          out.push({ path: full, relative: path.win32.relative(res.root, full), line, snippet })
          if (out.length >= this.maxResults) return true
        }
      } catch { /* 单文件失败不影响整体搜索；不返回敏感错误 */ }
      return false
    })
    return { root: res.root, query: q, results: out, scanned_bytes: scanned, truncated }
  }

  #contentBuffer(args) {
    if (typeof args.content_base64 === 'string') {
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(args.content_base64) || args.content_base64.length % 4 !== 0) fail('BAD_CONTENT', 'invalid base64 content')
      const b = Buffer.from(args.content_base64, 'base64')
      if (b.length > this.maxWriteBytes) fail('CONTENT_TOO_LARGE', 'content exceeds write byte limit')
      return b
    }
    if (typeof args.text === 'string') {
      const b = Buffer.from(args.text, 'utf8')
      if (b.length > this.maxWriteBytes) fail('CONTENT_TOO_LARGE', 'content exceeds write byte limit')
      return b
    }
    fail('BAD_CONTENT', 'text or content_base64 is required')
  }

  #writeTemp(parent, buf) {
    const tmp = path.win32.join(parent, `.s4tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`)
    let fd
    try {
      fd = fs.openSync(tmp, 'wx', 0o600)
      fs.writeFileSync(fd, buf)
      fs.fsyncSync(fd)
      fs.closeSync(fd)
      fd = undefined
      return tmp
    } catch (e) {
      if (fd !== undefined) try { fs.closeSync(fd) } catch {}
      try { fs.unlinkSync(tmp) } catch {}
      fail('WRITE_FAILED', 'temporary write failed; original left untouched')
    }
  }
  #cleanup(tmp) { try { fs.unlinkSync(tmp) } catch {} }

  #create(args) {
    if (!(args.expected_version === null || args.expected_sha256 === null) || args.expected_version != null || args.expected_sha256 != null) fail('VERSION_PRECONDITION_REQUIRED', 'create requires expected_version=null (do not overwrite)')
    const buf = this.#contentBuffer(args)
    const t = this.#resolveCreateTarget(args.path)
    const tmp = this.#writeTemp(t.parent, buf)
    try {
      this.#verifyChain(t)
      const st = lstatOrNull(t.lex)
      if (st) fail(st.isSymbolicLink() ? 'REPARSE_REJECTED' : 'ALREADY_EXISTS', 'create target exists; refusal to overwrite')
      // 硬链接方式原子创建：目标已存在时 linkSync 失败，不会覆盖。
      this.#verifyChain(t)
      fs.linkSync(tmp, t.lex)
      // 链接成功后临时名与目标名指向同一 inode；删除临时名后目标链接数为 1。
      fs.unlinkSync(tmp)
      this.#verifyChain(t)
      const created = lstatOrNull(t.lex)
      if (!created || !created.isFile() || created.nlink !== 1) fail('TOCTOU_IDENTITY_MISMATCH', 'created file identity invalid')
      return { path: t.lex, created: true, sha256: sha256(buf), size: buf.length }
    } catch (e) {
      this.#cleanup(tmp)
      if (e instanceof S4Error) throw e
      fail(e && e.code === 'EEXIST' ? 'ALREADY_EXISTS' : 'WRITE_FAILED', 'atomic create failed; no file overwritten')
    }
  }

  #acquireLock(target) {
    const lock = path.win32.join(path.win32.dirname(target), `.s4lock-${sha256(Buffer.from(path.win32.basename(target).toLowerCase())).slice(0, 24)}`)
    const tryOpen = () => fs.openSync(lock, 'wx', 0o600)
    let fd
    try { fd = tryOpen() } catch (e) {
      if (!e || e.code !== 'EEXIST') fail('LOCK_FAILED', 'lock cannot be created')
      // 崩溃恢复：仅当锁文件属于本命名空间、超过陈旧阈值且记录的 PID 已不存在时，改名隔离后重试。
      const st = lstatOrNull(lock)
      let stale = false
      if (st && st.isFile() && !st.isSymbolicLink() && Date.now() - st.mtimeMs > this.lockStaleMs) {
        let txt = ''
        try { txt = fs.readFileSync(lock, 'utf8') } catch {}
        const m = /^(\d+)\n(\d+)\n?$/.exec(txt)
        if (m) {
          let alive = false
          try { process.kill(Number(m[1]), 0); alive = true } catch (pe) { if (pe && pe.code === 'EPERM') alive = true }
          stale = !alive
        } else stale = true
      }
      if (!stale) fail('CONCURRENT_MODIFICATION', 'another writer holds the file lock')
      const stalePath = lock + '.stale-' + crypto.randomBytes(4).toString('hex')
      try { fs.renameSync(lock, stalePath) } catch { fail('CONCURRENT_MODIFICATION', 'another writer holds the file lock') }
      // 已原子改名的陈旧锁不再阻塞；尝试立即清理隔离副本（失败不影响正确性）。
      try { fs.unlinkSync(stalePath) } catch {}
      try { fd = tryOpen() } catch { fail('CONCURRENT_MODIFICATION', 'another writer acquired the file lock') }
    }
    try { fs.writeFileSync(fd, `${process.pid}\n${Date.now()}\n`, { encoding: 'utf8' }) } catch {}
    try { fs.closeSync(fd) } catch {}
    return lock
  }
  #releaseLock(lock) { try { fs.unlinkSync(lock) } catch {} }

  // V1.0 可恢复历史版本：在受保护目录按 path 哈希分桶保存旧版本完整内容与哈希。
  // 恢复由管理侧 CLI（s4_history_cli.mjs）完成，不向 AI 工具调用方暴露恢复/删除接口。
  #saveHistory(lex, prevBuf, nextBuf, append) {
    try {
      const dir = path.win32.join(this.historyDir, sha256(Buffer.from(lex.toLowerCase())).slice(0, 24))
      fs.mkdirSync(dir, { recursive: true })
      const prevHash = sha256(prevBuf)
      const ts = new Date().toISOString().replace(/[:.]/g, '-')
      const rec = {
        schema: 's4-history-v1', saved_at_utc: new Date().toISOString(), path: lex, op: append ? 'append' : 'update',
        previous_sha256: prevHash, new_sha256: sha256(nextBuf), previous_size: prevBuf.length, content_base64: prevBuf.toString('base64')
      }
      const file = path.win32.join(dir, `${ts}-${prevHash.slice(0, 12)}.json`)
      const tmp = file + '.tmp'
      fs.writeFileSync(tmp, JSON.stringify(rec, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 })
      fs.renameSync(tmp, file)
      return file
    } catch { fail('HISTORY_WRITE_FAILED', 'history snapshot could not be saved; write aborted, original left untouched') }
  }

  #commitWrite(args, append) {
    const expected = args.expected_sha256
    if (typeof expected !== 'string' || !HEX64.test(expected)) fail('VERSION_PRECONDITION_REQUIRED', 'expected_sha256 (64 lowercase hex) is required')
    const delta = this.#contentBuffer(args)
    const initial = this.#resolveWriteExisting(args.path)
    const lock = this.#acquireLock(initial.lex)
    try {
      const res = this.#resolveWriteExisting(args.path)
      const current = this.#readFd(res, this.maxReadBytes)
      const currentHash = sha256(current)
      if (currentHash !== expected) fail('VERSION_CONFLICT', 'file version does not match expected_sha256; overwrite refused')
      const next = append ? Buffer.concat([current, delta]) : delta
      if (next.length > this.maxWriteBytes) fail('CONTENT_TOO_LARGE', 'resulting file exceeds write byte limit')
      const parent = path.win32.dirname(res.lex)
      const tmp = this.#writeTemp(parent, next)
      try {
        // 持锁期间再次校验原文件未变化、非链接、无硬链接。
        const recheck = this.#resolveWriteExisting(args.path)
        this.#verifyChain(recheck)
        if (recheck.st.nlink > 1) fail('HARDLINK_REJECTED', 'hard-linked files are not allowed for write')
        const latest = this.#readFd(recheck, this.maxReadBytes)
        if (sha256(latest) !== expected) fail('VERSION_CONFLICT', 'file changed before commit; overwrite refused')
        const tst = lstatOrNull(res.lex)
        if (!tst || tst.isSymbolicLink() || tst.nlink > 1 || tst.dev !== recheck.st.dev || tst.ino !== recheck.st.ino) fail('TOCTOU_IDENTITY_MISMATCH', 'target identity changed before commit')
        // V1.0：提交前先把旧版本写入受保护的版本库；写历史失败则中止提交（原文件不动）。
        let historyFile = null
        if (this.historyDir) historyFile = this.#saveHistory(res.lex, latest, next, append)
        try { fs.renameSync(tmp, res.lex) } catch (e) { fail(e && e.code === 'EPERM' ? 'TARGET_LOCKED' : 'COMMIT_FAILED', 'atomic commit failed; original left untouched') }
        const final = lstatOrNull(res.lex)
        if (!final || !final.isFile() || final.nlink !== 1) fail('COMMIT_VERIFY_FAILED', 'committed file identity invalid')
        return { path: res.lex, previous_sha256: currentHash, sha256: sha256(next), size: next.length, appended: !!append, history_saved: !!historyFile, history_record: historyFile ? path.win32.basename(historyFile) : null }
      } catch (e) {
        this.#cleanup(tmp)
        if (e instanceof S4Error) throw e
        fail('COMMIT_FAILED', 'atomic commit failed; original left untouched')
      }
    } finally { this.#releaseLock(lock) }
  }
}

export const _internal = { validatePathString, isInside }
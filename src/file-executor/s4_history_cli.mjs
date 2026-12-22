// V1.0 历史版本管理 CLI（仅管理侧使用，不暴露给 AI 工具调用方）。
// 用法：
//   node s4_history_cli.mjs list   --history-dir <dir>
//   node s4_history_cli.mjs show   --history-dir <dir> --record <basename> [--content]
//   node s4_history_cli.mjs verify --history-dir <dir> --record <basename>
//   node s4_history_cli.mjs restore --history-dir <dir> --record <basename> --expected-sha256 <current sha256>
// restore 校验当前目标文件 sha256 与 --expected-sha256 一致后，把记录中的旧内容原子写回原路径（仅限记录内 path）。
// 输出：单行 JSON。
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'

const argv = process.argv.slice(2)
const cmd = argv[0]
const arg = name => { const i = argv.indexOf(`--${name}`); return i >= 0 && i + 1 < argv.length ? argv[i + 1] : null }
const out = o => { process.stdout.write(JSON.stringify(o) + '\n'); process.exit(o.ok ? 0 : 1) }
const sha = b => crypto.createHash('sha256').update(b).digest('hex')
const historyDir = arg('history-dir')
if (!historyDir) out({ ok: false, error: 'MISSING_HISTORY_DIR' })

function findRecord(base) {
  if (typeof base !== 'string' || /[\\/:*?"<>|]/.test(base) || base.includes('..')) return null
  for (const bucket of fs.readdirSync(historyDir, { withFileTypes: true })) {
    if (!bucket.isDirectory()) continue
    const f = path.join(historyDir, bucket.name, base)
    if (fs.existsSync(f)) return f
  }
  return null
}
function readRecord(file) {
  const rec = JSON.parse(fs.readFileSync(file, 'utf8'))
  if (rec.schema !== 's4-history-v1' || typeof rec.path !== 'string' || typeof rec.content_base64 !== 'string') throw new Error('BAD_RECORD')
  const buf = Buffer.from(rec.content_base64, 'base64')
  if (sha(buf) !== rec.previous_sha256 || buf.length !== rec.previous_size) throw new Error('RECORD_INTEGRITY_FAILED')
  return { rec, buf }
}

try {
  if (cmd === 'list') {
    const items = []
    for (const bucket of fs.readdirSync(historyDir, { withFileTypes: true })) {
      if (!bucket.isDirectory()) continue
      for (const f of fs.readdirSync(path.join(historyDir, bucket.name))) {
        if (!f.endsWith('.json')) continue
        try {
          const { rec } = readRecord(path.join(historyDir, bucket.name, f))
          items.push({ record: f, saved_at_utc: rec.saved_at_utc, path: rec.path, op: rec.op, previous_sha256: rec.previous_sha256, previous_size: rec.previous_size })
        } catch { items.push({ record: f, invalid: true }) }
      }
    }
    items.sort((a, b) => String(a.saved_at_utc).localeCompare(String(b.saved_at_utc)))
    out({ ok: true, history_dir: historyDir, count: items.length, items })
  }
  const file = findRecord(arg('record'))
  if (!file) out({ ok: false, error: 'RECORD_NOT_FOUND' })
  const { rec, buf } = readRecord(file)
  if (cmd === 'verify') out({ ok: true, record: arg('record'), path: rec.path, saved_at_utc: rec.saved_at_utc, previous_sha256: rec.previous_sha256, previous_size: rec.previous_size, integrity: 'ok' })
  if (cmd === 'show') out({ ok: true, path: rec.path, saved_at_utc: rec.saved_at_utc, previous_sha256: rec.previous_sha256, previous_size: rec.previous_size, content: arg('content') ? buf.toString('utf8') : undefined })
  if (cmd === 'restore') {
    const expected = arg('expected-sha256')
    if (!expected || !/^[a-f0-9]{64}$/.test(expected)) out({ ok: false, error: 'EXPECTED_SHA256_REQUIRED' })
    if (!fs.existsSync(rec.path)) out({ ok: false, error: 'TARGET_MISSING' })
    const cur = fs.readFileSync(rec.path)
    if (sha(cur) !== expected) out({ ok: false, error: 'VERSION_CONFLICT', current_sha256: sha(cur) })
    const tmp = rec.path + '.s4restore-' + crypto.randomBytes(6).toString('hex')
    fs.writeFileSync(tmp, buf)
    fs.renameSync(tmp, rec.path)
    out({ ok: true, restored: rec.path, restored_sha256: sha(buf), size: buf.length, record: arg('record'), from_current_sha256: expected })
  }
  out({ ok: false, error: 'UNKNOWN_COMMAND' })
} catch (e) {
  out({ ok: false, error: e instanceof Error ? e.message : 'FAILED' })
}
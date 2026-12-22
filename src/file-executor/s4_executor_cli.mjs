// S4 执行器命令行入口：仅接受结构化 JSON（stdin），不执行任何 shell/Python，不接受命令行文本命令。
// 用法：node s4_executor_cli.mjs --read-root <dir> --write-root <dir> [--max-read-bytes N] [--max-write-bytes N]
// stdin: {"op":"read","args":{"path":"C:\\..."}}
// stdout: {"ok":true,...} 或 {"ok":false,"error":{"code":"...","message":"..."}}
import { S4FileExecutor } from './s4_executor.mjs'

function arg(name) {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : null
}
const listArg = name => {
  const v = arg(name)
  return v ? v.split(';').filter(Boolean) : []
}
const numArg = name => {
  const v = arg(name)
  return v && /^\d+$/.test(v) ? Number(v) : undefined
}

const encoder = new TextEncoder()
function writeOut(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n')
}

let input = ''
process.stdin.setEncoding('utf8')
process.stdin.on('data', c => { input += c; if (input.length > 4 * 1024 * 1024) { writeOut({ ok: false, error: { code: 'REQUEST_TOO_LARGE', message: 'stdin request exceeds limit' } }); process.exit(2) } })
process.stdin.on('end', () => {
  let ex
  try {
    ex = new S4FileExecutor({
      readRoots: listArg('read-root'),
      writeRoots: listArg('write-root'),
      maxReadBytes: numArg('max-read-bytes'),
      maxWriteBytes: numArg('max-write-bytes'),
      maxSearchResults: numArg('max-search-results'),
      maxScanBytes: numArg('max-scan-bytes'),
      historyDir: arg('history-dir'),
      protectedDirs: listArg('protected-dir'),
      auditFile: arg('audit-file')
    })
  } catch (e) {
    writeOut({ ok: false, error: { code: e.code || 'BAD_CONFIG', message: e instanceof Error ? e.message : 'bad config' } })
    process.exit(1)
  }
  let req
  try { req = JSON.parse(input) } catch { writeOut({ ok: false, error: { code: 'BAD_JSON', message: 'stdin must be a JSON object' } }); process.exit(2) }
  if (!req || typeof req !== 'object' || Array.isArray(req) || typeof req.op !== 'string' || !req.args || typeof req.args !== 'object' || Array.isArray(req.args)) {
    writeOut({ ok: false, error: { code: 'BAD_REQUEST', message: 'expected {op,args}' } })
    process.exit(2)
  }
  const res = ex.execute(req.op, req.args)
  writeOut(res)
  process.exit(res.ok ? 0 : 1)
})
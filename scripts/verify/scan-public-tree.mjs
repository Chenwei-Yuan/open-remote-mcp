// Secret / personal-data / production-identifier scan for the public repository tree.
// Scans all tracked-style text files (skips .git, node_modules, tests/.reports) and fails on any finding.
// Usage: node scripts/verify/scan-public-tree.mjs [--json]
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '..', '..')
const SKIP_DIRS = new Set(['.git', 'node_modules', '.reports', 'dist', '.wrangler'])
const MAX_FILE_BYTES = 2 * 1024 * 1024

// Banned identifiers are assembled from fragments so that this scanner file itself never contains a
// verbatim banned token (the scanner scans its own source too).
const LEGACY_NAME_RE = new RegExp('wil' + 'liam[\\s_-]*remote|William' + 'RemoteMCP|William' + 'W1Test', 'i')
const AUTHOR_TOKEN_RE = new RegExp(['yu' + 'anc', 'yu' + 'anny', 'bilai' + 'pen', '\u82d1\u5bb8\u73ae'].join('|'), 'i')

const RULES = [
  { name: 'private-key-pem', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'literal-private-key', re: /"private_key_hex"\s*:\s*"[0-9a-fA-F]{64,}"/ },
  { name: 'github-token', re: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|github_pat_[A-Za-z0-9_]{30,}/ },
  { name: 'cloudflare-or-openai-key', re: /\bsk-[A-Za-z0-9_-]{20,}\b|\bAKIA[0-9A-Z]{16}\b|\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { name: 'legacy-project-name', re: LEGACY_NAME_RE },
  { name: 'author-personal-token', re: AUTHOR_TOKEN_RE },
  { name: 'author-drive-path', re: /\bD:[\\/]/i },
  { name: 'user-profile-path', re: /C:\\Users\\(?!<you>|<user>)/i },
  { name: 'real-site-project-id', re: /appgprj_[0-9a-f]{24,}|appgver_[0-9a-f]{24,}/ },
  { name: 'personal-email', re: /[A-Za-z0-9._%+-]+@(?!([A-Za-z0-9-]+\.)*example(\.(com|org|net|invalid))?\b|users\.noreply\.github\.com\b)[A-Za-z0-9-]+\.[A-Za-z]{2,}/ },
  { name: 'hardcoded-secret-assignment', re: /(api[_-]?key|secret|token|password)\s*[:=]\s*['"`][A-Za-z0-9_\-+/=]{16,}['"`]/i }
]

const ALLOW = {
  // The legacy project name rule intentionally never matches "Open Remote MCP" / "open-remote-mcp".
}

function walk(dir, out = []) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ent.name === '.git') continue
    if (ent.isDirectory()) {
      if (SKIP_DIRS.has(ent.name)) continue
      walk(path.join(dir, ent.name), out)
    } else if (ent.isFile()) out.push(path.join(dir, ent.name))
  }
  return out
}

const files = walk(ROOT).filter(f => {
  try { return fs.statSync(f).size <= MAX_FILE_BYTES } catch { return false }
})
const findings = []
for (const f of files) {
  let buf
  try { buf = fs.readFileSync(f) } catch { continue }
  if (buf.includes(0)) continue // binary
  const text = buf.toString('utf8')
  const lines = text.split(/\r?\n/)
  const rel = path.relative(ROOT, f).replace(/\\/g, '/')
  for (let i = 0; i < lines.length; i++) {
    for (const rule of RULES) {
      if (rule.re.test(lines[i])) {
        findings.push({ file: rel, line: i + 1, rule: rule.name, preview: lines[i].trim().slice(0, 120) })
      }
    }
  }
}

const result = { ok: findings.length === 0, files_scanned: files.length, findings }
if (process.argv.includes('--json')) console.log(JSON.stringify(result, null, 2))
else {
  if (result.ok) console.log(`scan clean: ${files.length} files, 0 findings`)
  else {
    console.log(`scan FAILED: ${findings.length} findings in ${files.length} files`)
    for (const x of findings.slice(0, 50)) console.log(`  ${x.file}:${x.line} [${x.rule}] ${x.preview}`)
  }
}
process.exit(result.ok ? 0 : 1)
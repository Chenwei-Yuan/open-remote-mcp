# Structured file operations (`s4_*`)

Eleven MCP tools exist. Eight are asynchronous file operations (they become relay tasks); three are
synchronous task/device helpers. **There is no delete, move, rename, shell, terminal, URL fetch or Python tool.**

| MCP tool | Kind | Payload (`args` sent in the task as `{ op, args }`) |
|---|---|---|
| `s4_device_status` | sync | — |
| `s4_list` | async | `{ path, limit? }` (limit 1..200, default 200) |
| `s4_read` | async | `{ path, max_bytes? }` (≤ `S4_MAX_READ_BYTES`, default 16384) |
| `s4_batch_read` | async | `{ paths: [1..20 paths] }` |
| `s4_search_name` | async | `{ root, query }` (literal substring of the file name) |
| `s4_search_content` | async | `{ root, query, max_file_bytes? }` (literal substring in UTF-8 text) |
| `s4_create` | async | `{ path, text \| content_base64, expected_version: null }` |
| `s4_update` | async | `{ path, text \| content_base64, expected_sha256 }` |
| `s4_append` | async | `{ path, text \| content_base64, expected_sha256 }` |
| `s4_task_status` | sync | `{ task_id, tool? }` — explicit task id only |
| `s4_task_cancel` | sync | `{ task_id }` — only while `queued`/`claimed` |

The relay/device schema additionally allows the low-level `backend_ping` task (`{ nonce? }`) used by
`verify-deployment.mjs ping`; it is not exposed as an MCP tool.

## Path rules (executor, deny by default)

- Paths must be **absolute Windows paths with backslashes** (`C:\...`); `/` and control characters are rejected
  at the schema level (`S4_BAD_PATH_ARG`).
- The path must be inside one of the configured `S4_READ_ROOTS` (reads, list, search, batch read) or
  `S4_WRITE_ROOTS` (create/update/append). `S4_WRITE_ROOTS` empty ⇒ **read-only device** (all writes fail with
  `PATH_OUTSIDE_ALLOWED_WRITE_ROOTS`).
- Rejected: `..` traversal (`PATH_TRAVERSAL_REJECTED`), NTFS alternate data streams (`:` in a segment,
  `NTFS_ADS_REJECTED`), DOS 8.3 short names (`DOS_SHORTNAME_REJECTED`), reserved device names
  (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), UNC/device paths, any reparse point (symlink / junction)
  along the path chain (`REPARSE_REJECTED`), hard links for write targets (`HARDLINK_REJECTED`), and
  identity changes between check and use (`TOCTOU_IDENTITY_MISMATCH`).
- Sensitive or protected path segments are denied on explicit access (`SENSITIVE_PATH_BLOCKED`) and silently
  skipped in listings/searches: VCS metadata (`.git`, `.svn`, `.hg`), `.wrangler`, key/secret folders and files
  (`*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `.env*`, `*.dpapi*`, credential/secret stores), the agent's own
  state/keys/history/audit, `protected_dirs` from `runner.config.json`, and `open-remote-mcp`'s own folders.
- Hidden/system-level directories such as `C:\Windows`, `Program Files`, drive roots and the whole user
  profile are **not** banned by pattern — they are simply never authorized unless you put them in a root, which
  the installer refuses for drive roots and Windows/Program Files paths.

## Semantics

### `s4_list` → `output = { root, path, entries: [{ name, type: 'file'|'dir'|'reparse'|'other', size, mtime_ms, reparse, nlink }], truncated }`

Entries that are sensitive, protected or reparse points are skipped or flagged; listings never follow links.

### `s4_read` → `output = { path, size, sha256, encoding: 'base64', content_base64, utf8_valid, text }`

`size` and `sha256` cover **exactly the returned bytes** (the file is read up to `max_bytes`). `utf8_valid=false`
means `text` is `null` and only `content_base64` is meaningful. If the file is larger than the limit, only the
first `max_bytes` bytes are returned — `sha256` is then *not* the full-file hash and must not be used as
`expected_sha256` for an update.

### `s4_create` → `output = { path, created: true, sha256, size }`

- `expected_version` **must** be `null` (a precondition that means "I expect no file"); any other value →
  `VERSION_PRECONDITION_REQUIRED`.
- Implemented as write-temp + hard-link + unlink-temp, so an existing target is never overwritten
  (`ALREADY_EXISTS`).

### `s4_update` / `s4_append` → `output = { path, previous_sha256, sha256, size, appended, history_saved, history_record }`

1. `expected_sha256` is mandatory and must equal the SHA-256 of the **current** bytes, otherwise
   `VERSION_CONFLICT` and the file is untouched.
2. A per-target lock file (`<dir>\.s4lock-<hash>`, contains writer PID + time) serialises concurrent writers in
   the same folder. A live holder → `CONCURRENT_MODIFICATION`. A **stale** lock (older than the stale threshold
   and whose recorded PID no longer exists) is atomically renamed aside and recovered automatically; you do not
   need to delete lock files by hand.
3. The previous bytes are copied into `<history_dir>` (`history_saved: true`, `history_record` = file name)
   **before** the commit; if the backup cannot be written the write fails closed (`HISTORY_WRITE_FAILED`, file
   untouched).
4. New content = `current + delta` for append, `delta` for update (delta ≤ `S4_MAX_WRITE_BYTES`, default 16384
   bytes; `next` must stay within limits). Content is written to a temp file in the same folder, flushed, and
   atomically swapped in, preserving the target's identity checks. A sharing violation from another program
   holding the file open → `TARGET_LOCKED`.

### `s4_batch_read` → `output = { items: [{ ok, ... } | { ok:false, path, error:{ code, message } }], total_bytes }`

At most 20 paths and `S4_MAX_READ_BYTES` bytes in total across the batch (`BATCH_BYTE_LIMIT`); one failing item
does not fail the batch and does not leak sensitive details.

### `s4_search_name` / `s4_search_content` → `output = { root, query, results: [{ path, ... }], truncated }` (+ `scanned_bytes`)

Bounded by `S4_MAX_SEARCH_RESULTS` (50), `S4_MAX_SCAN_BYTES` (1048576), `S4_MAX_READ_BYTES` per file and the
`max_file_bytes` argument. Links, hard-linked duplicates, sensitive names and protected dirs are skipped. Search
is literal (no regex) and case-insensitive on Windows semantics.

## Executor error codes

The device turns an executor failure `{ code }` into a signed failure receipt with `error_code = "S4_" + code`
(e.g. `S4_VERSION_CONFLICT`).

| Code | Meaning |
|---|---|
| `OP_NOT_ALLOWED` | op not in the allowlist |
| `BAD_PATH` / `PATH_TRAVERSAL_REJECTED` / `NTFS_ADS_REJECTED` / `DOS_SHORTNAME_REJECTED` / `RESERVED_DEVICE_REJECTED` / `PATH_UNRESOLVED` | malformed or unsafe path |
| `PATH_OUTSIDE_ALLOWED_ROOTS` / `PATH_OUTSIDE_ALLOWED_WRITE_ROOTS` | outside the authorized roots (or read-only device) |
| `SENSITIVE_PATH_BLOCKED` | sensitive / protected segment (VCS, keys, `.env`, agent state, …) |
| `REPARSE_REJECTED` / `HARDLINK_REJECTED` / `TOCTOU_IDENTITY_MISMATCH` / `TOCTOU_DIRECTORY_SWAP` | link or identity violation |
| `VERSION_PRECONDITION_REQUIRED` | `create` without `expected_version:null`, or `update/append` without `expected_sha256` |
| `VERSION_CONFLICT` | `expected_sha256` does not match current bytes (file untouched) |
| `CONCURRENT_MODIFICATION` | another live writer holds the per-target lock |
| `ALREADY_EXISTS` | `create` target exists |
| `TARGET_LOCKED` | the target could not be replaced because another program holds it open |
| `LOCK_FAILED` | the lock file could not be created |
| `FILE_TOO_LARGE` / `CONTENT_TOO_LARGE` | exceeds `S4_MAX_READ_BYTES` / `S4_MAX_WRITE_BYTES` / schema limits |
| `BAD_BATCH` / `BATCH_BYTE_LIMIT` / `BAD_QUERY` / `BAD_CONTENT` / `BAD_ROOT` / `ROOT_ITSELF_NOT_OPERAND` | invalid arguments |
| `HISTORY_WRITE_FAILED` / `BAD_HISTORY_DIR` | backup could not be saved — write aborted, original untouched |
| `COMMIT_FAILED` / `COMMIT_VERIFY_FAILED` / `WRITE_FAILED` / `OPEN_FAILED` / `NOT_FOUND` / `NOT_REGULAR_FILE` / `NOT_DIRECTORY` / `INTERNAL_ERROR` | I/O failure — treat the write as **not committed**, then read the file to confirm |

## Restore from history (operator-side only)

Every `update`/`append` stores the previous bytes under `<history_dir>` in a bucket folder derived from the
file path; the file name is returned as `history_record`. Restore is deliberately **not** exposed to the AI
tool caller — it is done by an administrator on the PC with the bundled CLI:

```powershell
$H = "C:\ProgramData\OpenRemoteMCP\history"
# 1) list records for a file (basename filter optional)
node src\file-executor\s4_history_cli.mjs list --history-dir $H
# 2) inspect / verify a record (hash check against the stored metadata)
node src\file-executor\s4_history_cli.mjs show --history-dir $H --record <basename> --content
node src\file-executor\s4_history_cli.mjs verify --history-dir $H --record <basename>
# 3) restore: requires the CURRENT sha256 of the target file as a precondition; writes back atomically
node src\file-executor\s4_history_cli.mjs restore --history-dir $H --record <basename> --expected-sha256 <current-sha256>
```

Run it from an elevated PowerShell (the history folder is readable only by Administrators/SYSTEM and the agent
account). From a repository checkout use `src\file-executor\s4_history_cli.mjs`; on an installed device the same
script is at `C:\ProgramData\OpenRemoteMCP\app\file-executor\s4_history_cli.mjs`. The audit log
(`C:\ProgramData\OpenRemoteMCP\audit\s4_audit.jsonl`) records each mutation; the `show`
and `verify` commands are read-only. `src\file-executor\s4_executor_cli.mjs` is a local stdin-JSON harness for
exercising the executor without the relay (`--read-root`, `--write-root`, optional `--max-read-bytes`,
`--max-write-bytes`).

## What this model does not protect

- Overwrite is destructive if the caller **intentionally** replaces a file's whole content with `s4_update`
  (the previous bytes remain in history until you clean it).
- Deletion is impossible through the tool API, but the executor cannot stop the OS account from deleting files
  by other means — the account should only have the ACLs you grant it.
- Content-level secrets inside ordinary files are not detected.
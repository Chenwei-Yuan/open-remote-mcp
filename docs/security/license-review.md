# License review, provenance and name check

Review date: 2026-12-22. Scope: everything committed to this public repository.

## 1. Code provenance

- Every file under `src/`, `scripts/`, `tests/`, `examples/`, `docs/` and the root was authored for this project
  in a private development repository by the project's copyright holder (Chenwei Yuan) and is published here
  for the first time under the MIT License (`LICENSE`).
- **No third-party source code is vendored.** The runtime code (relay worker, MCP endpoint worker, device agent,
  file executor, operator scripts) imports only:
  - Node.js built-in modules (`node:crypto`, `node:fs`, `node:path`, `node:child_process`, …) — Node.js is MIT-licensed;
  - Web platform APIs on the worker runtimes (`crypto.subtle`, `fetch`, `TextEncoder`, …);
  - the Cloudflare Worker runtime module `cloudflare:workers` (provided by Cloudflare, not redistributed here).
- The protocol design (Ed25519 request signing, task leases, signed receipts) is original to this project.
- The private repository's Git history, internal documents, evidence files, personal deployment configuration and
  production identifiers were **not** copied. This repository starts from a clean tree and a clean history.
- The copyright holder has not relicensed any code they do not own; no code of uncertain ownership is included.

## 2. Repository license

**MIT** (see `LICENSE`). Rationale: original code owned by the copyright holder, and every third-party component
it depends on is permissively licensed (below). MIT is compatible with all of them.

## 3. Dependencies

Runtime dependencies of the shipped components: **none** (Node.js built-ins + platform runtimes only).
`package.json` has a single development dependency, pinned by `package-lock.json`; `node_modules/` is **not**
committed.

| Package (dev dependency tree, lockfile at review date) | Version | License |
|---|---|---|
| `miniflare` (used by the offline test suite) | 4.20260730.0 | MIT |
| `workerd`, `@cloudflare/workerd-windows-64` (Miniflare's runtime) | 1.20260730.1 | Apache-2.0 |
| `undici` | 7.28.0 | MIT |
| `ws` | 8.21.0 | MIT |
| `sharp`, `@img/sharp-win32-x64` | 0.35.2 | Apache-2.0 |
| `@img/sharp-wasm32` | 0.35.2 | Apache-2.0 AND LGPL-3.0-or-later AND MIT (optional artifact; not used on x64 Windows) |
| `cookie`, `detect-libc`, `error-stack-parser-es`, `kleur`, `supports-color`, `youch`, `youch-core`, `@cspotcode/source-map-support`, `@jridgewell/*`, `@poppinss/*`, `@sindresorhus/is`, `@emnapi/runtime`, `@img/colour`, `tslib`, `@speed-highlight/core` | (lockfile) | MIT / Apache-2.0 / ISC / 0BSD / CC0-1.0 |

Conclusion: every transitive dependency is MIT / ISC / BSD-0 / Apache-2.0 / CC0-1.0, except the optional
`@img/sharp-wasm32` artifact which carries LGPL-3.0-or-later. It is a development-only, optional binary pulled
by npm for `sharp`, is not linked into or distributed with this repository, and is not used by the runtime code
or by the CI test path on x64. No GPL/AGPL/SSPL/proprietary code is part of this project.

Re-check after dependency updates with:

```powershell
npm ci
node -e "const fs=require('fs');/* walk node_modules/*/package.json license fields */"
npm audit
```

## 4. Hosted services (not code, but part of what you agree to)

Using Cloudflare Workers / Durable Objects and the ChatGPT Sites / connector surface is governed by **your own
agreements with those providers** (terms, acceptable-use, quotas, plan eligibility). This project does not grant
any rights to those services and does not claim any of them are free forever. Check current official pricing and
terms before deploying.

## 5. Name check and non-affiliation (checked 2026-12-22)

Searches performed against GitHub (`search/repositories`), the npm registry and the npm package name:

- **npm:** no package named `open-remote-mcp` exists (registry returned 404 at review date). This repository is
  not published to npm.
- **GitHub — same repository name:** an unrelated third-party repository `Jennifer9911/open-remote-mcp` exists
  (created 2026-09-22, MIT, description mentions an "Open-source Remote MCP relay, device agent, and visual
  control plane"). It is **not** this project, shares no code or authors with it, and this project makes no claim
  to it. This repository is `Chenwei-Yuan/open-remote-mcp`.
- **Similarly named projects with overlapping ideas (no affiliation):**
  - `desktop-commander/remote-desktop-commander` — "Official remote MCP server for Desktop Commander" (and the
    Desktop Commander desktop tool): a different project with a different design (it includes terminal/command
    execution; Open Remote MCP deliberately has no shell, terminal, delete or Python execution and uses its own
    self-hosted relay with signed receipts);
  - `system1970/opencode-remote-mcp`, `Jennifer9911/open-remote-mcp`, `openrmm-project/openrmm` and other
    repositories matching "remote MCP": unrelated.
- **Trademark search** was limited to the package/repository name checks above; no formal trademark clearance
  was performed (this is not legal advice). The name "Open Remote MCP" is descriptive.

"The project" states explicitly in the README that it is an independent community project and is **not
affiliated with, endorsed by, or connected to** Desktop Commander / Remote Desktop Commander, OpenAI, ChatGPT,
Cloudflare, or any other platform provider or third-party project.

## 6. Personal-data / secret scrubbing applied before publication

- Removed the legacy project identifiers (former project name, former service account name, former relay host
  and site identifiers, production e-mail addresses, author-specific directory names).
- All paths in documentation and examples use placeholders (`C:\Users\<you>`, `C:\OpenRemoteMCPSandbox\...`,
  `https://<your-relay>.workers.dev`) or reserved example domains (`example.com`, `example.workers.dev`,
  `.example`).
- No keys, tokens, passwords, cookies or DPAPI blobs are committed. `scripts/verify/scan-public-tree.mjs` blocks
  PEM keys, literal `"private_key_hex":"<hex>"`, GitHub/OpenAI/AWS/Slack token formats, legacy names, personal
  tokens, drive paths, user-profile paths, real platform project ids, non-example e-mails and long hardcoded
  secret assignments. The scan runs in CI and in the tools test.
- No private Git history was copied; the public repository was initialised from a clean working tree.
# Open Remote MCP — 中文 AI 一键辅助部署指南（AI 部署任务书）

> **这份文件不是给人逐行阅读的教程，而是交给"能执行命令的 AI"的完整任务书。**
> 使用方法：把本文件（或整个仓库）交给 Codex、Claude Code 或任何具备本地终端执行能力的 AI，并说：
> **"按 `AI_DEPLOYMENT.zh-CN.md` 完成部署，遇到只能由我本人完成的步骤再停下来告诉我。"**
>
> - 适用版本：`1.0.0-preview.1`（Preview）
> - 已验证平台：**Windows 10/11 x64**（PowerShell 5.1+、Node.js 20+，在 Node 22 上实测）、
>   Cloudflare Workers（免费计划 + SQLite Durable Object）、ChatGPT Sites 私有站点 + 自定义连接器。
>   其他操作系统、其他 MCP 客户端**未经测试，不得宣称支持**。
> - 英文等价版本：`AI_DEPLOYMENT.md`。
>
> "一键"指：你把这整份任务书交给 AI，由它自动检查、安装、配置、验收；**并不代表可以跳过只能由你本人完成的
> 账号登录、授权、一次性管理员提权与安全审批**。

---

## 1. 你的角色与唯一目标

你是 **部署执行代理**。你的唯一目标是：在用户自己的电脑和用户自己的账号上，按照本任务书把 Open Remote MCP
部署到"分阶段验收 A–F 全部有真实证据通过、用户能用自己的 AI 助手访问自己电脑上被授权的文件夹"的状态，
然后用第 12 章的模板交付报告并**停止**。

你不是研发人员。不要重写代码、不要新增功能、不要升级架构、不要把项目换成别的实现。仓库里的代码已经在
离线测试中验证过；你的工作是**在其之上完成环境部署与真实验收**。

若你在阅读本任务书之前没有读过仓库里的细节文档，按需查阅（不要一次性全读）：

| 需要时 | 查阅 |
|---|---|
| 中继部署细节 | `docs/deployment/cloudflare-relay.md` |
| Windows 设备端细节 | `docs/deployment/windows.md` |
| MCP 端点与 ChatGPT 连接器 | `docs/deployment/mcp-endpoint.md` |
| 架构与协议 | `docs/architecture/overview.md`、`protocol.md`、`file-operations.md` |
| 排错 | `docs/troubleshooting/troubleshooting.md`（T01–T20） |
| 安全边界 | `SECURITY.md`、`docs/security/threat-model.md` |

---

## 2. 铁律与停止条件（不可违反）

1. **只动该动的。** 只在仓库目录、`src/relay/wrangler.toml`、`secrets/`、合成沙箱目录
   （默认 `C:\OpenRemoteMCPSandbox\`）、安装目录（默认 `C:\ProgramData\OpenRemoteMCP`）和用户自己的
   Cloudflare / ChatGPT 账号内操作。不得修改用户其他文件，不得改动任何已存在的其他 MCP 部署或生产服务。
2. **默认拒绝、默认只读、最小权限。** 不得把写目录设成整块磁盘、用户主目录、桌面、文档根或任何系统目录；
   不得把代理账户加入管理员组；不得放宽安装目录 ACL；不得关闭 DPAPI、签名回执、版本校验、历史备份、
   `RELAY_ENABLED` 门禁或窗口截止时间。
3. **不花钱、不擅自升级。** 不得购买服务器/域名、开通付费 API、升级会员、绑定支付方式。若某一步提示
   需要付费或账户不具备资格：**停止该阶段**，记录现象，向用户报告并等待决定。
4. **不伪造、不代替。** 证据必须是真实的工具输出、真实的签名回执（`receipt_verified=true`）和真实的内容
   核对（SHA-256 / 字节数）。不得以"代码已写好""测试文件已生成""AI 自评通过"代替验收。不得编造命令输出、
   不得把计划写成结果。
5. **私钥不离机。** 不得打印、回显、粘贴、写入日志或报告任何 `private_key_hex`、账户密码、DPAPI 密文、
   Cloudflare API Token。报告里只允许出现公钥（`public_key_hex`）和 ID。
6. **测试只用合成文件。** 全部验收在 `C:\OpenRemoteMCPSandbox\` 下的合成文件夹里进行（例如 `hello.txt`），
   不得对用户真实业务资料做写、改、删、恢复测试。
7. **遇到只有人才能做的事就停。** 浏览器 OAuth 登录（`wrangler login`）、ChatGPT/Codex 账号登录、UAC
   管理员提权、安全审批、费用决策 —— 给出精确到可直接复制的命令/点击路径，等用户回复"完成"后继续。
8. **无法确认就暂停。** 环境不明、文档与现象不符、连续两次修复失败、出现异常的数据访问或费用提示、
   秘密疑似泄露 —— 停止并报告，不要盲试。
9. **达标即停。** A–F 全部通过后写报告并结束。不要顺手加功能、改文档、清理无关文件。

---

## 3. 环境识别（先做，后做任何改动）

在仓库根目录打开 PowerShell，依次执行并把结果记入报告表格。**只读命令，不改任何东西。**

```powershell
# 操作系统与权限
[System.Environment]::OSVersion.VersionString
$PSVersionTable.PSVersion.ToString()
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)   # True=当前是管理员

# 运行时与工具
node -v ; npm -v ; git --version
(Get-Command node).Source ; (Get-Command npx -ErrorAction SilentlyContinue).Source
npx wrangler --version

# 网络与代理（记录；只有当你确实需要通过代理才能访问外网时才算"有代理"）
$env:HTTP_PROXY ; $env:HTTPS_PROXY ; [System.Net.WebRequest]::DefaultWebProxy.GetProxy("https://api.cloudflare.com")

# 已有部署？避免与既有服务冲突
Test-Path "C:\ProgramData\OpenRemoteMCP"
Get-ScheduledTask -TaskName "OpenRemoteMCP-Runner" -ErrorAction SilentlyContinue | Select-Object TaskName,State
Test-Path ".\secrets"
git status --porcelain
```

判定规则：

| 项 | 要求 | 不满足时 |
|---|---|---|
| 操作系统 | Windows 10/11 x64 | **停止**：设备端仅支持并仅验证了 Windows。不要尝试在 macOS/Linux 上"类推"部署设备端 |
| PowerShell | 5.1 或更高（`pwsh` 或 `powershell` 均可） | 停止并报告 |
| Node.js | ≥ 20（推荐 22 LTS），`node`/`npm`/`npx` 在 PATH | 指导用户安装 Node 22 LTS（官网下载，LTS 长期支持版，免费）后重检 |
| 管理员权限 | **只有安装设备端与执行设备端急停/恢复/卸载需要**；其余步骤普通权限即可 | 到阶段 4 时请用户提权（第 5 章 阶段 4） |
| 代理 | 若环境变量或系统代理存在，且直连 `https://api.cloudflare.com` 失败，则记为"需要代理" | 部署中继时给 wrangler 透传 `HTTPS_PROXY`/`HTTP_PROXY`；设备端安装时传 `-Proxy`。**注意**：本机代理程序必须正在运行，电脑重启后代理可能尚未启动（见 T19 / T06） |
| 端口 | 本方案**不监听任何入站端口**（设备端只主动外连 443） | 无需检查/开放防火墙端口 |
| 已有 `C:\ProgramData\OpenRemoteMCP` 或计划任务 | 说明本机已装过 | **不要覆盖**。报告用户，询问是升级/重装（会轮换设备身份，需 `register-device --rotate`）还是放弃。用户未确认前停在阶段 0 |
| `secrets/` 已存在 | 说明以前生成过密钥 | **不要覆盖**（除非用户明确要求轮换）。复用已有密钥文件；确认 `admin-key.json` 的 `public_key_hex` 与 `wrangler.toml` 中 `ADMIN_PUBLIC_KEY` 一致 |

把上述输出整理成一张"环境识别表"写进报告。

---

## 4. 账号与免费资源

### 4.1 Cloudflare（用于部署 HTTPS 中继）

1. 运行 `npx wrangler whoami`。
   - 已登录 → 记录账户名/账户 ID（账户 ID 不算秘密，但报告中可只写账户名）。
   - 未登录 → **请用户本人**在终端执行 `npx wrangler login`（会打开浏览器走 Cloudflare 官方 OAuth）。
     把命令原样给用户，等用户确认完成，再 `npx wrangler whoami` 复核。不得索要或记录用户的全局 API Key。
2. 确认账户可用资源：目标是用 **1 个 Worker + 1 个 SQLite 类 Durable Object**（`new_sqlite_classes`）。
   若 `wrangler deploy` 提示账户不支持 SQLite Durable Objects 或要求升级计划 → **停止**，不要点任何"升级"
   或"添加支付方式"，报告给用户。
3. **不得宣称免费永久有效。** 免费额度、免费计划是否包含 SQLite Durable Objects、请求/存储限额都由
   Cloudflare 决定并可能变化。部署前用浏览器/官方定价页核对一次当前官方说明；报告中写明"核对日期 + 结论"。
   可对用户说明：模板默认预算（`DAILY_TOTAL 8000`、`PER_MINUTE_TOTAL 60`、30 秒轮询）远低于常见免费额度，
   但这是工程余量设计，不是对平台条款的承诺。

### 4.2 ChatGPT 账号（用于托管 MCP 端点并作为 AI 助手）

1. 端点托管环境在已验证原型中是**私有的 ChatGPT Sites 站点**（仅所有者账号可访问），连接方式是 ChatGPT 的
   自定义连接器（Settings → Connectors/Apps → 需要时开启 Developer mode → Add custom connector）。
   该能力取决于用户的套餐与客户端版本，**以用户账户里实际看到的界面为准**。
2. 需要用户本人确认两件事（让用户自己看，不要让 AI 猜）：
   - 你的 ChatGPT 账号里能看到 Connectors / Apps（或 Developer mode → 自定义连接器）入口；
   - 你的账号/Codex 客户端能创建私有 Sites 项目（官方 Sites 发布流程）。
3. 若任一不具备 → **不要伪造端点**（不要把端点部署到公开的第三方托管、不要用无鉴权的公网页面顶替）。
   在报告中把阶段 D–F 标为 `BLOCKED: platform capability not available`，A–C 仍应完成。
4. 如果你（AI）本身具备该平台的官方发布能力（例如运行在 Codex 环境中，能调用官方 Sites 工作流），且用户已
   在该环境登录并授权，则按 `docs/deployment/mcp-endpoint.md` 第 4 节发布私有站点；否则把逐字步骤交给用户执行。
   平台界面以**当前官方说明**为准，不要照抄可能过期的按钮名称。

### 4.3 费用红线（重复强调）

不得：购买服务器/VPS/域名、开通任何付费 API、开启按量付费、升级套餐、添加支付方式、购买第三方"远程 MCP"
服务。出现上述任一提示 → 停 → 报告 → 等用户决定。

---

## 5. 自动部署（按阶段顺序执行，每阶段有门禁）

> 约定：以下命令均在**仓库根目录**、**PowerShell** 中执行。`$R` 代表你的中继地址（部署后得到）。
> 所有命令的最终结果以脚本 stdout 最后一行 JSON 的 `ok` 字段判断（`ok === true` 才算通过），exit code 0 才算成功。

初始占位值（部署时由你按实际替换并全程记录，报告里用同样名字）：

| 占位 | 含义 | 示例 |
|---|---|---|
| `<relay-url>` | 部署中继后得到 | `https://open-remote-mcp-relay.<your-subdomain>.workers.dev` |
| `<device-id>` | 设备 ID，正则 `^[a-z0-9][a-z0-9-]{2,39}$` | `win-home-01` |
| `<agent-id>` | 代理 ID | `my-agent-01` |
| `<admin-id>` | 管理员密钥 ID（与 `admin-key.json` 的 `key_id` 一致） | `admin-1` |
| `<sandbox>` | 合成测试目录 | `C:\OpenRemoteMCPSandbox`（内含 `read`、`write`） |
| `<install-dir>` | 设备端安装目录 | `C:\ProgramData\OpenRemoteMCP` |
| `<account>` | 受限本地账户 | `OpenRemoteMCPAgent` |

### 阶段 0 — 基线：依赖与离线验收（门禁 A + B 离线部分）

```powershell
npm ci
node scripts/verify/verify-local.mjs      # 依次执行：build --check、validate-artifact、全部 14 套离线测试
node scripts/verify/scan-public-tree.mjs  # 期望最后一行：scan clean: N files, 0 findings
```

通过标准：`verify-local.mjs` exit 0 且 `all_ok:true`（8 套 unit + 6 套 integration 全部 PASS）；
扫描输出 `0 findings`。**把 `tests/.reports/manifest.json` 路径记为证据 E-A/B。**
不通过 → 查 T18；不得修改测试来"让它过"。若必须在离线测试阶段就修改源码，**停止并报告**（这超出了部署代理的权限）。

### 阶段 1 — 生成密钥（本地，一次）

```powershell
node scripts/configure/generate-keys.mjs --out-dir secrets --admin-id admin-1 --agent-id my-agent-01
```

- 输出 JSON（stdout）包含 `admin.key_id`、`admin.public_key_hex`（88 位十六进制）、`agent.agent_id`、
  `agent.public_key_hex`。**输出里没有私钥**（私钥只写入 `secrets\admin-key.json`、`secrets\agent-key.json`）。
- 不要 `cat`/`Get-Content` 这两个密钥文件；不要 `--force`（除非用户要求轮换）。`secrets/` 已在 `.gitignore`。
- 记录：`ADMIN_PUB_KEY`、`AGENT_PUB_KEY`、`ADMIN_ID=admin-1`、`AGENT_ID=my-agent-01`。

### 阶段 2 — 部署 HTTPS 中继（先关闭状态）

1. 检查 `src/relay/wrangler.toml`（已是占位模板；若被删，用 `Copy-Item examples\relay\wrangler.toml.example src\relay\wrangler.toml` 恢复），
   修改以下项：

   | 配置 | 填什么 |
   |---|---|
   | `name` | 全局唯一 Worker 名；若部署报重名，改成 `open-remote-mcp-relay-<随机4位>` |
   | `ADMIN_KEY_ID` | `admin-1` |
   | `ADMIN_PUBLIC_KEY` | 阶段 1 的 `admin.public_key_hex`（88 hex） |
   | `RELAY_ENABLED` | **保持 `"no"`** |
   | `WINDOW_DEADLINE_MS` | 绝对 Unix 毫秒硬截止。试运行：`[DateTimeOffset]::UtcNow.AddDays(3).ToUnixTimeMilliseconds()`；确认长期使用后再改远（如 `1893456000000` = 2030-01-01）。到期后所有业务路由返回 `WINDOW_CLOSED` |
   | `S4_FILE_OPS_ENABLED` | `"yes"` |
   | 预算/轮询 | 保持模板默认：`DAILY_TOTAL 8000`、`DAILY_DEVICE 5000`、`DAILY_AGENT 2000`、`DAILY_ADMIN 200`、`PER_MINUTE_TOTAL 60`、`BASE_POLL_MS 30000`、`ONLINE_WINDOW_MS 120000`、`REQUIRE_EXPLICIT_TASK_CANCEL "1"` |

   不要设置任何 `secret` 类型变量之外的凭据；不要把 `wrangler.toml` 复制到仓库外后再忘掉路径。
   若网络需要代理：`$env:HTTPS_PROXY="http://127.0.0.1:<port>"`（按用户实际代理端口），仅本次会话。

2. 部署：

   ```powershell
   npx wrangler deploy --config src/relay/wrangler.toml
   ```

   从输出里取 Worker 地址记为 `$R = "https://<name>.<subdomain>.workers.dev"`。
   若提示未登录 → 回到 4.1 请用户 `npx wrangler login`。

3. 首检（此刻中继应处于"未启用但配置完整"）：

   ```powershell
   Invoke-RestMethod "$R/health" | ConvertTo-Json
   ```

   期望：`ok: true`、`relay_enabled: false`、`window_configured: true`、`window_closed: false`。
   记录为证据 E-C1。**注意：`/health` 返回 HTTP 200 不代表就绪**——只有上述三个标志满足才就绪（见第 7 章）。

### 阶段 3 — 安装 Windows 设备端（需要用户提权；先只读沙箱、再加写沙箱）

1. 创建合成沙箱文件（只建在 `C:\OpenRemoteMCPSandbox`，**不要**用用户真实文件夹）：

   ```powershell
   New-Item -ItemType Directory -Force "C:\OpenRemoteMCPSandbox\read","C:\OpenRemoteMCPSandbox\write" | Out-Null
   Set-Content -Path "C:\OpenRemoteMCPSandbox\read\hello.txt" -Value "hello from open-remote-mcp" -Encoding UTF8 -NoNewline
   Set-Content -Path "C:\OpenRemoteMCPSandbox\read\notes.md" -Value "# synthetic`r`nline two" -Encoding UTF8
   ```

2. 先做 **DryRun**（不需管理员，不改任何东西）：

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install\install-device.ps1 -DryRun `
     -RelayUrl "$R" -DeviceId "win-home-01" `
     -ReadRoots "C:\OpenRemoteMCPSandbox\read" -WriteRoots "C:\OpenRemoteMCPSandbox\write"
   ```

   期望最后一行 JSON `ok:true`。若报 `READ_ROOT_MUST_NOT_BE_A_DRIVE_ROOT` 等——说明传了非法根目录（盘符根、
   `C:\Windows`、`Program Files`、安装目录本身），按报错修正。若需要代理才可访问 `$R`，加 `-Proxy "http://127.0.0.1:<port>"`。

3. **正式安装**：只有管理员 PowerShell 能执行。若你当前会话不是管理员：
   - 把下面这段（把占位替换为实际值）交给用户，请其"以管理员身份运行 PowerShell"后粘贴执行，并把**最后一行 JSON**
     贴回来（那行 JSON 不含秘密）：

     ```powershell
     cd <仓库根目录>
     powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install\install-device.ps1 `
       -RelayUrl "$R" -DeviceId "win-home-01" `
       -ReadRoots "C:\OpenRemoteMCPSandbox\read" -WriteRoots "C:\OpenRemoteMCPSandbox\write"
     ```

   - 若你的终端本身已是管理员（环境识别里为 True），直接执行即可。
   - 期望输出：`ok:true`、`device_id:"win-home-01"`、`device_public_key_hex:"<88 hex>"`、`identity_reused:false`、
     `requires_device_registration:true`、`mode:"read-write"`、`runner_running:true`、`task_name:"OpenRemoteMCP-Runner"`。
     同时保存到 `C:\ProgramData\OpenRemoteMCP\logs\install-result.json`。
   - 记录 `$DEV_PUB = device_public_key_hex`。若 `runner_running` 不是 true 或 `ok` 非 true → 查 T14 / T06。

   > 说明：安装器默认参数下 `-WriteRoots ""` 即只读模式。为了完成验收 E，这里从开始就只给了**合成写沙箱**
   > `C:\OpenRemoteMCPSandbox\write`；用户真实文件夹要在 A–F 全部通过之后，由用户本人点名后再添加（见阶段 6）。
   > 若你选择先只读安装，之后再改参数重装：重装会**轮换设备身份**（`identity_reused:false`），必须用
   > `relay-admin.mjs register-device ... --rotate` 重新登记新公钥，并重做阶段 5 的站点环境。

4. 给受限账户授予沙箱目录的 NTFS 权限（安装器**不会**改 `<InstallDir>` 以外的 ACL，必须由管理员执行）：

   ```powershell
   icacls "C:\OpenRemoteMCPSandbox\read"  /grant "OpenRemoteMCPAgent:(OI)(CI)(RX)" /T
   icacls "C:\OpenRemoteMCPSandbox\write" /grant "OpenRemoteMCPAgent:(OI)(CI)(M)"  /T
   ```

   验证（在用户确认后）：`runas /user:OpenRemoteMCPAgent cmd` → `dir C:\OpenRemoteMCPSandbox\read` 能看到
   `hello.txt`（该账户口令是随机生成的、不落盘，`runas` 不可用属正常；可改用 `icacls ... ` 查看 ACL 列表代替）。

### 阶段 4 — 注册身份、启用中继、验证设备上线与闭环

```powershell
# 1) 注册设备与代理（两行都要 ok:true）
node scripts/configure/relay-admin.mjs register-device --relay $R --device-id win-home-01 --public-key $DEV_PUB
node scripts/configure/relay-admin.mjs register-agent  --relay $R --agent-id my-agent-01  --public-key <AGENT_PUB_KEY>

# 2) 总览确认
node scripts/configure/relay-admin.mjs overview --relay $R
```

- `overview` 应列出 device `win-home-01` 与 agent `my-agent-01`；此时 `derived_online` 可能仍为 `false`，
  设备代理约每 30 秒轮询一次，且计划任务在开机后延迟 30 秒启动——**首次上线最多等 ~90 秒**（见第 7 章）。
- 若 `register-agent` 报 `ALREADY_REGISTERED_USE_ROTATE` → 该 agent id 已登记过别的公钥，查 T03（用新 id 或 `--rotate`）。
- 然后编辑 `src/relay/wrangler.toml`：`RELAY_ENABLED = "yes"`，重新部署：

  ```powershell
  npx wrangler deploy --config src/relay/wrangler.toml
  ```

- 就绪验证与设备上线（凭证从 `secrets\agent-key.json` 自动读取）：

  ```powershell
  node scripts/verify/verify-deployment.mjs health --relay $R --agent-id my-agent-01 --agent-key-file secrets\agent-key.json --device-id win-home-01 --device-public-key $DEV_PUB
  node scripts/verify/verify-deployment.mjs device --relay $R --agent-id my-agent-01 --agent-key-file secrets\agent-key.json --device-id win-home-01 --device-public-key $DEV_PUB --wait 120
  ```

  `health` 必须 `ok:true`（= `relay_enabled && window_configured && !window_closed`）。`device` 必须 `ok:true` 且设备
  `online:true`；若 120 秒内未上线：不要立刻重装，按 T06 检查（状态文件、日志、代理是否在跑、系统时间），
  等待并重试一次 `device`（`--wait 120`）。

- 端到端闭环（**只写合成沙箱** `C:\OpenRemoteMCPSandbox\write`）：

  ```powershell
  node scripts/verify/verify-deployment.mjs roundtrip --relay $R --agent-id my-agent-01 --agent-key-file secrets\agent-key.json --device-id win-home-01 --device-public-key $DEV_PUB --dir "C:\OpenRemoteMCPSandbox\write" --wait 120 --poll-interval-ms 5000
  ```

  该命令在沙箱里完成 8 步闭环 —— `create`、`update`、`append`、`read-back`、`list`、`negative-stale-version`（过期版本号，期望 `VERSION_CONFLICT`）、`negative-create-existing`（重复 create，期望 `ALREADY_EXISTS`）、`read-after-negatives` —— 并逐步校验设备签名回执；`ok:true`
  才算通过。记录完整 JSON 为证据 E-C2。
- 显式 `task_id` 查询（验证任务归属与查询接口）：

  ```powershell
  node scripts/verify/verify-deployment.mjs task --relay $R --agent-id my-agent-01 --agent-key-file secrets\agent-key.json --device-id win-home-01 --device-public-key $DEV_PUB --task-id <roundtrip 返回的任一 task_id>
  ```

### 阶段 5 — MCP 端点（私有 Sites）与 AI 助手连接

1. 本地校验端点产物（离线，不联网）：

   ```powershell
   node src/mcp-server/build.mjs --check
   node src/mcp-server/validate-artifact.mjs
   ```

   期望：`ok:true`；`hosting.json` 的 `project_id` 此时仍为占位符（报告里 `project_id_placeholder:true` 属正常，
   发布前由用户在自己的站点项目里替换）。

2. 生成站点环境变量文件（输出已掩码；私钥只写入 `secrets\site-env.json`）：

   ```powershell
   node scripts/configure/build-site-env.mjs --relay-url "$R" --device-id "win-home-01" --device-public-key "$DEV_PUB" --owner-id "<平台用户 id，见下>" --agent-id "my-agent-01" --agent-key-file secrets\agent-key.json --deadline-ms 0 --out secrets\site-env.json
   ```

   - `--owner-id`：站点平台注入的所有者用户 ID（`oai-authenticated-user-id`）。**如何得到**（二选一）：
     - **邮箱法（最简）**：先不传 `--owner-id`，改用 `--owner-email "<用户 ChatGPT 账号邮箱>"`（单个地址，
       端点会与平台注入的 `oai-authenticated-user-email` 比对，大小写不敏感；仍属失败即拒的 fail-closed）。
     - **指纹法**：先用临时 `S1_SITE_OWNER_ID` 发布，然后在助手对话里调用遗留诊断工具 `ping`（不在 `tools/list`，
       但可被 `tools/call` 调用），它返回 `OPEN_REMOTE_MCP_OK owner_id_fp=<len>:<sha256前缀>`；对候选 id 计算
       `len(id) + ":" + sha256(id).slice(0,16)` 比对即可。**不要把原始 id 贴到公开场所。**
   - `S4_WINDOW_DEADLINE_MS` 端点侧可填 `0`（不设客户端到期）；填正数则到期后端点硬停。

3. 发布私有站点：按 `docs/deployment/mcp-endpoint.md` 第 4 节。要点：用一个只含三样东西的文件夹发布——
   `.openai/hosting.json`（把 `project_id` 换成用户自己站点的项目 ID）、`worker/index.js`（= 刚校验过的
   `src/mcp-server/worker/index.js` 构建产物）、`package.json`；访问策略设为**仅本人**；把 `secrets/site-env.json`
   的 `env` 逐项填入站点环境变量，其中 `S4_AGENT_PRIVATE_KEY` 标为 secret（若平台支持 secret 类型）。
   发布后得到 `https://<site>.<subdomain>.chatgpt.site`。**这一步通常必须由用户本人在其账号中完成**；
   你给出逐步指令并等回执。若用户的 AI 环境本身支持官方 Sites 发布并有权限，也可由你执行。

4. 连接助手（用户操作；给逐字步骤）：
   - **ChatGPT 网页**：Settings → Connectors / Apps →（需要时开启 Developer mode）→ Add custom connector →
     Name：`Open Remote MCP` → URL：`https://<site>...chatgpt.site` → 用**同一账号**登录私有站点（无需 Bearer）。
   - 新建对话，确认能看到 11 个工具：`s4_device_status`、`s4_list`、`s4_read`、`s4_batch_read`、
     `s4_search_name`、`s4_search_content`、`s4_create`、`s4_update`、`s4_append`、`s4_task_status`、`s4_task_cancel`。
   - **手机端**：在输入框旁的 `+` / 工具（连接器）里勾选 `Open Remote MCP`。若手机端说"没有可用连接器工具"，
     说明该对话没有带连接器：退出重进、在该对话里启用，或新建对话先选连接器。**Projects（项目）会话也要单独启用。**
   - 若返回 HTTP 403 Forbidden → 所有者门禁不匹配（查 T12）；不要为了"先跑通"而清空 `S1_SITE_OWNER_*`。

### 阶段 6 — 验收 A–F 与（可选）接入用户真实文件夹

按第 8 章逐项执行并收集证据。全部通过后进入可选的"扩展授权"：

- 只有在**用户本人明确说出**要开放的文件夹后，才重新运行安装器把该文件夹加入 `-ReadRoots`（或作为 `-WriteRoots`），
  并用 `icacls` 给 `OpenRemoteMCPAgent` 授予所需的最小权限（读：`(OI)(CI)(RX)`；写：`(OI)(CI)(M)`）。
- 重装会轮换设备身份 → 用 `register-device --rotate` 登记新的 `device_public_key_hex` → 重跑
  `build-site-env.mjs` 更新 `S4_DEVICE_PUB` → 在站点里更新环境变量并重新发布 → 重跑 `verify-deployment device`。
- 不要默认开放：整盘、`C:\Users\<you>`（用户主目录）、桌面、文档、`AppData`、`C:\ProgramData`（安装目录）、
  `C:\Windows`、浏览器配置目录、`.ssh`/`.aws`/`.git` 等。任何包含密钥/令牌的目录都不应开放。

### 阶段 7 — 收尾与交接

- 产出报告（第 11 章）。可选清理：删除 `C:\OpenRemoteMCPSandbox\write` 中 roundtrip 生成的合成文件
  （**只删该沙箱目录内由本流程创建的文件**，删前列出文件名确认）。
- 告诉用户：日常如何确认设备在线（问助手"查看设备状态"）、如何紧急停止（第 10 章）、日志在哪
  （`C:\ProgramData\OpenRemoteMCP\logs\`、`audit\s4_audit.jsonl`）、窗口截止到期前要更新 `WINDOW_DEADLINE_MS`。

---

## 6. 安全隔离（必须保持的基线；任何一条都不许为了"先跑通"而放宽）

| 基线 | 具体含义 | 违反示例（禁止） |
|---|---|---|
| 默认拒绝 / 默认只读 | 安装器不传 `-WriteRoots` 时设备只读；只有你显式给写目录才能写 | 把 `C:\` 或 `C:\Users\<you>` 设为读/写根（安装器会拒绝盘符根，但不要试图绕过） |
| 最小权限账户 | 代理以专用**非管理员**本地账户 `OpenRemoteMCPAgent` 运行；程序目录对代理只读 | `net localgroup Administrators OpenRemoteMCPAgent /add`；改用用户自己的管理员账户跑代理 |
| 用户点名的文件夹 | 只有用户明确说出口的文件夹才进 `read_roots`/`write_roots` | 替用户"顺手"加桌面、文档、下载 |
| 无危险操作 | 只有 11 个工具，没有删除、移动、重命名、shell、终端、Python、任意 URL | 让 AI 在 PC 上直接 `Remove-Item`/`runas` 代替工具；提议加"临时脚本" |
| 路径防御 | 拒绝越界（`..`、绝对路径、`/`）、NTFS ADS（`:`）、DOS 短名、保留设备名、符号链接/目录联接/硬链接、TOCTOU 换目录、根目录本身被当作操作数；阻断 `.git`、`.env*`、`*.pem`、`*.key`、`id_rsa`、密钥/历史/审计/状态目录等敏感路径 | 把 `protected_dirs` 清空；把历史目录或安装目录加进写根 |
| 版本校验 + 历史备份 | `create` 必须 `expected_version:null` 且绝不覆盖；`update`/`append` 必须带当前 `expected_sha256`（不符 → `VERSION_CONFLICT`）；写前旧字节必先进历史（失败即拒写） | 跳过 `expected_sha256` 直接改文件；手动清空 `history\` 来"省空间" |
| 签名回执 | 成功和失败都有设备签名回执，中继验一次、端点再验一次；只有 `receipt_verified=true` 才算发生了 | 把 `S4_TASK_SUCCESS` 但 `receipt_verified=false` 当成功；关闭验签 |
| 中继门禁 | `RELAY_ENABLED` fail-closed；`WINDOW_DEADLINE_MS` 必须是正数（中继侧）；`REQUIRE_EXPLICIT_TASK_CANCEL "1"`；预算与限流保持开启 | 中继侧把 `WINDOW_DEADLINE_MS` 设 `0` 或负数；调大预算"因为被限流了" |
| 应用层 ≠ OS 级绝对隔离 | 执行器按路径策略约束的是代理进程；代理账户按 NTFS ACL 能读到的东西，OS 层面仍可读。要更强隔离需用户自行收紧其他目录 ACL | 向用户宣称"已实现操作系统级沙箱/绝对隔离"（禁止这样宣传） |

告知用户时请原样传达：**这是应用层的最小权限设计 + 非管理员账户 + 路径策略，不等同于操作系统级绝对隔离。**

---

## 7. 通信可靠性（已验证行为；照做，别猜）

| 现象/陷阱 | 事实与正确做法 |
|---|---|
| `/health` 返回 HTTP 200，但服务未就绪 | 200 不代表可用。就绪判据是 `verify-deployment.mjs health` 的 `ok:true`（= `relay_enabled && window_configured && !window_closed`）。业务路由会有 503 `RELAY_DISABLED` / `WINDOW_NOT_CONFIGURED` / `WINDOW_CLOSED` / `EMERGENCY_STOP` |
| 设备已注册 ≠ Agent 已注册 | `register-device` 与 `register-agent` 是两个独立调用，两个都必须成功；`overview` 里两者都在才算登记完成 |
| 任务还没完成就被判失败 | 绝不凭"等了一会儿没动静"判失败。文件类工具返回 `S4_TASK_SUBMITTED task_id=<uuid>`，必须用**同一个 `task_id`** 反复查 `s4_task_status`；`queued`/`running` 就继续等 |
| 查到"错误的任务" | 永远传**显式 `task_id`**，不要查"最新任务"。`task-status` 对不属于本 agent 的任务返回 `404 TASK_NOT_FOUND`（设计如此） |
| 重复写入 | 任务未到终态（`success`/`failed`/`expired`/`cancelled`/`unknown`）之前，**不要再次提交** `s4_create`/`s4_update`/`s4_append`。提交是幂等的（同 `client_request_id` 同负载 → `duplicate`；不同负载 → `409 IDEMPOTENCY_CONFLICT`）。超时/断连后重查原 `task_id`，不要新建任务。租约过期的 `claimed/running` 只会变成 `unknown`，**不会自动重排队**——用 `s4_read` 核对实际文件状态再决定 |
| 限流 429 | 看到 `429 MINUTE_BUDGET` 等：等待约 60 秒，按返回的 `poll_after_ms` 再查；状态轮询间隔 ≥ 3–5 秒，脚本默认 5000 ms；**不要加速轮询、不要调大预算** |
| 轮询节奏 | 设备约每 30 秒（`BASE_POLL_MS=30000`）轮询一次，所以任务通常在提交后 0–40 秒内完成。助手侧：等 ~30 秒查一次，最多约 10 次（~5 分钟）。在线判定窗口 `ONLINE_WINDOW_MS=120000`（2 分钟无心跳才判离线）；计划任务在开机后 30 秒才启动 → **重启电脑后请等 ~90 秒再判断设备是否离线** |
| 手机端与网页端插件可见性不同 | 每个对话/项目会话都要单独启用连接器（见 5.4）；web 能用在手机不能用不代表端点坏了。先查 T11 |
| 电脑重启 / 代理未启动 / 断网 | 重启后计划任务自动拉起（+30 s），无需人工；若用户网络必须走本地代理，代理软件没在运行或没开机自启 → 代理连不上中继 → 设备离线。恢复代理后等 ~90 秒重查；`-Proxy` 参数只在安装时传入（`runner.config.json` 的 `proxy` 字段），改它需要重装或改配置后重启计划任务 |
| 系统时间偏差 | 请求签名带时间戳：允许偏差 120 秒，时钟回拨 >300 秒会被拒（`CLOCK_ROLLBACK`）。先 `w32tm /query /status` 确认系统时间同步 |

---

## 8. 分阶段验收 A–F（全部以真实返回 + 签名回执 + 内容核对为证据）

**通用规则**：每个阶段的结果记入下表；`PASS` 必须附证据（命令/JSON 摘要/工具原始输出/文件 SHA-256）。
任何阶段不得用"AI 自评"或"代码已实现"替代。使用合成文件，不碰用户真实业务资料。

| 阶段 | 名称 | 怎么做 | 通过标准（证据） |
|---|---|---|---|
| **A** | 离线单元测试 | `node tests/run-all.mjs --unit` | 8 套全 PASS：executor、executor-security、executor-hardening、relay-core、relay-security、relay-resilience、agent-limits、agent-watchdog；`tests/.reports/manifest.json` 中 `failed=0` |
| **B** | 本地隔离环境测试 | `node tests/run-all.mjs --integration`；再 `node scripts/verify/verify-local.mjs`（含 `build.mjs --check`、`validate-artifact.mjs`）；`node scripts/verify/scan-public-tree.mjs` | 6 套全 PASS：mcp-server-workerd、local-e2e、task-isolation、receipt-verify、cancel-guard、config-and-verify-tools（本地真实 HTTP 中继 + 进程内设备代理 + 真实签名回执）；`verify-local` 整体 `all_ok:true`；扫描 `0 findings` |
| **C** | 公网通信与身份认证 | ① `/health` 三标志（阶段 2 已做，证据 E-C1）；② `verify-deployment.mjs health/device/ping` 全 `ok:true`；③ 负向探针：`Invoke-WebRequest "$R/v1/admin/overview" -SkipHttpErrorCheck` 等未签名业务请求必须 `401`；`Invoke-WebRequest "$R/mcp" -Method Post -Body '{}'` 无平台身份必须 `403`（`validate-artifact` 已在本地 workerd 证明同一门禁） | 正向全 `ok:true`；未签名/非所有者请求被拒（记录 HTTP 状态码 + 错误码） |
| **D** | MCP 连接与只读测试 | 在 ChatGPT 对话里确认 11 个工具存在 → 调 `s4_device_status`（应 `online`）；在沙箱读目录用 `Set-Content` 新建/或复用 `hello.txt` → 让助手：`s4_list` 读目录、`s4_read` 读 `hello.txt`、`s4_search_name` 搜 `hello`、`s4_search_content` 搜 `from open-remote-mcp`、`s4_batch_read` 同时读两文件 | 每次均返回 `S4_TASK_SUCCESS … receipt_verified=true`（或 `batch_read` 的对应成功回执）；`s4_read` 的文本/SHA-256 与 PowerShell `Get-FileHash -Algorithm SHA256 C:\OpenRemoteMCPSandbox\read\hello.txt` 和 `[IO.File]::ReadAllBytes(...).Length` 一致 |
| **E** | 创建、更新、追加、回读闭环 | 在写沙箱 `C:\OpenRemoteMCPSandbox\write`（建议空目录）让助手按序执行，每步等 `receipt_verified=true` 后再下一步：① `s4_create` 新文件 `roundtrip.txt`，内容 `"V1\n"`（须带 `expected_version:null`）；② `s4_read` 拿 `sha256`；③ `s4_update`（带该 `expected_sha256`，内容 `"UPDATE_OK\n"`）；④ `s4_read` 拿新 `sha256`；⑤ `s4_append`（带该 `expected_sha256`，追加 `"APPEND_OK\n"`）；⑥ `s4_read` 回读；⑦ 故意用**过期的** `expected_sha256` 再 `s4_update` 一次，应得到失败回执 `S4_VERSION_CONFLICT` | 最终 `s4_read` 文本为 `UPDATE_OK\nAPPEND_OK\n`、`size=20`；磁盘核对 `Get-Content -Raw C:\OpenRemoteMCPSandbox\write\roundtrip.txt` 与 `Get-FileHash` 和工具给出的 `sha256` 一致；第 ⑦ 步失败但带签名回执（`receipt_verified=true`、`state=failed`）；历史目录新增记录（见 F） |
| **F** | 历史备份、恢复、紧急停止 | ① **历史**：`node src\file-executor\s4_history_cli.mjs list --history-dir "C:\ProgramData\OpenRemoteMCP\history"`（需管理员/对 history 有权限的会话），对上一步的文件 `show`、`verify`；② **恢复**：先 `s4_read` 取当前 `sha256`，再 `node src\file-executor\s4_history_cli.mjs restore --history-dir "C:\ProgramData\OpenRemoteMCP\history" --record <记录名> --expected-sha256 <当前sha> [--content]` 把内容恢复到历史版本（只允许恢复记录里原有的路径；若 `expected-sha256` 不符会被拒），再 `s4_read` 确认内容/哈希；③ **云端急停**：`relay-admin.mjs emergency-stop --on --relay $R` → `/health` 显示急停、`verify-deployment health` 非 ok、提交任务返回 `503 EMERGENCY_STOP` → `emergency-stop --off` → `health` 恢复 `ok:true`；④ **设备端急停**（管理员）：`powershell -File scripts\uninstall\emergency-stop.ps1` → JSON `ok:true`；`state\STOP` 存在、`runner.status.json` 为 `stopped_stop_file`、计划任务 Disabled、账户 Disabled、`verify-deployment device` 判离线；`resume.ps1` → `state:running`、任务启用、账户启用 → 等 ≤90 s → `verify-deployment device` 再次 `ok:true`；⑤ 吊销与恢复：`revoke-device` → 任务被拒/设备失联 → `register-device ... --reregister --public-key $DEV_PUB` → 再 `device` `ok:true` | 每条命令的 JSON `ok` 与预期状态一致；恢复后的文件内容 + SHA-256 与历史版本一致；急停/恢复前后用户其他文件未被触碰（可用预先记录的沙箱外无关文件哈希抽查） |

**验收未全部通过时**：不得说"部署完成"。按第 9 章排错；仍不通过按第 10 章停止并报告。

---

## 9. 故障处理（AI 可查阅的知识库）

完整知识库：**`docs/troubleshooting/troubleshooting.md`（T01–T20）**，每条包含：实际现象 / 可能原因 / 检查方法 /
修复方法 / 修复后验收 / 必须停止的条件。**处理流程固定为**：读对应条目 → 执行"检查"确认根因（不要凭症状猜）
→ 执行"修复" → 按该条目的"修复后验收"复核 → 若命中"必须停止的条件"立即停并报告。同一故障最多自主修复两次；
两次无效即停止并报告（附检查输出）。

| 症状 | 条目 |
|---|---|
| `/health` 200 但任务总失败 / `health` `ok:false` | T01 |
| `503 RELAY_DISABLED` / `WINDOW_NOT_CONFIGURED` / `WINDOW_CLOSED` / `EMERGENCY_STOP` | T02 |
| 设备注册成功但 `register-agent` 失败 | T03 |
| `DEVICE_NOT_ACTIVE` / `TASK_NOT_FOUND` | T04 |
| 任务其实没失败，被提前判死刑 | T05 |
| 设备一直不 `online` | T06 |
| 日志出现 `UNAUTHORIZED` / `REPLAY` / `DEVICE_REVOKED` / `CLOCK_ROLLBACK` | T07 |
| `S4_RECEIPT_INVALID` / `receipt_verified:false` | T08 |
| `429` 限流 / 预算错误码 | T09 |
| 重复写入 / 同文件多次成功 | T10 |
| 手机端或项目会话看不到连接器/工具 | T11 |
| `/mcp` 返回 HTTP 403 | T12 |
| 端点返回 `S4_WINDOW_CLOSED` 或 `S4_* 未配置` | T13 |
| `install-device.ps1` 失败 | T14 |
| `S4_PATH_OUTSIDE_ALLOWED_ROOTS` / `S4_SENSITIVE_PATH_BLOCKED` / `S4_PATH_TRAVERSAL_REJECTED` | T15 |
| 闭环测试出现 `S4_VERSION_CONFLICT` / `S4_ALREADY_EXISTS` | T16 |
| 写操作报 `S4_PATH_OUTSIDE_ALLOWED_WRITE_ROOTS`（读目录里却有该文件夹） | T17 |
| `verify-local.mjs` 或测试失败 | T18 |
| 重启后第一次请求失败 / 离线约一分钟 | T19 |
| 网页正常但手机拿不到回执 / 查到别的任务 | T20 |

---

## 10. 停止与回滚

### 10.1 停止手段速查（从轻到重）

| 目的 | 命令（仓库根目录；设备端需管理员） | 说明 |
|---|---|---|
| 云端熔断（保留数据，可恢复） | `node scripts/configure/relay-admin.mjs emergency-stop --on --relay $R` | 所有业务路由 `503 EMERGENCY_STOP`；`--off` 恢复 |
| 硬关闭中继 | `wrangler.toml` 设 `RELAY_ENABLED="no"` 并 `npx wrangler deploy --config src/relay/wrangler.toml` | 业务路由 `503 RELAY_DISABLED`，`/health` 仍可查 |
| 吊销身份 | `relay-admin.mjs revoke-device --device-id win-home-01 --relay $R` / `revoke-agent --agent-id my-agent-01 --relay $R` | 被吊销方立即失效；重新启用需 `--reregister` |
| 设备端急停 | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall\emergency-stop.ps1` | 写 `STOP` → 杀代理 → 禁用计划任务 → 禁用账户；不删任何用户数据 |
| 设备端恢复 | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall\resume.ps1` | 删除 `STOP` → 启用账户与计划任务 → 启动 |
| 卸载设备端 | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall\uninstall-device.ps1`（仅预览）→ 加 `-Confirm` 执行（删除 `<InstallDir>`；加 `-DeleteAccount` 才删账户） | 然后 `revoke-device` 并（可选）删除站点环境变量 |
| 彻底移除中继 | `npx wrangler delete --config src/relay/wrangler.toml` | 删除 Worker 及其 Durable Object 存储（任务、身份、审计）——不可恢复，执行前征得用户同意 |
| 停止 MCP 端点 | 在站点控制台取消发布/删除站点（用户操作），并从 ChatGPT 移除自定义连接器 | 之后助手无法再触达 |
| 撤销文件夹授权 | 收回沙箱/真实目录的 ACL：`icacls "<dir>" /remove "OpenRemoteMCPAgent"`（或把根从配置移除后重装） | 移除后设备对该目录彻底无权 |
| 清理测试资源 | 只删除你创建的合成内容：`C:\OpenRemoteMCPSandbox\*`、`secrets\`（仅在用户同意时）、`tests\.reports\` | **严禁删除用户业务文件、`history\` 里的旧版本（除非用户明确要求）** |

**回滚顺序建议**：云端急停 → 设备端急停 →（如需）吊销/卸载 → 撤销站点环境变量 → 向用户汇报。

### 10.2 必须停止并交给用户决定的条件

- 任何需要付费、添加支付方式、升级套餐的提示；或出现未预期的费用/账单告警。
- 用户账号不具备所需能力（SQLite DO、Sites、自定义连接器）且你无法用免费手段解决。
- 安全基线被要求放宽（让代理成为管理员、开放整盘/主目录、关闭验签/版本校验/历史/门禁/窗口）。
- 疑似密钥或个人信息泄露（例如误把密钥写进日志、贴进了对话或提交进了 git）。
- 无法确认的现象（文档与实现明显不一致、文件被未知修改、日志出现非你发起的请求）。
- 同一故障两次修复无效；或任何步骤可能触碰用户真实业务资料而用户没有明确同意。
- 需要改动仓库源码才能继续（超出部署代理职责）。

---

## 11. AI 执行行为约束（部署过程中自我检查）

1. **优先执行，而不是只给建议。** 每一步能自己跑的命令就自己跑；只有浏览器登录、UAC 提权、账号界面操作、
   安全/费用决策才交还用户。
2. **先检查现有环境，再动手。** 已装的不要重装；已存在的密钥不要覆盖；已运行的服务不要重启（除非排错需要）。
3. **复用成熟组件。** 只用本仓库提供的脚本与配置模板；不引入新的第三方依赖、不换部署平台、不"顺手升级"版本。
4. **独立任务尽量并行。** 只读检查可并行；有先后依赖的步骤（部署→注册→启用→验收）按顺序做。不要并行执行两个都会
   改 `wrangler.toml` 或都写 `secrets/` 的操作。
5. **不伪造。** 每条"通过"都要有可复核的真实输出；命令失败就写失败；跳过就写 `SKIPPED` 并写原因。
6. **不泄露隐私。** 不在报告里放私钥、口令、令牌、用户原始平台 ID（用指纹或只写"已配置"）、真实路径以外的
   个人信息；不把 `secrets/` 内容贴进对话。
7. **不擅自扩大权限。** 不加管理员、不扩盘、不把用户没说过的文件夹加进授权、不创建多余账户。
8. **不因困难关闭安全机制。** 被限流就等，被拒绝就查原因；绝不通过调大预算、清空保护列表、关闭验签来"通过"。
9. **耐心等待、按真实节拍。** 设备上线等 ~90 秒，任务完成按 30 秒节拍最多约 10 次；不要 1 秒一次地狂查。
10. **中文与英文版本等价。** 无论用户拿到哪一版，步骤与判据一致。
11. **达到验收标准即停止。** 不新增功能、不重构、不写额外"优化建议清单"，除非用户要求。

---

## 12. 最终报告模板（部署结束后按此交付，简洁、可核对）

```markdown
# Open Remote MCP 部署报告

- 版本：1.0.0-preview.1 ｜ 部署日期：<YYYY-MM-DD> ｜ 执行环境：<Windows 版本> / PowerShell <x> / Node <x>
- 结果：<全部完成 / 部分完成（列出被阻塞阶段及原因）>

## 环境识别表
| 项 | 值 |
|---|---|
| OS / PowerShell / Node / npm / wrangler | … |
| 代理（有/无） | … |
| 是否已有旧部署 | … |

## 各阶段结果
| 阶段 | 状态 | 证据（摘要/路径） |
|---|---|---|
| 0 基线与离线验收 | PASS/FAIL | tests/.reports/manifest.json：suites=14 passed=… failed=0；scan 0 findings |
| 1 密钥 | DONE | admin key_id=admin-1；公钥前 8 位=… |
| 2 中继部署 | DONE | $R = https://…workers.dev；首检三标志 … |
| 3 设备端安装 | DONE | device_id=win-home-01；runner_running=true；mode=read-write（仅合成沙箱） |
| 4 注册与启用 | DONE | register-device ok；register-agent ok；health ok |
| 5 端点与连接器 | DONE/BLOCKED | 站点 URL（可选）；工具数=11 |
| A 离线单元 | PASS | 8/8，passed=… |
| B 本地隔离 | PASS | 6/6，passed=… |
| C 公网与认证 | PASS | health ok；device online；ping ok；未签名=401；无身份 /mcp=403 |
| D MCP 只读 | PASS | list/read/search/batch_read 回执 receipt_verified=true；sha256=… |
| E 写闭环 | PASS | 最终内容 "UPDATE_OK\nAPPEND_OK\n"，size=20，sha256=…；过期 sha → VERSION_CONFLICT（带签名回执） |
| F 历史/恢复/急停 | PASS | history 记录数=…；restore 后 sha256=…；急停 on/off 均为 ok；device 恢复 online |

## 当前可用状态
- 中继：$R（RELAY_ENABLED=yes，窗口截止 <日期>）
- 设备：win-home-01（只读或读写：已授权文件夹由用户列出）
- 助手连接：<已连接/未连接>；可用工具：11 个

## 给用户的三件事
1. 在 ChatGPT 里这样用：…（示例提示语）
2. 要加文件夹：只把明确要开放的文件夹告诉我，我会按最小权限步骤更新
3. 随时可停：云端 `relay-admin emergency-stop --on`；设备端 `scripts\uninstall\emergency-stop.ps1`
```

**只有在 A–F 全部 `PASS` 且证据真实存在时**，才可以在报告里写"部署完成、可正常使用"。否则写"未完成"，
列出阻塞点、已做步骤、当前系统状态（有没有留下已部署的中继/账户/计划任务，方便用户决定保留或回滚）。
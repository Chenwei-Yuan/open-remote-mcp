# Open Remote MCP

**让您自己的 AI 助手安全访问您自己 Windows 电脑上的文件的自托管桥接服务 —— 无入站端口，全程签名回执。**

[![CI](https://github.com/Chenwei-Yuan/open-remote-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Chenwei-Yuan/open-remote-mcp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: Preview](https://img.shields.io/badge/status-preview-orange.svg)](CHANGELOG.md)

> **部署入口**
> - 🤖 **[English AI Deployment Guide — 交给你的执行型 AI](AI_DEPLOYMENT.md)**
> - 🀄 **[中文 AI 一键辅助部署指南 — 把这份任务书拖给你的执行型 AI](AI_DEPLOYMENT.zh-CN.md)**
>
> 这里的"一键"指：**把完整部署任务书交给具备本地终端执行能力的 AI**，由它自动完成环境检查、安装、配置
> 与验收；并不代表可以跳过只能由你本人完成的账号登录、授权与安全审批。

---

## 它解决什么问题？

云端的 AI 助手（ChatGPT、Claude 等）读不到你电脑里的文件。Open Remote MCP 为**你自己的**电脑补上这一步：

- 你的 AI 助手连接一个**只有你能用**的 MCP 端点；
- 端点连接一个**HTTPS 中继**（部署在你自己免费账户里的 Cloudflare Worker），中继维护一个持久化、带认证
  的任务队列；
- 你电脑上的 **Windows 设备代理**轮询中继，只在**你明确选定的文件夹**里执行**白名单内的结构化文件操作**，
  并对每一次成功和失败签名回执；
- 端点先校验设备签名，再把结果交给你的 AI 助手。

电脑不开任何入站端口；没有一个替你保管文件的第三方 SaaS 中间商；不提供 shell、终端、Python 或删除工具。

## 为什么选择自托管？

| 托管式"远程电脑"SaaS | Open Remote MCP |
|---|---|
| 你的文件要经过厂商服务 | 中继、密钥、任务数据都在**你自己的** Cloudflare 账户里 |
| 厂商决定代理能做什么 | 你选文件夹，默认只读，写目录需显式开启 |
| 日志留存不透明 | 自己掌控审计日志（仅元数据）与历史版本备份 |
| 能力很宽（shell、删除、GUI） | 刻意最小化：11 个文件工具，不支持删除/移动/重命名/shell/Python |
| 只能相信厂商的说法 | 可自行验证：Ed25519 请求签名、端到端签名回执、开源代码 |

## 实际支持的功能

| 能力 | 状态 |
|---|---|
| 在授权的读目录内读取 / 列目录 / 搜索 / 批量读取 | ✅ 已实现，离线测试通过 |
| 新建文件（绝不覆盖）、带版本校验的更新、追加 | ✅ 已实现，离线测试通过；写目录需显式开启 |
| 每次写入前把旧内容保存到受限历史目录 | ✅ |
| 历史记录命令行（list / show / verify / restore） | ✅（`src/file-executor/s4_history_cli.mjs`） |
| 成功**与**失败均带签名回执；中继验一次、端点再验一次 | ✅ |
| 设备在线状态 | ✅（`s4_device_status`） |
| 带显式 `task_id` 的任务查询；排队中可安全取消 | ✅ |
| 云端紧急停止、设备端紧急停止、吊销设备/代理身份、密钥轮换 | ✅ |
| 删除 / 移动 / 重命名 / shell / 终端 / Python / 任意 URL | ❌ **刻意不实现** |
| macOS / Linux 设备端、多设备、GUI 控制 | ❌ 不支持 |

## 系统架构

```mermaid
flowchart LR
    A["AI 助手<br/>(ChatGPT / MCP 客户端)"] -->|"HTTPS · 所有者身份"| B["MCP 端点<br/>(worker，11 个 s4_* 工具)"]
    B -->|"HTTPS · Ed25519 签名<br/>agent 角色"| C["HTTPS 中继<br/>(Cloudflare Worker + SQLite Durable Object)"]
    C -->|"任务 · 设备轮询"| D["Windows 设备代理<br/>(受限本地账户，<br/>计划任务守护进程)"]
    D -->|"仅白名单路径<br/>+ 版本校验 + 历史备份"| E["授权文件夹<br/>(读目录 / 写目录)"]
    E -->|"签名回执<br/>(S3-RCPT1 / S4-RCPT2)"| D
    D -->|"回执（Ed25519）"| C
    C -->|"任务状态 + 回执"| B
    B -->|"校验后的结果"| A
```

| 组件 | 路径 | 职责 |
|---|---|---|
| MCP 端点 | `src/mcp-server/` | 11 个 MCP 工具、所有者门禁、以代理身份签名调用中继、独立校验回执 |
| HTTPS 中继 | `src/relay/` | 签名 API、持久化任务队列与状态机、预算、审计、紧急停止 |
| 设备代理 | `src/device-agent/` | 轮询、校验、执行、签名、回执重试 |
| 文件执行器 | `src/file-executor/` | 路径约束、版本校验、原子写入、历史备份、审计 |
| 运维脚本 | `scripts/` | 密钥、中继管理、站点环境、Windows 安装/守护/卸载、部署验证、公开树扫描 |
| 测试 | `tests/` | 14 套离线测试（单元 + 集成，Miniflare/workerd，不访问公网） |

延伸阅读：[架构总览](docs/architecture/overview.md) · [通信协议](docs/architecture/protocol.md) ·
[文件操作](docs/architecture/file-operations.md) · [威胁模型](docs/security/threat-model.md) ·
[故障排查](docs/troubleshooting/troubleshooting.md)。

## AI 原生部署（AI-native Deployment）

你不需要先读懂所有文档，也不需要是程序员。理想流程：

1. 打开本仓库，下载源码（或 `git clone`）。
2. 把 **`AI_DEPLOYMENT.zh-CN.md`**（中文）或 **`AI_DEPLOYMENT.md`**（English）交给一个能在你电脑上执行
   命令的 AI（如 Codex、Claude Code，或任何具备本地终端能力的编程助手）。
3. AI 自动检查环境、安装依赖、生成密钥、部署中继与端点、安装设备端，并执行 A–F 分阶段验收。
4. 你只在必须由人参与的环节出现：登录 Cloudflare / ChatGPT 账号、确认允许访问的文件夹、为一次性设备
   安装提权，以及任何费用或安全决策（正常情况下不应产生费用）。
5. 之后就可以在你的 AI 助手（网页 / 手机）里读取，或在你主动开启写入后编辑你电脑上的文件。

任务书刻意写得很严格：禁止擅自购买付费资源、禁止默认开放整个磁盘、禁止为图省事关掉安全机制、要求用合成
测试文件、要求以**真实工具返回 + 验签回执 + 内容核对**为验收证据——AI 自评、代码写完或写了几份报告都不算通过。

## 快速开始（面向开发者）

```powershell
# 0. 前置：Node.js 20+（在 Node 22 上验证）、npm、Cloudflare 账号、具备自定义连接器能力的 ChatGPT 账号；
#    设备端要求 Windows 10/11 x64。
npm ci
node scripts/verify/verify-local.mjs        # 离线验收：可复现打包 + 产物校验 + 14 套测试
node scripts/verify/scan-public-tree.mjs    # 公开树 秘密 / 个人信息 扫描

# 1. 生成密钥
node scripts/configure/generate-keys.mjs --out-dir secrets

# 2. 编辑 src/relay/wrangler.toml（填 ADMIN_KEY_ID / ADMIN_PUBLIC_KEY；先保持 RELAY_ENABLED="no"），然后：
npx wrangler login
npx wrangler deploy --config src/relay/wrangler.toml

# 3. 安装设备端（管理员 PowerShell；先用只读 + 合成沙箱目录）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install\install-device.ps1 `
  -RelayUrl "https://<your-relay>.workers.dev" -DeviceId "win-home-01" `
  -ReadRoots "C:\OpenRemoteMCPSandbox\read" -WriteRoots ""

# 4. 在中继上注册身份、启用中继、验证
node scripts/configure/relay-admin.mjs register-device --relay "https://<your-relay>.workers.dev" --device-id win-home-01 --public-key <device_public_key_hex>
node scripts/configure/relay-admin.mjs register-agent  --relay "https://<your-relay>.workers.dev" --agent-id my-agent-01 --public-key <agent 公钥 hex>
#   把 src/relay/wrangler.toml 中 RELAY_ENABLED 改为 "yes" 并重新 deploy
node scripts/verify/verify-deployment.mjs all --relay "https://<your-relay>.workers.dev" `
  --agent-id my-agent-01 --agent-key-file secrets\agent-key.json `
  --device-id win-home-01 --device-public-key <device_public_key_hex> --dir "C:\OpenRemoteMCPSandbox\write"

# 5. 生成端点环境变量、发布 MCP 端点、连接你的助手（详见 docs/deployment/mcp-endpoint.md）
node scripts/configure/build-site-env.mjs --relay-url "https://<your-relay>.workers.dev" `
  --device-id win-home-01 --device-public-key <device_public_key_hex> `
  --owner-id "<平台用户 id>" --agent-id my-agent-01 --agent-key-file secrets\agent-key.json
```

完整指南：[中继](docs/deployment/cloudflare-relay.md) · [Windows 设备端](docs/deployment/windows.md) ·
[MCP 端点与连接器](docs/deployment/mcp-endpoint.md)。或者直接让 AI 按 `AI_DEPLOYMENT.zh-CN.md` 完成。

## 安全边界（简版）

- **默认拒绝、默认只读。** 不传写目录时设备就是只读的。不存在删除、移动、重命名、shell、终端、Python 或
  任意 URL 工具。
- **电脑上的最小权限。** 代理以专用非管理员本地账户通过计划任务运行；程序与 DPAPI 加密的设备密钥对它只读。
- **全程签名。** 请求 Ed25519 签名；结果带设备签名回执并被校验两次；超时不等于写入失败，必须用同一个
  `task_id` 查询。
- **应用层限制不等同于操作系统级绝对隔离。** 放入重要资料前请阅读 [SECURITY.md](SECURITY.md) 与
  [威胁模型](docs/security/threat-model.md)。
- **所有者是你。** MCP 端点只响应你的平台身份；中继只响应你的密钥。

## 免费资源——条件与如实说明

- 目标技术栈对**免费额度友好**：1 个 Cloudflare Worker + 1 个 SQLite Durable Object，以及一个私有 ChatGPT
  Sites 端点（取决于你的套餐/客户端是否提供）。配置脚本给出保守的默认日预算（`DAILY_TOTAL 8000`、
  `PER_MINUTE_TOTAL 60`、约 30 秒轮询）。
- **不宣称任何第三方服务永久免费。** 免费额度、免费计划资格（例如 SQLite Durable Objects、自定义连接器
  / 开发者模式）与定价由 Cloudflare / OpenAI 决定并可能变化，请以你账户对应的当前官方文档与条款为准。
- 部署任务书禁止 AI 擅自购买服务器、开通付费 API 或升级会员；遇到需要付费的步骤必须停下问你。

## 已验证平台

| 部分 | 验证环境 |
|---|---|
| 设备端 | Windows 10/11 x64，Windows PowerShell 5.1+，Node.js 22 LTS |
| 中继 | Cloudflare Workers + SQLite Durable Objects（离线测试使用 Miniflare `4.20260730.0`） |
| MCP 端点 | Worker 包经 workerd/Miniflare 校验；实际托管环境：私有 ChatGPT Sites |
| AI 助手 | ChatGPT 网页 + 手机 + 项目会话（自定义连接器）；其他 MCP 客户端未测试 |

## 当前版本与已知限制

- **版本 `1.0.0-preview.2`（Preview 预览版）。** 从干净副本出发，离线验收、本地端到端（真实本地 HTTP 中继 +
  真实设备代理 + 验签回执）及运维工具测试全部通过。公网验收（`AI_DEPLOYMENT.zh-CN.md` 第 7 章 C–F 阶段）
  需要你在自己的账号上执行；维护者私下的生产部署证据不随仓库发布。
- 设备端仅支持 Windows；每个端点配置为单所有者 + 单设备。
- ChatGPT Sites 会注入本端点依赖的所有者身份请求头；其他托管方式未验证。
- ChatGPT 网页端、手机端、项目会话的工具可见性可能不同——每个会话都要单独启用连接器。
- 无病毒扫描 / 数据防泄漏；文件内容中的提示注入是真实风险（把工具输出当作数据看待）。
- 未经第三方安全审计。

## 目录结构

```
open-remote-mcp/
├── README.md / README.zh-CN.md
├── AI_DEPLOYMENT.md / AI_DEPLOYMENT.zh-CN.md   ← 交给你的 AI
├── LICENSE  SECURITY.md  CHANGELOG.md
├── src/
│   ├── mcp-server/      MCP 端点 worker（源码、打包器、产物校验、构建产物、hosting.json）
│   ├── relay/           HTTPS 中继 Worker + 协议/任务模式/状态机/预算模块 + wrangler.toml
│   ├── device-agent/    Windows 设备代理 + DPAPI 身份 CLI
│   ├── file-executor/   默认拒绝的文件执行器 + 历史 CLI + stdin CLI
├── scripts/
│   ├── configure/       generate-keys、build-site-env、relay-admin
│   ├── install/         install-device.ps1、device-runner.ps1
│   ├── verify/          verify-local、verify-deployment、scan-public-tree
│   ├── uninstall/       emergency-stop、resume、uninstall-device
│   └── lib/             relay-client（签名 + 回执校验）
├── examples/            仅含占位符的配置模板
├── tests/               unit/ + integration/（14 套，run-all.mjs）
├── docs/                architecture/、deployment/、troubleshooting/、security/
└── .github/workflows/   ci.yml（windows-latest，Node 22：scan + verify-local）
```

协议模块放在 `src/relay/`（`protocol.mjs`、`s4_task_schema.mjs`、`state_machine.mjs`、`budget_rules.mjs`），
由 MCP 端点和设备代理直接导入——不单独设 `src/protocol/` 目录，避免同一逻辑维护两份。

## 许可证、来源声明与无关联声明

- **许可证：** [MIT](LICENSE) —— 仓库内全部代码均为版权人原创；未内嵌任何第三方源码；依赖许可证全部为宽松
  许可（[审查记录](docs/security/license-review.md)）。
- **来源：** 由私有运行原型干净导出（不含私有 Git 历史、凭据、个人路径或生产标识）。
- **无关联声明：** Open Remote MCP 是独立项目，与 Desktop Commander / *Remote Desktop Commander*、OpenAI、
  ChatGPT、Cloudflare 或任何其他第三方项目与平台**没有关联、合作或背书关系**。GitHub 上存在一个无关的
  同名第三方仓库，详见[名称核查](docs/security/license-review.md#5-name-check-and-non-affiliation-checked-2026-12-22)。
- **安全报告：** 请按 [SECURITY.md](SECURITY.md) 私下报告，不要开公开 issue。
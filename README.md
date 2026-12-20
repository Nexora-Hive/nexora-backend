# Nexora Backend 双版本试验

Nexora 自研后端的独立双版本实现：**Node.js 版**与 **Rust 版**。两套程序接口一致、各自独立运行，全部模型与对话请求都转到同一个 **Nexora 自研引擎**（OpenAI 兼容接口，如 llama.cpp / `llama-server`）。

> 当前为本地测试 / GitHub 预发布阶段，**尚未上线**，不会影响现有 `nexora-cloud` Cloudflare Worker 与 `api.nexora-ai.top`。

## 目录

- `node/` — Node.js 22+ 零依赖后端（内置 `node:sqlite`，单文件 SQLite 数据库）
- `rust/` — Rust 后端（axum + reqwest + redb，单文件 redb 数据库，原生单文件可执行）
- `shared/conformance.mjs` — 两套后端共用的一致性测试脚本（44 项功能检查 + 7 项重启持久化检查）
- `shared/mock-engine.mjs` — 离线 / CI 用的 OpenAI 兼容假引擎
- `schema.sql` — Node 版 SQLite 表结构
- `config.example.env` — 环境变量示例
- `.github/workflows/release.yml` — GitHub Release 多平台构建（Windows / Linux / macOS arm64 / macOS x64）

## 接口与引擎

两套后端共用同一份接口契约，兼容 Nexora Hub 客户端的账号、设备与对话调用方式：

| 接口 | 说明 |
| --- | --- |
| `GET /api/health` | 服务、引擎连通性、数据库文件信息 |
| `GET /api/version` | 后端版本与引擎地址 |
| `POST /api/auth/register` | 注册并签发 `nx1.` 会话令牌 |
| `POST /api/auth/login` | 登录 |
| `POST /api/auth/logout` | 退出（无状态令牌） |
| `GET /api/auth/me` | 当前用户 |
| `GET /api/auth/status` | 当前登录状态 |
| `GET/POST /api/devices` | 设备列表 / 注册或更新设备 |
| `POST /api/devices/command` | 向同账号另一台设备投递指令 |
| `GET /api/devices/commands?deviceId=...` | 设备取走并消费待执行指令（最多 20 条） |
| `GET /v1/models` | 从引擎 `/models` 获取模型列表（需 `X-Nexora-*` 签名） |
| `POST /v1/chat/completions` | 直通引擎 `/chat/completions`，支持流式 SSE 与非流式 JSON |
| `POST /api/chat/stream` | 与客户端兼容的流式入口，强制 `stream: true` |
| `POST /api/ai-test` | 引擎连通性测试 |
| `POST /v1/audio/transcriptions` | 当前返回 `501 not_supported`（引擎未提供转写） |

所有 `/v1/*` 与 `/api/chat/stream`、`/api/ai-test` 请求沿用现有客户端签名协议：

- `Authorization: Bearer <NEXORA_API_KEYS 中的任一 Key>`
- `X-Nexora-Ts`、`X-Nexora-Device`（`nx-` + 24 位十六进制）、`X-Nexora-Sign`
- 签名内容：`{ts}:{METHOD}:{pathname}:{device}` 的 HMAC-SHA256，时间误差 ±600 秒

对话请求会原样携带 `model / messages / temperature / max_tokens / stream` 等字段转发给引擎；若设置 `NEXORA_ENGINE_MODEL`，则统一改写为该模型名。响应头会附带 `X-Nexora-Route: nexora-engine` 与 `X-Nexora-Engine-Model`；非流式 JSON 会附加 `nexora_route` 与 `nexora_engine_model` 字段，便于确认请求确实走了自研引擎而不是假后端。

> 测试版暂未实现客户端更新、下载清单、静态资源与语音转写等外围接口，不会伪造成功响应。

## 快速开始

先准备一个 OpenAI 兼容的自研引擎（默认 `http://127.0.0.1:8083/v1`），例如：

```powershell
& "D:\NexoraTrain\llama_full\llama-server.exe" `
  -m "D:\NexoraTrain\gguf\nexora-1.5b-q4.gguf" `
  --host 127.0.0.1 --port 8083 --alias nexora-engine `
  -c 2048 -ngl 0 -t 4
```

### Node.js 版（Node 22.5+，零 npm 依赖）

```powershell
cd node
node server.mjs --host 127.0.0.1 --port 8787 `
  --db ..\data\nexora-node.sqlite3 `
  --engine http://127.0.0.1:8083/v1
```

首次启动建议设置正式密钥：

```powershell
$env:NEXORA_SIGN_SECRET = "换成一串足够长的随机字符串"
$env:NEXORA_API_KEYS   = "nexora-local-2026,nexora-local"
```

### Rust 版（预编译 Windows 可执行约 1.7 MB，仅依赖系统 DLL）

```powershell
.\nexora-backend-rust.exe --host 127.0.0.1 --port 8788 `
  --db ..\data\nexora-rust.redb `
  --engine http://127.0.0.1:8083/v1
```

本地从源码构建：

```powershell
cd rust
cargo build --release --locked
# Windows 目标产物：rust\target\release\nexora-backend-rust.exe
```

## 配置

命令行参数优先于同名环境变量：

| 环境变量 / 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `NEXORA_HOST` / `--host` | `127.0.0.1` | 监听地址 |
| `NEXORA_PORT` / `--port` | `8787` | 监听端口 |
| `NEXORA_DB_PATH` / `--db` | Node: `data/nexora-node.sqlite3`；Rust: `data/nexora-rust.redb` | 各版本独立数据库文件 |
| `NEXORA_ENGINE_URL` / `--engine` | `http://127.0.0.1:8083/v1` | 自研引擎地址（可不带 `/v1`，程序会自动补全） |
| `NEXORA_ENGINE_API_KEY` | 空 | 引擎需要鉴权时填 Bearer Key |
| `NEXORA_ENGINE_MODEL` / `--engine-model` | 空 | 可选；强制把所有对话请求映射到该模型名，不填则透传客户端请求的模型名（llama-server 单模型模式会忽略不存在的别名） |
| `NEXORA_SIGN_SECRET` | `dev-insecure-sign-secret-change-me` | 会话令牌与请求签名密钥；**本地测试可默认，对外使用前必须设置** |
| `NEXORA_API_KEYS` | `nexora-local-2026,nexora-local` | 允许的 `/v1` Bearer Key，逗号分隔 |

## 数据库文件

两个版本各自使用**独立的单文件数据库**，互不共享，也不与 Cloudflare D1 混用：

- **Node.js 版**：SQLite 文件（默认 `data/nexora-node.sqlite3`），表结构见 `schema.sql`：
  - `users(username, salt, hash, plan, created_at)`
  - `devices(username, device_id, name, platform, version, created_at, last_seen)`
  - `commands(id, username, target_device, body, created_at)`
  - 密码使用 PBKDF2-HMAC-SHA256 / 100,000 次（与现有 Worker 算法兼容）
- **Rust 版**：redb 单文件数据库（默认 `data/nexora-rust.redb`），内部表 `users / devices / commands`，逻辑字段与 SQLite 版一致，不依赖 SQLite 动态库，也不需要 C 编译器或额外运行库。

分开存放的原因：两个版本同时启动时不会争抢同一个文件，也方便分别做重启持久化与损坏隔离测试。

## 一致性测试

`shared/conformance.mjs` 可以对任意一个后端实例执行同一套检查，覆盖：健康检查与引擎在线、数据库文件存在且非空、鉴权、注册/重复注册/错误密码/登录/me/status、设备上线与排序、指令投递与一次性消费、非法 JSON/空消息/未签名请求、非流式对话、流式 SSE、`/api/chat/stream`、`/api/ai-test`。

```powershell
# 先启动后端，然后：
node shared\conformance.mjs --base http://127.0.0.1:8787 --phase 1 `
  --state test-data\state.json --out test-data\node-phase1.json `
  --label node --api-key nexora-local-2026 --sign-secret test-sign-secret

# 停掉进程、用同一个 --db 重启，再跑重启持久化检查：
node shared\conformance.mjs --base http://127.0.0.1:8787 --phase 2 `
  --state test-data\state.json --out test-data\node-phase2.json `
  --label node --api-key nexora-local-2026 --sign-secret test-sign-secret
```

本次本机验收结果（2026-12-21，通过真实 `llama-server.exe` 加载 `nexora-1.5b-q4.gguf`，别名 `nexora-test`）：

- **Node.js 版**：44/44 功能检查通过；重启后 7/7 持久化检查通过
- **Rust 版**：44/44 功能检查通过；重启后 7/7 持久化检查通过
- Node 数据库：`node.sqlite3`（SQLite，PBKDF2 与现有 Worker 同算法）；Rust 数据库：`rust.redb`（1.59 MB 左右单文件）
- Rust Windows 可执行约 1.7 MB，导入表仅含系统 DLL（`KERNEL32/ADVAPI32/bcrypt/ws2_32/UCRT`），不依赖 MinGW 运行库
- 多平台：本机已通过 `cargo check --locked --target` 交叉编译检查 `x86_64-unknown-linux-gnu`、`aarch64-apple-darwin`、`x86_64-apple-darwin`；GitHub Actions 原生矩阵负责真正构建并发布 `windows-x64 / linux-x64 / macos-arm64 / macos-x64`（见 `.github/workflows/release.yml`）

离线 / CI 也可以使用内置假引擎：

```powershell
node shared\mock-engine.mjs --port 18700
node node\server.mjs --port 18710 --db test-data\mock.sqlite3 --engine http://127.0.0.1:18700/v1
```

## 发布

- 仓库：`Nexora-Hive/nexora-backend`
- 预发布版本由 `.release-trigger` 触发：推送到 `main` 且修改该文件时，GitHub Actions 自动构建 4 个平台 Rust 产物、打包 Node 源码 zip，并发布为 Prerelease
- 不上传任何生产密钥，不部署 Cloudflare Worker / DNS / 服务器

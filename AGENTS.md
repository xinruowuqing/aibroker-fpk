# AGENTS.md — 开发指南（AI / 协作者必读）

本文件记录项目约定、踩坑记录和发布流程。改代码前先读这里，能省掉大量重复排查。

## 项目是什么

飞牛 fnOS 上的 FPK 应用「AI 授权终端」：两层鉴权的 root 命令代理 + 管理员网页终端。

- **MCP 身份密钥**（长期，存 `mcp_identity.json`）：只用于连接 `/mcp`，**单独拿着不能执行命令**。
- **临时授权码**（短期，存 `tokens.json` 且只存哈希）：`exec_command` 必须用 `auth_code` 参数携带。
- **自动下发开关**（存 `settings.json`，默认关）：开启后 `auth_code` 可省略，服务端每次调用生成一次性内存令牌，不落盘、不进列表，审计标记为 `auto`。
- **REST 接口已删除**，只保留 MCP。别再把 `/api/exec` 加回来。
- 网页终端只有管理员会话可用；AI 凭证访问 `/terminal` 返回 401。

## 铁律（违反会直接出线上问题）

1. **`appname` 永远是 `aibroker`，入口 ID 永远是 `aibroker.Application`（大小写必须一致）**。
   fnOS 安装前校验要求 service name 以 appname 为前缀。曾把入口写成 `AIBroker.Application`，安装直接报「应用包不符合系统要求」。改中文名只改 `manifest.display_name` 和 `app/ui/config` 的 `title`，**不要动 appname 和入口 ID**。
2. **版本号要在三处同步**：`build.py` 的 `VERSION`、`src/config.go` 的 `appVersion` fallback、README。改完重新构建。同版本 FPK 不能作为升级安装，必须先卸载旧版。
3. **不要用 `fnpack build` 打包**：Windows 文件系统无法保存 POSIX 执行位，skill 的源码校验会拒绝 `cmd/*`。`build.py` 直接在 tar 头里写 mode 和 `manifest.checksum`，再用 `fpk.py inspect` 校验最终 FPK。
4. **参考工程 `agent2api-fpk/tools/fnpack.exe` 的哈希不匹配官方 pin 值**，不要复用。若真的需要 fnpack，先校验 `d7af4bd7...`（windows）或 `54b97fa7...`（linux）。
5. **含原生 ELF 的包不能用 `platform=all`**：amd64 包 `platform=x86`，arm64 包 `platform=arm`；用 `fpk.py inspect --target-arch` 逐个验证。
6. **不要把任何令牌、身份密钥、管理员口令写进仓库或日志**。落盘文件权限 0600，审计只写 token ID / 命令 / 退出码。自动下发的令牌只在内存里。
7. **终端、管理接口都要 Origin 校验**；全局 `input:focus` 会给输入框加蓝框，登录框用 `.authfield input:focus{outline:none}` 覆盖（注意选择器优先级）。

## 目录与职责

```
src/                 Go 后端（main/auth/store/exec/httpapi/mcp/terminal）
  web/               go:embed 内嵌前端（xterm.js + HTML/CSS/JS）
  server_test.go     两层鉴权、分页、密钥轮换测试
vendor/              gorilla/websocket，已固化
template/            FPK 骨架（manifest/cmd/config/wizard/app/ui）
assets/ICON.PNG      图标源（Pillow 生成 64/256）
overlays/{amd64,arm64}/  各架构静态二进制
build.py             一键构建
mockup/ui-preview.html   独立 UI 预览页（改版先用它渲染确认）
dist/                成品（gitignored，放 GitHub Release）
```

改依赖：`go mod tidy && go mod vendor`，vendor 必须提交，保证离线构建。

## 构建与验证

前置：Python 3.9+（Pillow）、Go 1.25（通过环境变量 `GO_EXE` 指定，或加入 PATH）、Git Bash（bash -n 预检）、FPK skill（环境变量 `FPK_SKILL_DIR`）。

```bash
python build.py            # 完整构建
python build.py --skip-go  # 只重新打包
go test ./...
node --check src/web/app.js && node --check src/web/term.js
```

构建脚本会交叉编译 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64|arm64`，检查 ELF `e_machine`（62/183），生成图标、统一 LF、校验 JSON 和 `bash -n`，再写 tar 执行位与 checksum，最后 `fpk.py inspect`。**任何一步失败都不要跳过 inspect**。

## UI 改动流程（用户偏好）

用户会先看渲染图再决定，不要直接改产品代码。

1. 改 `mockup/ui-preview.html`（独立静态页，不依赖后端）。
2. `python -m http.server 8123` 起本地服务，用浏览器打开截图。
3. 亮色和暗色都要截，用户确认后再改 `src/web/`。
4. 改完产品代码也要本地跑一遍真实页面验证（Go 二进制可在本机 Windows 跑，只是没有 PTY、终端会显示"已断开"，属正常）。

已踩过的 UI 坑：
- xterm.js 自带右侧滚动条：用 `.termbody .xterm-viewport{overflow-y:hidden !important}` 隐藏。
- 断线重连提示会刷屏：只写状态栏，不要 `term.writeln`。
- 登录页用户只要去掉**聚焦蓝框**，输入框外壳和锁图标要保留。
- 终端页标题栏按钮组已按用户要求移除，别再加回来。

## 真机与接口

- 真机测试：局域网内 x86 与 ARM 各一台（fnOS ≥ 1.2.x），地址不写入仓库；用 MCP 验证时密钥只放 ZCode 用户配置 `~/.zcode/cli/config.json` 的 `mcp.servers.fnos-root`，换设备同步改 URL 和密钥。
- MCP 端点：`/mcp`，Streamable HTTP，POST-only（GET 405，DELETE 204），兼容 2025-06-18 / 2025-03-26 / 2024-11-05。
- 管理接口（均需管理员会话）：`/admin/status`、`/admin/stats`、`/admin/tokens`、`/admin/audit`、`/admin/mcp-key`、`/admin/mcp-key/regenerate`、`/admin/settings`。
- 飞牛应用数据目录：`/vol1/@appdata/aibroker/`，日志 `info.log` / `audit.jsonl`。
- 用 MCP 做真机验证时注意：身份密钥在 ZCode 用户配置 `~/.zcode/cli/config.json` 的 `mcp.servers.fnos-root`；换设备要同步改 URL 和密钥。
- **fnConnect 网关行为（实测 1.2.x）**：第三方应用以 `<子域>.<FN_ID>.5ddd.com:<动态端口>` 暴露，走公网中继（Cloudflare）；局域网内访问同一域名时流量经 NAT 回环仍过网关。网关转发到应用时**改写 Host 为内网地址、不携带任何 X-Forwarded-头**，应用无法从请求头区分内外网；映射端口**每次重连都会变**。因此 Origin 校验不能只比对 Host，应用内已实现：管理员白名单（设置页，条目 `域名:*` 通配端口）+ 代理链放行层，放行/拒绝均记 info.log。排查登录问题先看 info.log 的 Origin/Host/IP 三元组。
- 仓库内不要出现真实设备域名（5ddd.com 子域）、内网 IP、令牌；示例统一用 `*.example.fnconnect.com` / RFC5737 地址。

## 发布

- GitHub：`xinruowuqing/aibroker-fpk`（public）。
- 源码 push 到 `main`；`.fpk` 和 `SHA256SUMS.txt` 放 GitHub Release，不进仓库。
- 本机没有 `gh` CLI，用 `git credential fill` 触发 Windows 凭据管理器弹窗登录，再用 GitHub API 建仓库/Release；不要把 token 打印或写文件。
- 创建 Release 用 UTF-8 JSON 文件 + `curl --data-binary @file`，直接在命令行传中文会因 Shell 编码导致 400。

## 常见故障定位

- 「应用包不符合系统要求」→ 先查入口 ID 是否以 appname 为前缀（大小写），再查 `os_min_version` 和架构包是否选对。
- 安装任务失败但日志无原因 → 对比已知可用包的 manifest 字段和 tar 目录条目。
- MCP「协议协商失败」→ 多数是 401（身份密钥错/被轮换），先用 curl 直接 POST `/mcp` 看状态码。
- 工具返回 `auth_code` 错误 → 临时码无效/过期/次数用尽/已吊销；自动下发开启时不会用无效码回退。
- 版本显示不对 → `appVersion` 没跟 `VERSION` 同步；现在读 `TRIM_APPVER`，fallback 也要改。

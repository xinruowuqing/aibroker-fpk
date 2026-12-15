# AI 授权终端 — fnOS FPK

![AI 授权终端](assets/promo.png)

一个运行在飞牛 fnOS 上的**两层鉴权 root 命令代理**，附带**管理员网页终端**。

- **给 AI 用**：MCP 连接用长期**身份密钥**，真正执行命令时再额外传短期**临时授权码**。AI 永远接触不到 root 密码——应用自身以 root 运行，在本机直接执行。
- **给自己用**：在飞牛网页里登录管理员，打开内置 Terminal（xterm.js + PTY），直接敲命令，不用 SSH。

> ⚠️ 临时授权码 **等同于完整 root shell**。请只给局域网内可信的 AI 客户端，设置短 TTL / 使用次数，用完立即吊销。**不要把服务端口映射到公网**。

## 两层鉴权

```
AI 客户端 ──Bearer <MCP 身份密钥>──> /mcp ──> 建立连接（不能执行命令）
                                     │
                                     └─ tools/call { command, auth_code: <临时授权码> }
                                                          │
                                                          └─> /bin/sh -c (root)
```

- **MCP 身份密钥（长期）**：应用启动时自动生成，在「使用说明」页查看/复制/重新生成。只用于 MCP 传输层认证，**单独拿着它无法执行任何命令**。重新生成后旧密钥立即失效。
- **临时授权码（短期）**：在「授权码」页生成，带 TTL / 最大使用次数 / 可吊销。默认手动模式下，每次 `exec_command` 必须带上，服务端校验通过并消耗一次才执行。开启自动下发后可省略此参数。
- 这样轮换临时授权码不需要改 AI 客户端配置；身份密钥泄露也拿不到 root 能力。
- **只提供 MCP**，不再提供 REST 执行接口。

## 安全设计

- 应用声明 `run-as=root`，但**不保存任何 SSH 账号或密码**，不修改 sshd 配置，不开 root SSH 登录。
- 临时授权码只以 SHA-256 哈希落盘（`$TRIM_PKGVAR/state/tokens.json`，0600），明文只在生成时显示一次。
- 管理员口令用 PBKDF2-HMAC-SHA256（12 万次迭代）加盐哈希保存，不存明文。
- 审计记录只写 token ID、命令、退出码、耗时，不写口令或授权码。
- 网页终端只有管理员会话能打开；AI 令牌访问 `/terminal` 会被拒绝（401）。
- MCP/网页入口都做 Origin 校验，缓解 DNS rebinding / CSRF。

## 目录结构

```
aibroker-fpk/
├── src/                    Go 源码（main/auth/store/exec/httpapi/mcp/terminal）
│   ├── web/                内嵌前端（xterm.js、面板 HTML/CSS/JS）
│   ├── LICENSE-creack-pty.txt
│   └── server_test.go      Go 单测
├── vendor/                 gorilla/websocket（已固化，离线可构建）
├── assets/ICON.PNG         图标源
├── template/               FPK 骨架（manifest / cmd / config / wizard / app/ui）
├── overlays/{amd64,arm64}/ 各架构静态二进制（构建时生成）
├── build.py                一键构建
├── dist/                   成品 FPK + SHA256SUMS.txt
└── THIRD_PARTY_LICENSES.md
```

## 构建

前置：Python 3.9+ 且装了 Pillow、Go 1.25（通过环境变量 `GO_EXE` 指定路径，或加入 PATH）、Git Bash（用于 `bash -n` 预检）、FPK skill（环境变量 `FPK_SKILL_DIR`）。

```bash
python build.py            # 完整构建：Go 双架构交叉编译 -> FPK -> inspect
python build.py --skip-go  # 只重新打包（复用已有二进制）
```

产物：

```
dist/aibroker-1.1.14-fnos-amd64.fpk
dist/aibroker-1.1.14-fnos-arm64.fpk
dist/SHA256SUMS.txt
```

构建脚本用 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64|arm64` 编译静态 ELF，直接读 ELF 头核对 `e_machine`（62/183），生成图标，统一 LF，校验 JSON 与 `bash -n`，显式写入 tar 执行位与 `manifest.checksum`，最后调用 fnOS FPK skill 的 `fpk.py inspect --target-arch` 审计。

> 为什么不用 `fnpack build`：Windows 文件系统无法保存 POSIX 执行位，skill 的源码校验会拒绝 `cmd/*`。因此构建脚本直接在 tar 头里写入正确 mode，再用 skill 的 inspector 对最终 FPK 做同样的校验。

改版本：修改 `build.py` 里的 `VERSION` 和 `src/config.go` 的 fallback，重新构建。同版本 FPK 不能作为升级安装，需先卸载旧版。

## 安装到飞牛

1. 飞牛应用中心 → 手动安装 → 选择对应架构的 `.fpk`（x86 机器用 `amd64`，ARM 机器用 `arm64`）。
2. 安装时选择端口，默认 `3078`。
3. 启动应用，打开应用面板（或浏览器访问 `http://<飞牛IP>:3078`）。
4. 首次打开会要求设置**管理员口令**（至少 8 位）——这是你自己用的，和给 AI 的凭证完全分开。

## 使用

### 自己用：网页终端

点侧栏「终端」进入，登录后就是交互式 `/bin/bash -l`，支持颜色、vim、方向键、窗口自适应。标题栏按钮：`⟳` 重连、`↗` 弹出独立窗口、`─` 最小化、`□` 最大化、`✕` 关闭。终端仅管理员会话可用，AI 令牌无法访问。

### 给 AI 用

1. 打开「使用说明」页，复制已经填好身份密钥的 MCP 配置（身份密钥自动生成，可重新生成，旧的立即失效）。
2. 到「授权码」页生成短期授权码（备注、TTL、使用次数；留空 = 不限次数）。
3. AI 调用 `exec_command` 时必须带：

```json
{
  "name": "exec_command",
  "arguments": {
    "command": "uptime",
    "auth_code": "面板生成的临时授权码",
    "timeout": 30
  }
}
```

MCP 端点：`http://<飞牛IP>:3078/mcp`，Transport 为 **Streamable HTTP**，header `Authorization: Bearer <MCP 身份密钥>`。协议兼容 2025-06-18 / 2025-03-26 / 2024-11-05，`/mcp` 只提供 POST（GET 405，DELETE 204）。

### AI 如何判断当前传参方式（1.1.14 起）

初始化 `instructions`、`exec_command` 描述和参数说明会明确当前 `manual` / `auto` 模式，并给出对应示例。身份密钥始终用于连接请求头；用户提供的临时授权码只作为 `auth_code` 字符串参数，不能当作连接密钥，也不要拼进 shell 命令。用户已给过授权码时，直接使用原码，不要重复索取。

不确定当前模式、管理员切换了开关或遇到授权错误时，先调用只读工具：

```json
{
  "name": "get_connection_info",
  "arguments": {}
}
```

它返回实时的 `auth_mode`、`auth_code_required`、`argument_example` 和执行环境，不执行 shell、不消耗授权次数、不返回任何密钥。手动模式的 `exec_command` 参数为 `{"command":"uptime","auth_code":"<用户提供的临时授权码>"}`；自动模式为 `{"command":"uptime"}`，省略 `auth_code`，不要传 `null`。使用客户端工具接口时直接传参数对象；自行构造 JSON-RPC 时，将它放入 `params.arguments`，不要再次编码为字符串。

授权失败仍使用 MCP `isError` 返回，文本内容为 JSON，包含 `error_code`、当前模式、是否执行和修正提示：`AUTH_CODE_REQUIRED` 表示未传授权码，`AUTH_CODE_INVALID` 表示传入的码无效，`IDENTITY_KEY_AS_AUTH_CODE` 表示误传了连接密钥，`AUTH_STATE_UNAVAILABLE` 表示授权状态写盘失败。所有这些情况均不执行命令；自动模式下显式传入无效码仍然拒绝，AI 不应自动删除无效码以重试。

升级后请重新连接 MCP，刷新客户端缓存的初始化说明和工具列表。运行中切换模式后可用 `get_connection_info` 查询实时状态；若客户端仍按旧 schema 校验参数，也需重新连接。

**自动下发授权码（默认关闭）**：在「授权码」页可开启。开启后 AI 调用 `exec_command` 可省略 `auth_code`，服务端每次调用自动生成一枚**一次性内存令牌**并使用——它不写入 `tokens.json`，不出现在授权码列表、不计入统计，但会记入审计（token ID 以 `auto-` 开头，来源标记为"自动下发"）。传了无效的 `auth_code` 仍会报错，不会静默回退到自动下发。关闭后立即恢复为必须提供 `auth_code`。

⚠️ 开启后，MCP 身份密钥实际等同于 root 权限（任何持有它的客户端都能直接执行命令），请仅在可信局域网并确保密钥不泄露时开启。

管理界面五个视图：概览（统计 + 分页列表）、授权码（生成/搜索/筛选/分页）、终端、审计（搜索/筛选/导出 CSV/分页）、使用说明（身份密钥与接入配置）。默认亮色，右上角可切暗色并记住选择。

管理端数据接口：`GET /admin/stats`、`GET /admin/tokens?page=&page_size=&q=&status=`、`GET /admin/audit?page=&page_size=&q=&result=`、`GET /admin/mcp-key`、`POST /admin/mcp-key/regenerate`，均需管理员会话。

## 排错

- **MCP 连接报 401**：身份密钥被重新生成过 → 回「使用说明」页复制最新配置更新 AI 客户端。
- **工具返回 auth_code 错误**：临时授权码无效、过期、次数用尽或已吊销 → 重新生成，让 AI 用新码调用。
- **403**：请求 Origin 与访问地址不一致 → 从面板给出的地址访问，别跨站调用。
- **终端连不上**：先登录管理员；终端需要 Cookie 会话，不是授权码。
- **查日志**：应用数据目录下的 `info.log` 和 `audit.jsonl`（一般为 `/vol1/@appdata/aibroker/`）。

## 测试

```bash
go test ./...
```

覆盖 token 生命周期、管理员初始化与会话、MCP 身份密钥轮换、两层鉴权、临时授权码强制校验、次数限制、分页统计、静态资源与终端鉴权隔离。Linux 终端的 PTY 转发逻辑在交叉编译阶段验证可编译，运行时需在真机上验证。

## 许可证

本项目自身代码为 MIT。第三方组件的许可证随工程附带，详见 [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)。

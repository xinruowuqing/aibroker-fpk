项目调研记录（2026-12-14）

检查基线为 main 的 e62480d。检查覆盖 Go 鉴权、MCP、命令执行、存储、Linux PTY、嵌入前端、FPK 构建脚本及安装模板。以下结论来自源码审阅、本机检查，以及 2026-12-14 对已运行 1.1.13 的 x86 fnOS 设备所做的只读检查。本次检查未执行设备安装、升级或重启。

整体结构适合这个规模的应用：Go 标准库承担主要逻辑，gorilla/websocket 已 vendor，前端静态嵌入；MCP 身份密钥和执行授权码分开验证，自动下发默认关闭。appname、入口 ID、版本号和双架构 platform 配置保持一致。无需重写架构，应先完善故障场景和授权状态的一致性。

1.1.13 的优化内容：

- src/auth.go：登录限流使用实际连接对端 IP，避免伪造 X-Forwarded-For 反复切换限流身份；使用 net.SplitHostPort 正确处理 IPv6。移除仅凭 X-Forwarded-For 就放行任意 Origin 的分支，保留现有 Host 候选匹配和管理员白名单。
- src/auth.go、src/httpapi.go、src/mcp.go、src/terminal_linux.go：统一 Origin 拒绝响应。此前部分已登录管理变更接口直接 return，实际未变更但 HTTP 默认返回 200；现在返回 403。
- src/mcp.go：tools/list 在自动下发开启时只要求 command，关闭时仍要求 command 和 auth_code。服务端执行时仍强制校验授权；提供无效码不会回退到自动下发。切换开关后，缓存工具列表的客户端可能需要重新连接。
- src/exec.go：限幅 writer 保留前 1 MiB 后继续消费输出并返回完整写入长度，避免跨过上限时产生短写错误、把正常命令误判为失败。
- src/server_test.go：增加相关回归覆盖，并修正旧 X-Original-Host 测试没有实际设置该头的问题。
- src/store.go：关键 JSON 文件损坏时拒绝启动；管理员、授权码、设置和白名单更新采用先写盘后提交内存的方式；授权码消费和吊销在写盘失败时回滚并返回错误。
- src/exec.go、src/exec_linux.go、src/exec_other.go：命令超时使用进程组清理（Linux）和 WaitDelay，降低 shell 子孙进程残留风险。
- src/httpapi.go、src/terminal_linux.go、src/main.go：跟踪终端 WebSocket；注销、改密、会话过期和服务关闭时关闭连接，继而清理终端 shell 进程组。
- build.py：FPK inspect 子进程输出显式按 UTF-8 解码，避免 Windows GBK 环境遇到中文/emoji 元数据时误判构建失败。

需要继续调整的问题按优先级排列：

| 优先级 | 位置 | 确认的问题及影响 | 建议 |
| --- | --- | --- | --- |
| 已处理 | src/store.go:99 NewStore | 关键鉴权 JSON 损坏、null、记录结构不合法时拒绝启动，不再静默重置。 | 已加入损坏 admin/mcp_identity 回归测试；仍需在 fnOS 上验证权限错误日志呈现。 |
| 已处理 | src/store.go:351 VerifyToken；484 RevokeToken | 授权码消费和吊销现在必须持久化成功；失败会回滚，MCP 不执行命令并返回错误。 | 已加入写盘失败回归测试；仍需在真实磁盘满/只读数据目录上验证运维表现。 |
| 已处理 | src/store.go:217 SetupAdmin；243 ChangeAdminPassword；678 SetAutoIssue；722 起白名单操作 | 关键更新先写盘，再提交内存；改密码只有写盘成功后才作废会话。 | 建议后续补充只读目录的 HTTP 层回归测试。 |
| 已处理 | src/exec.go:44 defaultRunCommand | Linux 命令使用独立进程组；取消时清理整个进程组，并设置 WaitDelay。 | 已完成 Linux/Windows 交叉编译检查；仍需在 fnOS Linux 真机用长寿命子进程验证无残留。 |
| 已处理 | src/httpapi.go、src/terminal_linux.go、src/main.go | 已登记的终端连接会在注销、改密、最长 1 分钟的会话过期检查及服务关闭时断开；handler 随后清理 shell 进程组。 | 已有注册表单元测试和编译检查；仍需 fnOS 真机验证 PTY 行为。 |
| P2 | src/web/term.js:63 | 对每个 WebSocket 二进制块单独 decode，UTF-8 中文字符跨块时可能变成替换字符。 | 使用流式 TextDecoder 或 xterm 支持的 Uint8Array 写入；先按 AGENTS.md 的 UI 流程验证再改产品前端。 |
| P2 | src/web/app.js:458 | 导出固定获取第一页 200 条，忽略当前搜索和结果过滤，200 条以后的审计不会导出。 | 明确导出范围，按过滤条件遍历所有页，并处理 CSV 公式单元格；增加超过 200 条数据的验证。 |
| P2 | src/store.go:436、584 | 审计内存和文件都只保留最近 1000 条，因此今日执行量和近 24 小时图表在高频使用时会少计。审计写入失败也没有可见提示。 | 独立维护时间窗口计数或明确标注统计范围；给审计失败增加可见日志和状态，避免静默丢失。 |
| P2 | src/auth.go candidateHosts、originHostMatches；src/store.go normalizeOriginHost | 转发 Host 仍未绑定可信代理；白名单只检查非空和长度，允许全通配且 IPv6 按冒号切分不正确；Origin 没有完整验证 scheme、路径等。 | 明确定义可信代理边界，严格解析 Origin 与白名单，支持 IPv6，限制过宽规则。需验证实际代理部署兼容性。 |
| P3 | README.md:87、108；src/web/index.html:219；mockup/ui-preview.html | 文档和说明页还描述已移除的终端按钮；README 把自动下发开关位置写成授权码页；mockup 仍有旧按钮，与产品和开发约定不一致。 | 同步文档和预览页，产品页面文案按 UI 确认流程更新。 |

构建方面还有可维护性调整：增加 CI 运行 go test、go vet、JS 语法检查及 Linux 双架构编译；build.py 在缺少 bash 时应失败而非跳过检查，--skip-go 模式也不必强制查找 Go；把版本一致性加入构建前校验。

本次优化后的验证结果：

- 使用 C:/software/go/bin 的 Go 1.26.12；项目声明最低 Go 1.25，本次未使用 1.25 单独回归。
- gofmt 已执行；go test ./... 和 go vet ./... 通过。
- node --check src/web/app.js 与 node --check src/web/term.js 通过。
- CGO_ENABLED=0、GOOS=linux 的 amd64 和 arm64 编译均通过，检查产物位于 gitignored 的 build/check/。
- git diff --check 通过，仅有仓库现存的 LF/CRLF 提示。
- 已完成 1.1.13 的最终 FPK inspect：amd64 SHA-256 为 `4ea6e19179c6ea1c1ef6ceecfadffbb789b05d411ad84c2626e244391207219d`，arm64 SHA-256 为 `24fcef1eddef6d5809fa05974c6e4d78d556bbf6c52c6b14f0cee1f99c2b69ac`。安装包及校验文件保留在 gitignored 的 dist/，不纳入源码提交。
- x86 fnOS 只读检查：健康接口返回 200、ok=true、版本 1.1.13；使用 MCP 身份密钥和临时授权码成功执行诊断命令。检查时进程自 20:17:47 起运行约 19 分钟，常驻内存约 14 MiB，数据卷使用率 59%；身份密钥、授权码、设置和审计文件权限均为 0600。
- 当前版本启动后的 info.log 未发现崩溃或启动失败。审计解析得到 69 条有效记录、0 条格式损坏记录；当前版本启动后的记录未发现执行失败。历史 8 条执行失败及跨站请求拒绝记录均来自 2026-12-13，不能据此认定为当前版本故障。
- 未验证：Linux 命令超时后的子进程清理、网页 PTY 生命周期、当前 fnConnect 网关交互，以及双架构真机安装升级。

本次代理行为变更的兼容性边界：只依赖 X-Forwarded-For 放行任意 Origin 的自建代理需要配置管理员白名单。项目记录的 fnConnect 网关不携带该头，仍走既有白名单。使用对端 IP 限流时，共享代理后的客户端会共享限流额度；若需要区分，应先配置可信代理再读取其转发地址。

# 第三方组件与许可证

本工程复用了以下开源实现，按各自许可证保留声明：

| 组件 | 版本 | 许可证 | 用途 | 许可证文件 |
|---|---|---|---|---|
| `@xterm/xterm` | 5.5.0 | MIT | 网页终端前端 | `src/web/xterm/License-xterm.txt` |
| `@xterm/addon-fit` | 0.10.0 | MIT | 终端窗口自适应 | `src/web/xterm/License-addon-fit.txt` |
| `creack/pty` | 设计参考 | MIT | Linux PTY 打开与窗口大小（最小实现，仅 stdlib syscall） | `src/LICENSE-creack-pty.txt` |
| `gorilla/websocket` | 1.5.3 | BSD-2-Clause | 网页终端 WebSocket 服务 | `vendor/github.com/gorilla/websocket/LICENSE` |

设计参考（未直接复制代码）：

- `yudai/gotty`（MIT）：WebSocket ↔ PTY ↔ 浏览器终端的 relay 模式。
- fnOS 官方开发文档：`https://developer.fnnas.com/docs/guide/`。

本工程自身代码：`LICENSE`（MIT）。

补充说明：`creack/pty` 的最小实现位于 `src/pty_linux.go`，只使用了 Go 标准库 `syscall` 中的 `TIOCGPTN` / `TIOCSPTLCK` / `TIOCSWINSZ`，不含 cgo，便于 `CGO_ENABLED=0` 交叉编译。原始版权归 Keith Rarick，详见随附 MIT 许可证。

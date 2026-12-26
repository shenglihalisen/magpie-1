# frptunnel — FRP 隧道（magpie 内置插件）

magpie 的「FRP 隧道」内置插件（`pluginrt`）：

- 读入 frpc 配置文件 → 按配置里每个 proxy 的 `localPort` 在 `127.0.0.1:<localPort>` 开「专用 API 网关」；
- 专用网关 = `gateway.New().Handler()`（magpie 主网关 Handler 同进程复用）+ 插件自己的闸门：
  独立 API key（`sk-frp-…`）→ 模型白名单 → 限量（请求/token/费用）→ 并发；
- 内嵌官方 frp v0.72.1 的 frpc：`bin/frpc_linux_arm64` / `bin/frpc_windows_amd64.exe` / `bin/frpc_linux_amd64`；
- 专业 Dashboard（/api/frptunnel/dashboard）：6 KPI、24h/7d 趋势、Tunnels/模型/API Keys/Recent calls/自检。
- 自我检测 / 回滚；插件页在侧边栏「插件」分组 →「FRP tunnel」。

## 页面接口

`/api/frptunnel/*`：state、preview、apply、rollback、start、stop、logs、selfcheck、keys。
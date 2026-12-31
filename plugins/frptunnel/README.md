# frptunnel — FRP 隧道（magpie 内置插件）

magpie 的「FRP 隧道」内置插件（`pluginrt`）：

- 读入 frpc 配置文件 → 按配置里每个 proxy 的 `localPort` 在 `127.0.0.1:<localPort>` 开「专用 API 网关」；
- 专用网关 = `gateway.New().Handler()`（magpie 主网关 Handler 同进程复用）+ 插件自己的闸门：
  独立 API key（`sk-frp-…`）→ 模型白名单 → 限量（请求/token/费用）→ 并发；
- 内嵌官方 frp v0.72.1 的 frpc：`bin/frpc_linux_arm64` / `bin/frpc_windows_amd64.exe` / `bin/frpc_linux_amd64`；
- 专业 Dashboard（/api/frptunnel/dashboard）：6 KPI、24h/7d 趋势、Tunnels/模型/API Keys/Recent calls/自检。
- 自我检测 / 回滚；插件页在侧边栏「插件」分组 →「FRP tunnel」。

## 页面接口

`/api/frptunnel/*`：state、preview、apply、rollback、start、stop、enabled、logs、selfcheck、keys。

## 隧道总开关

页头的「隧道已开启 / 隧道已关闭」开关就是总开关，走 `POST /api/frptunnel/enabled`（body `{"enabled":true|false}`）。
它写 `state.json` 的 `enabled`：关掉后立即停 frpc 和专用网关，并保持关闭——重启 magpie、保存设置、watch 探测和备用节点 failover 都不会把它偷偷打开；
再打开时按当前 config 重新 Start。`/start` 与 `/stop` 也走同一个持久开关。

## 相关设置（Plugins › Built-in › FRP tunnel）

- `autoStart`：magpie 启动时是否按 `state.enabled` 拉起隧道（默认开；关闭后仍在运行中不受影响）。
- `maxRPS`：已认证请求的全局速率上限（令牌桶，突发 `max(2×rps, 10)`，超限 429 `rate_limit_exceeded`）；0 为关闭（默认）。
- `checkEverySec` / `backupServer` / `webhookURL` / `alert5xx` / `alertQuotaPct` / `quietStart` / `quietEnd`：自检、备用 frps 自动切换与告警。
- 密钥与用量：`keys.json` 带内存缓存（按 mtime+size 校验），请求路径只读内存；用量计数每秒合并落盘一次，增删改密钥或插件卸载时立即落盘。

## 响应清洗与模型别名（不泄露上游）

专用网关的响应只经过 `sanitize.go` 清洗，主网关不受影响：

- 只透传白名单响应头（`Content-Type`、`Cache-Control`、`Retry-After`、`Content-Range`、`Accept-Ranges`、`X-Should-Retry`）；`Server`、上游请求 ID、Cookie 等一律丢弃。
- 非 2xx 一律替换为对应协议的通用错误（OpenAI / Anthropic / Responses 三种形状）；200 里夹带的 `error` 对象或 SSE 错误帧同样替换。
- 2xx 只接受 JSON、SSE、`/v1/models?format=text` 文本列表和音视频/图片/二进制字节；HTML 等未知类型、带 `Content-Encoding` 的压缩体、坏 JSON 一律 502 通用错误。
- JSON/SSE 递归清洗：删除 `provider*`、`account*`、`upstream*`、`api_key`/`token`/`secret`、`base_url`/`endpoint`、`magpie_*`、`x_*`、`native_endpoints`、`rate`/`rateWas`、`description` 等字段；`display_name`/`name`/`label` 截掉 `" · <厂商标注>"` 后缀；`owned_by` 固定为 `tunnel`；`reasoning*` 与 thinking/reasoning 块整块删除；`model` 改写为调用方请求的模型名。
- 模型别名：目录里带上游前缀的 ID（如 `workbuddy-ai/hy4std`）在隧道侧只暴露模型名 `hy4std`；`auto/*`、`group/*` 与裸名保持不变。`/v1/models`（含 `format=antigravity|opencode|opencode2|text`）、`/v1beta/models`、`/v1/models/<id>`、`/v1/magpie/limit` 均按别名输出；客户端用别名调用时网关内部改写回真实 ID，原始带前缀 ID 直接 403 `model_not_allowed`。
- key 的模型白名单同时支持别名（`hy4std`、`hy4*`）与真实 ID 模式（`workbuddy-ai/*`、`auto/*`、`*`）；白名单在内部展开为真实 ID 交给主网关，`/v1/magpie/limit` 不会回显带厂商前缀的模式。
- 同名模型跨 provider 冲突时取目录顺序第一个，其余不分配别名、不在列表出现。

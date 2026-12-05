# magpie-pi-gui

把 Pi 上 magpie 的网页装进一个属于自己进程的 Windows 窗口。

不是借 Edge 的壳（`msedge --app`），窗口和任务栏项都由这个 exe 自己持有，
内核是系统自带的 WebView2（与 Edge 同源的 Chromium）。

## 用法

双击 `magpie-pi-gui.exe`。

启动时按 `hosts` 顺序逐个探测（先 SSH 隧道，不通再直连），全都连不上才弹窗
告诉你查哪三条，不会开一个白屏窗口。

## 配置

`%APPDATA%\magpie-pi\config.json`，首次运行自动生成：

```json
{
  "hosts": ["<Pi 的局域网地址>", "<Pi 的 ZeroTier 地址>"],
  "port": 4430,
  "gateway": 4425,
  "key": "<远端的 MAGPIE_WEB_KEY>",
  "width": 1400,
  "height": 860,
  "title": "magpie · Pi",
  "ssh": {
    "enabled": true,
    "user": "<远端用户名>",
    "keyPath": "C:////Users////<you>////.ssh////id_rsa_pi",
    "localPort": 13430
  },
  "cache": true
}
```

- **`hosts`** —— 按顺序尝试。在家局域网排前面，出门靠后面的 ZeroTier 地址。
- **`port` / `gateway`** —— 远端 magpie 的界面端口与网关端口。**故意避开 3425/3430**：
  那是 magpie 的默认端口，本机若也装了 magpie 会撞号，而 `bootPrefs.sideGateway.url`
  写着 `127.0.0.1:3425` 时会直接命中本机那个实例（见下文"代理改写"）。
- **`key`** —— 远端 `MAGPIE_WEB_KEY`。首次访问带 `?k=` 换 400 天 cookie。
- **`cache`** —— 缺省视为开。填 `false` 可关。

`key` 是 Pi 上 `MAGPIE_WEB_KEY` 的值。首次访问带 `?k=` 换取 400 天 cookie，
之后同一份 `%APPDATA%\magpie-pi\webview` 数据目录会记住登录态。

## 依赖

- 系统 WebView2 Runtime（Windows 11 自带；Windows 10 缺失时程序会弹窗给下载地址）
- 无 .NET、无 Node、无 Python

## 构建

```bash
# 需要 cgo，所以要有 MinGW-w64 的 gcc（MSYS2 或 winlibs 都行）
export CGO_ENABLED=1
export CC=/path/to/mingw64/bin/gcc.exe
go build -trimpath -ldflags="-H windowsgui" -o magpie-pi-gui.exe .
```

**不要加 `-s -w`。** 那两条剥掉符号表和 DWARF 调试信息，配上 Go 那些高熵的
runtime 代码，形态和加壳混淆的样本一致 —— 实测火绒直接报"代码混淆器"，
而且每次 `go build` 完都立刻把产物隔离掉。去掉之后 11.0 MB（原来 7.6 MB），
签名后启动正常、不再被拦。

需要 cgo，因为 WebView2 的绑定走 C（`github.com/jchv/go-webview2`）。

## 备胎

`../magpie-pi/magpie-pi.exe` 是纯 Go 的 Edge `--app` 版本，
零 cgo、零依赖，WebView2 出问题时可替代。

## 高 DPI 说明

窗口在创建前调用 `SetProcessDpiAwarenessContext(PER_MONITOR_AWARE_V2)`，
否则 Windows 会按 96 DPI 渲染整个窗口再位图放大 —— 125% 缩放下字会明显发虚。
窗口尺寸按 `DPI/96` 放大成物理像素，再裁剪到屏幕可用区的 92%×90%。

换显示器或改缩放比例不用改配置，程序每次启动重新读。

排查用：

```bash
MAGPIE_DIAG=1 ./magpie-pi-gui.exe    # 3 秒后写 %APPDATA%\magpie-pi\diag.json
```

里面 `dpr` 应该是系统缩放比例（125% → 1.25），`innerW × dpr` 应等于窗口物理宽度。

## 连接策略

按 `hosts` 顺序逐个试，每个地址走两步：

```
① 测 host:22   通 → 起 ssh -L 隧道，用 127.0.0.1:13430
② 隧道不行     → 直连 host:3430（兜底）
③ 都不通       → 换下一个地址
```

**隧道优先，不是直连优先。** 原因是首屏要拉 36 个资源，HTTP/1.1 下每一条都是一个
TCP 连接，各自三次握手加慢启动还互相争抢；`ssh -L` 把它们复用到一个早已建立的通道上。

实测（同一台 Pi，12 个资源 / 3.98 MB 并发，Python 线程池）：

| 路径 | 耗时 | 稳定性 |
|---|---|---|
| 局域网直连 `<Pi 的局域网地址>:3430` | 760 / 120 / 352 ms | 抖动 6 倍 |
| **SSH 隧道 `127.0.0.1:13430`** | **104 / 98 / 100 ms** | 稳定 |

单请求延迟两者几乎一样（直连 17-28 ms，隧道 13-23 ms），差别在并发。

隧道是本进程起的才有权杀，复用的那条不动（避免两个窗口互相关掉对方的连接）。

## 本地代理（127.0.0.1:13430）

窗口不直连上游，中间隔一层代理，做三件事：

| 作用 | 为什么 |
|---|---|
| **改写 `127.0.0.1:3425` → `127.0.0.1:13425`** | magpie 的 `bootPrefs.sideGateway.url` 写的是**它自己的**网关地址。在 Windows 上 `127.0.0.1:3425` 会命中本机另一个 magpie 实例（版本对不上），页面点击后数据错乱，表现为"点一下就断开连接"。代理在响应体里把地址换成本地隧道 |
| 静态资源落地缓存 | 54 个文件 / 2.2 MB，TTL 24 小时。冷启动全量拉一次，之后不再向 Pi 要 |
| 合并连接 | 所有请求走一条到上游的通道 |

端口分工：

```
WebView2 → 13430（代理）
             ├→ 13431（隧道 → Pi:3430）  界面与 API
             └→ 13425（隧道 → Pi:3425）  网关
```

`bootPrefs` 那个改写必须发生在**响应体**里，不能靠 JS 注入 ——
`window.bootPrefs` 在 `boot.js` 里赋值，页面可能在你改之前就读了。

## 缓存与开关

`config.json` 里 `"cache": false` 可关掉。缺省（不写这个键）按**开**算 ——
配置里用的是 `*bool`，因为 bool 零值 false 会把"没配置"误当成"明确关了"。

缓存 24 小时过期，magpie 升级后第一次打开会重建。
手动清空：删 `%APPDATA%\magpie-pi\cache`。

## 诊断

`%APPDATA%\magpie-pi\proxy.log` 每次启动覆盖写，记录每个请求：

```
17:43:57.178 代理启动 127.0.0.1:13430 -> 127.0.0.1:13431（缓存 true）
17:43:58.012 STORE /app.js (1310919 B)
17:44:00.331 HIT   /app.js
17:44:00.512 GET /api/state -> 200
```

## 代码签名（应对杀软误报）

Go 编译出来的 exe 没有签名，而它启动时做的事——起 `ssh.exe` 子进程、写
`HKCU\...\Run` 启动项、读 `~/.ssh/id_rsa_pi`——行为特征和木马重合，杀软会拦。
实测火绒在 18:40 拦过一次，隔离了 7.9 MB 的 exe。

自签证书 + 本机受信任根能把这部分误报压下去（Authenticode 状态变为 Valid）：

1. 首次：运行 `make-cert.ps1`（造证书、导出公钥、装进当前用户的受信任根）
2. 每次 `go build` 之后：运行 `sign.ps1` 重新签名

**签名是追加在 exe 末尾的，每次编译都会丢**，必须重新签。

两个脚本都按 `CN=magpie-pi-gui` 找证书，不绑指纹，换机器重跑 `make-cert.ps1` 即可。
证书有效期 5 年。

装根证书走 `certutil -addstore -user Root` —— `Import-Certificate` 那条路要弹 UI 确认，
非交互环境里跑不了。

## 程序图标

exe 的文件图标和托盘图标都来自 `magpie.ico`，它由 magpie 仓库自带的生成器画出：

```bash
# 在 magpie 仓库根目录
go run build/icon/gen.go win-ico magpie.ico          # 16-64 的七档
go run build/icon/gen.go win 256 _icon256.png        # 再要一张 256 的
# 用 Pillow 把小尺寸和 256 合成一个多尺寸 ico
python -c "from PIL import Image; Image.open('_icon256.png').convert('RGBA').save('magpie.ico', format='ICO', sizes=[(16,16),(20,20),(24,24),(32,32),(40,40),(48,48),(64,64),(128,128),(256,256)])"
```

编进 exe：

```bash
echo '1 ICON "magpie.ico"' > magpie.rc
windres -i magpie.rc -o rsrc_windows_amd64.syso      # 需要 MinGW 的 windres
go build ...                                          # 同目录的 *.syso 会自动链接
```

托盘图标从 exe 自己的资源段取（`LoadIconW(GetModuleHandleW(0), 1)`），
资源 ID 就是 `magpie.rc` 里那个 `1`。取不到时回退到系统默认图标。

`rsrc_windows_amd64.syso` 和 `magpie.ico` 都已入库——它们需要 MinGW 才能生成，
不提交的话别人 clone 下来编不出带图标的版本。

## 断线自动重连

`watchUpstream` 每 15 秒探一次上游。断了就：

1. 杀掉当前 ssh 隧道（`tunnelState.kill`）
2. 等 600 ms 让内核释放端口
3. 按 `hosts` 顺序重新建隧道
4. 重试最多 8 秒确认对端真是 magpie（`looksLikeMagpie`）
5. 成功后重载页面，失败则提示"点托盘重试"

**探测不能只看 200**：走隧道时 Host 是 `127.0.0.1:13431`，不是 magpie 认的
`:4430`，它会当成"来自另一台机器"回 **401**。那段 401 的正文
（"open the link magpie web printed…"）就是指纹，用它判断。

## 授权页自动打开

GUI 里点登录时，magpie 的授权链接会**自动用系统浏览器打开**，不用复制粘贴。

原理：页面轮询 `GET /api/signin/{id}`（800 ms 一次）看登录进度。代理在响应
路过时看一眼——出现 `state: "waiting"` + `url` 就用 `explorer.exe`（ShellExecute）
打开那个地址。同一个登录 id 只开一次（`seenSignins` 去重），轮询不会开爆。

**为什么用 explorer.exe 而不是 rundll32 / cmd /c start**：
explorer 走 ShellExecute，不带 GUI 进程的环境，也不会被当弹窗拦。
WebView2 里 `window.open` 常被当弹窗拦掉，所以不指望页面自己开。

**回调全自动**：登录开始时 magpie 会随机分配回调端口（API 的 `callbackPort`
字段）。代理截获后**重建隧道把它也转发过来**（OpenSSH 不支持端口范围，
所以是独立的 `-L`；重建 3 秒，登录页已开在系统浏览器里，无感）。
之后厂商 302 到 `127.0.0.1:<port>/auth/callback` 时，Windows 浏览器直接命中
Pi 上的监听，OAuth 原样走完，全程零粘贴。

若隧道重建失败（网络抖动），自动回退到粘贴地址栏 URL 的老路（PasteCallback）。

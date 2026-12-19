// magpie-pi-gui —— 把 Pi 上 magpie 的 Web UI 装进一个属于自己进程的窗口。
//
// 不是借 Edge 的壳：窗口、任务栏项、生命周期都在这个 exe 里，
// 内核是系统自带的 WebView2（与 Edge 同源的 Chromium）。
//
// 窗口和上游之间隔一层本地代理（127.0.0.1:13430），做三件事：
//  1. 静态资源落地缓存。magpie 发 Cache-Control: no-cache，36 个资源
//     每次打开都重新验证一遍，这是"加载慢"的主因。
//  2. 改写响应体里的 127.0.0.1:3425。那是 Pi 自己的网关地址，
//     在 Windows 上会命中本机另一个 magpie 实例，数据对不上，
//     页面表现就是"点一下就断开连接"。
//  3. 所有请求复用一条到上游的连接（配合 ssh -L）。
package main

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
)

// 端口分工：代理在前台给窗口用，隧道在后台转发
const (
	proxyPort  = 13430 // WebView2 访问这个
	tunnelPort = 13431 // 隧道：Pi 的界面与 API（3430）
	tunnelGW   = 13425 // 隧道：Pi 的网关（3425）
)

type SSHConfig struct {
	Enabled bool   `json:"enabled"`
	User    string `json:"user"`
	KeyPath string `json:"keyPath"`
}

type Config struct {
	Hosts   []string  `json:"hosts"`
	Host    string    `json:"host"`
	Port    int       `json:"port"`
	Gateway int       `json:"gateway"` // Pi 上 magpie 的网关端口
	Key     string    `json:"key"`
	Width   uint      `json:"width"`
	Height  uint      `json:"height"`
	WinX    int       `json:"winX"` // 上次窗口位置，0 表示没记过（居中）
	WinY    int       `json:"winY"`
	Title   string    `json:"title"`
	SSH     SSHConfig `json:"ssh"`
	// Cache 用指针：缺省（老配置里没有这个键）要按"开"算，
	// 而 bool 的零值 false 会把它当成"用户明确关了"
	Cache *bool `json:"cache"`
}

// cacheOn 是最终生效的开关。
func (c Config) cacheOn() bool {
	if c.Cache == nil {
		return true
	}
	return *c.Cache
}

var defaults = Config{
	Hosts:   []string{"192.168.5.15", "10.161.106.70"},
	Port:    4430,
	Gateway: 3425,
	Key:     "", // 不在代码里留凭据，首次运行由 config.json 提供
	Width:   1400,
	Height:  860,
	Title:   "magpie · Pi",
	SSH: SSHConfig{
		Enabled: true,
		User:    "zxl",
		KeyPath: filepath.Join(os.Getenv("USERPROFILE"), ".ssh", "id_rsa_pi"),
	},
}

var (
	user32          = syscall.NewLazyDLL("user32.dll")
	gdi32           = syscall.NewLazyDLL("gdi32.dll")
	procMessageBoxW = user32.NewProc("MessageBoxW")
)

func msgBox(title, text string, flags uintptr) {
	t, _ := syscall.UTF16PtrFromString(text)
	c, _ := syscall.UTF16PtrFromString(title)
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(t)), uintptr(unsafe.Pointer(c)), flags)
}

// enableDPI 必须在创建任何窗口之前调用。
// 不声明 DPI 感知时，Windows 会按 96 DPI 渲染整个窗口再位图放大，
// 125% 缩放下字就发虚；Per-Monitor V2 让它按真实像素绘制。
func enableDPI() float64 {
	if p := user32.NewProc("SetProcessDpiAwarenessContext"); p.Find() == nil {
		p.Call(^uintptr(3)) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
	}
	hdc, _, _ := user32.NewProc("GetDC").Call(0)
	if hdc == 0 {
		return 1
	}
	defer user32.NewProc("ReleaseDC").Call(0, hdc)
	dpi, _, _ := gdi32.NewProc("GetDeviceCaps").Call(hdc, 88) // LOGPIXELSX
	if dpi == 0 {
		return 1
	}
	return float64(dpi) / 96.0
}

func configDir() string {
	d := filepath.Join(os.Getenv("APPDATA"), "magpie-pi")
	os.MkdirAll(d, 0o755)
	return d
}

// saveConfig 把改过的配置写回去，只用于记窗口位置。
func saveConfig(c Config) {
	// Cache 是 *bool：nil 序列化成 "cache": null，下次读回来还是要走 cacheOn() 兜底。
	// 这里落成明确值，配置文件才好读。
	on := c.cacheOn()
	c.Cache = &on
	// Host 只是旧格式的兼容字段，Hosts 已经写了就别再留一份
	if len(c.Hosts) > 0 {
		c.Host = ""
	}
	out, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return
	}
	os.WriteFile(filepath.Join(configDir(), "config.json"), out, 0o600)
}

func loadConfig() Config {
	p := filepath.Join(configDir(), "config.json")
	b, err := os.ReadFile(p)
	if err != nil {
		out, _ := json.MarshalIndent(defaults, "", "  ")
		os.WriteFile(p, out, 0o600)
		return defaults
	}
	var c Config
	if json.Unmarshal(b, &c) != nil {
		return defaults
	}
	if len(c.Hosts) == 0 && c.Host != "" {
		c.Hosts = []string{c.Host}
	}
	if len(c.Hosts) == 0 {
		c.Hosts = defaults.Hosts
	}
	if c.Port == 0 {
		c.Port = defaults.Port
	}
	if c.Gateway == 0 {
		c.Gateway = defaults.Gateway
	}
	if c.Width == 0 {
		c.Width = defaults.Width
	}
	if c.Height == 0 {
		c.Height = defaults.Height
	}
	if c.Title == "" {
		c.Title = defaults.Title
	}
	if c.SSH.User == "" {
		c.SSH = defaults.SSH
	}
	return c
}

func portOpen(addr string, timeout time.Duration) bool {
	c, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func waitPort(addr string, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if portOpen(addr, 400*time.Millisecond) {
			return true
		}
		time.Sleep(120 * time.Millisecond)
	}
	return false
}

// tunnelState 记住当前那条 ssh 隧道，供自动重连时替换。
// 重连要杀掉旧进程再起新的，所以得有个地方存它。
type tunnelState struct {
	mu  sync.Mutex
	cmd *exec.Cmd
}

var tun tunnelState

// replace 换掉当前隧道，返回被替换下来的进程（调用方负责收尾）。
func (t *tunnelState) replace(c *exec.Cmd) *exec.Cmd {
	t.mu.Lock()
	defer t.mu.Unlock()
	old := t.cmd
	t.cmd = c
	return old
}

// kill 杀掉当前隧道并清空。
func (t *tunnelState) kill() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cmd != nil && t.cmd.Process != nil {
		_ = t.cmd.Process.Kill()
	}
	t.cmd = nil
}

// looksLikeMagpie 确认 addr 上应答的确实是 magpie 的页面端口。
// 只看端口通不够：那个端口可能被别的程序占着，复用会让所有请求打到不相干的服务。
//
// 用 net/http 而不是手写请求：Host 头、chunked、连接复用都得对。
// 注意别指望 200 —— 走隧道时 Host 是 127.0.0.1:13431，不是 magpie 认的
// :4430，它会把请求当成"来自另一台机器"而回 401。那段 401 的正文
// （"open the link magpie web printed…"）本身就是最可靠的指纹。
func looksLikeMagpie(addr string) bool {
	c := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}
	resp, err := c.Get("http://" + addr + "/boot.js")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		return true
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	return bytes.Contains(bytes.ToLower(body), []byte("magpie"))
}

// findSSH 找系统的 ssh.exe。Windows 10 起自带 OpenSSH。
func findSSH() string {
	for _, p := range []string{
		`C://Windows//System32//OpenSSH//ssh.exe`,
		`C://Program Files\OpenSSH\ssh.exe`,
		`C://Program Files (x86)\OpenSSH\ssh.exe`,
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("ssh.exe"); err == nil {
		return p
	}
	return ""
}

// startTunnel 起两条转发：界面/API 一条，网关一条。
// 网关那条是为了 bootPrefs 里那个 127.0.0.1:3425 —— 见文件头第 2 条。
func startTunnel(cfg Config, host string, extraPorts ...int) (*exec.Cmd, error) {
	ssh := findSSH()
	if ssh == "" {
		return nil, fmt.Errorf("找不到 ssh.exe")
	}
	args := []string{
		"-N",
		"-i", cfg.SSH.KeyPath,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=NUL",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ServerAliveInterval=20",
		"-o", "ServerAliveCountMax=3",
		"-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", tunnelPort, cfg.Port),
		"-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", tunnelGW, cfg.Gateway),
	}
	// 登录回调端口：厂商会 302 到 127.0.0.1:<port>/auth/callback，
	// 那个监听在 Pi 上。把它一并转发，Windows 浏览器就能直接打进来，
	// OAuth 原样走完，不用任何中继代码。OpenSSH 不支持端口范围，
	// 所以是几个独立的 -L（回调一次只占一个端口，够用）。
	for _, ep := range extraPorts {
		if ep > 0 {
			args = append(args, "-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", ep, ep))
		}
	}
	args = append(args, fmt.Sprintf("%s@%s", cfg.SSH.User, host))
	cmd := exec.Command(ssh, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

// connect 按 hosts 顺序找上游。隧道优先，直连兜底。
// 隧道快是因为首屏 36 个资源在 HTTP/1.1 下各开一条 TCP，
// 握手和慢启动互相争抢；ssh -L 复用一条早建好的通道。
func connect(cfg Config) (upstream string, own *exec.Cmd, tried []string) {
	local := fmt.Sprintf("127.0.0.1:%d", tunnelPort)

	for _, h := range cfg.Hosts {
		if h == "" {
			continue
		}
		if cfg.SSH.Enabled {
			if portOpen(net.JoinHostPort(h, "22"), 1500*time.Millisecond) {
				if looksLikeMagpie(local) {
					return local, nil, append(tried, h+" 复用已有隧道")
				}
				cmd, err := startTunnel(cfg, h)
				if err == nil {
					if waitPort(local, 8*time.Second) {
						return local, cmd, append(tried, h+" 隧道 ok")
					}
					if cmd.Process != nil {
						cmd.Process.Kill()
					}
					tried = append(tried, h+" 隧道超时")
				} else {
					tried = append(tried, h+" ssh 起不来: "+err.Error())
				}
			} else {
				tried = append(tried, h+" ssh 端口不通")
			}
		}

		direct := fmt.Sprintf("%s:%d", h, cfg.Port)
		if portOpen(direct, 2*time.Second) {
			return direct, nil, append(tried, h+" 直连 ok")
		}
		tried = append(tried, h+" 直连不通")
	}
	return "", nil, tried
}

// ---------- 本地代理 ----------

type proxy struct {
	upstream string
	cacheDir string
	rewrite  [][2][]byte // 响应体里的替换对
	rp       *httputil.ReverseProxy
	logMu    sync.Mutex
	logFile  *os.File

	// 登录页自动打开：页面轮询 GET /api/signin/{id} 时，响应里一旦出现
	// 带授权地址的 waiting 状态，就用系统浏览器打开它。
	// 在 Windows 的 WebView2 里 window.open 常被当弹窗拦掉，
	// 而且地址栏是 Pi 那边的回调地址，让系统浏览器来开最稳。
	seenSignins map[string]bool
	signMu      sync.Mutex

	// 回调中继：厂商 302 到 127.0.0.1:<CallbackPort>，那个端口在 Pi 上，
	// Windows 浏览器打不到。在 Windows 监听同一端口，截获回调 URL，
	// POST 给 Pi 的 /api/signin/{id}/callback —— 和"粘贴地址栏"走同一条
	// 内部路径（SubmitSignInCallback），用户全程零粘贴。
	cbListener net.Listener
	cbSignInID string

	// /api/update 的短窗缓存：某些版本的前端更新徽章会陷入重绘循环，
	// 以约 3 次/秒轮询这个接口。每次都要穿过 SSH 隧道到 Pi，
	// 纯属浪费——3 秒内只放第一次过去，其余用本地副本应答。
	updMu   sync.Mutex
	updBody []byte
	updCT   string
	updAt   time.Time

	// 在途请求闸门：页面某些版本会陷入重载/重绘循环，几十个请求/秒涌进来，
	// Pi（1GB 内存）扛不住会把 providers/groups 这类大响应拖到超时，
	// 我们这边就表现成 502。超过上限就让请求排队，宁可慢一点也别失败。
	gate chan struct{}
}

func newProxy(upstream string, cfg Config) *proxy {
	target := &url.URL{Scheme: "http", Host: upstream}
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.FlushInterval = -1 // SSE 不缓冲
	rp.Transport = &http.Transport{
		DisableCompression:  true, // 要明文才能改字节，压过的替换不了
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
	}

	p := &proxy{
		gate:        make(chan struct{}, 16),
		seenSignins: map[string]bool{},
		upstream:    upstream,
		rp:          rp,
		rewrite: [][2][]byte{
			// Pi 的网关地址在 Windows 上会命中本机 magpie，改到本地隧道
			{[]byte(fmt.Sprintf("127.0.0.1:%d", cfg.Gateway)), []byte(fmt.Sprintf("127.0.0.1:%d", tunnelGW))},
		},
	}
	if cfg.cacheOn() {
		p.cacheDir = filepath.Join(configDir(), "cache")
		os.MkdirAll(p.cacheDir, 0o755)
	}
	if f, err := os.Create(filepath.Join(configDir(), "proxy.log")); err == nil {
		p.logFile = f
	}

	rp.ModifyResponse = func(resp *http.Response) error { return p.handle(resp) }
	return p
}

// updateCoalesce 是 /api/update 的本地副本：3 秒内重复的 GET 直接用它应答，
// 不再打到 Pi。上游前端有个更新徽章的重绘循环（约 3 次/秒），
// 不挡的话这些请求全都会穿过隧道。
func (p *proxy) updateCoalesce(w http.ResponseWriter, r *http.Request) bool {
	// ⚠️ 实测：合并会让页面陷入重载循环（10 秒 30 次 GET /），
	// 因为页面拿到过期副本后判定状态不一致而重载。已停用，只保留代码备查。
	if true {
		return false
	}
	if r.URL.Path != "/api/update" || r.Method != http.MethodGet {
		return false
	}
	p.updMu.Lock()
	body, ct, at := p.updBody, p.updCT, p.updAt
	p.updMu.Unlock()
	if body == nil || time.Since(at) > 3*time.Second {
		return false
	}
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Magpie-Coalesced", "1")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
	return true
}

// rememberUpdate 存下 /api/update 的应答，供 updateCoalesce 用。
func (p *proxy) rememberUpdate(body []byte, ct string) {
	p.updMu.Lock()
	p.updBody, p.updCT, p.updAt = body, ct, time.Now()
	p.updMu.Unlock()
}

func (p *proxy) handle(resp *http.Response) error {
	if resp.StatusCode != 200 || resp.Body == nil {
		return nil
	}
	// 登录状态轮询的响应顺路看一眼：waiting + url → 系统浏览器打开
	if strings.HasPrefix(resp.Request.URL.Path, "/api/signin/") && resp.Request.Method == http.MethodGet {
		p.maybeOpenSignIn(resp)
	}
	ct := resp.Header.Get("Content-Type")
	texty := strings.Contains(ct, "javascript") || strings.Contains(ct, "html") || strings.Contains(ct, "json")
	if !texty && p.cacheDir == "" {
		return nil
	}

	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return err
	}
	for _, pair := range p.rewrite {
		body = bytes.ReplaceAll(body, pair[0], pair[1])
	}
	if resp.Request != nil && resp.Request.URL.Path == "/api/update" {
		p.rememberUpdate(body, resp.Header.Get("Content-Type"))
	}
	if p.cacheDir != "" && resp.Request != nil && cacheable(resp.Request.URL.Path) {
		p.saveCache(resp.Request.URL.Path, body)
		p.logf("STORE %s (%d B)", resp.Request.URL.Path, len(body))
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

// maybeOpenSignIn 从登录状态响应里找授权地址，找到就用系统浏览器打开。
// 只开一次：同一登录 id 记在 seenSignins 里——页面每 800 ms 轮询一次，不挡会开爆。
// extendTunnelForCallback 把回调端口加进隧道。只在第一次收到该端口的
// 登录时重建；重建后 Pi 侧原样监听，浏览器回调直达，OAuth 零粘贴完成。
func (p *proxy) extendTunnelForCallback(signInID string, port int) {
	p.signMu.Lock()
	key := fmt.Sprintf("cb:%d", port)
	first := !p.seenSignins[key]
	if first {
		p.seenSignins[key] = true
	}
	old := tun.cmd
	p.signMu.Unlock()
	if !first {
		return
	}

	p.logf("登录 %s：回调端口 %d，重建隧道带上它", signInID, port)
	cfg := loadConfig()
	local := fmt.Sprintf("127.0.0.1:%d", tunnelPort)
	for _, h := range cfg.Hosts {
		if h == "" || !portOpen(net.JoinHostPort(h, "22"), 1500*time.Millisecond) {
			continue
		}
		cmd, err := startTunnel(cfg, h, port)
		if err != nil {
			continue
		}
		if waitPort(local, 8*time.Second) && looksLikeMagpie(local) {
			tun.replace(cmd)
			if old != nil && old.Process != nil {
				_ = old.Process.Kill()
			}
			p.logf("隧道已带上回调端口 %d", port)
			return
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	p.signMu.Lock()
	delete(p.seenSignins, key) // 失败了允许下次重试
	p.signMu.Unlock()
	p.logf("回调端口 %d 进隧道失败，回退到粘贴地址栏", port)
}
func (p *proxy) maybeOpenSignIn(resp *http.Response) {
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return
	}
	var st struct {
		ID           string `json:"id"`
		State        string `json:"state"`
		URL          string `json:"url"`
		CallbackPort int    `json:"callbackPort,omitempty"`
	}
	if json.Unmarshal(body, &st) != nil || st.State != "waiting" || st.URL == "" || st.ID == "" {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return
	}

	p.signMu.Lock()
	first := !p.seenSignins[st.ID]
	if first {
		p.seenSignins[st.ID] = true
	}
	p.signMu.Unlock()
	if !first {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return
	}

	p.logf("登录 %s：%s，系统浏览器打开", st.ID, st.URL)
	// explorer 走 ShellExecute，不带 GUI 进程的环境，也不会被当弹窗拦
	c := exec.Command("explorer.exe", st.URL)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := c.Start(); err != nil {
		p.logf("打开浏览器失败: %v", err)
	}
	// 回调端口进隧道：厂商 302 到 127.0.0.1:<port>/auth/callback，监听在 Pi。
	// 隧道若没带这个端口，Windows 浏览器打不开回调页，只能靠粘贴地址栏。
	// 这里杀掉旧隧道、带上回调端口重连——3 秒中断，登录页已在系统浏览器里，无感。
	if st.CallbackPort > 0 {
		go p.extendTunnelForCallback(st.ID, st.CallbackPort)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
}

// magpieClient 建一个带 cookie 的客户端：/api/* 要登录态，
// 先用 ?k=<key> 换一次 cookie，之后的请求才通。
func magpieClient(base, key string) (*http.Client, error) {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{
		Timeout:       20 * time.Second,
		Transport:     &http.Transport{Proxy: nil},
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if key != "" {
		resp, err := c.Get(fmt.Sprintf("%s/?k=%s", base, url.QueryEscape(key)))
		if err != nil {
			return nil, err
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized {
			return nil, fmt.Errorf("key 不被接受")
		}
	}
	return c, nil
}

// updateState 问一次 /api/update，返回状态和版本号。
func updateState(base, key string) (state, current, latest string) {
	c, err := magpieClient(base, key)
	if err != nil {
		return "", "", ""
	}
	resp, err := c.Get(base + "/api/update")
	if err != nil {
		return "", "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", "", ""
	}
	var d struct {
		State   string `json:"state"`
		Current string `json:"current"`
		Latest  string `json:"latest"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d) != nil {
		return "", "", ""
	}
	return d.State, d.Current, d.Latest
}

// installUpdate 让 magpie 自己装新版（它会下载 + 换二进制 + re-exec）。
func installUpdate(base, key string) bool {
	c, err := magpieClient(base, key)
	if err != nil {
		return false
	}
	resp, err := c.Post(base+"/api/update/install", "application/json", nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode < 300
}

// afterVersionChange 版本变了：清两个缓存并重开自己。
// 旧 boot.js/app.js 会让页面判定版本不符而无限重载，所以必须清干净。
func afterVersionChange(px *proxy, from, to string) {
	px.logf("版本已从 %s 变为 %s，清缓存并重开", from, to)
	os.RemoveAll(filepath.Join(configDir(), "cache"))
	os.WriteFile(filepath.Join(configDir(), "clear-webview"), []byte("1"), 0o600)
	go relaunchSelf()
}

// waitVersionChange 装完后盯一会儿，等版本号真的变过来（下载 94MB 要一两分钟）。
func waitVersionChange(px *proxy, base, key, seen string) bool {
	for i := 0; i < 40; i++ {
		time.Sleep(10 * time.Second)
		if _, cur, _ := updateState(base, key); cur != "" && cur != seen {
			afterVersionChange(px, seen, cur)
			return true
		}
	}
	px.logf("等 6 分钟还没换版本，下一轮再看")
	return false
}

// autoUpdate 盯着版本：有新版就装，装完（版本号变了）就清缓存并重开自己。
// magpie 自己也会自动更新，但界面这边的旧资源不会自己跟着换 ——
// 旧的 boot.js/app.js 会让页面判定版本不符而无限重载（实测 3-10 次/秒）。
// 这里把它接上：版本一变就两个缓存一起清、重开窗口。
func autoUpdate(px *proxy, base, key string, every time.Duration) {
	// 启动时隧道可能还没完全就绪，重试几次再定基线
	seen := ""
	for i := 0; i < 5 && seen == ""; i++ {
		time.Sleep(3 * time.Second)
		_, seen, _ = updateState(base, key)
	}
	if seen == "" {
		seen = "?"
	}
	px.logf("自动更新巡检已启动（当前 %s，首次 30 秒后检查，之后每 %s）", seen, every)
	wait := 30 * time.Second
	for {
		time.Sleep(wait)
		wait = every
		state, current, latest := updateState(base, key)
		switch {
		case state == "ready":
			px.logf("发现新版 %s，开始安装", latest)
			if installUpdate(base, key) {
				px.logf("已提交安装，等它换版本")
				if waitVersionChange(px, base, key, seen) {
					return
				}
			} else {
				px.logf("安装请求失败，下轮再试")
			}
		case current != "" && seen != "?" && current != seen:
			afterVersionChange(px, seen, current)
			return
		}
		if current != "" {
			seen = current
		}
	}
}

// clearWebviewIfMarked 在创建 WebView 前清掉上一次请求清空的 WebView2 数据。
func clearWebviewIfMarked() {
	marker := filepath.Join(configDir(), "clear-webview")
	if _, err := os.Stat(marker); err != nil {
		return
	}
	_ = os.RemoveAll(filepath.Join(configDir(), "webview"))
	_ = os.Remove(marker)
}

// relaunchSelf 重开自己：清 WebView 缓存必须在进程退出后做。
// 必须用 DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB：
// 从终端/任务管理器里启动时进程在作业对象里，直接 os/exec 起的子进程
// 会跟着父进程一起被杀，新窗口根本活不下来。
func relaunchSelf() {
	time.Sleep(400 * time.Millisecond) // 让菜单先收起来
	exe := os.Args[0]
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	const (
		detachedProcess        = 0x00000008
		createNewProcessGroup  = 0x00000200
		createBreakawayFromJob = 0x01000000
	)
	for _, flags := range []uint32{
		detachedProcess | createNewProcessGroup | createBreakawayFromJob,
		detachedProcess | createNewProcessGroup,
	} {
		cmd := exec.Command(exe)
		cmd.Dir = filepath.Dir(exe)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: flags}
		if err := cmd.Start(); err == nil {
			os.Exit(0)
		}
	}
	// 最后的退路：交给 shell 去起，进程关系彻底断开
	_ = exec.Command("cmd", "/c", "start", "", exe).Start()
	os.Exit(0)
}

// probeKey 用 ?k=<key> 换一次 cookie，判断这个 key 还有效没有。
// 有效时 magpie 答 303（跳去清掉地址栏的 /），key 不对则答 401。
func probeKey(upstream, key string) bool {
	if key == "" {
		return false
	}
	c := &http.Client{
		Timeout:   6 * time.Second,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		// 不跟随跳转：303 本身就是"key 对"的信号
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := c.Get(fmt.Sprintf("http://%s/?k=%s", upstream, url.QueryEscape(key)))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode != http.StatusUnauthorized
}

// fetchKeyFromPi 从 Pi 上读出 magpie 当前用的 web key。
// 先问 systemd（我们的服务把 key 写在 Environment 里），
// 读不到再翻日志里 magpie 启动时打印的那行 `?k=`。
func fetchKeyFromPi(cfg Config) string {
	ssh := findSSH()
	if ssh == "" {
		return ""
	}
	run := func(host, script string) string {
		args := []string{
			"-i", cfg.SSH.KeyPath,
			"-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=NUL",
			"-o", "ConnectTimeout=6",
			fmt.Sprintf("%s@%s", cfg.SSH.User, host),
			script,
		}
		cmd := exec.Command(ssh, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	// 优先 systemd 单元里的 Environment
	script := `systemctl show magpie -p Environment --value 2>/dev/null | tr ' ' '\n' | sed -n 's/^MAGPIE_WEB_KEY=//p' | head -1`
	// 退路：启动日志里的 ?k=
	fallback := `journalctl -u magpie -n 300 --no-pager 2>/dev/null | grep -oE 'k=[A-Za-z0-9._~-]{16,}' | tail -1 | cut -c3-`
	for _, h := range cfg.Hosts {
		if h == "" {
			continue
		}
		if k := run(h, script); k != "" {
			return k
		}
		if k := run(h, fallback); k != "" {
			return k
		}
	}
	return ""
}

// syncKey 保证 cfg.Key 是 Pi 上真正生效的那个：先用现成的 key 探一次，
// 401 就去 Pi 上取当前的，取到并验证通过就写回配置。
// magpie 的 key 平时不轮换（systemd 里写死 MAGPIE_WEB_KEY），
// 但手动启动、单元被覆盖、换机器这些情况会让它变，那时页面会 401。
func syncKey(cfg *Config, upstream string, logf func(string, ...any)) {
	if probeKey(upstream, cfg.Key) {
		logf("web key 有效")
		return
	}
	logf("web key 失效（401），去 Pi 上取当前的")
	k := fetchKeyFromPi(*cfg)
	if k == "" {
		logf("取不到新 key，沿用配置里的")
		return
	}
	if !probeKey(upstream, k) {
		logf("取到的 key 换了 cookie 还是不通，忽略")
		return
	}
	cfg.Key = k
	saveConfig(*cfg)
	logf("已同步新 key（%s…）并写回配置", k[:6])
}

func (p *proxy) logf(format string, a ...any) {
	if p.logFile == nil {
		return
	}
	p.logMu.Lock()
	defer p.logMu.Unlock()
	fmt.Fprintf(p.logFile, time.Now().Format("15:04:05.000 ")+format+"\n", a...)
}

func cacheable(path string) bool {
	for _, ext := range []string{".js", ".css", ".svg", ".png", ".jpg", ".ico", ".woff2", ".woff", ".ttf"} {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}

func (p *proxy) cachePath(key string) string {
	sum := sha1.Sum([]byte(key))
	return filepath.Join(p.cacheDir, hex.EncodeToString(sum[:])+".bin")
}

// cacheHit 命中本地缓存就直接应答，返回 true 表示已经处理完。
// 没命中时顺手剥掉条件请求头：WebView2 会带 If-None-Match，
// 上游只答 304 没有 body，什么都存不下来。
func (p *proxy) cacheHit(w http.ResponseWriter, r *http.Request) bool {
	if p.cacheDir == "" || r.Method != http.MethodGet || !cacheable(r.URL.Path) {
		return false
	}
	if body, err := os.ReadFile(p.cachePath(r.URL.Path)); err == nil && len(body) > 0 && p.fresh(r.URL.Path) {
		w.Header().Set("Content-Type", cacheCT(r.URL.Path))
		// 不给这个的话，页面里每秒重绘一次的组件会每次都真发请求过来
		//（实测 /icons/*.svg 86 次/85 秒）。max-age 让 WebView2 在本地直接命中。
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("X-Magpie-Cache", "hit")
		_, _ = w.Write(body)
		p.logf("HIT   %s", r.URL.Path)
		return true
	}
	r.Header.Del("If-None-Match")
	r.Header.Del("If-Modified-Since")
	r.Header.Del("Range")
	return false
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 排队而不是拒绝：缓存命中走前面，不占闸门
	if p.cacheHit(w, r) {
		return
	}
	select {
	case p.gate <- struct{}{}:
		defer func() { <-p.gate }()
	default:
		// 闸满了：等一下再放，最多 5 秒
		select {
		case p.gate <- struct{}{}:
			defer func() { <-p.gate }()
		case <-time.After(5 * time.Second):
			http.Error(w, "magpie-pi-gui: upstream busy", http.StatusServiceUnavailable)
			return
		}
	}
	if p.updateCoalesce(w, r) {
		return
	}
	if p.cacheHit(w, r) {
		return
	}
	rec := &statusRecorder{ResponseWriter: w, status: 200}
	p.rp.ServeHTTP(rec, r)
	p.logf("%s %s -> %d", r.Method, r.URL.Path, rec.status)
}

// checkVersion 拿上游版本号对比，变了就清缓存。
// 必须有这一步：magpie 升级后资源内容变了但文件名没变（app.js 不会变成
// app.abc123.js），光靠 TTL 会让新版界面吃旧脚本，直接错乱。
// 读 /boot.js 而不是 /api/hello —— 后者要登录 cookie，前者不用。
func (p *proxy) checkVersion() {
	stamp := filepath.Join(p.cacheDir, "version.txt")
	got := ""

	// Transport 显式禁用代理：这里访问的是 127.0.0.1 上的隧道，
	// 而默认 Transport 会走 HTTP_PROXY 环境变量（本机常驻一个不代表能用的代理），
	// 结果连本机回环都被拦。
	client := &http.Client{
		Timeout:   8 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := client.Get("http://" + p.upstream + "/boot.js")
	if err != nil {
		p.logf("版本检测失败: %v", err)
		return
	}
	{
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if i := bytes.Index(raw, []byte(`"version":"`)); i >= 0 {
			rest := raw[i+len(`"version":"`):]
			if j := bytes.IndexByte(rest, '"'); j > 0 {
				got = string(rest[:j])
			}
		}
	}
	if got == "" {
		p.logf("版本未知，缓存沿用")
		return
	}

	old, _ := os.ReadFile(stamp)
	prev := strings.TrimSpace(string(old))
	if prev == got {
		p.logf("版本 %s，缓存沿用", got)
		return
	}
	entries, _ := os.ReadDir(p.cacheDir)
	for _, e := range entries {
		if !e.IsDir() && e.Name() != "version.txt" {
			os.Remove(filepath.Join(p.cacheDir, e.Name()))
		}
	}
	os.WriteFile(stamp, []byte(got), 0o644)
	p.logf("版本 %q -> %q，缓存已清空", prev, got)
}

// fresh 判缓存是否还新鲜。TTL 兜住日常漂移，版本变化由 checkVersion 处理。
func (p *proxy) fresh(path string) bool {
	fi, err := os.Stat(p.cachePath(path))
	if err != nil {
		return false
	}
	return time.Since(fi.ModTime()) < 24*time.Hour
}

func (p *proxy) saveCache(key string, body []byte) {
	if p.cacheDir == "" || len(body) == 0 || len(body) > 16<<20 {
		return
	}
	os.WriteFile(p.cachePath(key), body, 0o644)
}

func cacheCT(path string) string {
	switch {
	case strings.HasSuffix(path, ".js"):
		return "text/javascript; charset=utf-8"
	case strings.HasSuffix(path, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(path, ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(path, ".png"):
		return "image/png"
	case strings.HasSuffix(path, ".jpg"):
		return "image/jpeg"
	case strings.HasSuffix(path, ".ico"):
		return "image/x-icon"
	case strings.HasSuffix(path, ".woff2"):
		return "font/woff2"
	case strings.HasSuffix(path, ".woff"):
		return "font/woff"
	case strings.HasSuffix(path, ".ttf"):
		return "font/ttf"
	}
	return "application/octet-stream"
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ---------- 预热 ----------

func warmUp(target string, port int, key string) {
	cookie := fmt.Sprintf("magpie_web_%d=%s", port, key)
	// 只打页面端口的接口。别加 /v1/*：那些是网关路由，
	// 在页面端口上会被当成"来自另一台机器"而 403，白跑一趟。
	paths := []string{"/api/state", "/api/settings", "/api/providers"}
	var wg sync.WaitGroup
	for _, p := range paths {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", target, 3*time.Second)
			if err != nil {
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(12 * time.Second))
			fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nCookie: %s\r\nUser-Agent: magpie-pi-gui\r\nConnection: close\r\n\r\n", p, target, cookie)
			io.Copy(io.Discard, conn)
		}(p)
	}
	wg.Wait()
}

func main() {
	scale := enableDPI()
	cfg := loadConfig()

	// 凭据不写在代码里，首次运行得让用户填进 config.json
	if cfg.Key == "" {
		cfgPath := filepath.Join(configDir(), "config.json")
		msgBox("magpie · 还差一步",
			"第一次运行要先填远端的 MAGPIE_WEB_KEY。\n\n"+
				"已经帮你打开配置文件，把 key 填进 \"key\" 字段后保存，再重新打开。\n\n"+
				cfgPath, 0x40)
		c := exec.Command("notepad.exe", cfgPath)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = c.Start()
		os.Exit(0)
	}

	upstream, tunnel, tried := connect(cfg)
	if tunnel != nil {
		tun.replace(tunnel)
		defer tun.kill()
	}
	if upstream == "" {
		detail := ""
		for _, t := range tried {
			detail += "  · " + t + "\n"
		}
		msgBox("magpie · 连不上 Pi", fmt.Sprintf(
			"这些地址都不通：\n%s\n按顺序检查：\n"+
				"  1. Pi 是否开机、ZeroTier 是否在线\n"+
				"  2. Pi 上：systemctl --user status magpie\n"+
				"  3. SSH 密钥是否还在 %s\n\n"+
				"配置文件：\n%s",
			detail, cfg.SSH.KeyPath, filepath.Join(configDir(), "config.json")), 0x10)
		os.Exit(1)
	}

	// 网关隧道校验：Pi 上 magpie 的网关是 3425，历史上有人写成 4425，
	// 那样 ssh 的 -L 会指向一个不存在的端口，页面拿不到网关就空白重载。
	// 这里探一下本地隧道口，不通就换另一个常见端口重连一次。
	if !portOpen(fmt.Sprintf("127.0.0.1:%d", tunnelGW), 2*time.Second) {
		alt := 3425
		if cfg.Gateway == 3425 {
			alt = 4425
		}
		cfg.Gateway = alt
		tun.kill()
		for _, h := range cfg.Hosts {
			if h == "" || !portOpen(net.JoinHostPort(h, "22"), 1500*time.Millisecond) {
				continue
			}
			if c, err := startTunnel(cfg, h); err == nil && waitPort(fmt.Sprintf("127.0.0.1:%d", tunnelPort), 8*time.Second) {
				tun.replace(c)
				break
			}
		}
		if portOpen(fmt.Sprintf("127.0.0.1:%d", tunnelGW), 2*time.Second) {
			saveConfig(cfg)
		}
	}

	go warmUp(upstream, cfg.Port, cfg.Key)

	px := newProxy(upstream, cfg)
	if px.logFile != nil {
		defer px.logFile.Close()
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort))
	if err != nil {
		msgBox("magpie · 代理端口被占用", fmt.Sprintf(
			"127.0.0.1:%d 起不来：%v\n\n可能有上一个窗口还没退干净。",
			proxyPort, err), 0x10)
		os.Exit(1)
	}
	go http.Serve(ln, px)
	px.logf("代理启动 127.0.0.1:%d -> %s（缓存 %v）", proxyPort, upstream, cfg.cacheOn())
	if cfg.cacheOn() {
		// 给隧道一点时间：waitPort 只验证了 TCP 能握手，
		// ssh 的转发通道要稍后才真正接上。
		go func() {
			time.Sleep(1500 * time.Millisecond)
			px.checkVersion()
		}()
	}

	w0 := uint(float64(cfg.Width) * scale)
	h0 := uint(float64(cfg.Height) * scale)
	if sw, _, _ := user32.NewProc("GetSystemMetrics").Call(0); sw > 0 {
		if max := uint(float64(sw) * 0.92); w0 > max {
			w0 = max
		}
	}
	if sh, _, _ := user32.NewProc("GetSystemMetrics").Call(1); sh > 0 {
		if max := uint(float64(sh) * 0.90); h0 > max {
			h0 = max
		}
	}

	// 上一次点"清缓存"时留下的标记：WebView2 的数据目录在窗口活着时删不掉，
	// 只能等进程退出后再清，所以推迟到这里（创建 WebView 之前）。
	clearWebviewIfMarked()

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     os.Getenv("MAGPIE_DEVTOOLS") == "1",
		DataPath:  filepath.Join(configDir(), "webview"),
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title: cfg.Title, Width: w0, Height: h0, Center: true,
		},
	})
	if w == nil {
		msgBox("magpie · WebView2 初始化失败",
			"系统的 WebView2 运行时不可用。\n\n"+
				"https://go.microsoft.com/fwlink/p/?LinkId=2124703", 0x10)
		os.Exit(1)
	}
	defer w.Destroy()

	if os.Getenv("MAGPIE_DIAG") == "1" {
		diagPath := filepath.Join(configDir(), "diag.json")
		_ = w.Bind("magpieReport", func(s string) error {
			return os.WriteFile(diagPath, []byte(s), 0o644)
		})
		w.Init(`
			setTimeout(function () {
				try {
					window.magpieReport(JSON.stringify({
						dpr: window.devicePixelRatio,
						innerW: window.innerWidth, innerH: window.innerHeight,
						screenW: screen.width, screenH: screen.height,
						target: location.host,
						gateway: window.bootPrefs && window.bootPrefs.sideGateway ? window.bootPrefs.sideGateway.url : "?",
						ua: navigator.userAgent
					}));
				} catch (e) { window.magpieReport('ERR ' + e); }
			}, 3000);`)
	}

	// 页面地址里带着 key：先确认它还有效，失效就自动从 Pi 取一个
	syncKey(&cfg, upstream, px.logf)

	pageURL := fmt.Sprintf("http://127.0.0.1:%d/?k=%s", proxyPort, url.QueryEscape(cfg.Key))
	w.Navigate(pageURL)
	go autoUpdate(px, fmt.Sprintf("http://127.0.0.1:%d", tunnelPort), cfg.Key, 10*time.Minute)

	// 托盘：子类化窗口过程，接管关闭按钮和托盘消息
	hwnd := uintptr(w.Window())

	// 还原上次的窗口位置（0 表示没记过，保持居中）
	if cfg.WinX != 0 || cfg.WinY != 0 {
		// SWP_NOSIZE | SWP_NOZORDER
		user32.NewProc("SetWindowPos").Call(hwnd, 0,
			uintptr(cfg.WinX), uintptr(cfg.WinY), 0, 0, 0x0001|0x0004)
	}
	// 退出时记下位置。destroy 是更早注册的 defer，所以这里先跑
	defer func() {
		var r struct{ L, T, R, B int32 }
		user32.NewProc("GetWindowRect").Call(hwnd, uintptr(unsafe.Pointer(&r)))
		if r.R > r.L && r.B > r.T {
			cfg.WinX, cfg.WinY = int(r.L), int(r.T)
			saveConfig(cfg)
		}
	}()

	showWin := func() {
		procShowWindow.Call(hwnd, swShow)
		procSetForegroundWindow.Call(hwnd)
	}
	setupTray(hwnd, cfg.Title, &webviewHandle{
		Show:   showWin,
		Hide:   func() { procShowWindow.Call(hwnd, swHide) },
		Reload: func() { w.Dispatch(func() { w.Navigate(pageURL) }) },
		Quit: func() {
			removeTray()
			w.Destroy()
		},
		Autostart:       autostartOn,
		ToggleAutostart: func() bool { return toggleAutostart() },
		ClearCache: func() bool {
			// 两个目录都要清：只清 cache 会留下旧的 boot.js/app.js，
			// 页面拿旧脚本判定版本不符就无限重载（实测 3-4 次/秒，能把 Pi 压垮）。
			os.RemoveAll(filepath.Join(configDir(), "cache"))
			os.WriteFile(filepath.Join(configDir(), "clear-webview"), []byte("1"), 0o600)
			px.logf("缓存已清空（菜单），WebView 缓存重启后清空")
			go relaunchSelf()
			return true
		},
		RestartPi: func() string { return restartRemote(cfg) },
		OpenLog: func() {
			p := filepath.Join(configDir(), "proxy.log")
			cmd := exec.Command("notepad.exe", p)
			cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
			_ = cmd.Start()
		},
		Zoom: func(delta int) {
			switch delta {
			case 0:
				zoom = 1
			case 1:
				if zoom < 2 {
					zoom += 0.1
				}
			case -1:
				if zoom > 0.6 {
					zoom -= 0.1
				}
			}
			z := zoom
			w.Dispatch(func() {
				w.Eval(fmt.Sprintf("document.documentElement.style.zoom = %g", z))
			})
		},
	})
	px.logf("托盘已就绪")

	if registerHotkey(hwnd) {
		px.logf("全局快捷键 Ctrl+Alt+M 已注册")
	} else {
		px.logf("全局快捷键被占用，跳过")
	}

	// 状态回填：定时探一下上游，把结果写进托盘提示
	go watchUpstream(px, upstream, cfg, w, pageURL)

	// --min 或 MAGPIE_MIN=1：启动后直接收进托盘，只留图标。
	// 开机自启用它，免得每次登录都被一个窗口挡住。
	if hasFlag("--min") || os.Getenv("MAGPIE_MIN") == "1" {
		go func() {
			time.Sleep(2500 * time.Millisecond) // 等页面先画出来，避免闪一下
			w.Dispatch(func() { procShowWindow.Call(hwnd, swHide) })
		}()
	}

	w.Run()
}

// watchUpstream 每 15 秒探一次上游：通断写进托盘提示，断了就重建隧道。
func watchUpstream(px *proxy, upstream string, cfg Config, w webview2.WebView, pageURL string) {
	last := true
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for range t.C {
		ok := portOpen(upstream, 2*time.Second)
		if ok == last {
			continue
		}
		last = ok
		if ok {
			setTrayTip(cfg.Title + " · 已连接")
			px.logf("上游恢复")
			continue
		}

		// 断了：重建隧道，然后把页面重新载一次。
		// 隧道端口是固定的，代理那边不用改，只换掉 ssh 进程本身。
		setTrayTip(cfg.Title + " · 断开，重连中…")
		px.logf("上游断开，开始重连")
		if reconnect(cfg) {
			px.logf("重连成功")
			setTrayTip(cfg.Title + " · 已重连")
			last = true
			w.Dispatch(func() { w.Navigate(pageURL) })
		} else {
			px.logf("重连失败")
			setTrayTip(cfg.Title + " · 重连失败，点托盘重试")
		}
	}
}

// reconnect 杀掉旧隧道、按 hosts 顺序重新建一条。
// 只在 watchUpstream 那个 goroutine 里调用，tun 自带锁。
func reconnect(cfg Config) bool {
	tun.kill()
	// 给内核一点时间把端口释放掉，否则新 ssh 会因端口占用直接退出
	time.Sleep(600 * time.Millisecond)

	local := fmt.Sprintf("127.0.0.1:%d", tunnelPort)
	for _, h := range cfg.Hosts {
		if h == "" {
			continue
		}
		if !portOpen(net.JoinHostPort(h, "22"), 1500*time.Millisecond) {
			continue
		}
		cmd, err := startTunnel(cfg, h)
		if err != nil {
			continue
		}
		if waitPort(local, 8*time.Second) {
			// waitPort 只证明 TCP 能握手，ssh 的转发通道要稍后才真正接上。
			// 只探一次会误判成失败，给一个重试窗口。
			deadline := time.Now().Add(8 * time.Second)
			for time.Now().Before(deadline) {
				if looksLikeMagpie(local) {
					tun.replace(cmd)
					return true
				}
				time.Sleep(300 * time.Millisecond)
			}
		}
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	return false
}

// restartRemote 走 SSH 重启远端 magpie。隧道是 ssh -N（不执行命令），
// 所以这里另开一条连接，不复用那条转发。
func restartRemote(cfg Config) string {
	ssh := findSSH()
	if ssh == "" {
		return "托盘 · 找不到 ssh.exe"
	}
	host := ""
	for _, h := range cfg.Hosts {
		if h != "" {
			host = h
			break
		}
	}
	if host == "" {
		return "托盘 · 没有配置主机"
	}
	cmd := exec.Command(ssh,
		"-i", cfg.SSH.KeyPath,
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=NUL",
		"-o", "ConnectTimeout=8",
		fmt.Sprintf("%s@%s", cfg.SSH.User, host),
		"systemctl --user restart magpie",
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		return "重启失败：" + err.Error()
	}
	return cfg.Title + " · 已重启 Pi"
}

func hasFlag(f string) bool {
	for _, a := range os.Args[1:] {
		if a == f {
			return true
		}
	}
	return false
}

// zoom 是页面缩放倍数，Ctrl +/-/0 调。
var zoom = 1.0

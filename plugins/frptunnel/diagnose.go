package frptunnel

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// CheckItem is one self-check finding.
type CheckItem struct {
	ID      string `json:"id"`
	Level   string `json:"level"` // error | warn | ok
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

// CheckResult is state.lastCheck and the selfcheck response.
type CheckResult struct {
	When   string         `json:"when"`
	Level  string         `json:"level"` // ok | warn | error
	Counts map[string]int `json:"counts"`
	Items  []CheckItem    `json:"items"`
}

func levelOf(items []CheckItem) string {
	hasWarn := false
	for _, it := range items {
		if it.Level == "error" {
			return "error"
		}
		if it.Level == "warn" {
			hasWarn = true
		}
	}
	if hasWarn {
		return "warn"
	}
	return "ok"
}

// RunSelfCheck checks what the plugin can about its environment, config,
// process, listeners and gate. Problems are for the page to show the user.
func RunSelfCheck() CheckResult {
	items := []CheckItem{}
	add := func(id, level, msg, hint string) {
		items = append(items, CheckItem{ID: id, Level: level, Message: msg, Hint: hint})
	}

	if len(embeddedFRPC()) == 0 {
		add("frpc_binary_missing", "error", "内置 frpc 缺失或损坏", "重新安装插件")
	}
	if c, err := net.DialTimeout("tcp", "127.0.0.1:3425", 300*time.Millisecond); err != nil {
		add("gateway_down", "error", "magpie 主网关没有在 127.0.0.1:3425 监听", "先确认 magpie 主服务正常")
	} else {
		c.Close()
	}
	if os.Getenv("MAGPIE_TUNNEL_ADDR") != "" {
		add("legacy_3426", "warn", "发现遗留的 MAGPIE_TUNNEL_ADDR 配置", "清理旧 3426 方案的环境变量")
	}

	st, _ := ReadState()
	if st.Current == "" {
		add("no_config", "warn", "尚未导入 frpc 配置文件", "打开页面导入 frpc.toml")
		return finishCheck(items)
	}
	text, err := ReadConfig(st.Current)
	if err != nil {
		add("config_unreadable", "error", "读不到已保存的配置", "重新导入")
		return finishCheck(items)
	}
	if ConfigID(text) != st.Current {
		add("config_changed", "warn", "配置文件在导入后改过了", "重新导入")
	}
	c, err := ParseConfig(text)
	if err != nil {
		add("frpc_verify_failed", "error", "配置解析失败: "+err.Error(), "改配置后重新导入")
		return finishCheck(items)
	}
	for _, p := range c.Proxies {
		if p.LocalIP != "" && p.LocalIP != "127.0.0.1" && p.LocalIP != "localhost" && p.LocalIP != "::1" {
			add("localip_not_loopback", "warn", fmt.Sprintf("proxy %s 的 localIP=%s 不是 127.0.0.1", p.Name, p.LocalIP), "插件只接管 127.0.0.1:<localPort>")
		}
	}
	ports := ConfigPorts(c)
	if len(ports) == 0 {
		add("no_proxies", "error", "配置里没有 proxy 的 localPort", "检查 [[proxies]] 段")
	}
	s := Default()
	s.mu.Lock()
	running, lastErr := s.running, s.lastErr
	s.mu.Unlock()
	own := s.ownedPorts()
	for _, p := range ports {
		if own[p] {
			continue // our own listener holds it
		}
		if err := CheckListenPort(p); err != nil {
			if p == 3425 {
				add("localport_occupied", "error", "127.0.0.1:3425 被主网关占用", "把配置的 localPort 改成空闲端口（如 3427）再导入")
			} else {
				add("localport_occupied", "error", "127.0.0.1:"+fmt.Sprint(p)+" 被占用", "把配置的 localPort 换成空闲端口")
			}
		}
	}

	if st.Enabled && !running {
		msg := "frpc 没有在运行"
		if lastErr != "" {
			msg += "：" + lastErr
		}
		add("frpc_not_running", "error", msg, "看日志；应用或重新应用配置")
	}
	logs := LogTail(logPath(), 200)
	if i := strings.LastIndex(logs, "start frpc service for config file"); i >= 0 {
		logs = logs[i:] // only this start's lines: old failed attempts are not the current state
	}
	switch {
	case strings.Contains(strings.ToLower(logs), "login to server failed") || strings.Contains(strings.ToLower(logs), "auth") && strings.Contains(strings.ToLower(logs), "fail"):
		add("login_failed", "error", "FRP 登录失败：检查 serverAddr/serverPort/auth.token", "看日志")
	case strings.Contains(logs, "connection refused") || strings.Contains(logs, "dial tcp"):
		add("connect_failed", "error", "连不上 FRP 服务器：检查 serverAddr/serverPort 与网络", "")
	case strings.Contains(logs, "port already used"):
		add("remote_port_used", "error", "远端 remotePort 被占用，换一个", "")
	}
	for _, p := range ports {
		if dialOK(p) == false && running {
			add("listener_missing", "error", fmt.Sprintf("专用网关端口 %d 未监听", p), "")
		}
		if running && dialOK(p) {
			if code := probeNoKey(p); code == http.StatusUnauthorized || code == 0 {
				// 401 OK
			} else {
				add("gate_not_enforcing", "error", fmt.Sprintf("专用网关端口 %d 无 key 请求不是 401（是 %d）", p, code), "立即停用")
			}
		}
	}
	keys, _ := LoadKeys()
	enabled := 0
	for _, k := range keys {
		if k.Enabled && !KeyExpired(k) {
			enabled++
			if len(k.Models) == 0 {
				add("key_empty_models", "warn", fmt.Sprintf("key %s 没允许任何模型", k.Name), "")
			}
			if k.Limit.MaxRequests > 0 && k.Used.Requests*100/k.Limit.MaxRequests >= 90 {
				add("quota_low", "warn", fmt.Sprintf("key %s 的额度快用完", k.Name), "")
			}
			if k.ExpiresAt != "" {
				if t, err := time.Parse(time.RFC3339, k.ExpiresAt); err == nil && time.Until(t) < 7*24*time.Hour {
					add("key_expiring", "warn", fmt.Sprintf("key %s 将在 %d 天后过期", k.Name, int(time.Until(t).Hours()/24)), "")
				}
			}
		}
	}
	if enabled == 0 {
		add("no_api_key", "warn", "还没有可用的 API key，客户端会全部 401", "在 API Key 区新建")
	}
	return finishCheck(items)
}

func finishCheck(items []CheckItem) CheckResult {
	level := levelOf(items)
	counts := map[string]int{"error": 0, "warn": 0, "ok": 0}
	for _, it := range items {
		counts[it.Level]++
	}
	if len(items) == 0 {
		counts["ok"] = 1
	}
	res := CheckResult{When: time.Now().Format(time.RFC3339), Level: level, Counts: counts, Items: items}
	st, _ := ReadState()
	st.LastCheck = &res
	_ = WriteState(st)
	return res
}

func dialOK(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

const selfCheckHeader = "X-Magpie-Frptunnel-Selfcheck"

func probeNoKey(port int) int {
	cl := &http.Client{Timeout: 800 * time.Millisecond, Transport: &http.Transport{Proxy: nil}}
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/v1/models", port), nil)
	req.Header.Set(selfCheckHeader, "1")
	req.Header.Set("X-Magpie-Frptunnel-Probe", Default().gate.probeToken)
	resp, err := cl.Do(req)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func logPath() string { return DataDir() + "/logs/frpc.log" }

// LastCheckJSON is the cached result as JSON, for the API.
func LastCheckJSON() json.RawMessage {
	st, _ := ReadState()
	if st.LastCheck == nil {
		return json.RawMessage("null")
	}
	b, _ := json.Marshal(st.LastCheck)
	return b
}

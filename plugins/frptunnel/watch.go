package frptunnel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yetone/magpie/internal/masking"
	"github.com/yetone/magpie/internal/pii"
	"github.com/yetone/magpie/internal/settings"
)

// ProbeSample is one public-tunnel availability probe (HTTP 401 expected).
type ProbeSample struct {
	Time   string `json:"time"`
	Target string `json:"target,omitempty"`
	OK     bool   `json:"ok"`
	MS     int    `json:"ms"`
	Code   int    `json:"code,omitempty"`
	Err    string `json:"err,omitempty"`
}

var (
	watchOnce  sync.Once
	probeMu    sync.Mutex
	probeRing  []ProbeSample
	notifyMu   sync.Mutex
	notifySent = map[string]time.Time{}
	failMu     sync.Mutex
	failCount  int
)

const maxProbeSamples = 240

// startWatchLoop starts the background watcher once per process: a public
// health probe every 30 s and the webhook alert check. It never touches the
// /v1 gate request path.
func startWatchLoop() {
	watchOnce.Do(func() {
		go func() {
			// Warm the privacy masking model off the request path so the
			// first tunneled request does not pay a multi-second cold load.
			st := settings.Shared()
			if masking.Wanted(st) && masking.ModelWanted(st) {
				m := pii.Of(pii.Choose(st.RedactModelName, true))
				if m.Installed() {
					m.Warm()
				}
			}
			time.Sleep(8 * time.Second)
			watchTick()
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for range t.C {
				watchTick()
			}
		}()
	})
}

func watchTick() {
	if st, err := ReadState(); err != nil || !st.Enabled {
		return
	}
	sample := RunPublicProbe()
	noteProbeResult(sample.OK)
	checkWebhookAlerts()
}

func noteProbeResult(ok bool) {
	failMu.Lock()
	if ok {
		failCount = 0
		failMu.Unlock()
		return
	}
	failCount++
	n := failCount
	failMu.Unlock()
	if n < 3 {
		return
	}
	s := Default().settingsSnapshot()
	backup := strings.TrimSpace(s.BackupServer)
	if backup == "" {
		return
	}
	host, pstr, err := net.SplitHostPort(backup)
	if err != nil {
		host, pstr = backup, ""
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return
	}
	st, err := ReadState()
	if err != nil || st.Current == "" || !st.Enabled {
		return
	}
	text, err := ReadConfig(st.Current)
	if err != nil {
		return
	}
	cur, err := ParseConfig(text)
	if err != nil {
		return
	}
	port := cur.ServerPort
	if pstr != "" {
		p, e := strconv.Atoi(pstr)
		if e != nil || p <= 0 {
			return
		}
		port = p
	}
	if cur.ServerAddr == host && cur.ServerPort == port {
		return
	}
	derived, err := WithServerAddr(text, host, port)
	if err != nil {
		AppendHistory("failover failed: " + err.Error())
		return
	}
	res, err := ApplyConfig(derived)
	if err != nil || !res.OK {
		msg := ""
		if err != nil {
			msg = err.Error()
		} else {
			msg = res.Message
		}
		AppendHistory("failover failed: " + msg)
		return
	}
	failMu.Lock()
	failCount = 0
	failMu.Unlock()
	AppendHistory("failover: " + host + ":" + strconv.Itoa(port))
}

func publicProbeTarget() (string, error) {
	st, err := ReadState()
	if err != nil {
		return "", err
	}
	if st.Current == "" {
		return "", fmt.Errorf("no tunnel config")
	}
	text, err := ReadConfig(st.Current)
	if err != nil {
		return "", err
	}
	c, err := ParseConfig(text)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(c.ServerAddr) == "" {
		return "", fmt.Errorf("no serverAddr")
	}
	for _, p := range c.Proxies {
		if p.RemotePort > 0 {
			host := strings.Trim(c.ServerAddr, "[]")
			return "http://" + net.JoinHostPort(host, strconv.Itoa(p.RemotePort)) + "/v1/models", nil
		}
	}
	return "", fmt.Errorf("config has no remotePort")
}

// RunPublicProbe checks the tunnel's public HTTP endpoint end to end.
func RunPublicProbe() ProbeSample {
	now := time.Now()
	rec := ProbeSample{Time: now.Format(time.RFC3339Nano)}
	target, err := publicProbeTarget()
	rec.Target = target
	if err != nil {
		rec.Err = err.Error()
	} else {
		cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
		req, _ := http.NewRequest("GET", target, nil)
		req.Header.Set("X-Magpie-Frptunnel-Probe", Default().gate.probeToken)
		t0 := time.Now()
		resp, err := cl.Do(req)
		rec.MS = int(time.Since(t0).Milliseconds())
		if err != nil {
			rec.Err = err.Error()
		} else {
			resp.Body.Close()
			rec.Code = resp.StatusCode
			rec.OK = resp.StatusCode == http.StatusUnauthorized
		}
	}
	probeMu.Lock()
	probeRing = append(probeRing, rec)
	if len(probeRing) > maxProbeSamples {
		probeRing = probeRing[len(probeRing)-maxProbeSamples:]
	}
	probeMu.Unlock()
	return rec
}

func ProbeSnapshot() []ProbeSample {
	probeMu.Lock()
	defer probeMu.Unlock()
	out := make([]ProbeSample, len(probeRing))
	copy(out, probeRing)
	return out
}

func inQuiet(start, end string) bool {
	parse := func(v string) (int, bool) {
		v = strings.TrimSpace(v)
		if v == "" {
			return 0, true
		}
		t, err := time.Parse("15:04", v)
		if err != nil {
			return 0, false
		}
		return t.Hour()*60 + t.Minute(), true
	}
	a, ok1 := parse(start)
	b, ok2 := parse(end)
	if !ok1 || !ok2 || strings.TrimSpace(start) == "" || strings.TrimSpace(end) == "" {
		return false
	}
	now := time.Now()
	cur := now.Hour()*60 + now.Minute()
	if a == b {
		return false
	}
	if a < b {
		return cur >= a && cur < b
	}
	return cur >= a || cur < b
}

func checkWebhookAlerts() {
	s := Default().settingsSnapshot()
	rawURL := strings.TrimSpace(s.WebhookURL)
	if rawURL == "" || inQuiet(s.QuietStart, s.QuietEnd) {
		return
	}
	srv := Default()
	srv.mu.Lock()
	running := srv.running
	srv.mu.Unlock()
	if !running {
		sendAlertOnce(rawURL, "down", "FRP Tunnel 已断线")
	}
	d, err := BuildDashboard("1h", time.Now())
	if err != nil {
		return
	}
	if s.Alert5xx > 0 && d.StatusCounts["5xx"] >= s.Alert5xx {
		sendAlertOnce(rawURL, "5xx", fmt.Sprintf("FRP Tunnel 近 1 小时 5xx=%d", d.StatusCounts["5xx"]))
	}
	for _, a := range d.Alerts {
		if strings.Contains(a.Message, "额度") {
			sendAlertOnce(rawURL, "quota:"+a.Message, a.Message)
		}
	}
}

func sendAlertOnce(rawURL, key, msg string) {
	now := time.Now()
	notifyMu.Lock()
	if t := notifySent[key]; !t.IsZero() && now.Sub(t) < 30*time.Minute {
		notifyMu.Unlock()
		return
	}
	notifySent[key] = now
	notifyMu.Unlock()
	_ = sendWebhook(rawURL, msg)
}

func sendWebhook(rawURL, msg string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid webhook URL")
	}
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
	text := "FRP Tunnel: " + msg

	// Telegram: https://api.telegram.org/bot<token>/sendMessage?chat_id=<id>
	if strings.Contains(u.Host, "api.telegram.org") {
		chat := u.Query().Get("chat_id")
		if chat != "" {
			copyU := *u
			copyU.RawQuery = ""
			resp, err := cl.PostForm(copyU.String(), url.Values{"chat_id": {chat}, "text": {text}})
			if err != nil {
				return err
			}
			resp.Body.Close()
			return nil
		}
	}

	bodyObj := map[string]any{"text": text, "message": text}
	if strings.Contains(u.Host, "oapi.dingtalk.com") || strings.Contains(u.Host, "qyapi.weixin.qq.com") {
		bodyObj = map[string]any{"msgtype": "text", "text": map[string]string{"content": text}}
	}
	b, _ := json.Marshal(bodyObj)
	req, err := http.NewRequest("POST", rawURL, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

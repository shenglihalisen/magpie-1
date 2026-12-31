package frptunnel

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// frptunnelHTTP serves the plugin page's own API: /api/frptunnel/*
func frptunnelHTTP() http.Handler { return http.HandlerFunc(servePluginHTTP) }

func servePluginHTTP(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/api/frptunnel")
	switch {
	case p == "/state" && r.Method == http.MethodGet:
		writeJSONStatus(w, 200, stateJSON())
	case p == "/preview" && r.Method == http.MethodPost:
		var in struct{ Name, Text string }
		if !decode(r, &in) {
			writeJSONStatus(w, 400, map[string]any{"ok": false, "error": "bad json"})
			return
		}
		writeJSONStatus(w, 200, preview(in.Text))
	case p == "/apply" && r.Method == http.MethodPost:
		var in struct{ Name, Text string }
		if !decode(r, &in) {
			writeJSONStatus(w, 400, map[string]any{"ok": false, "error": "bad json"})
			return
		}
		res, err := ApplyConfig(in.Text)
		if err != nil {
			writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSONStatus(w, 200, res)
	case p == "/rollback" && r.Method == http.MethodPost:
		res, err := Rollback()
		if err != nil {
			writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSONStatus(w, 200, res)
	case p == "/start" && r.Method == http.MethodPost:
		if err := SetTunnelEnabled(true); err != nil {
			writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSONStatus(w, 200, map[string]any{"ok": true})
	case p == "/stop" && r.Method == http.MethodPost:
		if err := SetTunnelEnabled(false); err != nil {
			writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSONStatus(w, 200, map[string]any{"ok": true})
	case p == "/enabled" && r.Method == http.MethodPost:
		var in struct {
			Enabled *bool `json:"enabled"`
		}
		if !decode(r, &in) || in.Enabled == nil {
			writeJSONStatus(w, 400, map[string]any{"ok": false, "error": "bad json"})
			return
		}
		if err := SetTunnelEnabled(*in.Enabled); err != nil {
			writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSONStatus(w, 200, map[string]any{"ok": true, "state": stateJSON()})
	case p == "/reload-settings" && r.Method == http.MethodPost:
		if err := ReloadSettingsAndRestart(); err != nil {
			writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSONStatus(w, 200, map[string]any{"ok": true})
	case p == "/logs" && r.Method == http.MethodGet:
		n := 200
		if q := r.URL.Query().Get("tail"); q != "" {
			fmt.Sscanf(q, "%d", &n)
		}
		if n < 1 || n > 2000 {
			n = 200
		}
		writeJSONStatus(w, 200, map[string]any{"log": LogTail(logPath(), n)})
	case p == "/selfcheck":
		if r.Method == http.MethodPost {
			writeJSONStatus(w, 200, RunSelfCheck())
		} else {
			writeJSONStatus(w, 200, json.RawMessage(LastCheckJSON()))
		}
	case p == "/dashboard" && r.Method == http.MethodGet:
		d, err := BuildDashboard(r.URL.Query().Get("range"), time.Now())
		if err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSONStatus(w, 200, d)
	case p == "/events" && r.Method == http.MethodGet:
		serveEvents(w, r)
		return
	case p == "/history" && r.Method == http.MethodGet:
		writeJSONStatus(w, 200, readHistory())
	case p == "/probe" && r.Method == http.MethodGet:
		samples := ProbeSnapshot()
		if len(samples) == 0 {
			samples = []ProbeSample{RunPublicProbe()}
		}
		target := ""
		if len(samples) > 0 {
			target = samples[len(samples)-1].Target
		}
		writeJSONStatus(w, 200, map[string]any{"target": target, "samples": samples})
	case p == "/notify-test" && r.Method == http.MethodPost:
		settings := Default().settingsSnapshot()
		if strings.TrimSpace(settings.WebhookURL) == "" {
			writeJSONStatus(w, 200, map[string]any{"ok": false, "message": "no webhook URL configured"})
			return
		}
		if err := sendWebhook(settings.WebhookURL, "测试告警：webhook 配置成功"); err != nil {
			writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSONStatus(w, 200, map[string]any{"ok": true})
	case p == "/calls" && r.Method == http.MethodGet:
		limit := 50
		if q := r.URL.Query().Get("limit"); q != "" {
			fmt.Sscanf(q, "%d", &limit)
		}
		var before uint64
		if q := r.URL.Query().Get("before"); q != "" {
			before, _ = strconv.ParseUint(q, 10, 64)
		}
		calls, next := CallsPage(limit, before)
		writeJSONStatus(w, 200, map[string]any{"calls": calls, "nextBefore": next})
	case strings.HasPrefix(p, "/calls/") && r.Method == http.MethodGet:
		id, err := strconv.ParseUint(strings.TrimPrefix(p, "/calls/"), 10, 64)
		if err != nil {
			writeJSONStatus(w, http.StatusBadRequest, map[string]any{"error": "bad id"})
			return
		}
		c, ok := callByID(id)
		if !ok {
			writeJSONStatus(w, http.StatusNotFound, map[string]any{"error": "no such call"})
			return
		}
		writeJSONStatus(w, 200, c)
	case p == "/keys" && r.Method == http.MethodGet:
		writeJSONStatus(w, 200, map[string]any{"keys": KeyViews()})
	case p == "/keys" && r.Method == http.MethodPost:
		var in struct {
			Name           string   `json:"name"`
			Models         []string `json:"models"`
			Limit          KeyLimit `json:"limit"`
			MaxConcurrency int      `json:"maxConcurrency"`
		}
		if !decode(r, &in) {
			writeJSONStatus(w, 400, map[string]any{"error": "bad json"})
			return
		}
		k, secret, err := AddKey(in.Name, in.Models, in.Limit, in.MaxConcurrency)
		if err != nil {
			writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
			return
		}
		writeJSONStatus(w, 200, map[string]any{"ok": true, "key": k, "secret": secret})
	case strings.HasPrefix(p, "/keys/"):
		rest := strings.TrimPrefix(p, "/keys/")
		id, tail, _ := strings.Cut(rest, "/")
		if tail == "reset-usage" && r.Method == http.MethodPost {
			if err := UpdateKey(id, func(k *Key) { k.Used = KeyUsed{} }); err != nil {
				writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
				return
			}
			writeJSONStatus(w, 200, map[string]any{"ok": true})
			return
		}
		if r.Method == http.MethodDelete {
			if err := DeleteKey(id); err != nil {
				writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
				return
			}
			writeJSONStatus(w, 200, map[string]any{"ok": true})
			return
		}
		if r.Method == http.MethodPatch || r.Method == http.MethodPost {
			var in struct {
				Name           *string   `json:"name"`
				Enabled        *bool     `json:"enabled"`
				Models         *[]string `json:"models"`
				Limit          *KeyLimit `json:"limit"`
				MaxConcurrency *int      `json:"maxConcurrency"`
			}
			if !decode(r, &in) {
				writeJSONStatus(w, 400, map[string]any{"ok": false, "message": "bad json"})
				return
			}
			if in.Name != nil && strings.TrimSpace(*in.Name) == "" {
				writeJSONStatus(w, 200, map[string]any{"ok": false, "message": "name must not be empty"})
				return
			}
			if in.Limit != nil {
				if err := ValidateLimit(*in.Limit); err != nil {
					writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
					return
				}
			}
			if in.MaxConcurrency != nil && *in.MaxConcurrency < 0 {
				writeJSONStatus(w, 200, map[string]any{"ok": false, "message": "maxConcurrency must be >= 0"})
				return
			}
			if err := UpdateKey(id, func(k *Key) {
				if in.Name != nil {
					k.Name = strings.TrimSpace(*in.Name)
				}
				if in.Enabled != nil {
					k.Enabled = *in.Enabled
				}
				if in.Models != nil {
					k.Models = append([]string{}, (*in.Models)...)
				}
				if in.Limit != nil {
					l := *in.Limit
					if l.Window == "" {
						l.Window = "day"
					}
					k.Limit = l
				}
				if in.MaxConcurrency != nil {
					k.MaxConcurrency = *in.MaxConcurrency
				}
			}); err != nil {
				writeJSONStatus(w, 200, map[string]any{"ok": false, "message": err.Error()})
				return
			}
			writeJSONStatus(w, 200, map[string]any{"ok": true})
			return
		}
		writeJSONStatus(w, 404, map[string]any{"error": "not found"})
	default:
		writeJSONStatus(w, 404, map[string]any{"error": "not found"})
	}
}

func decode(r *http.Request, v any) bool {
	b, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		return false
	}
	return json.Unmarshal(b, v) == nil
}

func stateJSON() map[string]any {
	st, _ := ReadState()
	s := Default()
	s.mu.Lock()
	running, lastErr := s.running, s.lastErr
	since := ""
	if !s.since.IsZero() {
		since = s.since.Format("2006-01-02T15:04:05Z07:00")
	}
	s.mu.Unlock()
	status := "stopped"
	if running {
		status = "running"
	} else if st.Enabled && st.Current != "" {
		status = "failed"
	}
	return map[string]any{
		"status": status, "enabled": st.Enabled, "current": st.Current, "previous": st.Previous,
		"listenPorts": ListenPorts(), "frpcVersion": frpcVersion, "since": since,
		"lastErr": lastErr, "lastCheck": st.LastCheck, "uptimeSec": uptimeSec(),
	}
}

func uptimeSec() int {
	s := Default()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running || s.since.IsZero() {
		return 0
	}
	return int(time.Since(s.since).Seconds())
}

func preview(text string) map[string]any {
	out := map[string]any{"ok": false}
	errors := []string{}
	warnings := []string{}
	c, err := ParseConfig(text)
	if err != nil {
		return map[string]any{"ok": false, "errors": []string{err.Error()}, "warnings": warnings}
	}
	ports := ConfigPorts(c)
	if len(ports) == 0 {
		errors = append(errors, "配置里没有可用的 localPort")
	}
	// Ports this service itself is listening on are free for re-apply:
	// apply stops the old service before rebinding them.
	own := Default().ownedPorts()
	for _, p := range ports {
		if own[p] {
			continue
		}
		if e := CheckListenPort(p); e != nil {
			errors = append(errors, e.Error())
		}
	}
	for _, p := range c.Proxies {
		if p.LocalIP != "" && p.LocalIP != "127.0.0.1" && p.LocalIP != "localhost" && p.LocalIP != "::1" {
			warnings = append(warnings, "proxy "+p.Name+" 的 localIP 不是 127.0.0.1（插件只接管 127.0.0.1 的该端口）")
		}
	}
	out["ok"] = len(errors) == 0
	out["errors"] = errors
	out["warnings"] = warnings
	out["serverAddr"] = c.ServerAddr
	out["serverPort"] = c.ServerPort
	out["proxies"] = c.Proxies
	out["listenPorts"] = ports
	out["note"] = "不改配置：按配置里的 localPort 在 127.0.0.1:<port> 上开专用网关"
	return out
}

// readHistory returns the last entries of history.jsonl (time, event).
func readHistory() []map[string]string {
	b, err := os.ReadFile(DataDir() + "/history.jsonl")
	out := []map[string]string{}
	if err != nil {
		return out
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > 100 {
		lines = lines[len(lines)-100:]
	}
	for _, l := range lines {
		t, ev, ok := strings.Cut(l, "\t")
		if !ok {
			continue
		}
		out = append(out, map[string]string{"time": t, "event": ev})
	}
	return out
}

// serveEvents is the dashboard's SSE stream: a dashboard JSON snapshot every 2s.
var (
	sseMu sync.Mutex
	sseN  int
)

func serveEvents(w http.ResponseWriter, r *http.Request) {
	f, ok := w.(http.Flusher)
	if !ok {
		writeJSONStatus(w, 500, map[string]any{"error": "streaming unsupported"})
		return
	}
	sseMu.Lock()
	if sseN >= 8 {
		sseMu.Unlock()
		writeJSONStatus(w, 429, map[string]any{"error": "too many event streams"})
		return
	}
	sseN++
	sseMu.Unlock()
	defer func() { sseMu.Lock(); sseN--; sseMu.Unlock() }()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	rng := r.URL.Query().Get("range")
	if _, _, err := rangeSpec(rng); err != nil {
		rng = "24h"
	}
	for {
		d, err := BuildDashboard(rng, time.Now())
		if err == nil {
			b, _ := json.Marshal(d)
			fmt.Fprintf(w, "data: %s\n\n", b)
			f.Flush()
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

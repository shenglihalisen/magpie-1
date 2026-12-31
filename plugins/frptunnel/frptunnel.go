// Package frptunnel is magpie's built-in FRP tunnel plugin.
//
// It runs a dedicated API gateway for a frp tunnel: a gateway handler from
// internal/gateway is mounted behind a plugin-owned gate that checks its
// own, independent API keys (allowed models, quota, concurrency). An
// embedded frpc binary is the tunnel client; the user only imports an
// frpc config file. It also self-checks and can roll back to a previous
// config.
package frptunnel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yetone/magpie/internal/pluginrt"
	"github.com/yetone/magpie/internal/settings"
)

// Settings are the plugin's own settings: what Plugins › Built-in draws.
type Settings struct {
	AutoStart     bool   `json:"autoStart" title:"Start the tunnel with magpie" description:"Start the last imported frpc config when magpie starts"`
	CheckEverySec int    `json:"checkEverySec" title:"Self-check every (seconds)" description:"How often the self-check runs while the plugin is on; 0 turns the timer off" min:"0" max:"3600"`
	TunnelProxy   string `json:"tunnelProxy" title:"Tunnel outbound proxy (proxyURL)" description:"HTTP proxy URL for frpc only, e.g. http://127.0.0.1:7890; blank follows magpie's proxy environment"`
	Alert5xx      int    `json:"alert5xx" title:"5xx alert threshold per hour" description:"Send one webhook alert when 5xx calls in the last hour reach this number; 0 turns it off" min:"0" max:"10000"`
	AlertQuotaPct int    `json:"alertQuotaPct" title:"Quota alert threshold (%)" description:"Alert when a key's quota reaches this percent; 0 turns it off" min:"0" max:"100"`
	WebhookURL    string `json:"webhookURL" title:"Alert webhook URL" description:"DingTalk, WeCom, Telegram or a generic JSON webhook; blank turns webhooks off"`
	QuietStart    string `json:"quietStart" title:"Quiet hours start (HH:MM)" description:"No webhook during this window; blank = no quiet hours"`
	QuietEnd      string `json:"quietEnd" title:"Quiet hours end (HH:MM)" description:"No webhook during this window; blank = no quiet hours"`
	BackupServer  string `json:"backupServer" title:"Backup frps server (host:port)" description:"Optional: after 3 failed public probes, switch the active config to this server automatically; blank turns failover off"`
	MaxRPS        int    `json:"maxRPS" title:"Global request rate limit (requests/second)" description:"Cap authenticated tunnel requests across all keys; 0 turns it off" min:"0" max:"100000"`
}

func init() {
	pluginrt.Register(pluginrt.Manifest{
		ID: "frptunnel", API: "^1", Requires: []string{"window"},
		Name: "FRP tunnel",
		Sub:  "Import an frpc config file: a dedicated gateway for the tunnel with its own API keys, allowed models, limits and concurrency; self-check and rollback",
		One:  "1 tunnel config", Many: "{n} tunnel configs",
		InUse:    InUse,
		Parts:    []pluginrt.Part{{Slot: "nav.page", Key: "frptunnel"}},
		Settings: Settings{AutoStart: true, CheckEverySec: 60, Alert5xx: 3, AlertQuotaPct: 80},
		Client:   []string{"i18n.js", "chart.js", "dashboard.js", "frptunnel.js", "dashboard.css", "frptunnel.css"},
		Apply:    Apply,
	})
}

// InUse: a saved tunnel config means the plugin is in use and stays on.
func InUse() (int, error) {
	st, err := ReadState()
	if err != nil {
		return 1, nil // unknown is never unused
	}
	if st.Current != "" {
		return 1, nil
	}
	return 0, nil
}

// Apply is the plugin's lifecycle: start the service and stop it on unload.
func Apply(c *pluginrt.Ctx) error {
	s := Default()
	s.SetSettings(SettingsFromCtx(c.Config))
	c.MountHTTP("/api/frptunnel/", frptunnelHTTP())
	c.OnDispose(func() { s.Stop(); FlushKeys() })
	defaultStats.LoadPersisted()
	startWatchLoop()
	return s.Apply()
}

// SettingsFromCtx reads the composed plugin config.
func SettingsFromCtx(cfg map[string]any) Settings {
	s := Settings{AutoStart: true, CheckEverySec: 60, Alert5xx: 3, AlertQuotaPct: 80}
	if v, ok := cfg["autoStart"].(bool); ok {
		s.AutoStart = v
	}
	if v, ok := cfg["checkEverySec"].(float64); ok {
		s.CheckEverySec = int(v)
	} else if v, ok := cfg["checkEverySec"].(int); ok {
		s.CheckEverySec = v
	}
	if v, ok := cfg["tunnelProxy"].(string); ok {
		s.TunnelProxy = v
	}
	readInt := func(key string) int {
		if v, ok := cfg[key].(float64); ok {
			return int(v)
		}
		if v, ok := cfg[key].(int); ok {
			return v
		}
		return 0
	}
	readStr := func(key string) string {
		if v, ok := cfg[key].(string); ok {
			return v
		}
		return ""
	}
	if _, ok := cfg["alert5xx"]; ok {
		s.Alert5xx = readInt("alert5xx")
	}
	if _, ok := cfg["alertQuotaPct"]; ok {
		s.AlertQuotaPct = readInt("alertQuotaPct")
	}
	s.WebhookURL = readStr("webhookURL")
	s.QuietStart = readStr("quietStart")
	s.QuietEnd = readStr("quietEnd")
	s.BackupServer = readStr("backupServer")
	if _, ok := cfg["maxRPS"]; ok {
		s.MaxRPS = readInt("maxRPS")
	}
	return s
}

// ---- state and config store ----

// DataDir is where the plugin keeps everything: ~/.config/magpie/frptunnel.
func DataDir() string   { return filepath.Join(settings.Dir(), "frptunnel") }
func StatePath() string { return filepath.Join(DataDir(), "state.json") }
func KeysPath() string  { return filepath.Join(DataDir(), "keys.json") }

// State is state.json.
type State struct {
	Schema    int          `json:"schema"`
	Enabled   bool         `json:"enabled"`
	Current   string       `json:"current,omitempty"`  // config id, sha256 hex
	Previous  string       `json:"previous,omitempty"` // last good before Current
	UpdatedAt string       `json:"updatedAt,omitempty"`
	LastCheck *CheckResult `json:"lastCheck,omitempty"`
}

func ReadState() (State, error) {
	b, err := os.ReadFile(StatePath())
	if os.IsNotExist(err) {
		return State{Schema: 1}, nil
	}
	if err != nil {
		return State{Schema: 1}, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return State{Schema: 1}, err
	}
	if st.Schema == 0 {
		st.Schema = 1
	}
	return st, nil
}

func WriteState(st State) error {
	st.UpdatedAt = time.Now().Format(time.RFC3339)
	return writeJSONFile(StatePath(), st)
}

func writeJSONFile(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, b, 0o600)
}

func writeFileAtomic(path string, b []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ConfigID is the sha256 hex of a config text: the config's id and file name.
func ConfigID(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func configPath(id string) string { return filepath.Join(DataDir(), "configs", id+".toml") }

// SaveConfig stores text under its sha256 id and returns the id.
func SaveConfig(text string) (string, error) {
	id := ConfigID(text)
	if err := writeFileAtomic(configPath(id), []byte(text), 0o600); err != nil {
		return "", err
	}
	return id, nil
}

// ReadConfig reads the config text with that id.
func ReadConfig(id string) (string, error) {
	if id == "" {
		return "", fmt.Errorf("no config")
	}
	if strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") {
		return "", fmt.Errorf("bad config id")
	}
	b, err := os.ReadFile(configPath(id))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// CurrentConfig returns the text of the active config.
func CurrentConfig() (string, error) {
	st, err := ReadState()
	if err != nil {
		return "", err
	}
	return ReadConfig(st.Current)
}

// AppendHistory adds one line to history.jsonl.
func AppendHistory(event string) {
	p := filepath.Join(DataDir(), "history.jsonl")
	_ = os.MkdirAll(DataDir(), 0o700)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s\t%s\n", time.Now().Format(time.RFC3339), event)
}

// LogTail returns the last n lines of a log file (best effort).
func LogTail(path string, n int) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() <= 0 {
		return ""
	}
	size := fi.Size()
	const chunk = 64 << 10
	off := size
	var buf []byte
	for off > 0 && strings.Count(string(buf), "\n") < n+1 {
		step := int64(chunk)
		if off < step {
			step = off
		}
		off -= step
		part := make([]byte, step)
		if _, err := f.ReadAt(part, off); err != nil {
			break
		}
		buf = append(part, buf...)
	}
	lines := strings.Split(strings.TrimRight(string(buf), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

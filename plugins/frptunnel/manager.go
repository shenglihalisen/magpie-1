package frptunnel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/yetone/magpie/internal/pluginrt"
)

// Service is the plugin's in-process runtime: the dedicated gateway's
// listeners and the embedded frpc child.
type Service struct {
	mu       sync.Mutex
	settings Settings
	gate     *gateState

	servers   []*http.Server
	listeners []net.Listener
	cmd       *exec.Cmd
	running   bool
	lastErr   string
	since     time.Time

	stopCheck chan struct{}
}

var defaultService = &Service{gate: newGateState()}

// Default is the one service a magpie process runs.
func Default() *Service { return defaultService }

func (s *Service) SetSettings(x Settings) {
	s.mu.Lock()
	s.settings = x
	if s.gate != nil {
		s.gate.maxRPS.Store(int32(x.MaxRPS))
	}
	s.mu.Unlock()
}

func (s *Service) settingsSnapshot() Settings { s.mu.Lock(); defer s.mu.Unlock(); return s.settings }

// Apply is what pluginrt.Ctx.Apply calls: start if a config is enabled and
// the AutoStart setting is on.
func (s *Service) Apply() error {
	st, err := ReadState()
	if err != nil {
		return err
	}
	if s.shouldAutoStart(st) {
		_ = s.Start()
		s.startChecker()
	}
	return nil
}

// shouldAutoStart reports whether Apply should bring the tunnel up: the
// settings' AutoStart switch, a persisted enabled state and a config.
func (s *Service) shouldAutoStart(st State) bool {
	return s.settingsSnapshot().AutoStart && st.Enabled && st.Current != ""
}

// ownedPorts returns the ports this service is currently listening on (empty
// when stopped). Used to tell "our own listener holds this port" apart from
// "another program holds it".
func (s *Service) ownedPorts() map[int]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return nil
	}
	out := make(map[int]bool, len(s.listeners))
	for _, ln := range s.listeners {
		if a, ok := ln.Addr().(*net.TCPAddr); ok {
			out[a.Port] = true
		}
	}
	return out
}

// startChecker starts the periodic self-check (CheckEverySec; 0 is off).
func (s *Service) startChecker() {
	s.mu.Lock()
	sec := s.settings.CheckEverySec
	if s.stopCheck != nil {
		close(s.stopCheck)
		s.stopCheck = nil
	}
	if sec <= 0 {
		s.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	s.stopCheck = stop
	s.mu.Unlock()
	go func() {
		t := time.NewTicker(time.Duration(sec) * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				RunSelfCheck()
			case <-stop:
				return
			}
		}
	}()
}

// ReloadSettingsFromRuntime picks up config changed through
// /api/plugins/builtin (which only writes plugins.yml; it does not re-run
// Apply for an already-active plugin).
func ReloadSettingsFromRuntime() {
	cs, err := pluginrt.Refresh()
	if err != nil {
		return
	}
	for _, c := range cs {
		if c.ID == "frptunnel" {
			Default().SetSettings(SettingsFromCtx(c.Config))
			return
		}
	}
}

// ReloadSettingsAndRestart is the page's "apply settings now": read the
// current composed config, then stop/start frpc so tunnelProxy takes effect.
func ReloadSettingsAndRestart() error {
	ReloadSettingsFromRuntime()
	s := Default()
	s.Stop()
	st, err := ReadState()
	if err != nil {
		return err
	}
	if !st.Enabled || st.Current == "" {
		return nil
	}
	if err := s.Start(); err != nil {
		return err
	}
	s.startChecker()
	return nil
}

// Start reads the current config (its localPort list) and starts the
// dedicated gateway on those 127.0.0.1 ports, then the embedded frpc.
func (s *Service) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startLocked()
}

func (s *Service) startLocked() error {
	if s.running {
		return nil
	}
	st, err := ReadState()
	if err != nil {
		return err
	}
	text, err := ReadConfig(st.Current)
	if err != nil {
		return fmt.Errorf("no active config: %w", err)
	}
	c, err := ParseConfig(text)
	if err != nil {
		return err
	}
	ports := ConfigPorts(c)
	if len(ports) == 0 {
		return fmt.Errorf("config has no localPort")
	}
	gate := newGatewayHandler(s.gate, 16<<20)
	for _, p := range ports {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			s.closeListenersLocked()
			s.lastErr = err.Error()
			return err
		}
		s.listeners = append(s.listeners, ln)
		srv := &http.Server{Handler: gate, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 5 * time.Minute}
		s.servers = append(s.servers, srv)
		go func(sv *http.Server, l net.Listener) { _ = sv.Serve(newProxyProtoListener(l)) }(srv, ln)
	}
	if err := s.startFRPCLocked(text); err != nil {
		s.lastErr = err.Error()
		s.closeListenersLocked()
		s.running = false
		return err
	}
	s.lastErr = ""
	s.running = true
	s.since = time.Now()
	return nil
}

func (s *Service) closeListenersLocked() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, srv := range s.servers {
		_ = srv.Shutdown(ctx)
	}
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	s.servers, s.listeners = nil, nil
}

// Stop ends everything: frpc, the gateway listeners.
func (s *Service) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *Service) stopLocked() {
	if s.stopCheck != nil {
		close(s.stopCheck)
		s.stopCheck = nil
	}
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		s.cmd = nil
	}
	s.closeListenersLocked()
	s.running = false
}

func (s *Service) startFRPCLocked(text string) error {
	exe, err := ensureFRPC()
	if err != nil {
		return fmt.Errorf("embedded frpc: %w", err)
	}
	st, _ := ReadState()
	cfg := configPath(st.Current)
	eff := text
	if pp, pe := WithProxyProtocol(eff); pe == nil {
		eff = pp
	}
	if proxy := strings.TrimSpace(s.settings.TunnelProxy); proxy != "" {
		withProxy, err := WithTunnelProxy(eff, proxy)
		if err != nil {
			return err
		}
		eff = withProxy
	}
	if eff != text {
		rp := filepath.Join(DataDir(), "configs", st.Current+".runtime.toml")
		if err := os.WriteFile(rp, []byte(eff), 0o600); err != nil {
			return err
		}
		cfg = rp
	}
	logp := filepath.Join(DataDir(), "logs", "frpc.log")
	_ = os.MkdirAll(filepath.Dir(logp), 0o700)
	// Bound the log: keep one previous generation so frpc cannot grow it
	// without limit across restarts.
	if fi, e := os.Stat(logp); e == nil && fi.Size() > maxFRPCLogSize {
		_ = os.Remove(logp + ".1")
		_ = os.Rename(logp, logp+".1")
	}
	f, err := os.OpenFile(logp, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	off := int64(0)
	if stt, e := os.Stat(logp); e == nil {
		off = stt.Size()
	}
	cmd := exec.Command(exe, "-c", cfg)
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		f.Close()
		return err
	}
	s.cmd = cmd
	go func() {
		err := cmd.Wait()
		f.Close()
		s.mu.Lock()
		if s.cmd == cmd {
			s.cmd = nil
			s.running = false
			if err != nil {
				s.lastErr = err.Error()
			}
		}
		s.mu.Unlock()
	}()
	// Wait for frpc's own words: login to server success / start proxy success.
	if err := waitFRPCSuccess(logp, off, 15*time.Second); err != nil {
		_ = cmd.Process.Kill()
		return err
	}
	return nil
}

const maxFRPCLogSize = 8 << 20

// readLogFrom reads the bytes appended to path after off (at most 1 MiB).
func readLogFrom(path string, off int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil
	}
	if fi.Size() < off {
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(f, 1<<20))
	return b
}

// waitFRPCSuccess waits until the log after off has a success line.
func waitFRPCSuccess(path string, off int64, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		chunk := string(readLogFrom(path, off))
		s := strings.ToLower(chunk)
		if strings.Contains(s, "login to server success") || strings.Contains(s, "start proxy success") {
			return nil
		}
		if strings.Contains(s, "login to server failed") || strings.Contains(s, "login failed") || strings.Contains(s, "token") && strings.Contains(s, "invalid") {
			return fmt.Errorf("frpc login failed: %s", lastLogLine(chunk))
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("frpc did not log login to server success within %s", wait)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func lastLogLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) == 0 {
		return ""
	}
	l := strings.TrimSpace(lines[len(lines)-1])
	if len(l) > 300 {
		l = l[:300]
	}
	return l
}

// ---- embedded frpc ----

// frpcVersion is pinned with the embedded bytes: frp v0.72.1.
const frpcVersion = "0.72.1"

func embeddedFRPC() []byte {
	switch runtime.GOOS + "/" + runtime.GOARCH {
	case "linux/arm64":
		return frpcLinuxArm64
	case "linux/amd64":
		return frpcLinuxAmd64
	case "windows/amd64":
		return frpcWindowsAmd64
	}
	return nil
}

func ensureFRPC() (string, error) {
	b := embeddedFRPC()
	if len(b) == 0 {
		return "", fmt.Errorf("no embedded frpc for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	sum := sha256.Sum256(b)
	p := filepath.Join(DataDir(), "bin", "frpc-"+hex.EncodeToString(sum[:4]))
	if st, err := os.Stat(p); err == nil && st.Size() == int64(len(b)) {
		return p, nil
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, b, 0o700); err != nil {
		return "", err
	}
	return p, nil
}

// ---- config application / rollback ----

// ApplyResult is what apply/rollback return to the page.
type ApplyResult struct {
	OK             bool   `json:"ok"`
	AutoRolledBack bool   `json:"autoRolledBack,omitempty"`
	Message        string `json:"message,omitempty"`
}

// ApplyConfig validates text, saves it, sets it as the active config and
// restarts. It returns an error without touching the old config when the
// text doesn't parse or its ports can't be bound. If the new frpc fails to
// start, the previous config is restored (auto rollback).
func ApplyConfig(text string) (ApplyResult, error) {
	st, err := ReadState()
	if err != nil {
		return ApplyResult{}, err
	}
	c, err := ParseConfig(text)
	if err != nil {
		return ApplyResult{}, err
	}
	old := st.Current
	s := Default()
	// stop a running old service first: its listener is on this same localPort.
	s.Stop()
	for _, p := range ConfigPorts(c) {
		if err := CheckListenPort(p); err != nil {
			if old != "" {
				_ = s.Start()
			}
			return ApplyResult{}, err
		}
	}
	id, err := SaveConfig(text)
	if err != nil {
		if old != "" {
			_ = s.Start() // the old service was stopped above: bring it back
		}
		return ApplyResult{}, err
	}
	st.Previous = old
	st.Current = id
	st.Enabled = true
	if err := WriteState(st); err != nil {
		// State on disk still names the old config; Start reads it back.
		if old != "" {
			_ = s.Start()
		}
		return ApplyResult{}, err
	}
	if err := s.Start(); err != nil {
		// auto rollback
		if old != "" {
			st.Current, st.Previous = old, id
			st.Enabled = true
			_ = WriteState(st)
			_ = s.Start()
			AppendHistory("auto-rollback: " + err.Error())
			return ApplyResult{OK: false, AutoRolledBack: true, Message: "已自动回滚到上一版: " + err.Error()}, nil
		}
		return ApplyResult{OK: false, Message: err.Error()}, nil
	}
	AppendHistory("apply: " + id[:8])
	return ApplyResult{OK: true}, nil
}

// Rollback switches to the previous config and restarts.
func Rollback() (ApplyResult, error) {
	st, err := ReadState()
	if err != nil {
		return ApplyResult{}, err
	}
	if st.Previous == "" {
		return ApplyResult{OK: false, Message: "没有上一版可回滚"}, nil
	}
	cur := st.Current
	st.Current, st.Previous = st.Previous, cur
	if err := WriteState(st); err != nil {
		return ApplyResult{}, err
	}
	s := Default()
	s.Stop()
	if !st.Enabled {
		AppendHistory("rollback: " + st.Current[:8])
		return ApplyResult{OK: true}, nil
	}
	if err := s.Start(); err != nil {
		return ApplyResult{OK: false, Message: err.Error()}, nil
	}
	AppendHistory("rollback: " + st.Current[:8])
	return ApplyResult{OK: true}, nil
}

// SetTunnelEnabled is the persistent master switch for the tunnel.
// Unlike a bare Service.Stop, it writes State.Enabled too: a disabled tunnel
// stays off across a magpie restart and is not revived by settings reloads
// or failover. Turning it on writes the state first, then starts with the
// current config; a failed start is left visible as status "failed".
func SetTunnelEnabled(on bool) error {
	st, err := ReadState()
	if err != nil {
		return err
	}
	s := Default()
	if on {
		if st.Current == "" {
			return fmt.Errorf("no tunnel config")
		}
		st.Enabled = true
		if err := WriteState(st); err != nil {
			return err
		}
		if err := s.Start(); err != nil {
			return err
		}
		s.startChecker()
		AppendHistory("switch on: " + st.Current[:8])
		return nil
	}
	st.Enabled = false
	if err := WriteState(st); err != nil {
		return err
	}
	s.Stop()
	AppendHistory("switch off")
	return nil
}

// Enabled reports whether a config is active.
func Enabled() bool {
	st, _ := ReadState()
	return st.Enabled && st.Current != ""
}

// ListenPorts returns the ports of the active config.
func ListenPorts() []int {
	text, err := CurrentConfig()
	if err != nil {
		return nil
	}
	c, err := ParseConfig(text)
	if err != nil {
		return nil
	}
	return ConfigPorts(c)
}

var _ = strings.TrimSpace
var _ = log.Printf

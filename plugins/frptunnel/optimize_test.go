package frptunnel

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestKeysCacheAndBatchedUsage(t *testing.T) {
	sandboxT(t)
	k, secret, err := AddKey("cached", []string{"*"}, KeyLimit{Window: "day", MaxRequests: 100}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := FindKeyBySecret(secret); !ok || got.ID != k.ID {
		t.Fatal("FindKeyBySecret after add")
	}
	RecordUsage(k.ID, 10, 0.01)
	RecordUsage(k.ID, 5, 0.02)
	// The in-memory copy is updated at once for quota checks.
	got, _ := FindKeyBySecret(secret)
	if got.Used.Requests != 2 || got.Used.Tokens != 15 || got.Used.CostUSD < 0.029 {
		t.Fatalf("usage in memory: %+v", got.Used)
	}
	// Nothing is written until the flusher runs; FlushKeys writes it now.
	FlushKeys()
	var f keysFile
	b, err := os.ReadFile(KeysPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Keys) != 1 || f.Keys[0].Used.Requests != 2 {
		t.Fatalf("flushed keys.json: %s %v", string(b), err)
	}
	// An external edit (different mtime/size) is still picked up.
	f.Keys[0].Name = "edited-outside-the-process"
	eb, _ := json.MarshalIndent(f, "", "  ")
	if err := os.WriteFile(KeysPath(), eb, 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok := FindKeyBySecret(secret)
	if !ok || got.Name != "edited-outside-the-process" {
		t.Fatalf("external edit not seen: %+v", got)
	}
}

func TestAllowAuthRateLimit(t *testing.T) {
	st := newGateState()
	for i := 0; i < 50; i++ {
		if !st.allowAuth(0) {
			t.Fatal("rps=0 must never limit")
		}
	}
	rps := 10 // burst = 20
	ok := 0
	for i := 0; i < 30; i++ {
		if st.allowAuth(rps) {
			ok++
		}
	}
	if ok != 20 {
		t.Fatalf("allowed %d, want burst 20", ok)
	}
}

func TestGateGlobalRateLimit(t *testing.T) {
	sandboxT(t)
	_, secret, err := AddKey("r", []string{"*"}, KeyLimit{Window: "day", MaxRequests: 100}, 2)
	if err != nil {
		t.Fatal(err)
	}
	st := newGateState()
	st.maxRPS.Store(1) // burst = max(2, 10) = 10
	h := newGatewayHandler(st, 1<<20)
	got429 := false
	for i := 0; i < 15; i++ {
		r := httptest.NewRequest("GET", "/v1/models", nil)
		r.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusTooManyRequests {
			if !strings.Contains(w.Body.String(), "rate_limit_exceeded") {
				t.Fatalf("429 body: %s", w.Body.String())
			}
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("global rate limit never triggered")
	}
}

func TestPreviewSkipsOwnPorts(t *testing.T) {
	sandboxT(t)
	s := Default()
	s.mu.Lock()
	oldRunning, oldListeners := s.running, s.listeners
	s.mu.Unlock()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	s.mu.Lock()
	s.listeners = []net.Listener{ln}
	s.running = true
	s.mu.Unlock()
	t.Cleanup(func() {
		s.mu.Lock()
		s.running, s.listeners = oldRunning, oldListeners
		s.mu.Unlock()
		ln.Close()
	})
	cfg := "serverAddr = \"1.2.3.4\"\n[[proxies]]\nname = \"m\"\ntype = \"tcp\"\nlocalPort = " + itoa(port) + "\n"
	if out := preview(cfg); out["ok"] != true {
		t.Fatalf("own port rejected by preview: %v", out["errors"])
	}
	// A port held by another listener is still reported.
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	cfg2 := "serverAddr = \"1.2.3.4\"\n[[proxies]]\nname = \"m\"\ntype = \"tcp\"\nlocalPort = " + itoa(other.Addr().(*net.TCPAddr).Port) + "\n"
	if out := preview(cfg2); out["ok"] != false {
		t.Fatalf("foreign port accepted by preview")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestAutoStartSetting(t *testing.T) {
	s := &Service{gate: newGateState()}
	st := State{Schema: 1, Enabled: true, Current: "cfg"}
	s.SetSettings(Settings{AutoStart: false})
	if s.shouldAutoStart(st) {
		t.Fatal("AutoStart=false must not auto start")
	}
	s.SetSettings(Settings{AutoStart: true})
	if !s.shouldAutoStart(st) {
		t.Fatal("AutoStart=true should start")
	}
	if s.shouldAutoStart(State{Schema: 1, Enabled: false, Current: "cfg"}) {
		t.Fatal("disabled tunnel must not auto start")
	}
	if s.shouldAutoStart(State{Schema: 1, Enabled: true}) {
		t.Fatal("missing config must not auto start")
	}
}

func TestKeysPatchValidation(t *testing.T) {
	sandboxT(t)
	k, _, err := AddKey("p", []string{"*"}, KeyLimit{Window: "day", MaxRequests: 10}, 2)
	if err != nil {
		t.Fatal(err)
	}
	do := func(body string) (int, string) {
		r := httptest.NewRequest("PATCH", "/api/frptunnel/keys/"+k.ID, strings.NewReader(body))
		w := httptest.NewRecorder()
		servePluginHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if _, body := do(`{"maxConcurrency":-1}`); !strings.Contains(body, `"ok":false`) {
		t.Fatalf("negative concurrency accepted: %s", body)
	}
	if _, body := do(`{"limit":{"window":"week","maxRequests":5}}`); !strings.Contains(body, `"ok":false`) {
		t.Fatalf("bad window accepted: %s", body)
	}
	if _, body := do(`{"limit":{"window":"day","maxRequests":-5}}`); !strings.Contains(body, `"ok":false`) {
		t.Fatalf("negative limit accepted: %s", body)
	}
	if code, _ := do(`{bad json`); code != 400 {
		t.Fatalf("bad json: %d", code)
	}
	// A valid patch with an empty window defaults to "day".
	if _, body := do(`{"limit":{"maxRequests":7}}`); !strings.Contains(body, `"ok":true`) {
		t.Fatalf("valid patch rejected: %s", body)
	}
	keys, _ := LoadKeys()
	if len(keys) != 1 || keys[0].Limit.Window != "day" || keys[0].Limit.MaxRequests != 7 || keys[0].MaxConcurrency != 2 {
		t.Fatalf("patch result: %+v", keys)
	}
}

func TestWaitFRPCSuccessReadsFromOffset(t *testing.T) {
	p := filepath.Join(t.TempDir(), "frpc.log")
	prefix := "2026-01-01 login to server failed: old attempt\n"
	if err := os.WriteFile(p, []byte(prefix), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := waitFRPCSuccess(p, int64(len(prefix)), 120*time.Millisecond); err == nil {
		t.Fatal("old failure line before offset was treated as current")
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("2026-01-01 login to server success\n")
	f.Close()
	if err := waitFRPCSuccess(p, int64(len(prefix)), time.Second); err != nil {
		t.Fatalf("new success line not seen: %v", err)
	}
}

package frptunnel

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/testenv"
)

func TestMain(m *testing.M) { testenv.Main(m) }

func sandboxT(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
}

const sampleTOML = `
serverAddr = "1.2.3.4"
serverPort = 7000
auth.method = "token"
auth.token = "abc"

[[proxies]]
name = "magpie"
type = "tcp"
localIP = "127.0.0.1"
localPort = 34567
remotePort = 12345

[[proxies]]
name = "other"
type = "tcp"
localPort = 9999
`

func TestParseConfigTOML(t *testing.T) {
	c, err := ParseConfig(sampleTOML)
	if err != nil {
		t.Fatal(err)
	}
	if c.ServerAddr != "1.2.3.4" || c.ServerPort != 7000 || len(c.Proxies) != 2 {
		t.Fatalf("%+v", c)
	}
	if got := ConfigPorts(c); len(got) != 2 || got[0] != 9999 || got[1] != 34567 {
		t.Fatalf("ports %v", got)
	}
	if c.Proxies[1].LocalIP != "127.0.0.1" {
		t.Fatalf("default local ip %q", c.Proxies[1].LocalIP)
	}
}

func TestParseConfigINI(t *testing.T) {
	text := `[common]
server_addr = 1.2.3.4
server_port = 7000
token = abc

[magpie]
type = tcp
local_ip = 127.0.0.1
local_port = 34567
remote_port = 12345
`
	c, err := ParseConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if c.ServerAddr != "1.2.3.4" || c.ServerPort != 7000 || len(c.Proxies) != 1 || c.Proxies[0].LocalPort != 34567 {
		t.Fatalf("%+v", c)
	}
}

func TestModelAllowed(t *testing.T) {
	if !ModelAllowed([]string{"*"}, "x/y") || !ModelAllowed([]string{"provider/*"}, "provider/m") || ModelAllowed([]string{"a/b"}, "c/d") {
		t.Fatal("ModelAllowed")
	}
}

func TestKeysAddAndFind(t *testing.T) {
	sandboxT(t)
	k, secret, err := AddKey("friend", []string{"auto/glm-5.3"}, KeyLimit{Window: "day", MaxRequests: 10}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if k.ID == "" || !strings.HasPrefix(secret, "sk-frp-") {
		t.Fatalf("%+v %q", k, secret)
	}
	got, ok := FindKeyBySecret(secret)
	if !ok || got.ID != k.ID {
		t.Fatal("FindKeyBySecret")
	}
	if _, ok := FindKeyBySecret("bad"); ok {
		t.Fatal("bad secret found")
	}
	if !ModelAllowed(got.Models, "auto/glm-5.3") || ModelAllowed(got.Models, "x") {
		t.Fatal("models")
	}
}

func TestGateNoKeyAndValidKey(t *testing.T) {
	sandboxT(t)
	_, secret, err := AddKey("g", []string{"*"}, KeyLimit{Window: "day", MaxRequests: 100}, 2)
	if err != nil {
		t.Fatal(err)
	}
	h := newGatewayHandler(newGateState(), 1<<20)

	r := httptest.NewRequest("GET", "/v1/models", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("no key: %d %s", w.Code, w.Body.String())
	}

	r = httptest.NewRequest("GET", "/v1/models", nil)
	r.Header.Set("Authorization", "Bearer "+secret)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("valid key: %d %s", w.Code, w.Body.String())
	}
}

func TestGateModelNotAllowed(t *testing.T) {
	sandboxT(t)
	_, secret, _ := AddKey("g", []string{"auto/one"}, KeyLimit{}, 0)
	h := newGatewayHandler(newGateState(), 1<<20)
	body := `{"model":"other/model","messages":[]}`
	r := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+secret)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "model_not_allowed") {
		t.Fatalf("model not allowed: %d %s", w.Code, w.Body.String())
	}
}

func TestGateRouteWhitelist(t *testing.T) {
	if !tunnelPathAllowed("GET", "/v1/models") || tunnelPathAllowed("GET", "/v1/magpie/admin/providers") || tunnelPathAllowed("GET", "/") {
		t.Fatal("route whitelist")
	}
}

func TestQuotaExceeded(t *testing.T) {
	k := Key{Used: KeyUsed{Requests: 10, Date: nowDate("day")}, Limit: KeyLimit{Window: "day", MaxRequests: 10}}
	if KeyLimitExceeded(&k) == "" {
		t.Fatal("quota should be exceeded")
	}
}

func nowDate(w string) string { return time.Now().Format("2006-01-02") }

func TestCheckListenPortFree(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if err := CheckListenPort(port); err != nil {
		t.Fatal(err)
	}
}

func TestStateRoundtrip(t *testing.T) {
	sandboxT(t)
	st := State{Schema: 1, Enabled: true, Current: ConfigID("abc")}
	if err := WriteState(st); err != nil {
		t.Fatal(err)
	}
	got, err := ReadState()
	if err != nil || got.Current != st.Current {
		t.Fatal(err, got)
	}
	b, _ := json.Marshal(got)
	if !strings.Contains(string(b), "current") {
		t.Fatal(string(b))
	}
}

func TestWithTunnelProxy(t *testing.T) {
	out, err := WithTunnelProxy(sampleTOML, "http://127.0.0.1:7890")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "transport.proxyURL = \"http://127.0.0.1:7890\"") {
		t.Fatalf("no proxy line: %q", out[:120])
	}
	if _, err := ParseConfig(out); err != nil {
		t.Fatalf("with proxy still parses: %v", err)
	}
	if same, _ := WithTunnelProxy(sampleTOML, ""); same != sampleTOML {
		t.Fatal("empty proxy changed config")
	}
	if _, err := WithTunnelProxy(sampleTOML, "not a url"); err == nil {
		t.Fatal("invalid proxy accepted")
	}
}

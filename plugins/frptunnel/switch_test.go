package frptunnel

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTunnelSwitchPersistsOff(t *testing.T) {
	sandboxT(t)
	if err := WriteState(State{Schema: 1, Enabled: true, Current: "abc"}); err != nil {
		t.Fatal(err)
	}
	if err := SetTunnelEnabled(false); err != nil {
		t.Fatal(err)
	}
	st, err := ReadState()
	if err != nil || st.Enabled {
		t.Fatalf("after switch off: %+v %v", st, err)
	}
	if Enabled() {
		t.Fatal("Enabled() true after switch off")
	}
}

func TestTunnelSwitchOnNeedsConfig(t *testing.T) {
	sandboxT(t)
	if err := WriteState(State{Schema: 1, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if err := SetTunnelEnabled(true); err == nil || !strings.Contains(err.Error(), "no tunnel config") {
		t.Fatalf("err = %v", err)
	}
}

func TestTunnelSwitchEndpoint(t *testing.T) {
	sandboxT(t)
	if err := WriteState(State{Schema: 1, Enabled: true, Current: "abc"}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/frptunnel/enabled", strings.NewReader(`{"enabled":false}`))
	rec := httptest.NewRecorder()
	servePluginHTTP(rec, r)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	st, _ := ReadState()
	if st.Enabled {
		t.Fatal("switch endpoint did not persist enabled=false")
	}
}

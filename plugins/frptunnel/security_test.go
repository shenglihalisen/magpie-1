package frptunnel

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// doGate sends one request through the real dedicated gateway handler
// (newGatewayHandler = the plugin gate in front of gateway.New().Handler()).
func doGate(h http.Handler, method, target, body string, hdr map[string]string) *httptest.ResponseRecorder {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	for k, v := range hdr {
		if k == "Host" {
			continue
		}
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func errCodeOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var v struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("non-JSON body %d: %s", w.Code, w.Body.String())
	}
	return v.Error.Code
}

func TestGateRejectsUnauthenticatedAndBadKeys(t *testing.T) {
	sandboxT(t)
	good, goodSecret, err := AddKey("good", []string{"auto/one"}, KeyLimit{Window: "day", MaxRequests: 100}, 4)
	if err != nil {
		t.Fatal(err)
	}
	_ = good
	disabled, disabledSecret, err := AddKey("disabled", []string{"*"}, KeyLimit{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := UpdateKey(disabled.ID, func(k *Key) { k.Enabled = false }); err != nil {
		t.Fatal(err)
	}
	expired, expiredSecret, err := AddKey("expired", []string{"*"}, KeyLimit{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour).Format(time.RFC3339)
	if err := UpdateKey(expired.ID, func(k *Key) { k.ExpiresAt = past }); err != nil {
		t.Fatal(err)
	}
	emptyModels, emptySecret, err := AddKey("nomodels", nil, KeyLimit{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = emptyModels

	h := newGatewayHandler(newGateState(), 1<<20)

	cases := []struct {
		name string
		hdr  map[string]string
		code int
		ec   string
	}{
		{"no key", nil, 401, "tunnel_key_required"},
		{"probe header guess", map[string]string{"X-Magpie-Frptunnel-Probe": "guess"}, 401, "tunnel_key_required"},
		{"random key", map[string]string{"Authorization": "Bearer sk-frp-deadbeefdeadbeef"}, 401, "invalid_api_key"},
		{"real-looking short", map[string]string{"Authorization": "Bearer sk-frp-"}, 401, "invalid_api_key"},
		{"wrong scheme basic with valid secret", map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+goodSecret))}, 401, "invalid_api_key"},
		{"truncated valid secret", map[string]string{"Authorization": "Bearer " + goodSecret[:len(goodSecret)-1]}, 401, "invalid_api_key"},
		{"disabled key", map[string]string{"Authorization": "Bearer " + disabledSecret}, 401, "invalid_api_key"},
		{"expired key", map[string]string{"Authorization": "Bearer " + expiredSecret}, 401, "invalid_api_key"},
		{"query key with valid header", map[string]string{"Authorization": "Bearer " + goodSecret}, 400, "tunnel_key_in_query"},
	}
	for _, c := range cases {
		target := "/v1/models"
		if c.name == "query key with valid header" {
			target = "/v1/models?key=" + url.QueryEscape(goodSecret)
		}
		w := doGate(h, "GET", target, "", c.hdr)
		if w.Code != c.code {
			t.Fatalf("%s: status %d, want %d (%s)", c.name, w.Code, c.code, w.Body.String())
		}
		if got := errCodeOf(t, w); got != c.ec {
			t.Fatalf("%s: code %q, want %q", c.name, got, c.ec)
		}
		if strings.Contains(w.Body.String(), goodSecret) || strings.Contains(w.Body.String(), "data") && c.code == 401 {
			t.Fatalf("%s leaked secret/data: %s", c.name, w.Body.String())
		}
	}

	// A key that lists no models is refused everywhere, not treated as
	// unrestricted by the main gateway.
	for _, method := range []string{"GET", "POST"} {
		target := "/v1/models"
		body := ""
		if method == "POST" {
			target = "/v1/chat/completions"
			body = `{"model":"auto/one","messages":[{"role":"user","content":"hi"}]}`
		}
		w := doGate(h, method, target, body, map[string]string{"Authorization": "Bearer " + emptySecret})
		if w.Code != 403 || errCodeOf(t, w) != "model_not_allowed" {
			t.Fatalf("empty-models key %s %s: %d %s", method, target, w.Code, w.Body.String())
		}
	}
	// A valid key using x-api-key is still accepted.
	if w := doGate(h, "GET", "/v1/models", "", map[string]string{"x-api-key": goodSecret}); w.Code != 200 {
		t.Fatalf("x-api-key header: %d %s", w.Code, w.Body.String())
	}
}

func TestGateRouteWhitelistDeniesEverythingElse(t *testing.T) {
	sandboxT(t)
	_, secret, err := AddKey("all", []string{"*"}, KeyLimit{Window: "day", MaxRequests: 1000}, 8)
	if err != nil {
		t.Fatal(err)
	}
	h := newGatewayHandler(newGateState(), 1<<20)
	auth := map[string]string{"Authorization": "Bearer " + secret}
	denied := []struct{ method, target string }{
		{"GET", "/"},
		{"GET", "/api/state"},
		{"GET", "/api/frptunnel/state"},
		{"GET", "/api/frptunnel/keys"},
		{"POST", "/api/frptunnel/keys"},
		{"POST", "/api/frptunnel/apply"},
		{"POST", "/api/frptunnel/enabled"},
		{"GET", "/v1/magpie/admin/providers"},
		{"GET", "/v1/magpie/usage"},
		{"GET", "/v1/magpie/quotas"},
		{"GET", "/v1/magpie/keys"},
		{"GET", "/v1/magpie/concurrency"},
		{"GET", "/v1/magpie/route"},
		{"GET", "/v1/magpie/trace"},
		{"GET", "/agent/x/v1/models"},
		{"GET", "/api/tags"},
		{"GET", "/muse-code/models"},
		{"POST", "/api/chat"},
		{"GET", "/v1/models/../magpie/usage"},
		{"GET", "/v1/models/../magpie/admin/providers"},
		{"GET", "/v1/videos/../magpie/usage"},
		{"GET", "/v1/chat/completions"},
		{"DELETE", "/v1/models"},
		{"PUT", "/v1/chat/completions"},
		{"PATCH", "/v1/chat/completions"},
		{"POST", "/v1/chat/completions/extra"},
		{"POST", "/v1/chat/completions/"},
		{"GET", "/v1beta/models/../magpie/usage"},
		{"GET", "/v1/messages"},
		{"POST", "/v1/messages/count_tokens/extra"},
	}
	for _, c := range denied {
		w := doGate(h, c.method, c.target, `{"model":"x/y"}`, auth)
		if w.Code != 404 {
			t.Fatalf("%s %s: status %d (want 404): %s", c.method, c.target, w.Code, w.Body.String())
		}
		if ec := errCodeOf(t, w); ec != "tunnel_route_not_found" {
			t.Fatalf("%s %s: code %q", c.method, c.target, ec)
		}
	}
	// Encoded paths are refused before routing.
	for _, target := range []string{"/v1/models/%2e%2e/magpie/usage", "/v1/chat%2fcompletions"} {
		w := doGate(h, "GET", target, "", auth)
		if w.Code != 400 || errCodeOf(t, w) != "tunnel_bad_path" {
			t.Fatalf("encoded %s: %d %s", target, w.Code, w.Body.String())
		}
	}
	// Odd raw paths (manual URL) stay out.
	r := httptest.NewRequest("GET", "/v1/models", nil)
	r.URL = &url.URL{Path: "//v1/models"}
	r.Header.Set("Authorization", "Bearer "+secret)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 404 || errCodeOf(t, w) != "tunnel_route_not_found" {
		t.Fatalf("double slash: %d %s", w.Code, w.Body.String())
	}

	// CORS preflight is answered for /v1 only, and carries no data.
	pre := doGate(h, "OPTIONS", "/v1/chat/completions", "", map[string]string{"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
	if pre.Code != 204 || pre.Body.Len() != 0 {
		t.Fatalf("preflight: %d %q", pre.Code, pre.Body.String())
	}
	preNoOrigin := doGate(h, "OPTIONS", "/v1/chat/completions", "", nil)
	if preNoOrigin.Code != 405 {
		t.Fatalf("OPTIONS without Origin: %d", preNoOrigin.Code)
	}
	preOther := doGate(h, "OPTIONS", "/api/frptunnel/keys", "", map[string]string{"Origin": "https://evil.example"})
	if preOther.Code != 405 {
		t.Fatalf("OPTIONS on non-/v1: %d %s", preOther.Code, preOther.Body.String())
	}
}

func TestGateModelWhitelistEnforced(t *testing.T) {
	sandboxT(t)
	_, secret, err := AddKey("one", []string{"auto/one", "vendor/*"}, KeyLimit{Window: "day", MaxRequests: 100}, 4)
	if err != nil {
		t.Fatal(err)
	}
	h := newGatewayHandler(newGateState(), 1<<20)
	auth := map[string]string{"Authorization": "Bearer " + secret}

	denied := []struct{ path, body string }{
		{"/v1/chat/completions", `{"model":"auto/two","messages":[]}`},
		{"/v1/chat/completions", `{"model":"other/model","messages":[]}`},
		{"/v1/chat/completions", `{"model":"AUTO/ONE","messages":[]}`},
		{"/v1/chat/completions", `{"model":"auto/one/extra","messages":[]}`},
		{"/v1/chat/completions", `{"model":"auto/*","messages":[]}`},
		{"/v1/chat/completions", `{"model":"*","messages":[]}`},
		{"/v1/responses", `{"model":"auto/two","input":"hi"}`},
		{"/v1/messages", `{"model":"auto/two","max_tokens":1,"messages":[]}`},
		{"/v1/embeddings", `{"model":"auto/two","input":"x"}`},
		{"/v1/images/generations", `{"model":"auto/two","prompt":"x"}`},
		{"/v1/audio/speech", `{"model":"auto/two","input":"x","voice":"v"}`},
		{"/v1/videos", `{"model":"auto/two","prompt":"x"}`},
		{"/v1beta/models/gemini-x:generateContent", `{"model":"auto/two","contents":[]}`},
	}
	for _, c := range denied {
		w := doGate(h, "POST", c.path, c.body, auth)
		if w.Code != 403 || errCodeOf(t, w) != "model_not_allowed" {
			t.Fatalf("POST %s %s: %d %s", c.path, c.body, w.Code, w.Body.String())
		}
	}

	badBodies := []string{
		``,
		`not json`,
		`{"messages":[]}`,
		`{"model":""}`,
		`{"model":123}`,
		`[]`,
	}
	for _, b := range badBodies {
		w := doGate(h, "POST", "/v1/chat/completions", b, auth)
		if w.Code != 400 || errCodeOf(t, w) != "model_required" {
			t.Fatalf("bad body %q: %d %s", b, w.Code, w.Body.String())
		}
	}

	// Oversized body is refused before reading.
	hSmall := newGatewayHandler(newGateState(), 64)
	big := `{"model":"auto/one","messages":[{"role":"user","content":"` + strings.Repeat("x", 200) + `"}]}`
	wBig := doGate(hSmall, "POST", "/v1/chat/completions", big, auth)
	if wBig.Code != 413 || errCodeOf(t, wBig) != "request_too_large" {
		t.Fatalf("oversized: %d %s", wBig.Code, wBig.Body.String())
	}
}

func TestGateCrossKeyIsolation(t *testing.T) {
	sandboxT(t)
	ka, secretA, err := AddKey("A", []string{"auto/a"}, KeyLimit{Window: "day", MaxRequests: 3}, 2)
	if err != nil {
		t.Fatal(err)
	}
	kb, secretB, err := AddKey("B", []string{"auto/b"}, KeyLimit{Window: "day", MaxRequests: 50}, 2)
	if err != nil {
		t.Fatal(err)
	}
	h := newGatewayHandler(newGateState(), 1<<20)
	authA := map[string]string{"Authorization": "Bearer " + secretA}
	authB := map[string]string{"Authorization": "Bearer " + secretB}

	// Each key is held to its own models. Gate refusals do not count as usage.
	if w := doGate(h, "POST", "/v1/chat/completions", `{"model":"auto/b","messages":[]}`, authA); w.Code != 403 {
		t.Fatalf("A used B's model: %d %s", w.Code, w.Body.String())
	}
	if w := doGate(h, "POST", "/v1/chat/completions", `{"model":"auto/a","messages":[]}`, authB); w.Code != 403 {
		t.Fatalf("B used A's model: %d %s", w.Code, w.Body.String())
	}
	if k, _ := FindKeyBySecret(secretA); k.Used.Requests != 0 {
		t.Fatalf("refused call counted as usage: %+v", k.Used)
	}

	// A's listing never names B's model; every listed id must be A's.
	wList := doGate(h, "GET", "/v1/models", "", authA) // A usage 1
	if wList.Code != 200 {
		t.Fatalf("A list: %d %s", wList.Code, wList.Body.String())
	}
	if strings.Contains(wList.Body.String(), `"auto/b"`) {
		t.Fatalf("A's model list leaked B's model: %s", wList.Body.String())
	}
	var listed struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(wList.Body.Bytes(), &listed); err == nil {
		for _, m := range listed.Data {
			if !ModelAllowed(ka.Models, m.ID) {
				t.Fatalf("A's list included model %q it may not use", m.ID)
			}
		}
	}

	// /v1/magpie/limit tells a tunnel key its own hold only, never "full".
	wlA := doGate(h, "GET", "/v1/magpie/limit", "", authA) // A usage 2
	if wlA.Code != 200 || strings.Contains(wlA.Body.String(), `"full":true`) ||
		!strings.Contains(wlA.Body.String(), "auto/a") || strings.Contains(wlA.Body.String(), "auto/b") {
		t.Fatalf("A limit: %d %s", wlA.Code, wlA.Body.String())
	}
	wlB := doGate(h, "GET", "/v1/magpie/limit", "", authB) // B usage 1
	if wlB.Code != 200 || strings.Contains(wlB.Body.String(), `"full":true`) ||
		!strings.Contains(wlB.Body.String(), "auto/b") || strings.Contains(wlB.Body.String(), "auto/a") {
		t.Fatalf("B limit: %d %s", wlB.Code, wlB.Body.String())
	}
	kbNow, _ := FindKeyBySecret(secretB)
	if kbNow.Used.Requests != 1 {
		t.Fatalf("B's usage is not its own (got %d, want 1): A's calls leaked into B", kbNow.Used.Requests)
	}

	// A's own quota holds; B stays usable.
	RecordUsage(ka.ID, 10, 0.01) // A usage 3 == maxRequests
	wa := doGate(h, "GET", "/v1/models", "", authA)
	if wa.Code != 429 || errCodeOf(t, wa) != "quota_exhausted" {
		t.Fatalf("A over quota: %d %s", wa.Code, wa.Body.String())
	}
	if w := doGate(h, "GET", "/v1/models", "", authB); w.Code != 200 {
		t.Fatalf("B wrongly held to A's quota: %d %s", w.Code, w.Body.String())
	}
	kbNow, _ = FindKeyBySecret(secretB)
	if kbNow.Used.Requests != 2 {
		t.Fatalf("B usage after one more call = %d, want 2", kbNow.Used.Requests)
	}
	_ = kb
}

func TestGateTokenQuotaAndUnauthorizedFloodBounded(t *testing.T) {
	sandboxT(t)
	k, secret, err := AddKey("tok", []string{"*"}, KeyLimit{Window: "day", MaxTokens: 100}, 2)
	if err != nil {
		t.Fatal(err)
	}
	RecordUsage(k.ID, 101, 0)
	h := newGatewayHandler(newGateState(), 1<<20)
	w := doGate(h, "GET", "/v1/models", "", map[string]string{"Authorization": "Bearer " + secret})
	if w.Code != 429 || errCodeOf(t, w) != "quota_exhausted" {
		t.Fatalf("token quota: %d %s", w.Code, w.Body.String())
	}

	// Invalid-key flood is rate limited (429) instead of answered forever.
	limited := false
	for i := 0; i < int(badBurst)+40; i++ {
		w := doGate(h, "GET", "/v1/models", "", map[string]string{"Authorization": "Bearer sk-frp-wrong"})
		if w.Code == 429 {
			limited = true
			break
		}
		if w.Code != 401 {
			t.Fatalf("wrong key gave %d", w.Code)
		}
	}
	if !limited {
		t.Fatal("invalid-key flood was not rate limited")
	}
}

func TestGateSelfcheckHeaderDoesNotSkipAudit(t *testing.T) {
	sandboxT(t)
	freshStats(t)
	_, secret, err := AddKey("a", []string{"*"}, KeyLimit{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := newGateState()
	h := newGatewayHandler(st, 1<<20)
	// A client could try to stay out of the call log by sending the
	// self-check header without the in-process probe token.
	auth := map[string]string{
		"Authorization":            "Bearer " + secret,
		selfCheckHeader:            "1",
		"X-Magpie-Frptunnel-Probe": "guess",
	}
	if w := doGate(h, "GET", "/v1/models", "", auth); w.Code != 200 {
		t.Fatalf("request with spoofed self-check header: %d %s", w.Code, w.Body.String())
	}
	calls := defaultStats.Snapshot()
	if len(calls) != 1 || calls[0].KeyID == "" || calls[0].Path != "/v1/models" {
		t.Fatalf("authenticated call skipped the audit ring: %+v", calls)
	}
	// Only the real in-process probe (both headers) is exempt.
	probe := map[string]string{
		selfCheckHeader:            "1",
		"X-Magpie-Frptunnel-Probe": st.probeToken,
	}
	if w := doGate(h, "GET", "/v1/models", "", probe); w.Code != 401 {
		t.Fatalf("probe without key should still be 401: %d", w.Code)
	}
	if calls := defaultStats.Snapshot(); len(calls) != 1 {
		t.Fatalf("self-check probe entered the audit ring: %+v", calls)
	}
}

func TestGateKeyFileCannotBeReadThroughGate(t *testing.T) {
	sandboxT(t)
	_, secret, err := AddKey("all", []string{"*"}, KeyLimit{Window: "day", MaxRequests: 100}, 4)
	if err != nil {
		t.Fatal(err)
	}
	h := newGatewayHandler(newGateState(), 1<<20)
	auth := map[string]string{"Authorization": "Bearer " + secret}
	// Paths that would hit local files or the plugin API must never route.
	for _, target := range []string{
		"/api/frptunnel/state", "/api/frptunnel/keys", "/api/frptunnel/logs",
		"/api/frptunnel/probe", "/api/frptunnel/history", "/api/frptunnel/dashboard",
		"/api/state", "/api/plugins/builtin", "/api/plugins/frptunnel",
		"/v1/magpie/usage/requests",
	} {
		w := doGate(h, "GET", target, "", auth)
		if w.Code != 404 {
			t.Fatalf("%s reachable through tunnel gate: %d %s", target, w.Code, w.Body.String())
		}
	}
	if raw, err := os.ReadFile(KeysPath()); err == nil && strings.Contains(string(raw), secret) {
		t.Fatal("plaintext secret stored in keys.json")
	}
}

func TestProxyProtocolDoesNotBypassGate(t *testing.T) {
	sandboxT(t)
	_, secret, err := AddKey("p", []string{"*"}, KeyLimit{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	h := newGatewayHandler(newGateState(), 1<<20)
	// Spoofed forwarding headers do not substitute for the key.
	spoof := map[string]string{
		"X-Forwarded-For":  "127.0.0.1",
		"X-Real-IP":        "127.0.0.1",
		"Forwarded":        "for=127.0.0.1",
		"Cf-Connecting-IP": "127.0.0.1",
	}
	if w := doGate(h, "GET", "/v1/models", "", spoof); w.Code != 401 || errCodeOf(t, w) != "tunnel_key_required" {
		t.Fatalf("spoofed forwarding headers: %d %s", w.Code, w.Body.String())
	}
	withKey := map[string]string{"Authorization": "Bearer " + secret}
	for k, v := range spoof {
		withKey[k] = v
	}
	if w := doGate(h, "GET", "/v1/models", "", withKey); w.Code != 200 {
		t.Fatalf("valid key + forwarding headers: %d %s", w.Code, w.Body.String())
	}
}

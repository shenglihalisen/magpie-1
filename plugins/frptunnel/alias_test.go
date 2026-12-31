package frptunnel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/yetone/magpie/internal/access"
)

func testAliasTable() *modelAliasTable {
	return buildAliasTable([]string{
		"auto/glm-5.3",
		"group/deepseek-v4.1-flash",
		"workbuddy-ai/hy4std",
		"workbuddy-ai/glm-5.3",
		"workbuddy-ai/glm-5.3-flash",
		"other/glm-5.3", // same model name as workbuddy-ai/glm-5.3: no alias
	})
}

func withAliasIDs(t *testing.T, ids []string) {
	t.Helper()
	oldSource := aliasSource
	oldTTL := aliasTTL
	aliasSource = func() []string { return ids }
	aliasTTL = 1e12
	resetAliasCache()
	t.Cleanup(func() {
		aliasSource = oldSource
		aliasTTL = oldTTL
		resetAliasCache()
	})
}

func TestAliasTableMapping(t *testing.T) {
	tab := testAliasTable()

	if got, ok := tab.resolve("hy4std"); !ok || got != "workbuddy-ai/hy4std" {
		t.Fatalf("resolve hy4std = %q, %v", got, ok)
	}
	if got, ok := tab.resolve("HY4STD"); !ok || got != "workbuddy-ai/hy4std" {
		t.Fatalf("resolve HY4STD = %q, %v", got, ok)
	}
	if got, ok := tab.resolve("hy4std:high"); !ok || got != "workbuddy-ai/hy4std:high" {
		t.Fatalf("resolve hy4std:high = %q, %v", got, ok)
	}
	if got, ok := tab.resolve("auto/glm-5.3"); !ok || got != "auto/glm-5.3" {
		t.Fatalf("neutral resolve = %q, %v", got, ok)
	}
	if got, ok := tab.resolve("auto/glm-5.3:high"); !ok || got != "auto/glm-5.3:high" {
		t.Fatalf("neutral variant resolve = %q, %v", got, ok)
	}
	// The raw upstream id is never a tunnel id.
	for _, raw := range []string{"workbuddy-ai/hy4std", "workbuddy-ai/glm-5.3:high", "other/glm-5.3"} {
		if got, ok := tab.resolve(raw); ok {
			t.Fatalf("raw provider id %q resolved to %q", raw, got)
		}
	}
	// Duplicate model name across providers: first wins, second unexposed.
	if got, ok := tab.resolve("glm-5.3"); !ok || got != "workbuddy-ai/glm-5.3" {
		t.Fatalf("resolve glm-5.3 = %q, %v", got, ok)
	}
	if got, ok := tab.exposed("other/glm-5.3"); ok {
		t.Fatalf("duplicate provider model exposed as %q", got)
	}
	if got, ok := tab.exposed("workbuddy-ai/glm-5.3:high"); !ok || got != "glm-5.3:high" {
		t.Fatalf("exposed variant = %q, %v", got, ok)
	}
	if got, ok := tab.exposed("auto/glm-5.3"); !ok || got != "auto/glm-5.3" {
		t.Fatalf("neutral exposed = %q, %v", got, ok)
	}

	// A neutral bare id owns its name: a provider model of the same name gets
	// no alias and stays unexposed.
	tab2 := buildAliasTable([]string{"hy4std", "workbuddy-ai/hy4std"})
	if got, ok := tab2.resolve("hy4std"); !ok || got != "hy4std" {
		t.Fatalf("bare neutral resolve = %q, %v", got, ok)
	}
	if got, ok := tab2.exposed("workbuddy-ai/hy4std"); ok {
		t.Fatalf("provider model shadowed neutral id: %q", got)
	}
}

func TestTunnelIdentityModels(t *testing.T) {
	tab := testAliasTable()

	if got := tunnelIdentityModels([]string{"hy4std"}, tab); !slices.Equal(got, []string{"workbuddy-ai/hy4std"}) {
		t.Fatalf("alias pattern = %v", got)
	}
	if got := tunnelIdentityModels([]string{"HY4STD"}, tab); !slices.Equal(got, []string{"workbuddy-ai/hy4std"}) {
		t.Fatalf("alias pattern case = %v", got)
	}
	got := tunnelIdentityModels([]string{"hy4*"}, tab)
	if !slices.Contains(got, "workbuddy-ai/hy4std") || slices.Contains(got, "hy4*") {
		t.Fatalf("alias wildcard = %v", got)
	}
	got = tunnelIdentityModels([]string{"workbuddy-ai/*"}, tab)
	if !slices.Contains(got, "workbuddy-ai/hy4std") || slices.Contains(got, "workbuddy-ai/*") {
		t.Fatalf("provider wildcard not expanded: %v", got)
	}
	if got := tunnelIdentityModels([]string{"*"}, tab); !slices.Equal(got, []string{"*"}) {
		t.Fatalf("universal wildcard = %v", got)
	}
	got = tunnelIdentityModels([]string{"auto/*", "hy4std"}, tab)
	if !slices.Contains(got, "auto/glm-5.3") || !slices.Contains(got, "workbuddy-ai/hy4std") ||
		slices.Contains(got, "auto/*") || slices.Contains(got, "hy4std") {
		t.Fatalf("mixed patterns = %v", got)
	}
	if got := tunnelIdentityModels([]string{"nothing/*"}, tab); !slices.Equal(got, []string{"nothing/*"}) {
		t.Fatalf("unknown pattern = %v", got)
	}
}

func TestSanitizerAliasesCatalog(t *testing.T) {
	tab := testAliasTable()
	rec := httptest.NewRecorder()
	s := newResponseSanitizerAlias(rec, "/v1/models", "", tab)
	s.Header().Set("Content-Type", "application/json")
	s.WriteHeader(200)
	_, _ = s.Write([]byte(`{"object":"list","data":[
		{"id":"auto/glm-5.3","display_name":"GLM-5.3 · routing group","name":"GLM-5.3 · routing group","owned_by":"workbuddy-ai","magpie_label":"GLM-5.3 · routing group · routing group","description":"WorkBuddy AI · via magpie"},
		{"id":"workbuddy-ai/hy4std","display_name":"Hy4 · WorkBuddy AI","name":"Hy4 · WorkBuddy AI","owned_by":"workbuddy-ai","magpie_label":"Hy4 · WorkBuddy AI","native_endpoints":["/v1/chat/completions"],"rate":0.29,"rateWas":0,"free":false,"description":"d"},
		{"id":"workbuddy-ai/glm-5.3","display_name":"GLM-5.3","name":"GLM-5.3","owned_by":"workbuddy-ai","pricing":{"prompt":"0.000001"}},
		{"id":"other/glm-5.3","display_name":"Other GLM","owned_by":"other"},
		{"id":"workbuddy-ai/glm-5.3-flash","display_name":"GLM-5.3-Flash","owned_by":"workbuddy-ai"}
	]}`))
	s.finish()
	body := rec.Body.String()
	for _, leak := range []string{"workbuddy", "WorkBuddy", "other/glm", "magpie_", "native_endpoints", "rateWas", `"rate"`, `"description"`, " · "} {
		if strings.Contains(body, leak) {
			t.Fatalf("leaked %q in %s", leak, body)
		}
	}
	var v struct {
		Data []struct {
			ID      string `json:"id"`
			OwnedBy string `json:"owned_by"`
			Name    string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, m := range v.Data {
		ids = append(ids, m.ID)
		if m.OwnedBy != "tunnel" {
			t.Fatalf("owned_by = %q", m.OwnedBy)
		}
		if strings.Contains(m.Name, "·") {
			t.Fatalf("name not stripped: %q", m.Name)
		}
	}
	want := []string{"auto/glm-5.3", "hy4std", "glm-5.3", "glm-5.3-flash"}
	if !slices.Equal(ids, want) {
		t.Fatalf("ids = %v, want %v", ids, want)
	}
	if v.Data[1].Name != "Hy4" {
		t.Fatalf("display label not stripped: %q", v.Data[1].Name)
	}
}

func TestSanitizerAliasesGeminiAndAntigravity(t *testing.T) {
	tab := testAliasTable()

	// Gemini /v1beta/models: "models/<id>" names and description dropped.
	rec := httptest.NewRecorder()
	s := newResponseSanitizerAlias(rec, "/v1beta/models", "", tab)
	s.Header().Set("Content-Type", "application/json")
	s.WriteHeader(200)
	_, _ = s.Write([]byte(`{"models":[
		{"name":"models/auto/glm-5.3","displayName":"GLM-5.3","description":"routing group · via magpie","supportedGenerationMethods":["generateContent"]},
		{"name":"models/workbuddy-ai/hy4std","displayName":"Hy4","description":"WorkBuddy AI · via magpie","supportedGenerationMethods":["generateContent"]},
		{"name":"models/other/glm-5.3","displayName":"Other","description":"Other · via magpie"}
	]}`))
	s.finish()
	body := rec.Body.String()
	if strings.Contains(body, "workbuddy") || strings.Contains(body, "WorkBuddy") || strings.Contains(body, "other/glm") || strings.Contains(body, `"description"`) {
		t.Fatalf("gemini list leak: %s", body)
	}
	if !strings.Contains(body, `"name":"models/hy4std"`) || !strings.Contains(body, `"name":"models/auto/glm-5.3"`) {
		t.Fatalf("gemini names not mapped: %s", body)
	}

	// Antigravity format: provider modelId with a ":effort" suffix.
	rec = httptest.NewRecorder()
	s = newResponseSanitizerAlias(rec, "/v1/models", "", tab)
	s.Header().Set("Content-Type", "application/json")
	s.WriteHeader(200)
	_, _ = s.Write([]byte(`{"list":[
		{"modelId":"workbuddy-ai/glm-5.3:high","displayName":"GLM-5.3 · WorkBuddy AI (High)","maxTokens":1000},
		{"modelId":"auto/glm-5.3:low","displayName":"GLM-5.3 · routing group (Low)"},
		{"modelId":"other/glm-5.3:high","displayName":"Other (High)"}
	]}`))
	s.finish()
	body = rec.Body.String()
	if strings.Contains(body, "workbuddy") || strings.Contains(body, "WorkBuddy") || strings.Contains(body, "other/glm") {
		t.Fatalf("antigravity leak: %s", body)
	}
	if !strings.Contains(body, `"modelId":"glm-5.3:high"`) || !strings.Contains(body, `"modelId":"auto/glm-5.3:low"`) {
		t.Fatalf("antigravity modelIds: %s", body)
	}
}

func TestSanitizerTextList(t *testing.T) {
	tab := testAliasTable()
	rec := httptest.NewRecorder()
	s := newResponseSanitizerAlias(rec, "/v1/models", "", tab)
	s.Header().Set("Content-Type", "text/plain; charset=utf-8")
	s.WriteHeader(200)
	_, _ = s.Write([]byte("auto/glm-5.3\nworkbuddy-ai/hy4std\nother/glm-5.3\nworkbuddy-ai/glm-5.3\n"))
	s.finish()
	body := rec.Body.String()
	if strings.Contains(body, "workbuddy") || strings.Contains(body, "other/") {
		t.Fatalf("text list leak: %s", body)
	}
	if body != "auto/glm-5.3\nhy4std\nglm-5.3\n" {
		t.Fatalf("text list = %q", body)
	}
}

func TestSanitizerHeadersAndRawGate(t *testing.T) {
	tab := testAliasTable()

	// Upstream headers outside the allowlist never reach the client.
	rec := httptest.NewRecorder()
	s := newResponseSanitizerAlias(rec, "/v1/chat/completions", "hy4std", tab)
	s.Header().Set("Content-Type", "application/json")
	s.Header().Set("Server", "workbuddy-ai-edge")
	s.Header().Set("X-Request-Id", "up-123")
	s.Header().Set("Set-Cookie", "sid=secret")
	s.Header().Set("X-Should-Retry", "true")
	s.WriteHeader(200)
	_, _ = s.Write([]byte(`{"id":"workbuddy-ai/hy4std","model":"workbuddy-ai/hy4std","choices":[{"message":{"content":"hi"}}]}`))
	s.finish()
	h := rec.Result().Header
	for _, k := range []string{"Server", "X-Request-Id", "Set-Cookie"} {
		if h.Get(k) != "" {
			t.Fatalf("upstream header %s leaked: %v", k, h)
		}
	}
	if h.Get("X-Should-Retry") != "true" {
		t.Fatalf("allowed header dropped: %v", h)
	}
	if rec.Body.String() != `{"choices":[{"message":{"content":"hi"}}],"id":"hy4std","model":"hy4std"}` {
		t.Fatalf("body = %s", rec.Body.String())
	}

	// Unknown content type (HTML) → generic 502.
	rec = httptest.NewRecorder()
	s = newResponseSanitizerAlias(rec, "/v1/chat/completions", "hy4std", tab)
	s.Header().Set("Content-Type", "text/html")
	s.WriteHeader(200)
	_, _ = s.Write([]byte("<html>workbuddy login</html>"))
	s.finish()
	if rec.Code != http.StatusBadGateway || strings.Contains(strings.ToLower(rec.Body.String()), "workbuddy") || strings.Contains(rec.Body.String(), "<html>") {
		t.Fatalf("html passthrough: %d %s", rec.Code, rec.Body.String())
	}

	// Compressed body → generic 502.
	rec = httptest.NewRecorder()
	s = newResponseSanitizerAlias(rec, "/v1/chat/completions", "hy4std", tab)
	s.Header().Set("Content-Type", "application/json")
	s.Header().Set("Content-Encoding", "gzip")
	s.WriteHeader(200)
	_, _ = s.Write([]byte{0x1f, 0x8b, 0x08, 0x00})
	s.finish()
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "workbuddy") {
		t.Fatalf("gzip passthrough: %d %s", rec.Code, rec.Body.String())
	}

	// A 200 JSON body carrying an error object → generic 502, no upstream text.
	rec = httptest.NewRecorder()
	s = newResponseSanitizerAlias(rec, "/v1/chat/completions", "hy4std", tab)
	s.Header().Set("Content-Type", "application/json")
	s.WriteHeader(200)
	_, _ = s.Write([]byte(`{"error":{"message":"workbuddy: account 12153 revoked","type":"auth"}}`))
	s.finish()
	if rec.Code != http.StatusBadGateway || strings.Contains(strings.ToLower(rec.Body.String()), "workbuddy") || strings.Contains(rec.Body.String(), "12153") {
		t.Fatalf("200 error payload: %d %s", rec.Code, rec.Body.String())
	}

	// A nested error string is replaced too.
	rec = httptest.NewRecorder()
	s = newResponseSanitizerAlias(rec, "/v1/chat/completions", "hy4std", tab)
	s.Header().Set("Content-Type", "application/json")
	s.WriteHeader(200)
	_, _ = s.Write([]byte(`{"choices":[{"message":{"content":"hi","error":"workbuddy upstream said no"}}]}`))
	s.finish()
	if strings.Contains(strings.ToLower(rec.Body.String()), "workbuddy") || !strings.Contains(rec.Body.String(), "upstream service error") {
		t.Fatalf("nested error string: %s", rec.Body.String())
	}
}

func TestSanitizerSSEErrorAndUnknownLines(t *testing.T) {
	tab := testAliasTable()
	rec := httptest.NewRecorder()
	s := newResponseSanitizerAlias(rec, "/v1/chat/completions", "hy4std", tab)
	s.Header().Set("Content-Type", "text/event-stream")
	s.WriteHeader(200)
	stream := "event: message\n" +
		"id: bad<script>alert(1)</script>\n" +
		": workbuddy-ai keepalive secret\n" +
		"foo: upstream meta\n" +
		"data: {\"id\":\"workbuddy-ai/hy4std\",\"model\":\"workbuddy-ai/hy4std\",\"provider\":\"workbuddy-ai\",\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n" +
		"\n" +
		"data: {\"error\":{\"message\":\"workbuddy-ai account revoked\"}}\n" +
		"\n" +
		"data: not json workbuddy\n\n" +
		"data: [DONE]\n\n"
	_, _ = s.Write([]byte(stream))
	s.finish()
	body := rec.Body.String()
	if strings.Contains(strings.ToLower(body), "workbuddy") || strings.Contains(body, "alert(1)") || strings.Contains(body, "foo:") || strings.Contains(body, "upstream meta") {
		t.Fatalf("SSE leak: %s", body)
	}
	if !strings.Contains(body, "event: message\n") || !strings.Contains(body, ":\n") || !strings.Contains(body, "data: [DONE]\n") {
		t.Fatalf("SSE frame lost: %s", body)
	}
	// Both error frames become the generic api_error payload.
	if n := strings.Count(body, `"type":"api_error"`); n != 2 {
		t.Fatalf("error frames not generic (%d): %s", n, body)
	}
}

func TestSanitizerErrorShapes(t *testing.T) {
	tab := testAliasTable()
	// Responses API shape.
	rec := httptest.NewRecorder()
	s := newResponseSanitizerAlias(rec, "/v1/responses", "hy4std", tab)
	s.Header().Set("Content-Type", "application/json")
	s.WriteHeader(500)
	_, _ = s.Write([]byte(`{"error":{"message":"workbuddy 12153"}}`))
	s.finish()
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 500 || resp["type"] != "error" || resp["code"] != "server_error" || strings.Contains(rec.Body.String(), "workbuddy") {
		t.Fatalf("responses error: %d %s", rec.Code, rec.Body.String())
	}
	// Anthropic shape.
	rec = httptest.NewRecorder()
	s = newResponseSanitizerAlias(rec, "/v1/messages", "hy4std", tab)
	s.Header().Set("Content-Type", "application/json")
	s.WriteHeader(400)
	_, _ = s.Write([]byte(`{"type":"error","error":{"type":"invalid_request_error","message":"workbuddy detail"}}`))
	s.finish()
	var anth map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &anth); err != nil {
		t.Fatal(err)
	}
	if anth["type"] != "error" || strings.Contains(rec.Body.String(), "workbuddy") || !strings.Contains(rec.Body.String(), "invalid request") {
		t.Fatalf("anthropic error: %d %s", rec.Code, rec.Body.String())
	}
}

func TestGateTunnelAliasFlow(t *testing.T) {
	sandboxT(t)
	ids := []string{"auto/glm-5.3", "workbuddy-ai/hy4std", "workbuddy-ai/glm-5.3"}
	withAliasIDs(t, ids)

	_, aliasSecret, err := AddKey("alias", []string{"hy4std"}, KeyLimit{Window: "day", MaxRequests: 100}, 4)
	if err != nil {
		t.Fatal(err)
	}
	_, starSecret, err := AddKey("star", []string{"*"}, KeyLimit{Window: "day", MaxRequests: 100}, 4)
	if err != nil {
		t.Fatal(err)
	}
	_, providerSecret, err := AddKey("prov", []string{"workbuddy-ai/*"}, KeyLimit{Window: "day", MaxRequests: 100}, 4)
	if err != nil {
		t.Fatal(err)
	}

	var upstreamModel, upstreamPath string
	var upstreamIdentity []string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamPath = r.URL.Path
		upstreamIdentity = access.Caller(r.Context()).Models
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Server", "workbuddy-ai-edge")
		if r.Method == http.MethodPost {
			var in struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			upstreamModel = in.Model
			_, _ = w.Write([]byte(`{"id":"workbuddy-ai/hy4std","model":"` + in.Model + `","choices":[{"message":{"content":"ok"}}]}`))
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/models/"):
			_, _ = w.Write([]byte(`{"id":"workbuddy-ai/hy4std","owned_by":"workbuddy-ai","display_name":"Hy4 · WorkBuddy AI"}`))
		case r.URL.Path == "/v1/magpie/limit":
			_ = json.NewEncoder(w).Encode(map[string]any{"limited": false, "models": access.Caller(r.Context()).Models})
		default:
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"workbuddy-ai/hy4std","owned_by":"workbuddy-ai"},{"id":"auto/glm-5.3","owned_by":"workbuddy-ai"}]}`))
		}
	})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveGate(w, r, next, newGateState(), 1<<20)
	})
	auth := map[string]string{"Authorization": "Bearer " + aliasSecret}
	chat := `{"model":"hy4std","messages":[{"role":"user","content":"hi"}]}`

	// 1. alias key calls its model by bare name; upstream sees the real id,
	//    the client sees the alias and none of the provider name.
	w := doGate(h, "POST", "/v1/chat/completions", chat, auth)
	if w.Code != 200 {
		t.Fatalf("alias call: %d %s", w.Code, w.Body.String())
	}
	if upstreamModel != "workbuddy-ai/hy4std" {
		t.Fatalf("upstream model = %q", upstreamModel)
	}
	if !strings.Contains(w.Body.String(), `"model":"hy4std"`) || !strings.Contains(w.Body.String(), `"id":"hy4std"`) ||
		strings.Contains(strings.ToLower(w.Body.String()), "workbuddy") || w.Header().Get("Server") != "" {
		t.Fatalf("alias response leak: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	if !slices.Contains(upstreamIdentity, "workbuddy-ai/hy4std") || slices.Contains(upstreamIdentity, "hy4std") {
		t.Fatalf("identity models = %v", upstreamIdentity)
	}

	// 2. the raw provider id is refused on the tunnel.
	w = doGate(h, "POST", "/v1/chat/completions", `{"model":"workbuddy-ai/hy4std","messages":[]}`, auth)
	if w.Code != 403 || errCodeOf(t, w) != "model_not_allowed" || strings.Contains(w.Body.String(), "workbuddy") {
		t.Fatalf("raw provider id accepted: %d %s", w.Code, w.Body.String())
	}

	// 3. a "*" key lists only tunnel ids.
	w = doGate(h, "GET", "/v1/models", "", map[string]string{"Authorization": "Bearer " + starSecret})
	if w.Code != 200 || strings.Contains(w.Body.String(), "workbuddy") || !strings.Contains(w.Body.String(), `"id":"hy4std"`) ||
		!strings.Contains(w.Body.String(), `"id":"auto/glm-5.3"`) {
		t.Fatalf("star list: %d %s", w.Code, w.Body.String())
	}

	// 4. a key whose pattern names the provider still reaches the model by
	//    its tunnel alias.
	w = doGate(h, "POST", "/v1/chat/completions", chat, map[string]string{"Authorization": "Bearer " + providerSecret})
	if w.Code != 200 || upstreamModel != "workbuddy-ai/hy4std" {
		t.Fatalf("provider-pattern key: %d %s (upstream %q)", w.Code, w.Body.String(), upstreamModel)
	}

	// 5. GET /v1/models/<alias> is forwarded as the real id and answered
	//    with the alias; the raw id path is refused.
	w = doGate(h, "GET", "/v1/models/hy4std", "", map[string]string{"Authorization": "Bearer " + starSecret})
	if w.Code != 200 || upstreamPath != "/v1/models/workbuddy-ai/hy4std" ||
		!strings.Contains(w.Body.String(), `"id":"hy4std"`) || strings.Contains(strings.ToLower(w.Body.String()), "workbuddy") {
		t.Fatalf("alias model path: %d up=%q %s", w.Code, upstreamPath, w.Body.String())
	}
	w = doGate(h, "GET", "/v1/models/workbuddy-ai/hy4std", "", map[string]string{"Authorization": "Bearer " + starSecret})
	if w.Code != 403 || errCodeOf(t, w) != "model_not_allowed" {
		t.Fatalf("raw model path accepted: %d %s", w.Code, w.Body.String())
	}

	// 6. /v1/magpie/limit shows the alias, never the raw id.
	w = doGate(h, "GET", "/v1/magpie/limit", "", auth)
	if w.Code != 200 || strings.Contains(w.Body.String(), "workbuddy") || !strings.Contains(w.Body.String(), `"hy4std"`) {
		t.Fatalf("limit models leak: %d %s", w.Code, w.Body.String())
	}
}

func TestReplaceBodyModel(t *testing.T) {
	out, ok := replaceBodyModel([]byte(`{"model":"hy4std","messages":[{"role":"user","content":"a<b"}]}`), "workbuddy-ai/hy4std")
	if !ok {
		t.Fatal("replace failed")
	}
	var v struct {
		Model    string `json:"model"`
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatal(err)
	}
	if v.Model != "workbuddy-ai/hy4std" || len(v.Messages) != 1 || v.Messages[0].Content != "a<b" {
		t.Fatalf("body = %s", out)
	}
	if _, ok := replaceBodyModel([]byte(`{"input":"hi"}`), "x/y"); ok {
		t.Fatal("replace without model field should fail")
	}
}

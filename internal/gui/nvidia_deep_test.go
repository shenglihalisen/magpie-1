package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/yetone/magpie/internal/provider"
)

func TestProviderDeepTestRouteAndGuards(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	var asked int
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		asked++
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(`{"choices":[{"message":{"content":"","reasoning_content":"thinking"},"finish_reason":"length"}]}`))
	}))
	t.Cleanup(up.Close)
	if err := provider.Save(provider.Provider{ID: "nv", Name: "NVIDIA NIM", Preset: "nvidia", Chat: up.URL, Key: "k", Models: []string{"m"}}); err != nil {
		t.Fatal(err)
	}
	if err := provider.Save(provider.Provider{ID: "other", Name: "Other", Chat: up.URL, Key: "k", Models: []string{"m"}}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	providerRoutes(mux, nil)
	post := func(body map[string]any) (int, map[string]any) {
		raw, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", "/api/provider/test", strings.NewReader(string(raw))))
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	// non-NVIDIA refused without asking
	if code, _ := post(map[string]any{"id": "other", "test": []string{"m"}, "deep": true}); code != http.StatusBadRequest {
		t.Fatalf("non-NVIDIA deep test: %d", code)
	}
	if asked != 0 {
		t.Fatalf("non-NVIDIA deep test reached the vendor %d times", asked)
	}
	// every+deep refused
	if code, _ := post(map[string]any{"id": "nv", "test": []string{"m"}, "deep": true, "every": true}); code != http.StatusBadRequest {
		t.Fatalf("deep+every: %d", code)
	}
	// NVIDIA deep test runs and returns a deep result (reasoning only -> maintenance error)
	code, out := post(map[string]any{"id": "nv", "test": []string{"m"}, "deep": true})
	if code != http.StatusOK || asked != 1 {
		t.Fatalf("deep test: code %d asked %d out %v", code, asked, out)
	}
	rs, _ := out["results"].([]any)
	if len(rs) != 1 {
		t.Fatalf("results %v", out)
	}
	r0, _ := rs[0].(map[string]any)
	if r0["deep"] != true || r0["ok"] == true || !strings.Contains(r0["error"].(string), "思考过长") {
		t.Fatalf("result %v", r0)
	}
}

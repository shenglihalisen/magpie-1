package frptunnel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSanitizerHidesUpstreamErrors(t *testing.T) {
	rec := httptest.NewRecorder()
	s := newResponseSanitizer(rec, "/v1/embeddings", "auto/deepseek-v4.1-flash")
	s.Header().Set("Content-Type", "application/json")
	s.WriteHeader(401)
	_, _ = s.Write([]byte(`{"error":{"message":"workbuddy: 401 Unauthorized: smoothlycake 12153 refresh token revoked"}}`))
	s.finish()
	body := rec.Body.String()
	if rec.Code != 401 || !strings.Contains(body, "authentication failed") {
		t.Fatalf("status=%d body=%s", rec.Code, body)
	}
	for _, leak := range []string{"workbuddy", "WorkBuddy", "smoothlycake", "12153", "revoked"} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(leak)) {
			t.Fatalf("leaked %q in %s", leak, body)
		}
	}
}

func TestSanitizerRewritesModelAndReasoning(t *testing.T) {
	rec := httptest.NewRecorder()
	s := newResponseSanitizer(rec, "/v1/chat/completions", "auto/deepseek-v4.1-flash")
	s.Header().Set("Content-Type", "application/json")
	s.WriteHeader(200)
	_, _ = s.Write([]byte(`{"model":"group/auto-deepseek-v4-1-flash","choices":[{"message":{"content":"hi","reasoning_content":"thinking secret"}}]}`))
	s.finish()
	var v map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v["model"] != "auto/deepseek-v4.1-flash" {
		t.Fatalf("model=%v", v["model"])
	}
	if strings.Contains(rec.Body.String(), "reasoning_content") || strings.Contains(rec.Body.String(), "thinking secret") {
		t.Fatalf("reasoning leaked: %s", rec.Body.String())
	}
}

func TestSanitizerSSEChunksAndReasoning(t *testing.T) {
	rec := httptest.NewRecorder()
	s := newResponseSanitizer(rec, "/v1/chat/completions", "auto/deepseek-v4.1-flash")
	s.Header().Set("Content-Type", "text/event-stream")
	s.WriteHeader(200)
	_, _ = s.Write([]byte("data: {\"model\":\"group/auto-deepseek-v4-1-flash\",\"choices\":[{\"delta\":{\"reasoning_content\":\"secret\"}}]}\n\ndata: {\"model\":\"group/auto-deepseek-v4-1-flash\",\"choices\":[{\"delta\":{\"content\":\"OK\"}}]}\n\n"))
	s.finish()
	body := rec.Body.String()
	if strings.Contains(body, "group/auto") || strings.Contains(body, "reasoning_content") || strings.Contains(body, "secret") {
		t.Fatalf("leak in SSE: %s", body)
	}
	if !strings.Contains(body, `"model":"auto/deepseek-v4.1-flash"`) || !strings.Contains(body, `"content":"OK"`) {
		t.Fatalf("rewrite lost data: %s", body)
	}
}

func TestSanitizerModelsOwnedBy(t *testing.T) {
	rec := httptest.NewRecorder()
	s := newResponseSanitizer(rec, "/v1/models", "")
	s.Header().Set("Content-Type", "application/json")
	s.WriteHeader(200)
	_, _ = s.Write([]byte(`{"object":"list","data":[{"id":"auto/x","owned_by":"workbuddy","object":"model"}]}`))
	s.finish()
	if strings.Contains(rec.Body.String(), "workbuddy") || !strings.Contains(rec.Body.String(), `"owned_by":"tunnel"`) {
		t.Fatalf("owned_by not scrubbed: %s", rec.Body.String())
	}
}

func TestSanitizerDropsReasoningBlocks(t *testing.T) {
	rec := httptest.NewRecorder()
	s := newResponseSanitizer(rec, "/v1/messages", "auto/deepseek-v4.1-flash")
	s.Header().Set("Content-Type", "application/json")
	s.WriteHeader(200)
	_, _ = s.Write([]byte(`{"model":"group/auto-x","content":[{"type":"thinking","thinking":"secret thought"},{"type":"text","text":"OK"}]}`))
	s.finish()
	if strings.Contains(rec.Body.String(), "thinking") || strings.Contains(rec.Body.String(), "secret thought") {
		t.Fatalf("thinking block leaked: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"text":"OK"`) {
		t.Fatalf("text block lost: %s", rec.Body.String())
	}
}

func TestServeGateScrubsUpstreamError(t *testing.T) {
	sandboxT(t)
	_, secret, err := AddKey("my-private-name", []string{"*"}, KeyLimit{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"workbuddy: smoothlycake 12153 refresh token revoked"}}`))
	})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveGate(w, r, next, newGateState(), 1<<20)
	})
	body := `{"model":"auto/x","messages":[{"role":"user","content":"hi"}]}`
	r := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+secret)
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	out := rec.Body.String()
	if rec.Code != http.StatusUnauthorized || strings.Contains(out, "workbuddy") || strings.Contains(out, "smoothlycake") || strings.Contains(out, "12153") {
		t.Fatalf("status=%d body=%s", rec.Code, out)
	}
	if !strings.Contains(out, "authentication failed") {
		t.Fatalf("generic error missing: %s", out)
	}
}

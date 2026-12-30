package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// deepPromptAnswer recomputes the ground truth from a prompt: the nonce
// and keyword the model must echo, and the integer answer.
func deepPromptAnswer(t *testing.T, prompt string) (nonce, keyword string, want int64) {
	t.Helper()
	nm := regexp.MustCompile(`"nonce":"([0-9a-f]{32})"`).FindStringSubmatch(prompt)
	km := regexp.MustCompile(`关键词为 (MAGPIE-KW-[0-9A-F]{6})`).FindStringSubmatch(prompt)
	om := regexp.MustCompile(`offset = (\d+)`).FindStringSubmatch(prompt)
	if nm == nil || km == nil || om == nil {
		t.Fatalf("prompt missing nonce, keyword or offset:\n%s", prompt)
	}
	off, _ := strconv.ParseInt(om[1], 10, 64)
	want = off
	for _, m := range regexp.MustCompile(`第\d+项：数值 (\d+)，权重 (\d+)`).FindAllStringSubmatch(prompt, -1) {
		x, _ := strconv.Atoi(m[1])
		w, _ := strconv.Atoi(m[2])
		if digitSum(x)%2 == 1 {
			want += int64(w * x)
		}
	}
	return nm[1], km[1], want
}

func deepRequest(t *testing.T, r *http.Request) (model, prompt string, maxTokens int) {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Model     string `json:"model"`
		MaxTokens int    `json:"max_tokens"`
		Stream    bool   `json:"stream"`
		Messages  []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(b, &body); err != nil {
		t.Fatalf("request body: %v\n%s", err, b)
	}
	if len(body.Messages) != 1 {
		t.Fatalf("messages: %s", b)
	}
	return body.Model, body.Messages[0].Content, body.MaxTokens
}

func writeChatJSON(w http.ResponseWriter, content, reasoning, finish string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{
			"message": map[string]any{
				"role":              "assistant",
				"content":           content,
				"reasoning_content": reasoning,
			},
			"finish_reason": finish,
		}},
	})
}

func TestBuildNVIDIADeepPromptIsLongFreshAndConsistent(t *testing.T) {
	c1 := buildNVIDIADeepPrompt()
	c2 := buildNVIDIADeepPrompt()
	if utf8.RuneCountInString(c1.Prompt) < 3000 {
		t.Fatalf("prompt is %d chars, want at least 3000", utf8.RuneCountInString(c1.Prompt))
	}
	if c1.Nonce == c2.Nonce || c1.Nonce == "" || c1.Prompt == c2.Prompt {
		t.Fatalf("two prompts share nonce/content: %q %q", c1.Nonce, c2.Nonce)
	}
	if c1.Keyword == c2.Keyword {
		t.Fatalf("two prompts share keyword %q", c1.Keyword)
	}
	if !regexp.MustCompile(`^MAGPIE-KW-[0-9A-F]{6}$`).MatchString(c1.Keyword) {
		t.Fatalf("keyword %q is not MAGPIE-KW- plus 6 uppercase hex", c1.Keyword)
	}
	if !strings.Contains(c1.Prompt, c1.Nonce) {
		t.Fatalf("prompt does not carry its nonce %q", c1.Nonce)
	}
	if n := strings.Count(c1.Prompt, c1.Keyword); n != 1 {
		t.Fatalf("keyword %q appears %d times in the prompt, want exactly once", c1.Keyword, n)
	}
	nonce, keyword, want := deepPromptAnswer(t, c1.Prompt)
	if nonce != c1.Nonce || keyword != c1.Keyword || want != c1.Want {
		t.Fatalf("local case %+v, recomputed nonce=%s keyword=%s want=%d", c1, nonce, keyword, want)
	}
	if _, _, want2 := deepPromptAnswer(t, c2.Prompt); want2 != c2.Want {
		t.Fatalf("local answer %d, recomputed from prompt %d", c2.Want, want2)
	}
}

func TestBuildNVIDIADeepKeywordIsBuriedInTheMaterial(t *testing.T) {
	for i := 0; i < 50; i++ {
		c := buildNVIDIADeepPrompt()
		start := strings.Index(c.Prompt, "【材料】\n")
		end := strings.Index(c.Prompt, "\n【任务数据】")
		if start < 0 || end < 0 || end <= start {
			t.Fatalf("prompt has no material block:\n%s", c.Prompt)
		}
		matStart := utf8.RuneCountInString(c.Prompt[:start+len("【材料】\n")])
		matEnd := utf8.RuneCountInString(c.Prompt[:end])
		kwAt := strings.Index(c.Prompt, c.Keyword)
		kwRune := utf8.RuneCountInString(c.Prompt[:kwAt])
		if kwRune <= matStart || kwRune >= matEnd {
			t.Fatalf("keyword at rune %d is outside the material (%d..%d)", kwRune, matStart, matEnd)
		}
		rel := float64(kwRune-matStart) / float64(matEnd-matStart)
		if rel < 0.30 || rel > 0.90 {
			t.Fatalf("keyword at %.1f%% of the material, want the middle stretch (35%%–85%%)", rel*100)
		}
	}
}

func TestNVIDIADeepTestAsksLongPromptAndAcceptsCorrectAnswer(t *testing.T) {
	var mu sync.Mutex
	var prompts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Errorf("path %s", r.URL.Path)
		}
		model, prompt, maxTokens := deepRequest(t, r)
		if model != "test/model" {
			t.Errorf("model %q", model)
		}
		if maxTokens != 512 {
			t.Errorf("max_tokens %d, want 512", maxTokens)
		}
		if utf8.RuneCountInString(prompt) < 3000 {
			t.Errorf("prompt %d chars", utf8.RuneCountInString(prompt))
		}
		nonce, keyword, want := deepPromptAnswer(t, prompt)
		mu.Lock()
		prompts = append(prompts, prompt)
		mu.Unlock()
		writeChatJSON(w, fmt.Sprintf("```json\n{\"nonce\":%q,\"keyword\":%q,\"value\":%d}\n```", nonce, keyword, want), "", "stop")
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Name: "NVIDIA NIM", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	rs := p.TestNVIDIADeep(context.Background(), []string{"test/model", "test/model"})
	if len(rs) != 2 {
		t.Fatalf("results %+v", rs)
	}
	for i, r := range rs {
		if !r.OK || r.Deep != true || r.PromptChars < 3000 || r.OutputChars == 0 || r.FinishReason != "stop" || r.Protocol != Chat {
			t.Fatalf("result %d: %+v", i, r)
		}
		if r.ContextOK == nil || !*r.ContextOK {
			t.Fatalf("result %d: contextOK %v, want true", i, r.ContextOK)
		}
		if !regexp.MustCompile(`^magpie：test/model模型通过OpenAI协议在\d+\.\d秒内回复，上下文结果正确$`).MatchString(r.Summary) {
			t.Fatalf("result %d summary %q", i, r.Summary)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(prompts) != 2 || prompts[0] == prompts[1] {
		t.Fatalf("two models got the same prompt")
	}
}

func TestNVIDIADeepTestRejectsWrongAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, prompt, _ := deepRequest(t, r)
		nonce, keyword, want := deepPromptAnswer(t, prompt)
		writeChatJSON(w, fmt.Sprintf(`{"nonce":%q,"keyword":%q,"value":%d}`, nonce, keyword, want+1), "", "stop")
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	r := p.TestNVIDIADeep(context.Background(), []string{"m"})[0]
	if r.OK || !strings.HasPrefix(r.Error, "上下文结果错误：") || !strings.Contains(r.Error, "期望 ") || !strings.Contains(r.Error, "模型返回 ") {
		t.Fatalf("result %+v", r)
	}
	if r.ContextOK == nil || *r.ContextOK {
		t.Fatalf("contextOK %v, want false", r.ContextOK)
	}
	if !strings.HasPrefix(r.Summary, "magpie：m模型通过OpenAI协议在") || !strings.Contains(r.Summary, "秒内回复，上下文结果错误（期望 ") || !strings.Contains(r.Summary, "模型返回 ") {
		t.Fatalf("summary %q", r.Summary)
	}
}

func TestNVIDIADeepTestRejectsMissingKeyword(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, prompt, _ := deepRequest(t, r)
		nonce, _, want := deepPromptAnswer(t, prompt)
		writeChatJSON(w, fmt.Sprintf(`{"nonce":%q,"value":%d}`, nonce, want), "", "stop")
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	r := p.TestNVIDIADeep(context.Background(), []string{"m"})[0]
	if r.OK || r.Error != "上下文结果错误：JSON 中缺少 keyword" {
		t.Fatalf("result %+v", r)
	}
	if r.ContextOK == nil || *r.ContextOK || !strings.HasSuffix(r.Summary, "上下文结果错误（JSON 中缺少 keyword）") {
		t.Fatalf("contextOK %v summary %q", r.ContextOK, r.Summary)
	}
}

func TestNVIDIADeepTestRejectsWrongKeyword(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, prompt, _ := deepRequest(t, r)
		nonce, _, want := deepPromptAnswer(t, prompt)
		writeChatJSON(w, fmt.Sprintf(`{"nonce":%q,"keyword":"MAGPIE-KW-000000","value":%d}`, nonce, want), "", "stop")
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	r := p.TestNVIDIADeep(context.Background(), []string{"m"})[0]
	if r.OK || !strings.HasPrefix(r.Error, "上下文结果错误：关键词不匹配（期望 MAGPIE-KW-") || !strings.Contains(r.Error, "模型返回 MAGPIE-KW-000000）") {
		t.Fatalf("result %+v", r)
	}
	if r.ContextOK == nil || *r.ContextOK || !strings.Contains(r.Summary, "上下文结果错误（关键词不匹配") {
		t.Fatalf("contextOK %v summary %q", r.ContextOK, r.Summary)
	}
}

func TestNVIDIADeepTestAcceptsKeywordCaseInsensitively(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, prompt, _ := deepRequest(t, r)
		nonce, keyword, want := deepPromptAnswer(t, prompt)
		writeChatJSON(w, fmt.Sprintf(`{"nonce":%q,"keyword":%q,"value":%d}`, nonce, strings.ToLower(keyword), want), "", "stop")
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	r := p.TestNVIDIADeep(context.Background(), []string{"m"})[0]
	if !r.OK || r.ContextOK == nil || !*r.ContextOK {
		t.Fatalf("result %+v", r)
	}
}

func TestNVIDIADeepTestRejectsStaleNonce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, prompt, _ := deepRequest(t, r)
		_, keyword, want := deepPromptAnswer(t, prompt)
		writeChatJSON(w, fmt.Sprintf(`{"nonce":"%032x","keyword":%q,"value":%d}`, 1, keyword, want), "", "stop")
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	r := p.TestNVIDIADeep(context.Background(), []string{"m"})[0]
	if r.OK || !strings.HasPrefix(r.Error, "上下文结果错误：") || !strings.Contains(r.Error, "nonce") {
		t.Fatalf("result %+v", r)
	}
	if r.ContextOK == nil || *r.ContextOK || !strings.Contains(r.Summary, "上下文结果错误（nonce 与本次测试不匹配") {
		t.Fatalf("contextOK %v summary %q", r.ContextOK, r.Summary)
	}
}

func TestNVIDIADeepTestReasoningOnlyIsMaintenance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeChatJSON(w, "", "let me think for a very long time", "length")
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	r := p.TestNVIDIADeep(context.Background(), []string{"m"})[0]
	if r.OK || !strings.Contains(r.Error, "思考过长") || !strings.Contains(r.Error, "NVIDIA 维护中") || r.FinishReason != "length" || r.OutputChars == 0 {
		t.Fatalf("result %+v", r)
	}
	if r.ContextOK != nil || r.Summary != "" {
		t.Fatalf("no final reply must have no result line: contextOK %v summary %q", r.ContextOK, r.Summary)
	}
}

func TestNVIDIADeepTestMaintenanceError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"message":"thinking too long, please retry later"}}`, http.StatusInternalServerError)
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	r := p.TestNVIDIADeep(context.Background(), []string{"m"})[0]
	if r.OK || !strings.Contains(r.Error, "NVIDIA 维护中") {
		t.Fatalf("result %+v", r)
	}
	if r.ContextOK != nil || r.Summary != "" {
		t.Fatalf("no final reply must have no result line: contextOK %v summary %q", r.ContextOK, r.Summary)
	}
}

func TestNVIDIADeepTestNonJSONReply(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>maintenance</body></html>"))
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	r := p.TestNVIDIADeep(context.Background(), []string{"m"})[0]
	if r.OK || r.Error == "" {
		t.Fatalf("result %+v", r)
	}
	if r.ContextOK != nil || r.Summary != "" {
		t.Fatalf("no final reply must have no result line: contextOK %v summary %q", r.ContextOK, r.Summary)
	}
}

func TestNVIDIADeepTestTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	r := p.TestNVIDIADeep(ctx, []string{"m"})[0]
	if r.OK || r.Error == "" {
		t.Fatalf("result %+v", r)
	}
	if r.ContextOK != nil || r.Summary != "" {
		t.Fatalf("no final reply must have no result line: contextOK %v summary %q", r.ContextOK, r.Summary)
	}
}

func TestNVIDIADeepTestStreamFallback(t *testing.T) {
	var calls int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var raw struct {
			Stream   bool `json:"stream"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(b, &raw)
		if !raw.Stream {
			mu.Lock()
			calls++
			mu.Unlock()
			http.Error(w, `{"error":{"message":"stream must be set to true"}}`, http.StatusBadRequest)
			return
		}
		prompt := raw.Messages[0].Content
		nonce, keyword, want := deepPromptAnswer(t, prompt)
		// build SSE with content split into two chunks
		half := fmt.Sprintf(`{"nonce":%q,"keyword":%q,"value":%d}`, nonce, keyword, want)
		mid := len(half) / 2
		w.Header().Set("Content-Type", "text/event-stream")
		for _, part := range []string{half[:mid], half[mid:]} {
			fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n", part)
		}
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	r := p.TestNVIDIADeep(context.Background(), []string{"m"})[0]
	if !r.OK || r.FinishReason != "stop" {
		t.Fatalf("result %+v", r)
	}
	if r.ContextOK == nil || !*r.ContextOK || !strings.HasSuffix(r.Summary, "上下文结果正确") {
		t.Fatalf("contextOK %v summary %q", r.ContextOK, r.Summary)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("non-stream attempts %d, want 1", calls)
	}
}

func TestNVIDIADeepTestRejectsOtherProviders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("request reached a non-NVIDIA provider: %s", r.URL)
	}))
	defer srv.Close()
	p := Provider{ID: "other", Preset: "openai", Chat: srv.URL, Key: "k"}
	r := p.TestNVIDIADeep(context.Background(), []string{"m"})[0]
	if r.OK || !strings.Contains(r.Error, "仅支持 NVIDIA") {
		t.Fatalf("result %+v", r)
	}
}

func TestNVIDIAShortTestHintsLongTestWhenNoFinalAnswer(t *testing.T) {
	mode := "reasoning"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body struct {
			Stream bool `json:"stream"`
		}
		_ = json.Unmarshal(b, &body)
		if body.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			if mode == "reasoning" {
				fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"thinking\"}}]}\n\n")
				fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"length\"}]}\n\n")
			} else {
				fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n")
				fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n")
			}
			fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		if mode == "reasoning" {
			writeChatJSON(w, "", "thinking", "length")
		} else {
			writeChatJSON(w, "hi", "", "stop")
		}
	}))
	defer srv.Close()
	p := Provider{ID: "nvidia-test", Preset: "nvidia", Chat: srv.URL, Key: "k"}
	rs := p.TestModels(context.Background(), []string{"m"})
	if len(rs) != 1 || !rs[0].OK || rs[0].Hint != nvidiaShortHintKey {
		t.Fatalf("reasoning-only short test: %+v", rs)
	}
	mode = "content"
	rs = p.TestModels(context.Background(), []string{"m"})
	if len(rs) != 1 || !rs[0].OK || rs[0].Hint != "" {
		t.Fatalf("answered short test: %+v", rs)
	}
}

// TestNVIDIADeepLive runs the long inference test against the configured
// NVIDIA provider with a real key. Off unless MAGPIE_NVIDIA_LIVE=1.
func TestNVIDIADeepLive(t *testing.T) {
	if os.Getenv("MAGPIE_NVIDIA_LIVE") != "1" {
		t.Skip("set MAGPIE_NVIDIA_LIVE=1 to run against the live NVIDIA endpoint")
	}
	model := os.Getenv("MAGPIE_NVIDIA_MODEL")
	var p Provider
	if key := os.Getenv("MAGPIE_NVIDIA_KEY"); key != "" {
		chat := os.Getenv("MAGPIE_NVIDIA_CHAT")
		if chat == "" {
			chat = "https://integrate.api.nvidia.com/v1"
		}
		p = Provider{ID: "nvidia", Name: "NVIDIA NIM", Preset: "nvidia", Chat: chat, Key: key}
	} else {
		q, err := Find("nvidia")
		if err != nil {
			t.Skipf("no configured nvidia provider (%s): %v", Path(), err)
		}
		p = *q
		if model == "" && len(p.Models) > 0 {
			model = p.Models[0]
		}
	}
	if model == "" {
		t.Skip("no NVIDIA model configured")
	}
	rs := p.TestNVIDIADeep(context.Background(), []string{model})
	if len(rs) != 1 {
		t.Fatalf("results %+v", rs)
	}
	r := rs[0]
	t.Logf("model=%s ok=%v ms=%d prompt=%d out=%d finish=%q status=%d err=%q summary=%q", model, r.OK, r.Millis, r.PromptChars, r.OutputChars, r.FinishReason, r.Status, r.Error, r.Summary)
	if !r.OK {
		t.Fatalf("live NVIDIA long test failed: %+v", r)
	}
}

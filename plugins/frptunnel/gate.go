package frptunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yetone/magpie/internal/access"
	"github.com/yetone/magpie/internal/gateway"
)

// InvalidAttempt is a bounded, secret-free note about a rejected key.
type InvalidAttempt struct {
	Time   string `json:"time"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Agent  string `json:"agent,omitempty"`
}

// gateState is the per-process gate state: the per-key concurrency counts.
type gateState struct {
	mu      sync.Mutex
	flight  map[string]int
	pending map[string]int
	total   int
	bodyUse int64
	invalid int64
	// probeToken authenticates the plugin's own public health probe (no key).
	probeToken    string
	invalidRecent []InvalidAttempt
	// invalid-auth token bucket: bursts of 120, refilled 20/s
	badTokens float64
	badLast   time.Time
	// optional global rate limit for authenticated calls (requests/s); 0 = off
	maxRPS atomic.Int32
	// auth token bucket: refilled at maxRPS/s, burst max(2*maxRPS, 10)
	authTokens float64
	authLast   time.Time
}

const (
	globalMaxFlight    = 64
	badBurst           = 120.0
	badPerSec          = 20.0
	authBurstMin       = 10.0
	globalBodyBudget   = 128 << 20
	gateRequestTimeout = 30 * time.Minute
)

func newGateState() *gateState {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return &gateState{flight: map[string]int{}, pending: map[string]int{}, badTokens: badBurst, probeToken: hex.EncodeToString(b[:])}
}

func (g *gateState) isPublicProbe(r *http.Request) bool {
	t := r.Header.Get("X-Magpie-Frptunnel-Probe")
	return t != "" && subtle.ConstantTimeCompare([]byte(t), []byte(g.probeToken)) == 1
}

func (g *gateState) acquire(id string, max int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.total >= globalMaxFlight {
		return false
	}
	if max > 0 && g.flight[id] >= max {
		return false
	}
	g.flight[id]++
	g.total++
	return true
}

// tryAcquire reserves a per-key quota request slot and a concurrency slot in
// one lock so concurrent requests cannot all pass a maxRequests check.
func (g *gateState) tryAcquire(k *Key) (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.total >= globalMaxFlight {
		return "concurrency_limit", false
	}
	if k.MaxConcurrency > 0 && g.flight[k.ID] >= k.MaxConcurrency {
		return "concurrency_limit", false
	}
	if k.Limit.MaxRequests > 0 && k.Used.Requests+g.pending[k.ID] >= k.Limit.MaxRequests {
		return "quota_exhausted", false
	}
	g.flight[k.ID]++
	g.pending[k.ID]++
	g.total++
	return "", true
}

func (g *gateState) release(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.flight[id] > 0 {
		g.flight[id]--
	}
	if g.pending[id] > 0 {
		g.pending[id]--
	}
	if g.total > 0 {
		g.total--
	}
}

func (g *gateState) reserveBody(n int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.bodyUse+int64(n) > globalBodyBudget {
		return false
	}
	g.bodyUse += int64(n)
	return true
}

func (g *gateState) releaseBody(n int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.bodyUse -= int64(n)
	if g.bodyUse < 0 {
		g.bodyUse = 0
	}
}

func (g *gateState) invalidCount() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.invalid
}

// noteInvalid keeps a small, secret-free trace of rejected-key requests.
func (g *gateState) noteInvalid(r *http.Request) {
	ua := strings.TrimSpace(r.Header.Get("User-Agent"))
	if len(ua) > 120 {
		ua = ua[:120]
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.invalidRecent = append(g.invalidRecent, InvalidAttempt{
		Time: time.Now().Format(time.RFC3339), Method: r.Method, Path: r.URL.Path, Agent: ua,
	})
	if len(g.invalidRecent) > 20 {
		g.invalidRecent = g.invalidRecent[len(g.invalidRecent)-20:]
	}
}

func (g *gateState) invalidRecentCopy() []InvalidAttempt {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]InvalidAttempt, len(g.invalidRecent))
	copy(out, g.invalidRecent)
	return out
}

// allowInvalid rate-limits requests that carry no valid key, so an
// unauthenticated flood cannot burn CPU or fill the stats ring.
func (g *gateState) allowInvalid() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.invalid++
	now := time.Now()
	if g.badLast.IsZero() {
		g.badLast = now
	}
	g.badTokens += now.Sub(g.badLast).Seconds() * badPerSec
	if g.badTokens > badBurst {
		g.badTokens = badBurst
	}
	g.badLast = now
	if g.badTokens < 1 {
		return false
	}
	g.badTokens--
	return true
}

// allowAuth is the optional global rate limit for authenticated calls.
// rps <= 0 turns it off. The bucket refills at rps/s with burst
// max(2*rps, 10) so a short client burst still passes.
func (g *gateState) allowAuth(rps int) bool {
	if rps <= 0 {
		return true
	}
	burst := float64(rps * 2)
	if burst < authBurstMin {
		burst = authBurstMin
	}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.authLast.IsZero() {
		g.authLast = now
		g.authTokens = burst
	}
	g.authTokens += now.Sub(g.authLast).Seconds() * float64(rps)
	if g.authTokens > burst {
		g.authTokens = burst
	}
	g.authLast = now
	if g.authTokens < 1 {
		return false
	}
	g.authTokens--
	return true
}

func (g *gateState) activeCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.total
}

// newGatewayHandler makes the dedicated API gateway: the main gateway's
// whole Handler (its routes and protocol adapters) behind the plugin gate.
// gateway.New().Handler() is the same chain 127.0.0.1:3425 serves, minus
// lanGuard, so no gateway key is involved.
func newGatewayHandler(st *gateState, maxBody int64) http.Handler {
	next := gateway.New().Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveGate(w, r, next, st, maxBody)
	})
}

func bad(w http.ResponseWriter, status int, typ, code, msg string) {
	writeJSONStatus(w, status, map[string]any{"error": map[string]any{"message": msg, "type": typ, "code": code}})
}

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// gateSecret reads the plugin key from the request headers only.
func gateSecret(r *http.Request) string {
	a := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(a) >= 7 && strings.EqualFold(a[:7], "Bearer ") {
		a = strings.TrimSpace(a[7:])
	} else if strings.EqualFold(a, "Bearer") {
		a = ""
	}
	if a != "" {
		return a
	}
	// Common API-key header spellings used by OpenAI-compatible clients.
	for _, name := range []string{"x-api-key", "api-key", "x-goog-api-key"} {
		if k := strings.TrimSpace(r.Header.Get(name)); k != "" {
			return k
		}
	}
	return ""
}

// tunnelPathAllowed is the model-route whitelist, in the same shapes as the
// gateway's routes. Everything else is not the tunnel's.
func tunnelPathAllowed(method, p string) bool {
	if p == "" || p[0] != '/' || path.Clean(p) != p {
		return false
	}
	switch method {
	case http.MethodGet:
		switch {
		case p == "/v1/models", strings.HasPrefix(p, "/v1/models/"):
			return true
		case strings.HasPrefix(p, "/v1/videos/"):
			return true
		case p == "/v1/magpie/limit", p == "/v1beta/models", p == "/v1/realtime":
			return true
		}
	case http.MethodPost:
		switch p {
		case "/v1/chat/completions", "/v1/responses", "/v1/responses/compact",
			"/v1/messages", "/v1/messages/count_tokens",
			"/v1/embeddings", "/v1/rerank",
			"/v1/images/generations", "/v1/images/edits",
			"/v1/audio/transcriptions", "/v1/audio/translations", "/v1/audio/speech",
			"/v1/videos":
			return true
		}
		if strings.HasPrefix(p, "/v1beta/models/") {
			return true
		}
	}
	return false
}

// serveGate is the plugin-owned gate: route whitelist -> independent API key
// -> model whitelist -> quota -> concurrency -> the main gateway Handler.
func serveGate(w http.ResponseWriter, r *http.Request, next http.Handler, st *gateState, maxBody int64) {
	t0 := time.Now()
	rw := &statusSpy{ResponseWriter: w, status: 200}
	w = rw
	rec := CallStat{Time: t0, Method: r.Method, Path: r.URL.Path}
	rec.Agent = requestAgent(r)
	rec.ClientIP = requestClientIP(r)
	// The self-check probe is exempt from the stats ring, but only with
	// the in-process probe token: a client that sends the header alone
	// must still be recorded like any other authenticated call.
	selfcheck := r.Header.Get(selfCheckHeader) == "1" && st.isPublicProbe(r)
	defer func() {
		rec.Status = rw.status
		rec.LatencyMS = int(time.Since(t0).Milliseconds())
		rec.Stream = strings.Contains(strings.ToLower(rw.Header().Get("Content-Type")), "text/event-stream")
		rec.ErrorCode = spyErrorCode(rw.body)
		if !selfcheck && rec.KeyID != "" { // only authenticated calls: an unauthenticated flood must not burn the ring/disk
			defaultStats.Add(rec)
		}
	}()

	// CORS for browser/Electron clients. The tunnel uses an explicit API key
	// header (not cookies), so allowing any Origin does not create CSRF;
	// authentication below is still required for every non-preflight call.
	if origin := r.Header.Get("Origin"); origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Expose-Headers", "X-Request-Id, Content-Type")
	}
	if r.Method == http.MethodOptions {
		if r.Header.Get("Origin") != "" && strings.HasPrefix(r.URL.Path, "/v1") {
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			if h := strings.TrimSpace(r.Header.Get("Access-Control-Request-Headers")); h != "" {
				w.Header().Set("Access-Control-Allow-Headers", h)
			} else {
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, x-api-key, api-key, x-goog-api-key")
			}
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		bad(w, http.StatusMethodNotAllowed, "invalid_request_error", "tunnel_options_denied", "CORS preflight only with Origin and /v1/*")
		return
	}
	if r.URL.RawPath != "" {
		bad(w, http.StatusBadRequest, "invalid_request_error", "tunnel_bad_path", "plain paths only")
		return
	}
	if r.URL.Query().Has("key") {
		bad(w, http.StatusBadRequest, "invalid_request_error", "tunnel_key_in_query", "send the key as Authorization: Bearer <key> or x-api-key, not in the URL")
		return
	}
	if !tunnelPathAllowed(r.Method, r.URL.Path) {
		bad(w, http.StatusNotFound, "not_found_error", "tunnel_route_not_found", "the tunnel API serves only the model routes")
		return
	}
	secret := gateSecret(r)
	if secret == "" {
		if st.isPublicProbe(r) {
			writeJSONStatus(w, http.StatusUnauthorized, map[string]any{"error": map[string]any{"message": "probe", "type": "authentication_error", "code": "tunnel_key_required"}})
			return
		}
		st.noteInvalid(r)
		if !st.allowInvalid() {
			bad(w, http.StatusTooManyRequests, "rate_limit_error", "too_many_invalid_requests", "too many requests without a valid key; slow down")
			return
		}
		bad(w, http.StatusUnauthorized, "authentication_error", "tunnel_key_required", "no API key was sent: send it as Authorization: Bearer <key> or x-api-key")
		return
	}
	key, ok := FindKeyBySecret(secret)
	if !ok {
		st.noteInvalid(r)
		if !st.allowInvalid() {
			bad(w, http.StatusTooManyRequests, "rate_limit_error", "too_many_invalid_requests", "too many requests without a valid key; slow down")
			return
		}
		bad(w, http.StatusUnauthorized, "authentication_error", "invalid_api_key", "the API key is not an enabled tunnel key")
		return
	}
	if !key.Enabled || KeyExpired(key) {
		st.noteInvalid(r)
		bad(w, http.StatusUnauthorized, "authentication_error", "invalid_api_key", "the API key is disabled or expired")
		return
	}
	rec.KeyID, rec.KeyName = key.ID, key.Name

	// A key that allows no model may not use the tunnel at all. Without
	// this, the empty model list would be handed to the main gateway as an
	// Identity with no model hold (Models empty means "every model" there),
	// so its GET routes would see the owner's full catalog / limit.
	if len(key.Models) == 0 {
		bad(w, http.StatusForbidden, "permission_error", "model_not_allowed", "this API key allows no models")
		return
	}

	// Provider-prefixed catalog models are exposed by their bare model name
	// (provider-free) to tunnel clients; the key's patterns are expanded to
	// the real catalog ids the main gateway's identity takes.
	table := aliasTableNow()
	identityModels := tunnelIdentityModels(key.Models, table)

	// Optional global authenticated rate limit (Settings.maxRPS; 0 = off).
	if !st.allowAuth(int(st.maxRPS.Load())) {
		bad(w, http.StatusTooManyRequests, "rate_limit_error", "rate_limit_exceeded", "too many requests; slow down")
		return
	}

	// Model whitelist: read the JSON body's model field.
	var body []byte
	requestedModel := ""
	if r.Method == http.MethodPost {
		if r.ContentLength > maxBody {
			bad(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "request_too_large", "the request body is too large")
			return
		}
		// Reserve the body budget before reading: a known Content-Length is
		// reserved up front so concurrent big bodies cannot all be read into
		// memory before the budget is checked. A chunked body is reserved
		// after the limited read. Either way release exactly what was held.
		reserved := 0
		defer func() {
			if reserved > 0 {
				st.releaseBody(reserved)
			}
		}()
		if r.ContentLength > 0 {
			if !st.reserveBody(int(r.ContentLength)) {
				bad(w, http.StatusTooManyRequests, "rate_limit_error", "body_budget_exhausted", "too much request body in flight; retry shortly")
				return
			}
			reserved = int(r.ContentLength)
		}
		if r.Body != nil {
			body = readLimited(w, r, maxBody)
			if body == nil {
				return
			}
			if reserved == 0 {
				if !st.reserveBody(len(body)) {
					bad(w, http.StatusTooManyRequests, "rate_limit_error", "body_budget_exhausted", "too much request body in flight; retry shortly")
					return
				}
				reserved = len(body)
			} else if len(body) < reserved {
				st.releaseBody(reserved - len(body))
				reserved = len(body)
			}
		}
		model, ok := bodyModel(body)
		if !ok {
			bad(w, http.StatusBadRequest, "invalid_request_error", "model_required", "send a JSON body with a model field")
			return
		}
		rec.Model = model
		requestedModel = model
		realModel, resolved := table.resolve(model)
		if !resolved || (!ModelAllowed(key.Models, model) && !ModelAllowed(key.Models, realModel)) {
			bad(w, http.StatusForbidden, "permission_error", "model_not_allowed", "this API key may not use this model")
			return
		}
		if realModel != model {
			// forward the real catalog id; the response is rewritten back
			// to the alias the client asked for.
			if nb, ok := replaceBodyModel(body, realModel); ok {
				body = nb
			}
		}
	}
	if r.Method == http.MethodGet {
		// /v1/models/<alias>, /v1beta/models/<alias>[:action]: forward the
		// real id; a raw provider-prefixed id is refused.
		np, ok := resolveModelPath(r.URL.Path, table)
		if !ok {
			bad(w, http.StatusForbidden, "permission_error", "model_not_allowed", "this model is not available on the tunnel")
			return
		}
		if np != r.URL.Path {
			r.URL.Path = np
		}
	}

	if msg := KeyLimitExceeded(&key); msg != "" {
		bad(w, http.StatusTooManyRequests, "rate_limit_error", "quota_exhausted", msg)
		return
	}
	if code, ok := st.tryAcquire(&key); !ok {
		if code == "quota_exhausted" {
			bad(w, http.StatusTooManyRequests, "rate_limit_error", "quota_exhausted", "request limit reached")
		} else {
			bad(w, http.StatusTooManyRequests, "rate_limit_error", "concurrency_limit", "too many requests in flight for this key")
		}
		return
	}
	defer st.release(key.ID)
	ctx, cancel := context.WithTimeout(r.Context(), gateRequestTimeout)
	defer cancel()
	r = r.WithContext(ctx)

	who := access.Identity{KeyID: "frp:" + key.ID, KeyName: key.Name, Models: identityModels}
	if r.Method != http.MethodPost && body == nil {
		// restore nothing: GET had no body
	}
	r = r.WithContext(access.WithIdentity(r.Context(), who))
	if body != nil {
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}

	san := newResponseSanitizerAlias(w, r.URL.Path, requestedModel, table)
	cw := &captureWriter{ResponseWriter: san, status: 200}
	next.ServeHTTP(cw, r)
	san.finish()
	if !cw.firstWrite.IsZero() {
		rec.TTFTMs = int(cw.firstWrite.Sub(t0).Milliseconds())
	}
	u := usageDetailFromResponse(cw.buf.Bytes())
	rec.PromptTokens, rec.CompletionTokens, rec.CostUSD = u.PromptTokens, u.CompletionTokens, u.CostUSD
	RecordUsage(key.ID, u.PromptTokens+u.CompletionTokens, u.CostUSD)
}

func readLimited(w http.ResponseWriter, r *http.Request, max int64) []byte {
	if max <= 0 {
		max = 16 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, max)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		bad(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "request_too_large", "the request body is too large")
		return nil
	}
	return b
}

// bodyModel reads the "model" field from a JSON request body.
func bodyModel(b []byte) (string, bool) {
	var v struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(b, &v); err != nil || strings.TrimSpace(v.Model) == "" {
		return "", false
	}
	return v.Model, true
}

type captureWriter struct {
	http.ResponseWriter
	status     int
	buf        bytes.Buffer
	firstWrite time.Time
}

func (c *captureWriter) WriteHeader(s int) { c.status = s; c.ResponseWriter.WriteHeader(s) }
func (c *captureWriter) Write(p []byte) (int, error) {
	if c.firstWrite.IsZero() {
		c.firstWrite = time.Now()
	}
	if c.buf.Len() < 1<<20 {
		c.buf.Write(p)
	}
	return c.ResponseWriter.Write(p)
}
func (c *captureWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (c *captureWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// statusSpy records the status and a short prefix of the body written to a
// response so serveGate's defer can record a CallStat (error code, usage).
type statusSpy struct {
	http.ResponseWriter
	status int
	body   []byte
}

func (s *statusSpy) WriteHeader(code int) { s.status = code; s.ResponseWriter.WriteHeader(code) }
func (s *statusSpy) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = 200
	}
	if len(s.body) < 2048 {
		n := 2048 - len(s.body)
		if n > len(p) {
			n = len(p)
		}
		s.body = append(s.body, p[:n]...)
	}
	return s.ResponseWriter.Write(p)
}
func (s *statusSpy) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (s *statusSpy) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func spyErrorCode(b []byte) string {
	var v struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &v) == nil {
		return v.Error.Code
	}
	return ""
}

// UsageDetail is token usage and cost read from one response.
type UsageDetail struct {
	PromptTokens     int
	CompletionTokens int
	CostUSD          float64
}

// usageDetailFromResponse reads token usage out of a JSON reply or the last
// SSE data event with one. Cost is 0 unless a numeric cost field is there.
func usageDetailFromResponse(b []byte) UsageDetail {
	var out UsageDetail
	try := func(x []byte) {
		var m map[string]any
		if json.Unmarshal(x, &m) != nil {
			return
		}
		if u, ok := m["usage"].(map[string]any); ok {
			p, c := intOf(u["prompt_tokens"]), intOf(u["completion_tokens"])
			if p+c > 0 {
				out.PromptTokens, out.CompletionTokens = p, c
			}
			ip, ic := intOf(u["input_tokens"]), intOf(u["output_tokens"])
			if ip+ic > 0 {
				out.PromptTokens, out.CompletionTokens = ip, ic
			}
			if c := floatOf(u["cost"]); c > 0 {
				out.CostUSD = c
			}
		}
		if c := floatOf(m["cost"]); c > 0 {
			out.CostUSD = c
		}
	}
	try(b)
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "data:") {
			try([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))))
		}
	}
	return out
}

// usageFromResponse is the old total-only view kept for callers/tests.
func usageFromResponse(b []byte) (tokens int, cost float64) {
	d := usageDetailFromResponse(b)
	return d.PromptTokens + d.CompletionTokens, d.CostUSD
}

func intOf(v any) int {
	if f, ok := v.(float64); ok {
		return int(f)
	}
	return 0
}
func floatOf(v any) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return 0
}

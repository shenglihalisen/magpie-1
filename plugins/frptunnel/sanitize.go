package frptunnel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
)

// The tunnel hides upstream provider details from its clients:
//   - only a small allowlist of response headers is passed (never Server,
//     upstream request ids, organisation/account headers, cookies, ...);
//   - every non-2xx response becomes a small generic error (no upstream
//     provider, account, internal error codes, tokens, or Go struct names);
//   - 2xx JSON and SSE responses have their "model" rewritten to the model
//     the caller asked for, reasoning text removed, provider/account/
//     internal metadata fields dropped, and error payloads (including SSE
//     error frames inside a 200 stream) replaced by generic errors;
//   - catalog ids are shown by their model name alone when they carry an
//     upstream provider prefix (workbuddy-ai/hy4std -> hy4std), see alias.go;
//   - bodies that cannot be scrubbed (unknown content type, compressed
//     bodies, malformed JSON in a JSON response) become a generic 502;
//   - /v1/models "owned_by" is shown as "tunnel".
//
// It only wraps the dedicated tunnel gateway's response, never the main
// gateway's.

// sanitizePolicy is what one tunnel response is scrubbed against.
type sanitizePolicy struct {
	path  string
	model string // the model id the caller asked for (a tunnel id)
	table *modelAliasTable
}

func (p *sanitizePolicy) exposedValue(s string) (string, bool) {
	if p == nil || p.table == nil {
		return s, false
	}
	return p.table.exposed(s)
}

// modelFieldValue is the tunnel id for a string in a "model"/"modelId"
// field: a catalog alias when known, else its bare model name when it
// carries a provider prefix.
func (p *sanitizePolicy) modelFieldValue(s string) string {
	if a, ok := p.exposedValue(s); ok {
		return a
	}
	return aliasModelName(s)
}

type responseSanitizer struct {
	w      http.ResponseWriter
	hdr    http.Header
	pol    *sanitizePolicy
	wrote  bool
	status int
	mode   string // "", raw, json, sse, err, textlist
	buf    bytes.Buffer
	sseBuf bytes.Buffer
}

func newResponseSanitizer(w http.ResponseWriter, path, model string) *responseSanitizer {
	return newResponseSanitizerAlias(w, path, model, aliasTableNow())
}

func newResponseSanitizerAlias(w http.ResponseWriter, path, model string, table *modelAliasTable) *responseSanitizer {
	return &responseSanitizer{
		w:   w,
		hdr: make(http.Header),
		pol: &sanitizePolicy{path: path, model: model, table: table},
	}
}

func (s *responseSanitizer) Header() http.Header         { return s.hdr }
func (s *responseSanitizer) Unwrap() http.ResponseWriter { return s.w }

// allowedResponseHeaders is the only set of upstream response headers a
// tunnel client sees. Everything else (Server, upstream request ids,
// organisation/account headers, rate-limit headers, cookies, redirects)
// stays inside the tunnel; the gate sets its own CORS headers on the
// outer ResponseWriter before this sanitizer is created.
var allowedResponseHeaders = map[string]bool{
	"Content-Type":   true,
	"Cache-Control":  true,
	"Retry-After":    true,
	"Content-Range":  true,
	"Accept-Ranges":  true,
	"X-Should-Retry": true,
}

func (s *responseSanitizer) copyAllowedHeaders() {
	dst := s.w.Header()
	for k, vv := range s.hdr {
		ck := http.CanonicalHeaderKey(k)
		if !allowedResponseHeaders[ck] {
			continue
		}
		for _, v := range vv {
			dst.Add(ck, v)
		}
	}
}

func (s *responseSanitizer) WriteHeader(code int) {
	if s.wrote {
		return
	}
	s.wrote = true
	s.status = code
	ct := strings.ToLower(strings.TrimSpace(s.hdr.Get("Content-Type")))
	ce := strings.ToLower(strings.TrimSpace(s.hdr.Get("Content-Encoding")))
	if ce != "" && ce != "identity" {
		// An encoded body cannot be scrubbed and its encoding header is
		// upstream's: never pass it through.
		s.mode = "err"
		s.status = http.StatusBadGateway
		return
	}
	if code < 200 || code >= 300 {
		s.mode = "err"
		return
	}
	switch {
	case strings.Contains(ct, "text/event-stream"):
		s.mode = "sse"
	case strings.Contains(ct, "json"):
		s.mode = "json"
	case strings.HasPrefix(ct, "text/plain") && strings.HasPrefix(s.pol.path, "/v1/models"):
		// /v1/models?format=text lists ids one per line; scrubbed in finish.
		s.mode = "textlist"
	case rawTypeAllowed(ct):
		s.mode = "raw"
	default:
		// HTML or any other upstream type is not a tunnel response.
		s.mode = "err"
		s.status = http.StatusBadGateway
	}
	switch s.mode {
	case "sse":
		s.copyAllowedHeaders()
		h := s.w.Header()
		h.Del("Content-Length")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Type", "text/event-stream")
		h.Set("Cache-Control", "no-cache")
		s.w.WriteHeader(code)
	case "raw":
		s.copyAllowedHeaders()
		h := s.w.Header()
		h.Del("Content-Length")
		if ct == "" {
			h.Set("Content-Type", "application/octet-stream")
		}
		h.Set("X-Content-Type-Options", "nosniff")
		s.w.WriteHeader(code)
	}
}

// rawTypeAllowed are the 2xx bodies that are deliberately passed through
// byte for byte (media bytes only; text and markup are not).
func rawTypeAllowed(ct string) bool {
	if ct == "" {
		return true
	}
	for _, p := range []string{"audio/", "video/", "image/", "application/octet-stream"} {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	return false
}

func (s *responseSanitizer) Write(p []byte) (int, error) {
	if !s.wrote {
		s.WriteHeader(http.StatusOK)
	}
	switch s.mode {
	case "err", "json", "textlist":
		s.buf.Write(p)
		return len(p), nil
	case "sse":
		return s.writeSSE(p)
	case "raw":
		return s.w.Write(p)
	}
	return len(p), nil
}

func (s *responseSanitizer) Flush() {
	if f, ok := s.w.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *responseSanitizer) finish() {
	switch s.mode {
	case "err":
		h := s.w.Header()
		h.Del("Content-Length")
		h.Del("Content-Encoding")
		h.Set("Content-Type", "application/json")
		s.w.WriteHeader(s.status)
		_, _ = s.w.Write(genericErrorBody(s.status, s.pol.path))
	case "json":
		s.copyAllowedHeaders()
		h := s.w.Header()
		h.Del("Content-Length")
		h.Del("Content-Encoding")
		h.Set("Content-Type", "application/json")
		h.Set("X-Content-Type-Options", "nosniff")
		out, errPayload := scrubJSON(s.buf.Bytes(), s.pol)
		if out == nil {
			s.status = http.StatusBadGateway
			out = genericErrorBody(http.StatusBadGateway, s.pol.path)
		} else if errPayload {
			s.status = http.StatusBadGateway
		}
		s.w.WriteHeader(s.status)
		if len(out) > 0 {
			_, _ = s.w.Write(out)
		}
	case "textlist":
		h := s.w.Header()
		h.Del("Content-Length")
		h.Del("Content-Encoding")
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("X-Content-Type-Options", "nosniff")
		out := s.pol.scrubTextList(s.buf.Bytes())
		s.w.WriteHeader(s.status)
		if len(out) > 0 {
			_, _ = s.w.Write(out)
		}
	case "sse":
		s.flushSSEPending()
		if f, ok := s.w.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func (s *responseSanitizer) writeSSE(p []byte) (int, error) {
	s.sseBuf.Write(p)
	for {
		b := s.sseBuf.Bytes()
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			break
		}
		line := append([]byte(nil), b[:i+1]...)
		s.sseBuf.Next(i + 1)
		if out := s.scrubSSELine(line); len(out) > 0 {
			if _, err := s.w.Write(out); err != nil {
				return len(p), err
			}
		}
	}
	return len(p), nil
}

func (s *responseSanitizer) flushSSEPending() {
	if s.sseBuf.Len() == 0 {
		return
	}
	line := append([]byte(nil), s.sseBuf.Bytes()...)
	s.sseBuf.Reset()
	if out := s.scrubSSELine(line); len(out) > 0 {
		_, _ = s.w.Write(out)
	}
}

func (s *responseSanitizer) genericSSELine() []byte {
	body := genericErrorForPath(s.pol.path, "api_error", "upstream service error")
	return append(append([]byte("data: "), body...), '\n')
}

func (s *responseSanitizer) scrubSSELine(line []byte) []byte {
	raw := strings.TrimRight(string(line), "\r\n")
	if raw == "" {
		return line
	}
	switch {
	case strings.HasPrefix(raw, "data:"):
		payload := strings.TrimSpace(strings.TrimPrefix(raw, "data:"))
		if payload == "" || payload == "[DONE]" {
			return line
		}
		var v any
		if json.Unmarshal([]byte(payload), &v) != nil {
			// Non-JSON data is not a protocol frame this tunnel produces.
			return s.genericSSELine()
		}
		if isErrorPayload(v) {
			return s.genericSSELine()
		}
		nv := s.pol.scrubValue(v)
		if nv == nil {
			nv = map[string]any{}
		}
		out, err := json.Marshal(nv)
		if err != nil {
			return s.genericSSELine()
		}
		return append(append([]byte("data: "), out...), '\n')
	case strings.HasPrefix(raw, "event:"):
		ev := strings.TrimSpace(strings.TrimPrefix(raw, "event:"))
		if safeLineToken(ev) {
			return line
		}
		return nil
	case strings.HasPrefix(raw, "id:"), strings.HasPrefix(raw, "retry:"):
		v := strings.TrimSpace(strings.SplitN(raw, ":", 2)[1])
		if v == "" || safeLineToken(v) {
			return line
		}
		return nil
	case strings.HasPrefix(raw, ":"):
		// SSE comment / heartbeat: keep the heartbeat, drop its text.
		return []byte(":\n")
	default:
		// Unknown SSE fields are dropped, not forwarded.
		return nil
	}
}

// safeLineToken allows only plain SSE event/id/retry tokens.
func safeLineToken(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// scrubJSON scrubs a JSON response body. A nil return means the body was
// not JSON at all (the caller turns that into a generic 502). errPayload
// says the JSON was an error object, which the caller also reports as 502.
func scrubJSON(body []byte, p *sanitizePolicy) (out []byte, errPayload bool) {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil, false
	}
	if isErrorPayload(v) {
		return genericErrorForPath(p.path, "api_error", "upstream service error"), true
	}
	v = p.scrubValue(v)
	if v == nil {
		return []byte("{}"), false
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false
	}
	return b, false
}

// isErrorPayload reports whether a top-level JSON object carries an API
// error (OpenAI-style "error", Anthropic "type":"error", Responses
// "response.failed").
func isErrorPayload(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if e, ok := m["error"]; ok && e != nil {
		switch ev := e.(type) {
		case string:
			if strings.TrimSpace(ev) != "" {
				return true
			}
		case map[string]any:
			if len(ev) > 0 {
				return true
			}
		default:
			return true
		}
	}
	if t, _ := m["type"].(string); strings.EqualFold(t, "error") || strings.EqualFold(t, "response.failed") {
		return true
	}
	if o, _ := m["object"].(string); strings.EqualFold(o, "error") {
		return true
	}
	return false
}

// droppedResponseKeys are metadata keys that name or describe the upstream
// provider, account, credentials, routing or internal billing. They are
// removed wherever they appear in a response object.
var droppedResponseKeys = map[string]bool{
	"provider": true, "providers": true, "provider_id": true, "providerid": true,
	"provider_name": true, "providername": true, "provider_label": true, "providerlabel": true,
	"upstream": true, "upstream_provider": true, "upstream_model": true,
	"upstream_id": true, "upstream_url": true, "base_url": true, "baseurl": true,
	"api_base": true, "apibase": true, "api_url": true, "endpoint": true,
	"native_endpoints": true,
	"account":          true, "accounts": true, "account_id": true, "accountid": true,
	"account_name": true, "accountname": true, "account_email": true, "accountemail": true,
	"organization": true, "organization_id": true, "organization_name": true,
	"org_id": true, "email": true, "user_email": true,
	"api_key": true, "apikey": true, "access_token": true, "refresh_token": true,
	"id_token": true, "auth_token": true, "secret": true, "credentials": true,
	"credential": true, "authorization": true,
	"server": true, "backend": true, "deployment": true, "deployment_id": true,
	"engine": true, "region": true, "zone": true, "project": true, "project_id": true,
	"billing": true, "billing_id": true, "prompt_filter_results": true,
	"headers": true, "request_headers": true, "response_headers": true,
	"magpie_label": true,
	// internal magpie pricing multipliers and catalog descriptions (the
	// latter name the vendor in Gemini's list, "WorkBuddy AI · via magpie")
	"rate": true, "ratewas": true, "description": true,
}

func dropResponseKey(lk string) bool {
	if droppedResponseKeys[lk] {
		return true
	}
	// Internal magpie fields and vendor extension blocks (x_groq, ...).
	return lk == "magpie" || strings.HasPrefix(lk, "magpie_") || strings.HasPrefix(lk, "x_")
}

// stripVendorLabel cuts a " · provider" suffix from display labels
// ("Auto · WorkBuddy" -> "Auto", "GLM-5.3 · routing group" -> "GLM-5.3").
func stripVendorLabel(s string) string {
	if i := strings.Index(s, " · "); i > 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

func (p *sanitizePolicy) scrubValue(v any) any {
	switch x := v.(type) {
	case string:
		if a, ok := p.exposedValue(x); ok && a != x {
			return a
		}
		return v
	case []any:
		out := make([]any, 0, len(x))
		for _, e := range x {
			if nv := p.scrubValue(e); nv != nil {
				out = append(out, nv)
			}
		}
		return out
	case map[string]any:
		return p.scrubMap(x)
	default:
		return v
	}
}

func (p *sanitizePolicy) scrubMap(x map[string]any) any {
	// Drop Responses API reasoning output items entirely.
	if t, _ := x["type"].(string); strings.EqualFold(t, "reasoning") {
		return nil
	}
	for k, val := range x {
		lk := strings.ToLower(k)
		if lk == "reasoning_content" || lk == "reasoning" || lk == "reasoning_details" || lk == "reasoning_text" {
			delete(x, k)
			continue
		}
		if dropResponseKey(lk) {
			delete(x, k)
			continue
		}
		switch lk {
		case "modelversion", "model_version":
			if _, ok := val.(string); ok && p.model != "" {
				x[k] = p.model
				continue
			}
		case "model":
			if s, ok := val.(string); ok {
				if p.model != "" {
					x[k] = p.model
					continue
				}
				if ns := p.modelFieldValue(s); ns != s {
					x[k] = ns
					continue
				}
			}
		case "modelid", "model_id":
			if s, ok := val.(string); ok {
				if ns := p.modelFieldValue(s); ns != s {
					x[k] = ns
					continue
				}
			}
		case "owned_by":
			if _, ok := val.(string); ok {
				x[k] = "tunnel"
				continue
			}
		case "display_name", "displayname", "label", "name", "title":
			if s, ok := val.(string); ok {
				if cut := stripVendorLabel(s); cut != s {
					x[k] = cut
					continue
				}
				if lk == "name" && strings.HasPrefix(s, "models/") {
					rest := strings.TrimPrefix(s, "models/")
					if a, ok := p.exposedValue(rest); ok && a != rest {
						x[k] = "models/" + a
						continue
					}
				}
			}
		case "system_fingerprint":
			delete(x, k)
			continue
		case "error":
			// Any error inside a scrubbed payload is replaced, never passed
			// through with upstream messages.
			switch ev := val.(type) {
			case map[string]any:
				x[k] = map[string]any{"message": "upstream service error", "type": "api_error"}
				continue
			case string:
				if strings.TrimSpace(ev) != "" {
					x[k] = "upstream service error"
					continue
				}
			}
		case "output":
			if arr, ok := val.([]any); ok {
				val = filterTypedBlocks(arr, "reasoning")
			}
		case "content":
			if arr, ok := val.([]any); ok {
				val = filterTypedBlocks(arr, "thinking")
			}
		case "data", "list":
			if arr, ok := val.([]any); ok {
				val = p.scrubModelList(arr)
			}
		case "models":
			if arr, ok := val.([]any); ok {
				if len(arr) > 0 {
					if _, isMap := arr[0].(map[string]any); isMap {
						val = p.scrubModelList(arr)
					} else {
						val = p.scrubModelIDs(arr)
					}
				}
			}
		}
		val = p.scrubValue(val)
		if val == nil {
			delete(x, k)
		} else {
			x[k] = val
		}
	}
	return x
}

// modelEntryID reads a model id from a catalog/list entry: OpenAI's "id",
// Antigravity's "modelId", or Gemini's "name": "models/<id>".
func modelEntryID(m map[string]any) (string, bool) {
	for _, k := range []string{"id", "modelId", "model_id"} {
		if s, ok := m[k].(string); ok && s != "" {
			return s, true
		}
	}
	if s, ok := m["name"].(string); ok && strings.HasPrefix(s, "models/") {
		return strings.TrimPrefix(s, "models/"), true
	}
	return "", false
}

// scrubModelList filters catalog entries: a provider-prefixed model without
// a tunnel alias (a duplicate name another model already took) is dropped,
// never shown under its raw upstream id.
func (p *sanitizePolicy) scrubModelList(arr []any) []any {
	out := make([]any, 0, len(arr))
	for _, e := range arr {
		if m, ok := e.(map[string]any); ok {
			if id, ok := modelEntryID(m); ok && !neutralModelID(id) {
				if _, vis := p.exposedValue(id); !vis {
					continue
				}
			}
		}
		out = append(out, e)
	}
	return out
}

// scrubModelIDs maps a plain list of model ids (e.g. /v1/magpie/limit's
// "models") to tunnel ids and drops duplicates and anything unexposed.
func (p *sanitizePolicy) scrubModelIDs(arr []any) []any {
	out := make([]any, 0, len(arr))
	seen := make(map[string]bool, len(arr))
	for _, e := range arr {
		if s, ok := e.(string); ok {
			if a, vis := p.exposedValue(s); vis {
				s = a
			} else if !neutralModelID(s) {
				continue
			}
			if seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
			continue
		}
		if nv := p.scrubValue(e); nv != nil {
			out = append(out, nv)
		}
	}
	return out
}

// scrubTextList scrubs /v1/models?format=text (one model id per line).
func (p *sanitizePolicy) scrubTextList(b []byte) []byte {
	var out []byte
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" {
			continue
		}
		if a, ok := p.exposedValue(line); ok {
			line = a
		} else if !neutralModelID(line) {
			continue
		}
		out = append(out, line...)
		out = append(out, '\n')
	}
	return out
}

func filterTypedBlocks(arr []any, typ string) []any {
	out := make([]any, 0, len(arr))
	for _, e := range arr {
		if m, ok := e.(map[string]any); ok {
			if t, _ := m["type"].(string); strings.EqualFold(t, typ) {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

// genericErrorForPath builds an error body in the protocol's own shape
// without any detail from upstream.
func genericErrorForPath(path, typ, msg string) []byte {
	if strings.HasPrefix(path, "/v1/messages") {
		b, _ := json.Marshal(map[string]any{
			"type":  "error",
			"error": map[string]any{"type": typ, "message": msg},
		})
		return b
	}
	if strings.HasPrefix(path, "/v1/responses") {
		b, _ := json.Marshal(map[string]any{
			"type":    "error",
			"code":    "server_error",
			"message": msg,
		})
		return b
	}
	b, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"message": msg,
			"type":    typ,
			"param":   nil,
			"code":    nil,
		},
	})
	return b
}

func genericErrorBody(status int, path string) []byte {
	typ, msg := "api_error", "request failed"
	switch {
	case status == http.StatusBadRequest:
		typ, msg = "invalid_request_error", "invalid request"
	case status == http.StatusUnauthorized:
		typ, msg = "authentication_error", "authentication failed"
	case status == http.StatusForbidden:
		typ, msg = "permission_error", "permission denied"
	case status == http.StatusNotFound:
		typ, msg = "not_found_error", "not found"
	case status == http.StatusRequestEntityTooLarge:
		typ, msg = "invalid_request_error", "request too large"
	case status == http.StatusTooManyRequests:
		typ, msg = "rate_limit_error", "rate limit exceeded"
	case status >= 500:
		typ, msg = "api_error", "upstream service error"
	}
	return genericErrorForPath(path, typ, msg)
}

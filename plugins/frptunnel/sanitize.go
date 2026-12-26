package frptunnel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
)

// responseSanitizer hides upstream provider details from frptunnel clients:
//   - every non-2xx response becomes a small generic error (no upstream
//     provider, account, internal error codes, tokens, or Go struct names);
//   - 2xx JSON and SSE responses have their "model" rewritten to the model
//     the caller asked for and reasoning text removed;
//   - /v1/models "owned_by" is shown as "tunnel".
//
// It only wraps the dedicated tunnel gateway's response, never the main
// gateway's.
type responseSanitizer struct {
	w      http.ResponseWriter
	path   string
	model  string
	wrote  bool
	status int
	mode   string // "", raw, json, sse, err
	buf    bytes.Buffer
	sseBuf bytes.Buffer
}

func newResponseSanitizer(w http.ResponseWriter, path, model string) *responseSanitizer {
	return &responseSanitizer{w: w, path: path, model: model}
}

func (s *responseSanitizer) Header() http.Header         { return s.w.Header() }
func (s *responseSanitizer) Unwrap() http.ResponseWriter { return s.w }

func (s *responseSanitizer) WriteHeader(code int) {
	if s.wrote {
		return
	}
	s.wrote = true
	s.status = code
	// Never allow an upstream Content-Length through a scrubbed body.
	s.w.Header().Del("Content-Length")
	if code >= 400 {
		s.mode = "err"
		return
	}
	ct := strings.ToLower(s.w.Header().Get("Content-Type"))
	switch {
	case strings.Contains(ct, "text/event-stream"):
		s.mode = "sse"
		s.w.WriteHeader(code)
	case strings.Contains(ct, "application/json"):
		if s.w.Header().Get("Content-Encoding") != "" {
			// Do not corrupt a compressed body; this should not happen for
			// the dedicated gateway's JSON responses.
			s.mode = "raw"
			s.w.WriteHeader(code)
			return
		}
		s.mode = "json"
	default:
		s.mode = "raw"
		s.w.WriteHeader(code)
	}
}

func (s *responseSanitizer) Write(p []byte) (int, error) {
	if !s.wrote {
		s.WriteHeader(http.StatusOK)
	}
	switch s.mode {
	case "err", "json":
		s.buf.Write(p)
		return len(p), nil
	case "sse":
		return s.writeSSE(p)
	default:
		return s.w.Write(p)
	}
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
		_, _ = s.w.Write(genericErrorBody(s.status, s.path))
	case "json":
		h := s.w.Header()
		h.Del("Content-Length")
		out := scrubJSON(s.buf.Bytes(), s.model)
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
		if _, err := s.w.Write(s.scrubSSELine(line)); err != nil {
			return len(p), err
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
	_, _ = s.w.Write(s.scrubSSELine(line))
}

func (s *responseSanitizer) scrubSSELine(line []byte) []byte {
	raw := strings.TrimRight(string(line), "\r\n")
	if strings.HasPrefix(raw, "data:") {
		payload := strings.TrimSpace(strings.TrimPrefix(raw, "data:"))
		if payload != "" && payload != "[DONE]" {
			if out, ok := scrubJSONOK([]byte(payload), s.model); ok {
				return append(append([]byte("data: "), out...), '\n')
			}
		}
	}
	return line
}

func scrubJSON(body []byte, model string) []byte {
	out, ok := scrubJSONOK(body, model)
	if !ok {
		return body
	}
	return out
}

func scrubJSONOK(body []byte, model string) ([]byte, bool) {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil, false
	}
	v = scrubValue(v, model)
	if v == nil {
		// A whole object was reasoning-only (e.g. a Responses reasoning event).
		return []byte("{}"), true
	}
	out, err := json.Marshal(v)
	if err != nil {
		return body, false
	}
	return out, true
}

func scrubValue(v any, model string) any {
	switch x := v.(type) {
	case map[string]any:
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
			if lk == "model" && model != "" {
				if _, ok := val.(string); ok {
					x[k] = model
					continue
				}
			}
			if lk == "owned_by" {
				if _, ok := val.(string); ok {
					x[k] = "tunnel"
					continue
				}
			}
			if lk == "system_fingerprint" {
				delete(x, k)
				continue
			}
			if lk == "output" {
				if arr, ok := val.([]any); ok {
					val = filterTypedBlocks(arr, "reasoning")
				}
			}
			if lk == "content" {
				if arr, ok := val.([]any); ok {
					val = filterTypedBlocks(arr, "thinking")
				}
			}
			val = scrubValue(val, model)
			if val == nil {
				delete(x, k)
			} else {
				x[k] = val
			}
		}
		return x
	case []any:
		out := make([]any, 0, len(x))
		for _, e := range x {
			if nv := scrubValue(e, model); nv != nil {
				out = append(out, nv)
			}
		}
		return out
	default:
		return v
	}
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
	if strings.HasPrefix(path, "/v1/messages") {
		b, _ := json.Marshal(map[string]any{
			"type":  "error",
			"error": map[string]any{"type": typ, "message": msg},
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

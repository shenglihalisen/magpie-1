package frptunnel

import (
	"net"
	"net/http"
	"strings"

	"github.com/yetone/magpie/internal/usage"
)

// requestAgent recognizes the client from its User-Agent, using the same
// mapping the main gateway's usage ledger uses (DeepSeek Harness -> dsh,
// Claude Code -> claude, ...).
func requestAgent(r *http.Request) string {
	ua := strings.TrimSpace(r.Header.Get("User-Agent"))
	if ua == "" {
		return ""
	}
	return usage.AgentOf(ua)
}

// requestClientIP is the TCP peer address. Behind frp this is only useful
// when PROXY protocol v2 is on (our listener then replaces RemoteAddr with
// the original caller's address).
func requestClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

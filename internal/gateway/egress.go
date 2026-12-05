package gateway

// Egress: the IP this computer's requests leave by, and when it changes.
//
// One of the things a vendor watches for in an account pool is an account
// whose egress jumps between networks — a home line, a school line, a proxy
// node — far more often than a person's would. magpie cannot fix that by
// itself: the egress is the proxy it is set to use. What it can do is say
// when it happens, so a jump is seen rather than guessed at afterwards.
//
// This only watches. It sends no vendor request, and no route is changed by
// what it finds.

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yetone/magpie/internal/netproxy"
	"github.com/yetone/magpie/internal/provider"
)

// egressEvery is how often the egress is read. A person's IP does not change
// within minutes, so a coarser look costs nothing and a change still shows
// up long before it matters.
var egressEvery = 15 * time.Minute

// egressProbes are asked in turn until one answers with an address: the
// first is the plainest, the others stand in where it is blocked.
var egressProbes = []string{
	"https://api.ipify.org",
	"https://ifconfig.me/ip",
	"https://myip.ipip.net",
}

// egressNote is one reading.
type egressNote struct {
	IP string    `json:"ip"`
	At time.Time `json:"at"`
}

// egressFile is what is kept, beside the accounts.
type egressFile struct {
	Current string       `json:"current,omitempty"`
	At      time.Time    `json:"at,omitzero"`
	History []egressNote `json:"history,omitempty"`
}

func egressPath() string {
	return filepath.Join(filepath.Dir(provider.Path()), "egress.json")
}

// readEgress is the file as last written; the zero value when there is none.
func readEgress() egressFile {
	var f egressFile
	b, err := os.ReadFile(egressPath())
	if err != nil {
		return f
	}
	_ = json.Unmarshal(b, &f)
	return f
}

func writeEgress(f egressFile) {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return
	}
	path := egressPath()
	if os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	_ = os.WriteFile(path, b, 0o600)
}

// probeEgress asks each probe in turn and answers the first address one
// gives, through the same proxy the requests go by; "" when none answers.
func probeEgress(ctx context.Context) string {
	c := &http.Client{
		Timeout:   12 * time.Second,
		Transport: &http.Transport{Proxy: netproxy.Func},
	}
	for _, u := range egressProbes {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		res, err := c.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		_ = res.Body.Close()
		if ip := addressIn(string(b)); ip != "" {
			return ip
		}
	}
	return ""
}

// addressIn is the first IPv4 or IPv6 address in what a probe said: some
// answer with the address alone, others in a sentence around it.
func addressIn(s string) string {
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'f') &&
			!(r >= 'A' && r <= 'F') && r != '.' && r != ':'
	}) {
		f = strings.Trim(f, ".:")
		if ip := net.ParseIP(f); ip != nil && !ip.IsLoopback() && !ip.IsPrivate() {
			return ip.String()
		}
	}
	return ""
}

// noteEgress reads the egress once and keeps it when it changed.
func noteEgress(ctx context.Context) {
	ip := probeEgress(ctx)
	if ip == "" {
		return
	}
	f := readEgress()
	if f.Current == ip {
		return
	}
	prev := f.Current
	f.Current, f.At = ip, time.Now()
	f.History = append(f.History, egressNote{IP: ip, At: f.At})
	if len(f.History) > 20 {
		f.History = f.History[len(f.History)-20:]
	}
	writeEgress(f)
	switch prev {
	case "":
		log.Printf("egress: %s", ip)
	default:
		log.Printf("egress: %s -> %s (the account pool's requests now leave by another network)", prev, ip)
	}
}

// watchEgress reads the egress now and then every egressEvery, until ctx is
// done. It is a watch only: no request is held back or sent on by it.
func watchEgress(ctx context.Context) {
	noteEgress(ctx)
	tick := time.NewTicker(egressEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			noteEgress(ctx)
		}
	}
}

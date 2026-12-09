package gateway

// Egress: the networks this computer's requests leave by, and when either
// changes.
//
// One of the things a vendor watches for in an account pool is an account
// whose egress jumps between networks far more often than a person's would.
// But which network a request leaves by depends on where it is going: a
// site at home goes out of the home line, one abroad through the proxy set
// for it (a rule in the proxy's own config, not magpie's). Reading one
// address for both says nothing — the international one changes every time
// the proxy moves to another node, which is what a proxy is for.
//
// So two are read apart:
//
//	domestic       through the home line, asked of a site at home
//	international  through the proxy, asked of a site abroad
//
// A change of the domestic one is worth saying: the pool's requests to
// sites at home now leave by another network. A change of the international
// one is kept and not called a change of the pool's egress — it is the
// proxy doing its job.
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

// egressEvery is how often both are read. A home line's address does not
// change within minutes, so a coarser look costs nothing and a change still
// shows up long before it matters.
var egressEvery = 15 * time.Minute

// egressDomesticProbes are asked in turn for the address the home line
// leaves by: sites at home, which the proxy's rules send direct.
var egressDomesticProbes = []string{
	"https://myip.ipip.net",
	"https://ip.useragentinfo.com/json",
}

// egressAbroadProbes are asked in turn for the address the proxy leaves by:
// sites abroad, which its rules send through a node. A computer with no
// node set for them (a Pi at home) answers its home address for these too,
// and the two readings then agree — which is the truth about it, not a
// fault of the reading.
var egressAbroadProbes = []string{
	"https://cloudflare.com/cdn-cgi/trace",
	"https://ipinfo.io/ip",
	"https://api.ipify.org",
}

// egressNote is one reading kept in the history.
type egressNote struct {
	Via string    `json:"via"` // domestic or international
	IP  string    `json:"ip"`
	At  time.Time `json:"at"`
}

// egressFile is what is kept, beside the accounts.
type egressFile struct {
	Domestic        string    `json:"domestic,omitempty"`
	DomesticAt      time.Time `json:"domesticAt,omitzero"`
	International   string    `json:"international,omitempty"`
	InternationalAt time.Time `json:"internationalAt,omitzero"`
	// History is the domestic changes only: the international one changes
	// with every proxy node, and a list of those says nothing.
	History []egressNote `json:"history,omitempty"`
}

func egressPath() string {
	return filepath.Join(filepath.Dir(provider.Path()), "egress.json")
}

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

// probeThrough asks each URL in turn, by the transport given, and answers
// the first address one says; "" when none answers.
func probeThrough(ctx context.Context, tr http.RoundTripper, urls []string) string {
	c := &http.Client{Timeout: 12 * time.Second, Transport: tr}
	for _, u := range urls {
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

// addressIn is the address a probe says this computer leaves by: the value
// of its "ip=" (Cloudflare's trace) or "ip": (JSON), and only failing both,
// the first public address in what it said. The order matters: a trace
// carries the host it was asked of (h=1.1.1.1) before the address, and
// taking the first address there answered the resolver's own.
func addressIn(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "ip="); ok {
			if ip := net.ParseIP(strings.TrimSpace(v)); ip != nil {
				return ip.String()
			}
		}
	}
	if i := strings.Index(s, `"ip"`); i >= 0 {
		rest := s[i+4:]
		if j := strings.IndexByte(rest, ':'); j >= 0 {
			rest = strings.TrimLeft(rest[j+1:], ` "'`)
			end := strings.IndexAny(rest, `",}`)
			if end > 0 {
				if ip := net.ParseIP(strings.TrimSpace(rest[:end])); ip != nil {
					return ip.String()
				}
			}
		}
	}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= '0' && r <= '9') && !(r >= 'a' && r <= 'f') &&
			!(r >= 'A' && r <= 'F') && r != '.' && r != ':'
	}) {
		f = strings.Trim(f, ".:")
		if ip := net.ParseIP(f); ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.Equal(net.IPv4(1, 1, 1, 1)) {
			return ip.String()
		}
	}
	return ""
}

// noteEgress reads both once and keeps what changed.
func noteEgress(ctx context.Context) {
	// the home line: no proxy, whatever the proxy's rules would do with it
	domestic := probeThrough(ctx, &http.Transport{Proxy: nil}, egressDomesticProbes)
	// the proxy: the same way the gateway's own requests go
	abroad := probeThrough(ctx, &http.Transport{Proxy: netproxy.Func}, egressAbroadProbes)

	f := readEgress()
	changed := false
	if domestic != "" && domestic != f.Domestic {
		prev := f.Domestic
		f.Domestic, f.DomesticAt = domestic, time.Now()
		f.History = append(f.History, egressNote{Via: "domestic", IP: domestic, At: f.DomesticAt})
		if len(f.History) > 20 {
			f.History = f.History[len(f.History)-20:]
		}
		changed = true
		if prev == "" {
			log.Printf("egress: domestic %s", domestic)
		} else {
			log.Printf("egress: domestic %s -> %s (the pool's requests to sites at home now leave by another network)", prev, domestic)
		}
	}
	if abroad != "" && abroad != f.International {
		prev := f.International
		f.International, f.InternationalAt = abroad, time.Now()
		changed = true
		if prev == "" {
			log.Printf("egress: international %s (the proxy's node)", abroad)
		} else {
			log.Printf("egress: international %s -> %s (the proxy's node, not the pool's egress)", prev, abroad)
		}
	}
	if changed {
		writeEgress(f)
	}
}

// watchEgress reads both now and then every egressEvery, until ctx is done.
// It is a watch only: no request is held back or sent on by it.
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

package wbguard

import (
	"errors"
	"sort"
	"strings"
	"time"
)

const (
	EgressCheckEvery = 5 * time.Minute
	EgressRebindFor  = 30 * time.Minute
	EgressIPEvery    = time.Hour
)

var (
	ErrNoEgress   = errors.New("wbguard: no healthy egress is available; never fall back to the server IP")
	ErrEgressDown = errors.New("wbguard: all egresses are down")
)

type EgressEndpoint struct {
	URL      string
	Capacity int
}

// SetEgressPool configures the shared egress candidates.  There is no
// per-account pin and no capacity ceiling: accounts share every healthy
// egress in the pool.  A non-empty pool never falls back to a direct
// connection; allowDirect only applies when the pool is empty and is the
// explicit operator opt-in.
func (g *Guard) SetEgressPool(pool []EgressEndpoint, allowDirect bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	m := map[string]EgressEndpoint{}
	order := make([]string, 0, len(pool))
	for _, e := range pool {
		u := strings.TrimSpace(e.URL)
		if u == "" {
			return errors.New("wbguard: empty egress URL")
		}
		if _, dup := m[u]; dup {
			continue // shared entries are deduplicated
		}
		if e.Capacity <= 0 {
			e.Capacity = 1
		}
		e.URL = u
		m[u] = e
		order = append(order, u)
	}
	g.egressPool, g.egressOrder, g.egressDirect = m, order, allowDirect
	return nil
}

// EgressCount is how many distinct egresses are configured.
func (g *Guard) EgressCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.egressOrder)
}

// BindEgress picks a healthy egress for this request automatically.  No
// account is pinned to an exit, and no capacity limit ever blocks an
// account: multiple accounts may share the same egress.  A failed egress
// is skipped until SetEgressHealth marks it healthy again (or EgressCheckEvery
// elapses, allowing a half-open probe).  Direct is only available when the
// pool is empty and allowDirect is explicitly enabled.
func (g *Guard) BindEgress(realm, uid string, now time.Time) (EgressBinding, error) {
	if uid == "" {
		return EgressBinding{}, errors.New("wbguard: empty account for egress")
	}
	now = at(now)
	g.mu.Lock()
	defer g.mu.Unlock()
	if realm == "" {
		realm = "cn"
	}
	key := accountKey(realm, uid)
	if len(g.egressOrder) == 0 {
		if !g.egressDirect {
			return EgressBinding{}, ErrNoEgress
		}
		b := &EgressBinding{UID: uid, Realm: realm, BoundAt: now}
		g.st.Egress[key] = b
		if err := g.persistLocked(); err != nil {
			return *b, err
		}
		return *b, nil
	}
	counts := map[string]int{}
	for _, b := range g.st.Egress {
		if b != nil && b.URL != "" {
			counts[b.URL]++
		}
	}
	candidates := make([]string, 0, len(g.egressOrder))
	for _, u := range g.egressOrder {
		if downAt, down := g.st.EgressDown[u]; down && now.Sub(downAt) < EgressCheckEvery {
			continue
		}
		candidates = append(candidates, u)
	}
	if len(candidates) == 0 {
		return EgressBinding{}, ErrEgressDown
	}
	sort.SliceStable(candidates, func(i, j int) bool { return counts[candidates[i]] < counts[candidates[j]] })
	chosen := candidates[0]
	b := &EgressBinding{UID: uid, Realm: realm, URL: chosen, BoundAt: now}
	g.st.Egress[key] = b
	if err := g.persistLocked(); err != nil {
		return *b, err
	}
	return *b, nil
}

func (g *Guard) EgressFor(realm, uid string) (EgressBinding, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.st.Egress[accountKey(realm, uid)]
	if b == nil {
		return EgressBinding{}, false
	}
	return *b, true
}

// SetEgressHealth records a health-check result.  Unhealthy time is
// cumulative from the first failed check until the next healthy one.
func (g *Guard) SetEgressHealth(url string, healthy bool, now time.Time) error {
	now = at(now)
	g.mu.Lock()
	defer g.mu.Unlock()
	if healthy {
		delete(g.st.EgressDown, url)
	} else if _, ok := g.st.EgressDown[url]; !ok {
		g.st.EgressDown[url] = now
	}
	return g.persistLocked()
}

// EgressDownSince reports since when an egress has been continuously down.
func (g *Guard) EgressDownSince(url string) (time.Time, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	t, ok := g.st.EgressDown[url]
	return t, ok
}

type egressSample struct{ ip, server string }

// ObserveEgress records the hourly IP/ASN observation for every account
// pinned to url and flags duplicate exit IPs, shared hosting servers and
// an IP that changed inside 24 hours.  Flags are facts for an operator,
// not an automatic penalty on the account.
func (g *Guard) ObserveEgress(url, ip, server string, now time.Time) error {
	now = at(now)
	g.mu.Lock()
	defer g.mu.Unlock()
	touched := false
	for _, b := range g.st.Egress {
		if b == nil || b.URL != url {
			continue
		}
		touched = true
		prevIP, prevAt := b.IP, b.IPSeenAt
		b.IP, b.Server, b.IPSeenAt = ip, server, now
		b.IPChanged = prevIP != "" && ip != "" && prevIP != ip && !prevAt.IsZero() && now.Sub(prevAt) <= 24*time.Hour
	}
	if !touched {
		return nil
	}
	// Recompute the cross-egress flags for every binding, not only the
	// ones just observed.  Otherwise the earlier side of a duplicate
	// pair would keep stale false flags forever.
	samples := map[string]egressSample{}
	for _, b := range g.st.Egress {
		if b == nil || b.URL == "" {
			continue
		}
		if s, ok := samples[b.URL]; !ok || (s.ip == "" && b.IP != "") {
			samples[b.URL] = egressSample{ip: b.IP, server: b.Server}
		}
	}
	for _, b := range g.st.Egress {
		if b == nil {
			continue
		}
		b.DuplicateIP, b.SameServer = false, false
		for other, s := range samples {
			if other == b.URL {
				continue
			}
			if b.IP != "" && s.ip == b.IP {
				b.DuplicateIP = true
			}
			if b.Server != "" && s.server == b.Server {
				b.SameServer = true
			}
		}
	}
	return g.persistLocked()
}

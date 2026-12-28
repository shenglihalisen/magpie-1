package wbguard

import (
	"errors"
	"fmt"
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
	ErrNoEgress     = errors.New("wbguard: no healthy egress is available for this account; never fall back to the server IP")
	ErrEgressDown   = errors.New("wbguard: this account's pinned egress is down; only pause it, do not rotate or penalise the account")
	ErrEgressNoRoom = errors.New("wbguard: every healthy egress is at its account capacity")
)

type EgressEndpoint struct {
	URL      string
	Capacity int
}

// SetEgressPool configures the pinned egress candidates.  Capacity is the
// most accounts one egress may carry (default 1).  A non-empty pool never
// falls back to a direct connection; allowDirect only applies when the
// pool is empty and is the explicit operator opt-in.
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
			return fmt.Errorf("wbguard: duplicate egress %q", u)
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

// BindEgress returns the account's fixed egress.  The only time an
// existing binding may change is after its own egress has been unhealthy
// for 30 continuous minutes; then, and only then, another healthy egress
// with free capacity may be chosen.  A healthy binding never rotates.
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
	if b := g.st.Egress[key]; b != nil {
		if b.URL == "" {
			if g.egressDirect {
				return *b, nil
			}
			return *b, ErrNoEgress
		}
		if _, ok := g.egressPool[b.URL]; !ok {
			// The pinned endpoint was withdrawn by configuration.  Treat
			// it like an unavailable one: pause, never silently rotate.
			if _, already := g.st.EgressDown[b.URL]; !already {
				g.st.EgressDown[b.URL] = now
				_ = g.persistLocked()
			}
			return *b, ErrEgressDown
		}
		if _, down := g.st.EgressDown[b.URL]; !down {
			return *b, nil
		}
		if now.Sub(g.st.EgressDown[b.URL]) < EgressRebindFor {
			return *b, ErrEgressDown
		}
	}
	// Direct is only an option for an empty pool and only for a brand-new
	// account; an existing proxy-bound account is never sent direct.
	if len(g.egressOrder) == 0 {
		if !g.egressDirect {
			return EgressBinding{}, ErrNoEgress
		}
		if old := g.st.Egress[key]; old != nil && old.URL != "" {
			return *old, ErrNoEgress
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
	oldURL := ""
	if old := g.st.Egress[key]; old != nil {
		oldURL = old.URL
	}
	candidates := make([]string, 0, len(g.egressOrder))
	for _, u := range g.egressOrder {
		if u == oldURL {
			continue // rebind only away from the endpoint proven down
		}
		if _, down := g.st.EgressDown[u]; down {
			continue
		}
		if counts[u] >= g.egressPool[u].Capacity {
			continue
		}
		candidates = append(candidates, u)
	}
	if len(candidates) == 0 {
		if old := g.st.Egress[key]; old != nil {
			return *old, ErrEgressDown
		}
		return EgressBinding{}, ErrEgressNoRoom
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

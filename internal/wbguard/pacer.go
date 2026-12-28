package wbguard

import (
	"context"
	"errors"
	"sync"
	"time"
)

var ErrBusy = errors.New("wbguard: account is at its in-flight, RPM or TPM limit")

type pacer struct {
	inFlight int
	rpm      []time.Time
	tpm      []tokenUse
	wake     chan struct{}
}

type tokenUse struct {
	at     time.Time
	tokens int
}

// SetLimits installs the per-account traffic limits.  A zero field means
// unlimited.  Limits live in memory; slots and sliding windows from a dead
// process must never be inherited by its replacement.
func (g *Guard) SetLimits(account string, l Limits) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if l.MaxInFlight < 0 {
		l.MaxInFlight = 0
	}
	if l.MaxRPM < 0 {
		l.MaxRPM = 0
	}
	if l.MaxTPM < 0 {
		l.MaxTPM = 0
	}
	if l.Queue < 0 {
		l.Queue = 0
	}
	if l == (Limits{}) {
		delete(g.limits, account)
		delete(g.pacers, account)
		return
	}
	g.limits[account] = l
	if g.pacers[account] == nil {
		g.pacers[account] = &pacer{wake: make(chan struct{})}
	}
}

func (g *Guard) LimitsOf(account string) Limits {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.limits[account]
}

func (g *Guard) pacerOfLocked(account string) *pacer {
	p := g.pacers[account]
	if p == nil {
		p = &pacer{wake: make(chan struct{})}
		g.pacers[account] = p
	}
	return p
}

func prunePacer(p *pacer, now time.Time) {
	cut := now.Add(-time.Minute)
	i := 0
	for i < len(p.rpm) && !p.rpm[i].After(cut) {
		i++
	}
	if i > 0 {
		p.rpm = append(p.rpm[:0], p.rpm[i:]...)
	}
	j := 0
	for j < len(p.tpm) && !p.tpm[j].at.After(cut) {
		j++
	}
	if j > 0 {
		p.tpm = append(p.tpm[:0], p.tpm[j:]...)
	}
}

func tpmUsed(p *pacer) int {
	n := 0
	for _, e := range p.tpm {
		n += e.tokens
	}
	return n
}

// pacerReadyLocked returns whether a slot can be taken now, and the
// earliest instant at which a currently blocked dimension could free up.
func pacerReadyLocked(p *pacer, l Limits, tokens int, now time.Time) (bool, time.Time) {
	prunePacer(p, now)
	if l.MaxInFlight > 0 && p.inFlight >= l.MaxInFlight {
		return false, time.Time{}
	}
	if l.MaxRPM > 0 && len(p.rpm) >= l.MaxRPM {
		return false, p.rpm[len(p.rpm)-l.MaxRPM].Add(time.Minute)
	}
	if l.MaxTPM > 0 {
		used := tpmUsed(p)
		if used+tokens > l.MaxTPM {
			if len(p.tpm) == 0 {
				return false, time.Time{}
			}
			return false, p.tpm[0].at.Add(time.Minute)
		}
	}
	return true, time.Time{}
}

func (g *Guard) takePacerLocked(account string, tokens int) (func(), bool) {
	l := g.limits[account]
	now := g.now()
	p := g.pacerOfLocked(account)
	ok, _ := pacerReadyLocked(p, l, tokens, now)
	if !ok {
		return nil, false
	}
	// An unlimited account does not need a pacer at all.
	if l.MaxInFlight > 0 {
		p.inFlight++
	}
	if l.MaxRPM > 0 {
		p.rpm = append(p.rpm, now)
	}
	if l.MaxTPM > 0 {
		p.tpm = append(p.tpm, tokenUse{at: now, tokens: tokens})
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			if l.MaxInFlight > 0 && p.inFlight > 0 {
				p.inFlight--
			}
			// Wake everybody waiting on this account.  They re-check
			// under the lock, so there is no stampede past the limit.
			close(p.wake)
			p.wake = make(chan struct{})
		})
	}, true
}

// TryAcquire takes one slot without waiting.  The returned release is
// idempotent and must be called when the request finishes.
func (g *Guard) TryAcquire(account string, tokens int) (release func(), ok bool) {
	if tokens <= 0 {
		tokens = 1
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.takePacerLocked(account, tokens)
}

// Acquire waits up to Limits.Queue for a slot.  Waiting is bounded and
// context-aware; in-flight slots are never handed out speculatively.
func (g *Guard) Acquire(ctx context.Context, account string, tokens int) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if tokens <= 0 {
		tokens = 1
	}
	g.mu.Lock()
	l := g.limits[account]
	deadline := g.now().Add(l.Queue)
	for {
		if rel, ok := g.takePacerLocked(account, tokens); ok {
			g.mu.Unlock()
			return rel, nil
		}
		if l.Queue <= 0 || !g.now().Before(deadline) {
			g.mu.Unlock()
			return nil, ErrBusy
		}
		p := g.pacerOfLocked(account)
		wake := p.wake
		_, freeAt := pacerReadyLocked(p, l, tokens, g.now())
		wait := 10 * time.Millisecond
		if !freeAt.IsZero() {
			if d := freeAt.Sub(g.now()); d < wait {
				wait = d
			}
		}
		g.mu.Unlock()
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-wake:
			t.Stop()
		case <-t.C:
		}
		g.mu.Lock()
		l = g.limits[account]
	}
}

package wbguard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"time"
)

const (
	RestrictionWindow    = 15 * time.Minute
	RestrictionHold      = 30 * time.Minute
	RestrictionCalm      = 30 * time.Minute
	RestrictionPauseBase = 30 * time.Second
	RestrictionPauseMax  = 10 * time.Minute
	WAFWindow            = 60 * time.Second
	WAFHold              = 30 * time.Minute
	SoftBase             = 30 * time.Second
	SoftCap              = 2 * time.Hour
	UnknownOutAfter      = 3
	UnknownOutFor        = 30 * time.Minute
	AuthMergeWindow      = 5 * time.Second
	BreakerThreshold     = 3
	BreakerBase          = 30 * time.Second
	BreakerCap           = 10 * time.Minute
	ProbeLease           = 2 * time.Minute
	ProbeInterval        = 30 * time.Minute
)

// Guard is concurrency safe.  A single guard owns one JSON file; its
// methods never hold the mutex across a network call.
type Guard struct {
	mu             sync.Mutex
	path           string
	st             state
	now            func() time.Time
	lastPersistErr error
	// pacer is deliberately memory-only: an in-flight slot held by a
	// dead process must not survive a restart.  RPM/TPM windows are
	// in-memory sliding windows too, rebuilt empty on start.
	pacers       map[string]*pacer
	limits       map[string]Limits
	probes       map[string]probeLease
	picked       map[string]time.Time
	egressPool   map[string]EgressEndpoint
	egressOrder  []string
	egressDirect bool
}

type probeLease struct {
	Owner string
	Until time.Time
}

// Open loads path, or starts empty when path is "".  An existing corrupt
// ledger returns an error and is left untouched for inspection.
func Open(path string) (*Guard, error) {
	s, err := loadState(path)
	if err != nil {
		return nil, err
	}
	g := &Guard{path: path, st: s, now: func() time.Time { return time.Now().UTC() }, pacers: map[string]*pacer{}, limits: map[string]Limits{}, probes: map[string]probeLease{}, picked: map[string]time.Time{}}
	return g, nil
}

func (g *Guard) SetNow(f func() time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.now = func() time.Time {
		if f == nil {
			return time.Now().UTC()
		}
		return f().UTC()
	}
}

func (g *Guard) LastPersistError() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastPersistErr
}

func (g *Guard) Save() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.persistLocked()
}

// Health returns a copy of the account's fact, if any.
func (g *Guard) HealthOf(realm, uid string) (Health, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h, ok := g.st.Health[accountKey(realm, uid)]
	if !ok || h == nil {
		return Health{}, false
	}
	return *h, true
}

// ShouldClearHealthForNewCredential is the rule that lifts a conclusive
// health failure when the credential is proven new: issued strictly after
// the failure was recorded.  Same tokens and wall-clock time never clear
// it.  A changed credential fingerprint is the same proof, and is taken
// by credentialReplaced.
func ShouldClearHealthForNewCredential(h Health, credentialIssuedAt int64) bool {
	if !h.Outcome.Conclusive() {
		return false
	}
	return credentialIssuedAt > h.At.UnixMilli()
}

// credentialReplaced says obs carries a different credential from the one
// a revoked sign-in (12153) was recorded with: a sign-in again or a
// successful refresh replaced it.  An empty fingerprint on either side
// proves nothing, and a restricted account (11140) is not lifted this way.
func credentialReplaced(h Health, credFingerprint string) bool {
	return h.Outcome == OutcomeCredentialRejected && h.CredFingerprint != "" && credFingerprint != "" && fp12(credFingerprint) != h.CredFingerprint
}

// clearHealthLocked removes the account's conclusive fact and everything
// that grew from it: its cooldowns, model blocks, breaker and ladders.
// The caller holds g.mu.
func (g *Guard) clearHealthLocked(ak string) {
	delete(g.st.Health, ak)
	prefix := ak + "|"
	for k := range g.st.Cooldowns {
		if strings.HasPrefix(k, prefix) {
			delete(g.st.Cooldowns, k)
		}
	}
	for k := range g.st.ModelBlocks {
		if strings.HasPrefix(k, prefix) {
			delete(g.st.ModelBlocks, k)
		}
	}
	delete(g.st.Breakers, ak)
	delete(g.st.SoftCounts, ak)
	delete(g.st.FailCounts, ak)
	delete(g.st.AuthFails, ak)
}

// ReconcileCredential lifts a conclusive health failure when the account
// now holds a credential issued after that failure (a new sign-in or a
// successful refresh replaced the revoked one).  The gateway calls it
// before Select, so a re-signed-in account is admitted without waiting
// for a request to fail first.  It reports whether the account was cleared.
func (g *Guard) ReconcileCredential(realm, uid string, credentialIssuedAt int64, credFingerprint string) bool {
	if uid == "" {
		return false
	}
	if realm == "" {
		realm = "cn"
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	ak := accountKey(realm, uid)
	h := g.st.Health[ak]
	if h == nil {
		return false
	}
	if !ShouldClearHealthForNewCredential(*h, credentialIssuedAt) && !credentialReplaced(*h, credFingerprint) {
		return false
	}
	g.clearHealthLocked(ak)
	_ = g.persistLocked()
	return true
}

// ExclusionOf says whether the account is excluded now, and when it may
// return.  A conclusive outcome never recovers on a timer.
func ExclusionOf(h Health, now time.Time) (excluded bool, recoversAt time.Time) {
	if !h.Outcome.Conclusive() {
		if h.RetryAt != nil && at(now).Before(*h.RetryAt) {
			return true, *h.RetryAt
		}
		return false, time.Time{}
	}
	return true, time.Time{}
}

// Record writes one classified outcome and folds it into every fact it
// touches: health, per-model cooldown, soft ladder, breaker, restriction
// wave and auth merge.  The returned error is only a persistence error;
// the in-memory decision is still made and the error is retained.
func (g *Guard) Record(uid, realm, egress, model string, c Classification, obs Observation, now time.Time) (Health, error) {
	if uid == "" {
		return Health{}, nil
	}
	now = at(now)
	if realm == "" {
		realm = "cn"
	}
	if egress == "" {
		egress = obs.Egress
	}
	if model == "" {
		model = obs.Model
	}
	if c.Reason == "" {
		c.Reason = obs.Reason
	}
	if c.Code == 0 {
		c.Code = obs.Code
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	ak := accountKey(realm, uid)
	mk := modelKey(realm, uid, model)
	prev := g.st.Health[ak]
	o := c.Outcome
	// A background keepalive/balance probe is not a user conversation:
	// one refusal can be a network blip or a concurrent renewal.  Only
	// three consecutive 12153 answers from that source quarantine the
	// credential.  A chat request still quarantines immediately.
	authConfirm := false
	if o == OutcomeCredentialRejected {
		switch strings.ToLower(strings.TrimSpace(obs.Source)) {
		case "keepalive", "balance", "refresh", "checkin":
			g.st.AuthFails[ak]++
			if g.st.AuthFails[ak] < 3 {
				c.Outcome = OutcomeGatewayAuth
				c.RetryAfter = defaultGatewayAuth
				c.Reason = fmt.Sprintf("credential rejection unconfirmed (%d/3)", g.st.AuthFails[ak])
				c.NoPenalty = false
				o = c.Outcome
				authConfirm = true
			}
		}
	}
	if o == OutcomeGatewayAuth {
		// A burst of non-12153 gateway 401s is one fact per account.
		// Later requests in the same five-second window neither extend
		// the rest nor count again in the breaker.
		if last, ok := g.st.AuthLast[ak]; ok && now.Sub(last) < AuthMergeWindow && !authConfirm {
			got := Health{}
			if prev != nil {
				got = *prev
			}
			return got, nil
		}
		g.st.AuthLast[ak] = now
	}
	clear := prev != nil && (ShouldClearHealthForNewCredential(*prev, obs.CredentialIssuedAt) || credentialReplaced(*prev, obs.CredFingerprint))
	if clear {
		g.clearHealthLocked(ak)
		prev = nil
	}
	h := Health{AccountKey: ak, Source: obs.Source, CredFingerprint: fp12(obs.CredFingerprint), CredentialIssuedAt: obs.CredentialIssuedAt, Code: c.Code, Reason: c.Reason}
	accountWide := !c.ModelOnly && (o == OutcomeOK || o == OutcomeCredentialRejected || o == OutcomeAccountRestricted ||
		o == OutcomeRateLimited || o == OutcomeRequestRate || o == OutcomeOutOfCredit ||
		o == OutcomeAccountFault || o == OutcomeGatewayAuth || o == OutcomeUnavailable || o == OutcomeFailed)
	if accountWide {
		switch {
		case o.Conclusive():
			// A conclusive fact stays until a credential issued after it
			// proves the old credential was replaced.  A later transient
			// answer, or another conclusive answer about the same
			// credential, is not recovery and must not erase it.
			if prev == nil || !prev.Outcome.Conclusive() {
				h.Outcome, h.At = o, now
				if o == OutcomeAccountRestricted {
					h.RetryAt = ptrTime(now.Add(RestrictionHold))
				}
				g.st.Health[ak] = &h
			}
		case o == OutcomeOK:
			// An OK observation can clear a transient fact only.  It never
			// overwrites a conclusive one (handled by clear above).
			if prev == nil || !prev.Outcome.Conclusive() {
				h.Outcome, h.At = OutcomeOK, now
				g.st.Health[ak] = &h
			}
		default:
			if prev == nil || !prev.Outcome.Conclusive() {
				h.Outcome, h.At = o, now
				if c.RetryAfter > 0 {
					h.RetryAt = ptrTime(now.Add(c.RetryAfter))
				}
				if prev == nil || prev.At.IsZero() || !now.Before(prev.At) {
					g.st.Health[ak] = &h
				}
			}
		}
	}

	if o.Penalised() && !c.NoPenalty {
		g.recordFailureLocked(realm, ak, mk, egress, uid, model, c, now)
	}
	if o == OutcomeOK {
		// A success from a request that started before the newest failure
		// is stale and must not erase that failure's cooldown or reset its
		// breaker.  Callers without a start time keep the historical path.
		fresh := true
		if cd := g.st.Cooldowns[mk]; cd != nil && !obs.StartedAt.IsZero() && obs.StartedAt.Before(cd.LastSeen) {
			fresh = false
		}
		if b := g.st.Breakers[ak]; b != nil && !obs.StartedAt.IsZero() && obs.StartedAt.Before(b.LastFailAt) {
			fresh = false
		}
		if fresh {
			delete(g.st.Cooldowns, mk)
			if mb := g.st.ModelBlocks[mk]; mb != nil && !mb.Permanent {
				delete(g.st.ModelBlocks, mk)
			}
			delete(g.st.Breakers, ak)
			delete(g.st.SoftCounts, ak)
			delete(g.st.FailCounts, ak)
			delete(g.st.AuthFails, ak)
		}
	}
	got := Health{}
	if x := g.st.Health[ak]; x != nil {
		got = *x
	}
	err := g.persistLocked()
	return got, err
}

func fp12(s string) string {
	if s == "" {
		return ""
	}
	// Callers may pass a fingerprint already, or a raw secret.  Always
	// hash: the ledger never stores a token.
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func (g *Guard) recordFailureLocked(realm, ak, mk, egress, uid, model string, c Classification, now time.Time) {
	o := c.Outcome
	if o == OutcomeWAFBlocked {
		g.noteWAFBlockedLocked(egress, uid, now)
		return
	}
	modelOnly := c.ModelOnly || o == OutcomeModelBusy || o == OutcomeModelDisabled
	// Breaker: every account-wide cooling entrance and every 5xx shares
	// one consecutive failure count for that account.  A model-only block
	// must not take healthy models (or another account) down with it.
	if !modelOnly {
		b := g.st.Breakers[ak]
		if b == nil {
			b = &Breaker{}
			g.st.Breakers[ak] = b
		}
		b.Failures++
		b.LastFailAt = now
		if b.Failures >= BreakerThreshold {
			b.Trips++
			d := BreakerBase << min(b.Trips-1, 5)
			if d > BreakerCap {
				d = BreakerCap
			}
			if until := now.Add(d); until.After(b.OpenUntil) {
				b.OpenUntil = until
			}
		}
	}
	// Conclusive account-wide outcomes do not need a model cooldown:
	// health excludes the whole account.  They still count in the
	// breaker and, for 11140, the restriction wave.
	if o == OutcomeCredentialRejected || o == OutcomeAccountRestricted {
		if o == OutcomeAccountRestricted {
			g.noteRestrictionLocked(realm, egress, uid, now)
		}
		return
	}
	if o == OutcomeModelDisabled {
		mb := g.st.ModelBlocks[mk]
		if mb == nil {
			mb = &ModelBlock{}
			g.st.ModelBlocks[mk] = mb
		}
		mb.Permanent, mb.Reason = true, c.Reason
		return
	}
	cd := g.st.Cooldowns[mk]
	if cd == nil {
		cd = &Cooldown{}
		g.st.Cooldowns[mk] = cd
	}
	cd.LastSeen, cd.Outcome, cd.Reason = now, o, c.Reason
	switch o {
	case OutcomeModelBusy:
		mb := g.st.ModelBlocks[mk]
		if mb == nil {
			mb = &ModelBlock{}
			g.st.ModelBlocks[mk] = mb
		}
		mb.Strikes++
		d := defaultModelBusy << min(mb.Strikes-1, 2)
		mb.Until, mb.Reason = now.Add(d), c.Reason
		return
	case OutcomeRateLimited, OutcomeRequestRate, OutcomeAccountFault:
		// Account-wide soft cooling has a persistent ladder per account,
		// independent of the model cooldown.  A model-only quota or rate
		// answer has its own ladder on that model and must not raise the
		// account-wide count used for its other models.
		if c.ModelOnly {
			cd.SoftCount++
		} else {
			g.st.SoftCounts[ak]++
			cd.SoftCount = g.st.SoftCounts[ak]
		}
		base := c.RetryAfter
		if base <= 0 {
			base = SoftBase
		}
		if base < SoftBase {
			base = SoftBase
		}
		if o == OutcomeAccountFault {
			base = SoftBase
		}
		d := base
		if !c.DailyQuota {
			d = base << min(cd.SoftCount-1, 8)
		}
		if d > SoftCap {
			d = SoftCap
		}
		// A vendor Retry-After longer than the ladder wins.
		if c.RetryAfter > d {
			d = c.RetryAfter
		}
		cd.Until = now.Add(d)
	case OutcomeOutOfCredit, OutcomeGatewayAuth, OutcomeUnavailable:
		d := c.RetryAfter
		if d <= 0 {
			d = defaultUnavailable
		}
		if until := now.Add(d); until.After(cd.Until) {
			cd.Until = until
		}
	default:
		// Unknown: short cooldown and a persistent failure count; after
		// three consecutive unknowns the account leaves the pool for a
		// while but its credential is not quarantined.
		g.st.FailCounts[ak]++
		cd.FailCount = g.st.FailCounts[ak]
		d := c.RetryAfter
		if d <= 0 {
			d = defaultUnavailable
		}
		cd.Until = now.Add(d)
		if cd.FailCount >= UnknownOutAfter {
			cd.Until = now.Add(UnknownOutFor)
		}
	}
}

func (g *Guard) noteRestrictionLocked(realm, egress, uid string, now time.Time) {
	sk := scopeKey(realm, egress)
	sc := g.st.Restrictions[sk]
	if sc == nil {
		sc = &restrictScope{Realm: realm, Egress: egress}
		g.st.Restrictions[sk] = sc
	}
	if !sc.LastTrigger.IsZero() && now.Sub(sc.LastTrigger) > RestrictionCalm {
		sc.Streak = 0
	}
	cut := now.Add(-RestrictionWindow)
	ev := sc.Events[:0]
	for _, e := range sc.Events {
		if e.At.After(cut) {
			ev = append(ev, e)
		}
	}
	seen := false
	for _, e := range ev {
		if e.UID == uid {
			seen = true
		}
	}
	if !seen {
		sc.Events = append(ev, restrictEvent{UID: uid, At: now})
	} else {
		sc.Events = ev
	}
	pool := len(sc.PoolUIDs)
	if pool == 0 {
		pool = 2
	}
	threshold := max(2, pool/10)
	if len(sc.Events) >= threshold {
		d := RestrictionPauseBase << min(sc.Streak, 8)
		if d > RestrictionPauseMax {
			d = RestrictionPauseMax
		}
		sc.Streak++
		sc.LastTrigger = now
		sc.PauseUntil = now.Add(d)
		if h := now.Add(RestrictionHold); h.After(sc.HoldUntil) {
			sc.HoldUntil = h
		}
	}
}

func (g *Guard) noteWAFBlockedLocked(egress, uid string, now time.Time) {
	if egress == "" {
		egress = "direct"
	}
	// WAF is keyed by egress alone, across realms.
	for _, sc := range g.st.Restrictions {
		if sc.Egress != egress {
			continue
		}
		_ = sc
	}
	// Store WAF facts in a synthetic scope so they survive with the rest.
	sk := "waf\x00" + egress
	sc := g.st.Restrictions[sk]
	if sc == nil {
		sc = &restrictScope{Egress: egress}
		g.st.Restrictions[sk] = sc
	}
	cut := now.Add(-WAFWindow)
	ev := sc.WAFEvents[:0]
	for _, e := range sc.WAFEvents {
		if e.At.After(cut) {
			ev = append(ev, e)
		}
	}
	seen := false
	for _, e := range ev {
		if e.UID == uid {
			seen = true
		}
	}
	if !seen {
		sc.WAFEvents = append(ev, restrictEvent{UID: uid, At: now})
	} else {
		sc.WAFEvents = ev
	}
	if len(sc.WAFEvents) >= 2 {
		sc.WAFUntil = now.Add(WAFHold)
	}
}

// RegisterPool tells the wave detector how many accounts share a scope.
// The default threshold is max(2, pool/10) distinct uids in 15 minutes.
func (g *Guard) RegisterPool(realm, egress string, uids []string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	sk := scopeKey(realm, egress)
	sc := g.st.Restrictions[sk]
	if sc == nil {
		sc = &restrictScope{Realm: realm, Egress: egress}
		g.st.Restrictions[sk] = sc
	}
	sc.PoolUIDs = append([]string(nil), uids...)
	return g.persistLocked()
}

// ScopeHold is the hold currently imposed on realm+egress, whichever of
// the account wave or the egress WAF hold is later.
func (g *Guard) ScopeHold(realm, egress string, now time.Time) (time.Time, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now = at(now)
	var until time.Time
	why := ""
	if sc := g.st.Restrictions[scopeKey(realm, egress)]; sc != nil {
		if now.Before(sc.HoldUntil) {
			until, why = sc.HoldUntil, "restriction-wave"
		}
		if now.Before(sc.PauseUntil) && sc.PauseUntil.After(until) {
			until, why = sc.PauseUntil, "restriction-pause"
		}
	}
	if e := egress; e != "" {
		if sc := g.st.Restrictions["waf\x00"+e]; sc != nil && now.Before(sc.WAFUntil) && sc.WAFUntil.After(until) {
			until, why = sc.WAFUntil, "waf-egress"
		}
	} else if sc := g.st.Restrictions["waf\x00direct"]; sc != nil && now.Before(sc.WAFUntil) && sc.WAFUntil.After(until) {
		until, why = sc.WAFUntil, "waf-egress"
	}
	if until.IsZero() {
		return time.Time{}, ""
	}
	return until, why
}

// GlobalHold is non-zero only when every known realm is held.  It lets
// a caller stop even accounts whose egress has no local event.
func (g *Guard) GlobalHold(now time.Time) (time.Time, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now = at(now)
	realms := map[string]bool{}
	for _, sc := range g.st.Restrictions {
		if strings.HasPrefix(sc.Realm, "waf") || sc.Realm == "" {
			continue
		}
		if sc.Realm != "" {
			realms[sc.Realm] = true
		}
	}
	if len(realms) < 2 {
		return time.Time{}, false
	}
	var latest time.Time
	for r := range realms {
		var realmUntil time.Time
		for _, sc := range g.st.Restrictions {
			if sc.Realm != r {
				continue
			}
			if now.Before(sc.HoldUntil) && sc.HoldUntil.After(realmUntil) {
				realmUntil = sc.HoldUntil
			}
			if now.Before(sc.PauseUntil) && sc.PauseUntil.After(realmUntil) {
				realmUntil = sc.PauseUntil
			}
		}
		if realmUntil.IsZero() {
			return time.Time{}, false
		}
		if realmUntil.Before(latest) || latest.IsZero() {
			latest = realmUntil
		}
	}
	return latest, true
}

// RestrictionScope returns a copy for dashboards/tests.
func (g *Guard) RestrictionScope(realm, egress string) (hold, pause time.Time, streak int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	sc := g.st.Restrictions[scopeKey(realm, egress)]
	if sc == nil {
		return time.Time{}, time.Time{}, 0
	}
	return sc.HoldUntil, sc.PauseUntil, sc.Streak
}

// CooldownOf returns the per-(account,model) rest and whether it is active.
func (g *Guard) CooldownOf(realm, uid, model string, now time.Time) (time.Time, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now = at(now)
	cd := g.st.Cooldowns[modelKey(realm, uid, model)]
	if cd == nil {
		return time.Time{}, false
	}
	mb := g.st.ModelBlocks[modelKey(realm, uid, model)]
	until := cd.Until
	if mb != nil {
		if mb.Permanent {
			return time.Time{}, true
		}
		if mb.Until.After(until) {
			until = mb.Until
		}
	}
	if now.Before(until) {
		return until, true
	}
	return until, false
}

// ClearCooldown is a compare-and-clear: a success from a request that
// started before the newest failure must not erase that failure's rest.
func (g *Guard) ClearCooldown(realm, uid, model string, reqStart time.Time, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := modelKey(realm, uid, model)
	cd := g.st.Cooldowns[key]
	if cd == nil {
		return false
	}
	if reqStart.Before(cd.LastSeen) {
		return false
	}
	delete(g.st.Cooldowns, key)
	_ = g.persistLocked()
	return true
}

// ModelBlocked reports the 11102/11158 model-only block.
func (g *Guard) ModelBlocked(realm, uid, model string, now time.Time) (bool, time.Time, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	mb := g.st.ModelBlocks[modelKey(realm, uid, model)]
	if mb == nil {
		return false, time.Time{}, false
	}
	if mb.Permanent {
		return true, time.Time{}, true
	}
	if at(now).Before(mb.Until) {
		return true, mb.Until, false
	}
	return false, time.Time{}, false
}

// BreakerOpen reports the account's shared consecutive-failure breaker.
func (g *Guard) BreakerOpen(realm, uid string, now time.Time) (time.Time, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.st.Breakers[accountKey(realm, uid)]
	if b != nil && at(now).Before(b.OpenUntil) {
		return b.OpenUntil, true
	}
	return time.Time{}, false
}

// BreakerState returns a copy for diagnostics.
func (g *Guard) BreakerState(realm, uid string) (failures, trips int, open time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if b := g.st.Breakers[accountKey(realm, uid)]; b != nil {
		return b.Failures, b.Trips, b.OpenUntil
	}
	return 0, 0, time.Time{}
}

// AcquireProbe is single-flight for one scope: exactly one caller gets
// true while the lease is live.  The owner string must be passed back to
// ReleaseProbe.
func (g *Guard) AcquireProbe(scope, owner string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now = at(now)
	if p, ok := g.probes[scope]; ok && now.Before(p.Until) {
		return false
	}
	g.probes[scope] = probeLease{Owner: owner, Until: now.Add(ProbeLease)}
	return true
}

func (g *Guard) ReleaseProbe(scope, owner string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if p, ok := g.probes[scope]; ok && (owner == "" || p.Owner == owner) {
		delete(g.probes, scope)
	}
}

// Choice is Select's answer.
type Choice struct {
	Allowed    bool
	UID        string
	Realm      string
	Egress     string
	Probe      bool
	AllCooling bool
	RetryAfter time.Duration
	Reason     string
}

// Select is the admission gate over a pool.  It excludes conclusive and
// cooling accounts, spreads fresh picks over the least recently selected
// account, and when every account is only transiently cooling lets exactly
// one probe through to the one that thaws soonest.  A held realm/egress or
// an open breaker admits at most one probe.
func (g *Guard) Select(cands []Account, model string, now time.Time) Choice {
	g.mu.Lock()
	defer g.mu.Unlock()
	now = at(now)
	if len(cands) == 0 {
		return Choice{Reason: "no accounts"}
	}
	realm := cands[0].Realm
	if realm == "" {
		realm = "cn"
	}
	var eligible []Account
	var earliest Account
	var earliestAt time.Time
	allTransient := true
	for _, a := range cands {
		if a.Realm == "" {
			a.Realm = realm
		}
		if a.Realm != realm {
			continue
		}
		ak := accountKey(a.Realm, a.UID)
		if hold, _ := g.holdLocked(a.Realm, a.Egress, now); !hold.IsZero() {
			allTransient = false
			continue
		}
		if h := g.st.Health[ak]; h != nil {
			if excluded, _ := ExclusionOf(*h, now); excluded {
				if h.Outcome.Conclusive() {
					allTransient = false
				} else if h.RetryAt != nil && (earliestAt.IsZero() || h.RetryAt.Before(earliestAt)) {
					earliest, earliestAt = a, *h.RetryAt
				}
				continue
			}
		}
		mk := modelKey(a.Realm, a.UID, model)
		if mb := g.st.ModelBlocks[mk]; mb != nil && (mb.Permanent || now.Before(mb.Until)) {
			allTransient = false
			continue
		}
		cd := g.st.Cooldowns[mk]
		if cd != nil && now.Before(cd.Until) {
			// A tripped breaker owns the half-open decision.  Its model
			// cooldown must not leak into the all-transient pool fallback.
			if b := g.st.Breakers[ak]; b != nil && b.Failures >= BreakerThreshold {
				allTransient = false
				continue
			}
			// A long soft cooldown is tested with a real, minimal request
			// every ProbeInterval instead of waiting for its full end.
			if (cd.Outcome == OutcomeRateLimited || cd.Outcome == OutcomeRequestRate || cd.Outcome == OutcomeAccountFault) && now.Sub(cd.LastSeen) >= ProbeInterval {
				scope := "account\x00" + ak
				if g.probes[scope].Until.After(now) {
					allTransient = false
					continue
				}
				g.probes[scope] = probeLease{Owner: "probe", Until: now.Add(ProbeLease)}
				return Choice{Allowed: true, UID: a.UID, Realm: a.Realm, Egress: a.Egress, Probe: true, Reason: "periodic-probe"}
			}
			if earliestAt.IsZero() || cd.Until.Before(earliestAt) {
				earliest, earliestAt = a, cd.Until
			}
			continue
		}
		if b := g.st.Breakers[ak]; b != nil && b.Failures >= BreakerThreshold {
			// Tripped until a success closes it.  Before OpenUntil it is
			// open; afterwards it is half-open and still single-flight.
			if now.Before(b.OpenUntil) {
				if now.Sub(b.LastFailAt) >= ProbeInterval {
					scope := "account\x00" + ak
					if g.probes[scope].Until.After(now) {
						allTransient = false
						continue
					}
					g.probes[scope] = probeLease{Owner: "probe", Until: now.Add(ProbeLease)}
					return Choice{Allowed: true, UID: a.UID, Realm: a.Realm, Egress: a.Egress, Probe: true, Reason: "breaker-probe"}
				}
				if earliestAt.IsZero() || b.OpenUntil.Before(earliestAt) {
					earliest, earliestAt = a, b.OpenUntil
				}
				continue
			}
			scope := "breaker\x00" + ak
			if g.probes[scope].Until.After(now) {
				allTransient = false
				continue
			}
			g.probes[scope] = probeLease{Owner: "probe", Until: now.Add(ProbeLease)}
			return Choice{Allowed: true, UID: a.UID, Realm: a.Realm, Egress: a.Egress, Probe: true, Reason: "breaker-half-open"}
		}
		eligible = append(eligible, a)
	}
	if len(eligible) > 0 {
		best := eligible[0]
		bestAt := g.picked[best.Realm+"\x00"+best.UID]
		for _, a := range eligible[1:] {
			t := g.picked[a.Realm+"\x00"+a.UID]
			if t.Before(bestAt) {
				best, bestAt = a, t
			}
		}
		g.picked[best.Realm+"\x00"+best.UID] = now
		return Choice{Allowed: true, UID: best.UID, Realm: best.Realm, Egress: best.Egress}
	}
	// When every account is only transiently cooling, let one request take
	// the earliest one as a probe.  Conclusive failures, held accounts and
	// model-only blocks never enter this fallback.
	if !earliestAt.IsZero() && allTransient {
		scope := "pool\x00" + realm + "\x00" + model
		if !g.probes[scope].Until.After(now) {
			g.probes[scope] = probeLease{Owner: "probe", Until: now.Add(ProbeLease)}
			return Choice{Allowed: true, UID: earliest.UID, Realm: earliest.Realm, Egress: earliest.Egress, Probe: true, AllCooling: true}
		}
		return Choice{AllCooling: true, RetryAfter: 5 * time.Second, Reason: "all-cooling"}
	}
	return Choice{RetryAfter: 5 * time.Second, Reason: "excluded"}
}

func (g *Guard) holdLocked(realm, egress string, now time.Time) (time.Time, string) {
	var until time.Time
	why := ""
	if sc := g.st.Restrictions[scopeKey(realm, egress)]; sc != nil {
		if now.Before(sc.HoldUntil) {
			until, why = sc.HoldUntil, "restriction-wave"
		}
		if now.Before(sc.PauseUntil) && sc.PauseUntil.After(until) {
			until, why = sc.PauseUntil, "restriction-pause"
		}
	}
	wafEgress := egress
	if wafEgress == "" {
		wafEgress = "direct"
	}
	if sc := g.st.Restrictions["waf\x00"+wafEgress]; sc != nil && now.Before(sc.WAFUntil) && sc.WAFUntil.After(until) {
		until, why = sc.WAFUntil, "waf-egress"
	}
	if until.IsZero() {
		return time.Time{}, ""
	}
	return until, why
}

// Jitter is 0.5–1.2 seconds as in w2api's failover pacer.  It is used by
// callers before retrying a transient failure.
func Jitter() time.Duration {
	return 500*time.Millisecond + time.Duration(rand.Int64N(int64(700*time.Millisecond)))
}

func ReasonFor(code int) string { return fmt.Sprintf("workbuddy code %d", code) }

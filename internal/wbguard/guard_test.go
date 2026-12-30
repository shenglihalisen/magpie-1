package wbguard

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

func newGuard(t *testing.T) *Guard {
	t.Helper()
	g, err := Open(filepath.Join(t.TempDir(), "workbuddy-health.json"))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func record(g *Guard, uid, egress, model string, c Classification, obs Observation, at time.Time) Health {
	h, err := g.Record(uid, "cn", egress, model, c, obs, at)
	if err != nil {
		panic(err)
	}
	return h
}

func TestClassifyNeverBlamesAccountForRequestFaults(t *testing.T) {
	cases := []struct {
		name   string
		status int
		header http.Header
		body   string
		want   Outcome
		ns     bool
	}{
		{"ok", 200, nil, "{}", OutcomeOK, false},
		{"context", 400, nil, `{"code":11115,"message":"context too long"}`, OutcomeContextOverflow, true},
		{"parse", 400, nil, `{"code":11101}`, OutcomeClientError, true},
		{"policy", 200, nil, `{"code":11128}`, OutcomeOK, false},
		{"policy400", 400, nil, `{"code":11128,"msg":"内容未通过安全审核"}`, OutcomeContentPolicy, true},
		{"queue6020", 429, nil, `{"code":6020}`, OutcomeIgnored, true},
		{"queue6021", 503, nil, `{"code":6021}`, OutcomeIgnored, true},
		{"cancel499", 499, nil, ``, OutcomeIgnored, true},
		{"cancelText", 500, nil, `{"msg":"context canceled"}`, OutcomeIgnored, true},
		{"revoked", 401, nil, `{"code":12153,"message":"invalid_grant: refresh token revoked"}`, OutcomeCredentialRejected, false},
		{"offline", 401, nil, `{"message":"Offline user session"}`, OutcomeCredentialRejected, false},
		{"11140account", 403, nil, `{"code":11140,"msg":"账号存在异常行为，已被限制"}`, OutcomeAccountRestricted, false},
		{"11140rate", 429, nil, `{"code":11140,"msg":"rate-limiting"}`, OutcomeRateLimited, false},
		{"11140policy", 400, nil, `{"code":11140,"msg":"内容未通过安全审核"}`, OutcomeContentPolicy, true},
		{"11140unknown", 429, nil, `{"code":11140,"msg":"something"}`, OutcomeRateLimited, false},
		{"11102", 429, nil, `{"code":11102}`, OutcomeModelBusy, false},
		{"11158", 400, nil, `{"code":11158}`, OutcomeModelDisabled, false},
		{"402", 402, nil, `{}`, OutcomeOutOfCredit, false},
		{"14018", 429, nil, `{"code":14018}`, OutcomeOutOfCredit, false},
		{"14015", 400, nil, `{"code":14015}`, OutcomeAccountFault, false},
		{"14003", 429, nil, `{"code":14003}`, OutcomeRequestRate, false},
		{"daily6004", 429, nil, `{"code":6004}`, OutcomeRateLimited, false},
		{"waf", 403, http.Header{"Server": {"openresty"}}, `request blocked by WAF`, OutcomeWAFBlocked, false},
		{"gatewayhtml", 401, nil, `<html>openresty authorization required</html>`, OutcomeGatewayAuth, false},
		{"bare401", 401, nil, `nope`, OutcomeGatewayAuth, false},
		{"429", 429, http.Header{"Retry-After": {"120"}}, `slow down`, OutcomeRateLimited, false},
		{"503", 503, nil, `bad gateway`, OutcomeUnavailable, false},
		{"transport", 0, nil, ``, OutcomeFailed, false},
		{"badrequest", 400, nil, `{"message":"bad param"}`, OutcomeClientError, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Classify(tc.status, tc.header, []byte(tc.body), t0)
			if got.Outcome != tc.want {
				t.Fatalf("Outcome=%q, want %q (%+v)", got.Outcome, tc.want, got)
			}
			if got.NoSwitch != tc.ns {
				t.Fatalf("NoSwitch=%v, want %v (%+v)", got.NoSwitch, tc.ns, got)
			}
			if tc.want == OutcomeContentPolicy || tc.want == OutcomeContextOverflow || tc.want == OutcomeClientError || tc.want == OutcomeIgnored {
				if !got.NoPenalty {
					t.Fatalf("request fault must be NoPenalty: %+v", got)
				}
				if got.Outcome.Penalised() {
					t.Fatalf("%q must not be penalised", got.Outcome)
				}
			}
		})
	}
	if got := Classify(429, http.Header{"Retry-After": {"120"}}, nil, t0); got.RetryAfter != 120*time.Second {
		t.Fatalf("Retry-After=%v", got.RetryAfter)
	}
	// 21:00 UTC+8 is 13:00 UTC.  From 12:00 UTC the reset is 60m away,
	// clamped to the 90m ceiling.
	resetBody := `{"code":14018,"message":"额度已用尽，将在 2026-12-28 21:00:00 UTC+8 重置"}`
	if got := Classify(429, nil, []byte(resetBody), t0); got.RetryAfter != time.Hour {
		t.Fatalf("reset RetryAfter=%v, want 1h", got.RetryAfter)
	}
}

func TestHealthConclusiveNeedsANewCredential(t *testing.T) {
	g := newGuard(t)
	record(g, "a", "p1", "m", Classification{Outcome: OutcomeOK}, Observation{}, t0)
	revoked := Classification{Outcome: OutcomeCredentialRejected, Code: 12153}
	obs := Observation{CredentialIssuedAt: t0.Add(-time.Hour).UnixMilli(), CredFingerprint: "secret-old", Source: "chat"}
	h := record(g, "a", "p1", "m", revoked, obs, t0.Add(time.Minute))
	if h.Outcome != OutcomeCredentialRejected || h.CredFingerprint == "secret-old" || len(h.CredFingerprint) != 12 {
		t.Fatalf("bad conclusive health: %+v", h)
	}
	if ex, _ := ExclusionOf(h, t0.Add(365*24*time.Hour)); !ex {
		t.Fatal("conclusive failure must never expire on a timer")
	}
	// A successful request or a fresh-looking observation carrying the
	// same credential cannot clear it.
	h = record(g, "a", "p1", "m", Classification{Outcome: OutcomeOK}, obs, t0.Add(2*time.Minute))
	if h.Outcome != OutcomeCredentialRejected {
		t.Fatalf("OK cleared conclusive failure: %+v", h)
	}
	h = record(g, "a", "p1", "m", revoked, obs, t0.Add(3*time.Minute))
	if h.Outcome != OutcomeCredentialRejected {
		t.Fatalf("re-observation cleared conclusive failure: %+v", h)
	}
	// A credential issued strictly after the failure is the one recovery
	// path.  Even then, an account-restricted answer for that same new
	// credential replaces it; a second answer cannot erase it.
	fresh := Observation{CredentialIssuedAt: t0.Add(4 * time.Minute).UnixMilli(), CredFingerprint: "new-secret"}
	h = record(g, "a", "p1", "m", Classification{Outcome: OutcomeOK}, fresh, t0.Add(5*time.Minute))
	if h.Outcome != OutcomeOK {
		t.Fatalf("new credential did not clear: %+v", h)
	}
	restricted := Classification{Outcome: OutcomeAccountRestricted, Code: 11140}
	h = record(g, "a", "p1", "m", restricted, fresh, t0.Add(6*time.Minute))
	if h.Outcome != OutcomeAccountRestricted {
		t.Fatalf("restricted not recorded: %+v", h)
	}
	h = record(g, "a", "p1", "m", revoked, fresh, t0.Add(7*time.Minute))
	if h.Outcome != OutcomeAccountRestricted {
		t.Fatalf("later revoked with same credential replaced conclusive fact: %+v", h)
	}
}

func TestTransientDoesNotOverwriteConclusive(t *testing.T) {
	g := newGuard(t)
	revoked := Classification{Outcome: OutcomeCredentialRejected, Code: 12153}
	obs := Observation{CredentialIssuedAt: 100}
	record(g, "a", "p1", "m", revoked, obs, t0)
	h := record(g, "a", "p1", "m", Classification{Outcome: OutcomeRateLimited, RetryAfter: time.Minute}, obs, t0.Add(time.Second))
	if h.Outcome != OutcomeCredentialRejected {
		t.Fatalf("transient overwrote conclusive: %+v", h)
	}
}

func TestSoftLadderIsPersistedAndCapped(t *testing.T) {
	g := newGuard(t)
	c := Classification{Outcome: OutcomeRateLimited, RetryAfter: 30 * time.Second}
	for i, want := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute} {
		record(g, "a", "p1", "m", c, Observation{}, t0)
		until, ok := g.CooldownOf("cn", "a", "m", t0)
		if !ok || until.Sub(t0) != want {
			t.Fatalf("strike %d: until=%v ok=%v want=%v", i+1, until.Sub(t0), ok, want)
		}
	}
	for i := 0; i < 10; i++ {
		record(g, "a", "p1", "m", c, Observation{}, t0)
	}
	until, _ := g.CooldownOf("cn", "a", "m", t0)
	if until.Sub(t0) != SoftCap {
		t.Fatalf("ladder did not cap: %v want %v", until.Sub(t0), SoftCap)
	}
	// Another model of the same account is unaffected.
	if _, ok := g.CooldownOf("cn", "a", "other", t0); ok {
		t.Fatal("cooldown leaked to another model")
	}
	// Reload keeps the count.
	g2, err := Open(g.path)
	if err != nil {
		t.Fatal(err)
	}
	until2, _ := g2.CooldownOf("cn", "a", "m", t0)
	if !until2.Equal(until) {
		t.Fatalf("cooldown not persisted: %v != %v", until2, until)
	}
	// A success from a request started before the last failure cannot
	// clear it.  One started after it can.
	if g.ClearCooldown("cn", "a", "m", t0.Add(-time.Second), t0) {
		t.Fatal("stale success cleared the cooldown")
	}
	if !g.ClearCooldown("cn", "a", "m", t0.Add(time.Second), t0.Add(time.Second)) {
		t.Fatal("fresh success did not clear the cooldown")
	}
}

func TestUnknownFailuresLeavePoolButDoNotQuarantine(t *testing.T) {
	g := newGuard(t)
	c := Classification{Outcome: OutcomeFailed, RetryAfter: time.Minute}
	now := t0
	for i := 0; i < 3; i++ {
		record(g, "a", "p1", "m", c, Observation{}, now)
		now = now.Add(2 * time.Minute)
	}
	until, ok := g.CooldownOf("cn", "a", "m", now)
	if want := t0.Add(4 * time.Minute).Add(UnknownOutFor); !ok || !until.Equal(want) {
		t.Fatalf("third unknown should leave the pool until %v: until=%v ok=%v", want, until, ok)
	}
	if h, _ := g.HealthOf("cn", "a"); h.Outcome == OutcomeCredentialRejected || h.Outcome.Conclusive() {
		t.Fatalf("unknown failures must not quarantine credential: %+v", h)
	}
	record(g, "a", "p1", "m", Classification{Outcome: OutcomeOK}, Observation{}, now.Add(time.Second))
	if _, ok := g.CooldownOf("cn", "a", "m", now.Add(time.Second)); ok {
		t.Fatal("success did not reset unknown streak")
	}
}

func TestGateway401BurstCountsOnce(t *testing.T) {
	g := newGuard(t)
	c := Classify(401, nil, []byte("<html>openresty authorization required</html>"), t0)
	record(g, "a", "p1", "m", c, Observation{}, t0)
	h1, _ := g.HealthOf("cn", "a")
	record(g, "a", "p1", "m", c, Observation{}, t0.Add(2*time.Second))
	fails, _, _ := g.BreakerState("cn", "a")
	if fails != 1 {
		t.Fatalf("401 burst counted %d failures, want 1", fails)
	}
	h2, _ := g.HealthOf("cn", "a")
	if !h2.At.Equal(h1.At) {
		t.Fatal("merged 401 extended the rest")
	}
	record(g, "a", "p1", "m", c, Observation{}, t0.Add(6*time.Second))
	fails, _, _ = g.BreakerState("cn", "a")
	if fails != 2 {
		t.Fatalf("401 after window should count: %d", fails)
	}
}

func TestModelOnlyBlockAndRequestFaultsDoNotTripBreaker(t *testing.T) {
	g := newGuard(t)
	record(g, "a", "p1", "m1", Classify(400, nil, []byte(`{"code":11102}`), t0), Observation{}, t0)
	blocked, until, permanent := g.ModelBlocked("cn", "a", "m1", t0.Add(time.Hour))
	if !blocked || permanent || until.Sub(t0) != 6*time.Hour {
		t.Fatalf("11102 block: blocked=%v until=%v permanent=%v", blocked, until.Sub(t0), permanent)
	}
	if blocked, _, _ := g.ModelBlocked("cn", "a", "m2", t0.Add(time.Hour)); blocked {
		t.Fatal("11102 leaked to another model")
	}
	if h, ok := g.HealthOf("cn", "a"); ok && h.Outcome != OutcomeOK && h.Outcome != "" {
		t.Fatalf("model-only block changed account health: %+v", h)
	}
	record(g, "a", "p1", "m1", Classify(429, nil, []byte(`{"code":11102}`), t0.Add(6*time.Hour)), Observation{}, t0.Add(6*time.Hour))
	if blocked, until, permanent := g.ModelBlocked("cn", "a", "m1", t0.Add(13*time.Hour)); !blocked || permanent || !until.Equal(t0.Add(18*time.Hour)) {
		t.Fatalf("second 11102 should double the block to 12h: blocked=%v until=%v permanent=%v", blocked, until, permanent)
	}
	record(g, "b", "p1", "m1", Classify(400, nil, []byte(`{"code":11158}`), t0), Observation{}, t0)
	if blocked, _, permanent := g.ModelBlocked("cn", "b", "m1", t0.Add(365*24*time.Hour)); !blocked || !permanent {
		t.Fatal("11158 must be permanent for that account and model")
	}
	if blocked, _, _ := g.ModelBlocked("cn", "b", "m2", t0.Add(time.Hour)); blocked {
		t.Fatal("11158 leaked to another model")
	}
	for _, body := range []string{`{"code":11115}`, `{"code":11101}`, `{"code":11128}`, `{"code":6020}`, `{"code":6021}`} {
		record(g, "c", "p1", "m", Classify(400, nil, []byte(body), t0), Observation{}, t0)
	}
	if fails, _, _ := g.BreakerState("cn", "c"); fails != 0 {
		t.Fatalf("request faults or model-only blocks counted in breaker: %d", fails)
	}
}

func TestBreakerSharedAndResetBySuccess(t *testing.T) {
	g := newGuard(t)
	// Different account-wide cooling entrances for one account share one
	// consecutive-failure count: rate limit, 5xx, and request rate.
	entrances := []Classification{
		{Outcome: OutcomeRateLimited, RetryAfter: time.Minute},
		{Outcome: OutcomeUnavailable, RetryAfter: time.Minute},
		{Outcome: OutcomeRequestRate, RetryAfter: time.Minute},
	}
	for i, c := range entrances {
		record(g, "a", "p1", "m", c, Observation{}, t0.Add(time.Duration(i)*time.Second))
	}
	open, ok := g.BreakerOpen("cn", "a", t0.Add(3*time.Second))
	if !ok || open.Sub(t0.Add(2*time.Second)) != BreakerBase {
		t.Fatalf("breaker not open for base: open=%v ok=%v", open.Sub(t0), ok)
	}
	// Another account is independent.
	record(g, "b", "p1", "m", entrances[0], Observation{}, t0.Add(3*time.Second))
	if _, ok := g.BreakerOpen("cn", "b", t0.Add(4*time.Second)); ok {
		t.Fatal("one account's breaker opened another account")
	}
	// A fourth consecutive failure doubles this account's open period.
	record(g, "a", "p1", "m", entrances[0], Observation{}, t0.Add(4*time.Second))
	open, _ = g.BreakerOpen("cn", "a", t0.Add(4*time.Second))
	if open.Sub(t0.Add(4*time.Second)) != 2*BreakerBase {
		t.Fatalf("second trip=%v want %v", open.Sub(t0.Add(4*time.Second)), 2*BreakerBase)
	}
	record(g, "a", "p1", "m", Classification{Outcome: OutcomeOK}, Observation{}, t0.Add(5*time.Second))
	if _, ok := g.BreakerOpen("cn", "a", t0.Add(5*time.Second)); ok {
		t.Fatal("success did not close breaker")
	}
	if fails, trips, _ := g.BreakerState("cn", "a"); fails != 0 || trips != 0 {
		t.Fatalf("success did not clear count: fails=%d trips=%d", fails, trips)
	}
}

func TestRestrictionWaveScopedToRealmAndEgress(t *testing.T) {
	g := newGuard(t)
	_ = g.RegisterPool("cn", "p1", []string{"a", "b"})
	_ = g.RegisterPool("cn", "p2", []string{"c", "d"})
	c := Classification{Outcome: OutcomeAccountRestricted, Code: 11140}
	record(g, "a", "p1", "m", c, Observation{}, t0)
	if until, _ := g.ScopeHold("cn", "p1", t0); !until.IsZero() {
		t.Fatalf("one restricted account must not pause the egress: %v", until)
	}
	record(g, "b", "p1", "m", c, Observation{}, t0.Add(time.Minute))
	hold, why := g.ScopeHold("cn", "p1", t0.Add(time.Minute))
	if why != "restriction-wave" || hold.Sub(t0.Add(time.Minute)) != RestrictionHold {
		t.Fatalf("wave hold: %v %q", hold.Sub(t0.Add(time.Minute)), why)
	}
	if until, _ := g.ScopeHold("cn", "p2", t0.Add(time.Minute)); !until.IsZero() {
		t.Fatal("wave leaked to another egress")
	}
	if until, _ := g.ScopeHold("global", "p1", t0.Add(time.Minute)); !until.IsZero() {
		t.Fatal("wave leaked to another realm")
	}
	_, pause, streak := g.RestrictionScope("cn", "p1")
	if pause.Sub(t0.Add(time.Minute)) != RestrictionPauseBase || streak != 1 {
		t.Fatalf("pause=%v streak=%d", pause.Sub(t0), streak)
	}
}

func TestWAFBlocksOnlyEgressAcrossRealms(t *testing.T) {
	g := newGuard(t)
	c := Classify(403, http.Header{"Server": {"openresty"}}, []byte("request blocked by WAF"), t0)
	record(g, "a", "p1", "m", c, Observation{}, t0)
	if until, _ := g.ScopeHold("cn", "p1", t0); !until.IsZero() {
		t.Fatal("one WAF block must not stop the egress")
	}
	if _, ok := g.HealthOf("cn", "a"); ok {
		t.Fatal("WAF was recorded as an account health fault")
	}
	record(g, "b", "p1", "m", c, Observation{}, t0.Add(10*time.Second))
	hold, why := g.ScopeHold("cn", "p1", t0.Add(10*time.Second))
	if why != "waf-egress" || hold.Sub(t0.Add(10*time.Second)) != WAFHold {
		t.Fatalf("WAF hold=%v why=%q", hold.Sub(t0), why)
	}
	if until, _ := g.ScopeHold("global", "p1", t0.Add(10*time.Second)); until.IsZero() {
		t.Fatal("WAF hold should cover every realm on that egress")
	}
	if until, _ := g.ScopeHold("cn", "p2", t0.Add(10*time.Second)); !until.IsZero() {
		t.Fatal("WAF hold leaked to another egress")
	}
}

func TestSelectSkipsRestsRotatesAndProbesOne(t *testing.T) {
	g := newGuard(t)
	cands := []Account{{UID: "a", Realm: "cn", Egress: "p1"}, {UID: "b", Realm: "cn", Egress: "p1"}, {UID: "c", Realm: "cn", Egress: "p2"}}
	for i, want := range []string{"a", "b", "c", "a"} {
		got := g.Select(cands, "m", t0.Add(time.Duration(i)*time.Second))
		if !got.Allowed || got.UID != want || got.Probe {
			t.Fatalf("pick %d = %+v, want %s", i, got, want)
		}
	}
	c := Classification{Outcome: OutcomeRateLimited, RetryAfter: 30 * time.Second}
	for _, uid := range []string{"a", "b", "c"} {
		record(g, uid, "p1", "m", c, Observation{}, t0.Add(10*time.Second))
	}
	now := t0.Add(11 * time.Second)
	first := g.Select(cands, "m", now)
	if !first.Allowed || !first.Probe || !first.AllCooling {
		t.Fatalf("all cooling should admit one probe: %+v", first)
	}
	second := g.Select(cands, "m", now)
	if second.Allowed || !second.AllCooling || second.RetryAfter != 5*time.Second {
		t.Fatalf("second caller must not probe too: %+v", second)
	}
	g.ReleaseProbe("pool\x00cn\x00m", "probe")
	after := g.Select(cands, "m", now.Add(31*time.Second))
	if !after.Allowed || after.Probe {
		t.Fatalf("after expiry normal pick expected: %+v", after)
	}
}

func TestSelectExcludesConclusiveWithoutProbe(t *testing.T) {
	g := newGuard(t)
	cands := []Account{{UID: "a", Realm: "cn", Egress: "p1"}, {UID: "b", Realm: "cn", Egress: "p1"}}
	record(g, "a", "p1", "m", Classification{Outcome: OutcomeCredentialRejected, Code: 12153}, Observation{CredentialIssuedAt: 1}, t0)
	record(g, "b", "p1", "m", Classification{Outcome: OutcomeCredentialRejected, Code: 12153}, Observation{CredentialIssuedAt: 1}, t0)
	got := g.Select(cands, "m", t0.Add(time.Hour))
	if got.Allowed || got.Probe {
		t.Fatalf("conclusive failures must not be probed: %+v", got)
	}
}

func TestPacerInFlightRPMTPMAndRelease(t *testing.T) {
	g := newGuard(t)
	now := t0
	g.SetNow(func() time.Time { return now })
	g.SetLimits("a", Limits{MaxInFlight: 2, MaxRPM: 3, MaxTPM: 100})
	r1, ok := g.TryAcquire("a", 60)
	if !ok {
		t.Fatal("first slot refused")
	}
	r2, ok := g.TryAcquire("a", 30)
	if !ok {
		t.Fatal("second slot refused")
	}
	if _, ok := g.TryAcquire("a", 10); ok {
		t.Fatal("third in-flight slot should be refused")
	}
	r1()
	r1() // idempotent
	r3, ok := g.TryAcquire("a", 10)
	if !ok {
		t.Fatal("freed slot not reusable")
	}
	r2()
	r3()
	if _, ok := g.TryAcquire("a", 1); ok {
		t.Fatal("fourth request in one minute should hit RPM=3")
	}
	now = t0.Add(61 * time.Second)
	r4, ok := g.TryAcquire("a", 50)
	if !ok {
		t.Fatal("RPM window did not slide")
	}
	if _, ok := g.TryAcquire("a", 60); ok {
		t.Fatal("TPM should refuse 50+60 > 100")
	}
	r4()
	now = now.Add(61 * time.Second)
	r5, ok := g.TryAcquire("a", 100)
	if !ok {
		t.Fatal("TPM window did not slide")
	}
	r5()
	g.SetLimits("a", Limits{})
	if rel, ok := g.TryAcquire("a", 100000); !ok {
		t.Fatal("cleared limits should allow")
	} else {
		rel()
	}
}

func TestPacerAcquireWaitsThenCancels(t *testing.T) {
	g := newGuard(t)
	g.SetLimits("a", Limits{MaxInFlight: 1, Queue: 200 * time.Millisecond})
	rel, ok := g.TryAcquire("a", 1)
	if !ok {
		t.Fatal("initial slot")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := g.Acquire(ctx, "a", 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ctx cancel error=%v", err)
	}
	done := make(chan error, 1)
	go func() {
		r, err := g.Acquire(context.Background(), "a", 1)
		if err == nil {
			r()
		}
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	rel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("queued acquire: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued acquire did not wake on release")
	}
}

func TestSharedEgressAutoSelectNoCapacityCeiling(t *testing.T) {
	g := newGuard(t)
	pool := []EgressEndpoint{{URL: "p1"}, {URL: "p2"}}
	if err := g.SetEgressPool(pool, true); err != nil {
		t.Fatal(err)
	}
	// Accounts share exits and no capacity limit ever blocks one.
	seen := map[string]int{}
	for _, uid := range []string{"a", "b", "c", "d", "e", "f"} {
		b, err := g.BindEgress("cn", uid, t0)
		if err != nil {
			t.Fatalf("bind %s: %v", uid, err)
		}
		if b.URL != "p1" && b.URL != "p2" {
			t.Fatalf("unexpected egress for %s: %q", uid, b.URL)
		}
		seen[b.URL]++
	}
	if seen["p1"] != 3 || seen["p2"] != 3 {
		t.Fatalf("least-loaded spread expected 3/3, got %v", seen)
	}
	// Adding another healthy exit lets subsequent requests use it.
	_ = g.SetEgressPool(append(pool, EgressEndpoint{URL: "p3"}), true)
	if b, err := g.BindEgress("cn", "g", t0.Add(time.Hour)); err != nil || b.URL != "p3" {
		t.Fatalf("new healthy exit not chosen: %+v err=%v", b, err)
	}
}

func TestEgressDownSkippedAndRecovered(t *testing.T) {
	g := newGuard(t)
	_ = g.SetEgressPool([]EgressEndpoint{{URL: "p1"}, {URL: "p2"}}, false)
	if err := g.SetEgressHealth("p1", false, t0); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []string{"a", "b", "c"} {
		if b, err := g.BindEgress("cn", uid, t0.Add(time.Minute)); err != nil || b.URL != "p2" {
			t.Fatalf("down exit was chosen: %+v err=%v", b, err)
		}
	}
	// Explicit recovery brings p1 back.
	_ = g.SetEgressHealth("p1", true, t0.Add(2*time.Minute))
	if b, err := g.BindEgress("cn", "d", t0.Add(2*time.Minute)); err != nil || b.URL != "p1" {
		t.Fatalf("recovered exit not chosen: %+v err=%v", b, err)
	}
	// Without explicit recovery a half-open probe is allowed after 5 minutes.
	_ = g.SetEgressHealth("p1", false, t0.Add(3*time.Minute))
	if b, err := g.BindEgress("cn", "e", t0.Add(3*time.Minute+30*time.Second)); err != nil || b.URL != "p2" {
		t.Fatalf("down exit used during cooldown: %+v err=%v", b, err)
	}
	if b, err := g.BindEgress("cn", "e", t0.Add(3*time.Minute+EgressCheckEvery+time.Second)); err != nil || b.URL != "p1" {
		t.Fatalf("half-open probe expected p1: %+v err=%v", b, err)
	}
}

func TestNoDirectFallbackAndExplicitDirectOptIn(t *testing.T) {
	g := newGuard(t)
	if _, err := g.BindEgress("cn", "a", t0); !errors.Is(err, ErrNoEgress) {
		t.Fatalf("empty pool without opt-in must not go direct: %v", err)
	}
	_ = g.SetEgressPool(nil, true)
	b, err := g.BindEgress("cn", "a", t0)
	if err != nil || b.URL != "" {
		t.Fatalf("explicit direct opt-in: %+v err=%v", b, err)
	}
	// A non-empty pool never falls back to direct even when allowDirect.
	_ = g.SetEgressPool([]EgressEndpoint{{URL: "p1"}}, true)
	for _, u := range []string{"a", "b", "c"} {
		if b, err := g.BindEgress("cn", u, t0); err != nil || b.URL != "p1" {
			t.Fatalf("non-empty pool went direct: %+v err=%v", b, err)
		}
	}
}

func TestObserveEgressFlagsDuplicatesSharedServerAndIPChange(t *testing.T) {
	g := newGuard(t)
	_ = g.SetEgressPool([]EgressEndpoint{{URL: "p1", Capacity: 1}, {URL: "p2", Capacity: 1}}, false)
	_, _ = g.BindEgress("cn", "a", t0)
	_, _ = g.BindEgress("cn", "b", t0)
	if err := g.ObserveEgress("p1", "1.1.1.1", "asn-1", t0); err != nil {
		t.Fatal(err)
	}
	if err := g.ObserveEgress("p2", "1.1.1.1", "asn-1", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	a, _ := g.EgressFor("cn", "a")
	b, _ := g.EgressFor("cn", "b")
	if !a.DuplicateIP || !a.SameServer || !b.DuplicateIP || !b.SameServer {
		t.Fatalf("duplicate flags not set: a=%+v b=%+v", a, b)
	}
	if err := g.ObserveEgress("p1", "2.2.2.2", "asn-2", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	a, _ = g.EgressFor("cn", "a")
	if !a.IPChanged || a.IP != "2.2.2.2" || a.DuplicateIP {
		t.Fatalf("IP change flags: %+v", a)
	}
	// A later change more than 24h after the previous observation is not
	// flagged as a 24h change.
	_ = g.ObserveEgress("p1", "3.3.3.3", "asn-3", t0.Add(27*time.Hour))
	a, _ = g.EgressFor("cn", "a")
	if a.IPChanged {
		t.Fatalf("change after >24h should not be flagged: %+v", a)
	}
}

func TestIdentityPerAccountStableStickyAndPersisted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	g, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	idA, err := g.ConversationIDFor("cn", "a", "conv-1", t0)
	if err != nil {
		t.Fatal(err)
	}
	idAgain, _ := g.ConversationIDFor("cn", "a", "conv-1", t0.Add(time.Minute))
	idB, _ := g.ConversationIDFor("cn", "b", "conv-1", t0.Add(2*time.Minute))
	idGlobal, _ := g.ConversationIDFor("global", "a", "conv-1", t0.Add(3*time.Minute))
	if idA != idAgain || idA == idB || idA == idGlobal || len(idA) != 36 || idA[14] != '7' || (idA[19] != '8' && idA[19] != '9' && idA[19] != 'a' && idA[19] != 'b') || strings.Contains(idA, "conv-1") {
		t.Fatalf("identity not isolated/stable: a=%s again=%s b=%s global=%s", idA, idAgain, idB, idGlobal)
	}
	if uid, ok := g.StickyUID("cn", "conv-1"); !ok || uid != "b" {
		t.Fatalf("sticky=%q ok=%v want latest b", uid, ok)
	}
	for _, conv := range []string{"conv-2", "conv-3", "conv-4"} {
		_, _ = g.ConversationIDFor("cn", "a", conv, t0.Add(4*time.Minute))
	}
	acc, _ := g.IdentityOf("cn", "a")
	if len(acc.Recent) != 3 || acc.Recent[0] != "conv-2" || acc.Recent[2] != "conv-4" {
		t.Fatalf("recent window=%v", acc.Recent)
	}
	g2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	idAfter, err := g2.ConversationIDFor("cn", "a", "conv-1", t0.Add(time.Hour))
	if err != nil || idAfter != idA {
		t.Fatalf("identity changed after restart: %s != %s err=%v", idAfter, idA, err)
	}
}

func TestLedgerRoundTripAndCorruptFileRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workbuddy-health.json")
	g, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = g.SetEgressPool([]EgressEndpoint{{URL: "p1", Capacity: 1}}, false)
	_, _ = g.BindEgress("cn", "a", t0)
	record(g, "a", "p1", "m", Classification{Outcome: OutcomeCredentialRejected, Code: 12153}, Observation{CredFingerprint: "tok"}, t0)
	record(g, "b", "p1", "m", Classification{Outcome: OutcomeRateLimited, RetryAfter: time.Minute}, Observation{}, t0)
	g2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	h, ok := g2.HealthOf("cn", "a")
	if !ok || h.Outcome != OutcomeCredentialRejected {
		t.Fatalf("health lost on reload: %+v ok=%v", h, ok)
	}
	if until, ok := g2.CooldownOf("cn", "b", "m", t0); !ok || until.Sub(t0) != time.Minute {
		t.Fatalf("cooldown lost: %v %v", until.Sub(t0), ok)
	}
	if b, ok := g2.EgressFor("cn", "a"); !ok || b.URL != "p1" {
		t.Fatalf("binding lost: %+v ok=%v", b, ok)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), `"tok"`) || strings.Contains(string(raw), "secret-old") {
		t.Fatal("ledger stored a raw credential fingerprint")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(bad, []byte("{broken"), 0o600)
	if _, err := Open(bad); err == nil {
		t.Fatal("corrupt ledger was silently treated as empty")
	}
}

func TestGlobalHoldOnlyWhenEveryKnownRealmHeld(t *testing.T) {
	g := newGuard(t)
	_ = g.RegisterPool("cn", "p1", []string{"a", "b"})
	_ = g.RegisterPool("global", "p2", []string{"c", "d"})
	c := Classification{Outcome: OutcomeAccountRestricted, Code: 11140}
	record(g, "a", "p1", "m", c, Observation{}, t0)
	record(g, "b", "p1", "m", c, Observation{}, t0.Add(time.Second))
	if _, ok := g.GlobalHold(t0.Add(2 * time.Second)); ok {
		t.Fatal("global hold while only one realm is held")
	}
	if _, err := g.Record("c", "global", "p2", "m", c, Observation{}, t0.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Record("d", "global", "p2", "m", c, Observation{}, t0.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	until, ok := g.GlobalHold(t0.Add(5 * time.Second))
	if !ok || !until.Equal(t0.Add(time.Second).Add(RestrictionHold)) {
		t.Fatalf("global hold=%v ok=%v, want earliest realm expiry", until, ok)
	}
}

func TestBackgroundCredentialRejectionNeedsThreeStrikes(t *testing.T) {
	g := newGuard(t)
	revoked := Classification{Outcome: OutcomeCredentialRejected, Code: 12153}
	for i := 0; i < 2; i++ {
		h := record(g, "a", "p1", "m", revoked, Observation{Source: "keepalive"}, t0.Add(time.Duration(i)*time.Second))
		if h.Outcome != OutcomeGatewayAuth || h.Outcome.Conclusive() {
			t.Fatalf("background refusal %d quarantined too early: %+v", i+1, h)
		}
	}
	// A success between background checks resets the consecutive count.
	record(g, "a", "p1", "m", Classification{Outcome: OutcomeOK}, Observation{Source: "keepalive"}, t0.Add(2*time.Second))
	h := record(g, "a", "p1", "m", revoked, Observation{Source: "balance"}, t0.Add(3*time.Second))
	if h.Outcome.Conclusive() {
		t.Fatalf("non-consecutive refusal quarantined: %+v", h)
	}
	record(g, "a", "p1", "m", revoked, Observation{Source: "balance"}, t0.Add(4*time.Second))
	h = record(g, "a", "p1", "m", revoked, Observation{Source: "keepalive"}, t0.Add(5*time.Second))
	if h.Outcome != OutcomeCredentialRejected || !h.Outcome.Conclusive() {
		t.Fatalf("third consecutive background refusal must quarantine: %+v", h)
	}
	// A chat request is user-visible and quarantines on the first refusal.
	h = record(g, "b", "p1", "m", revoked, Observation{Source: "chat"}, t0)
	if h.Outcome != OutcomeCredentialRejected {
		t.Fatalf("chat refusal was softened: %+v", h)
	}
}

func TestModelOnlyQuotaDoesNotAdvanceAccountSoftLadder(t *testing.T) {
	g := newGuard(t)
	record(g, "a", "p1", "m1", Classify(429, nil, []byte(`{"code":6004}`), t0), Observation{}, t0)
	until, ok := g.CooldownOf("cn", "a", "m1", t0)
	if !ok || until.Sub(t0) != 30*time.Minute {
		t.Fatalf("daily model quota=%v ok=%v", until.Sub(t0), ok)
	}
	if _, ok := g.CooldownOf("cn", "a", "m2", t0); ok {
		t.Fatal("model-only quota leaked to another model")
	}
	// First account-wide soft cooling on another model is still the base.
	record(g, "a", "p1", "m2", Classification{Outcome: OutcomeRateLimited, RetryAfter: 30 * time.Second}, Observation{}, t0.Add(time.Second))
	until, ok = g.CooldownOf("cn", "a", "m2", t0.Add(time.Second))
	if !ok || until.Sub(t0.Add(time.Second)) != SoftBase {
		t.Fatalf("model-only quota advanced account ladder: %v", until.Sub(t0.Add(time.Second)))
	}
}

func TestStaleSuccessCannotResetBreaker(t *testing.T) {
	g := newGuard(t)
	c := Classification{Outcome: OutcomeUnavailable, RetryAfter: time.Minute}
	for i := 0; i < BreakerThreshold; i++ {
		record(g, "a", "p1", "m", c, Observation{}, t0.Add(time.Duration(i)*time.Second))
	}
	last := t0.Add(2 * time.Second)
	record(g, "a", "p1", "m", Classification{Outcome: OutcomeOK}, Observation{StartedAt: last.Add(-time.Second)}, last.Add(3*time.Second))
	if _, ok := g.BreakerOpen("cn", "a", last.Add(3*time.Second)); !ok {
		t.Fatal("success from a request started before the failure reset breaker")
	}
	record(g, "a", "p1", "m", Classification{Outcome: OutcomeOK}, Observation{StartedAt: last.Add(time.Second)}, last.Add(4*time.Second))
	if _, ok := g.BreakerOpen("cn", "a", last.Add(4*time.Second)); ok {
		t.Fatal("fresh success did not reset breaker")
	}
}

func TestPeriodicProbeIsSingleFlightAndSuccessClears(t *testing.T) {
	g := newGuard(t)
	cands := []Account{{UID: "a", Realm: "cn", Egress: "p1"}, {UID: "b", Realm: "cn", Egress: "p2"}}
	// A model-only soft ladder can exceed the 30 minute probe interval
	// without tripping the account breaker.
	c := Classification{Outcome: OutcomeRateLimited, ModelOnly: true, RetryAfter: 30 * time.Second}
	for i := 0; i < 8; i++ {
		record(g, "a", "p1", "m", c, Observation{}, t0)
	}
	if got := g.Select(cands, "m", t0.Add(29*time.Minute)); !got.Allowed || got.Probe || got.UID != "b" {
		t.Fatalf("healthy account should serve while probe is not due: %+v", got)
	}
	got := g.Select(cands, "m", t0.Add(30*time.Minute))
	if !got.Allowed || !got.Probe || got.Reason != "periodic-probe" {
		t.Fatalf("due probe=%+v", got)
	}
	if again := g.Select(cands, "m", t0.Add(30*time.Minute)); !again.Allowed || again.Probe || again.UID != "b" {
		t.Fatalf("second concurrent caller should use healthy account, not a second probe: %+v", again)
	}
	// A failed probe records the next ladder step; the lease is released
	// by the caller and the next probe waits for the new LastSeen+30m.
	record(g, "a", "p1", "m", c, Observation{}, t0.Add(30*time.Minute))
	g.ReleaseProbe("account\x00cn:a", "probe")
	if got := g.Select(cands, "m", t0.Add(31*time.Minute)); !got.Allowed || got.Probe || got.UID != "b" {
		t.Fatalf("probe re-fired or healthy account unavailable: %+v", got)
	}
	got = g.Select(cands, "m", t0.Add(60*time.Minute))
	if !got.Allowed || !got.Probe {
		t.Fatalf("second periodic probe not due: %+v", got)
	}
	record(g, "a", "p1", "m", Classification{Outcome: OutcomeOK}, Observation{StartedAt: t0.Add(60 * time.Minute)}, t0.Add(60*time.Minute+time.Second))
	g.ReleaseProbe("account\x00cn:a", "probe")
	if _, ok := g.CooldownOf("cn", "a", "m", t0.Add(61*time.Minute)); ok {
		t.Fatal("probe success did not clear cooldown")
	}
	if got := g.Select(cands, "m", t0.Add(61*time.Minute)); !got.Allowed || got.Probe {
		t.Fatalf("recovered account not normal: %+v", got)
	}
}

func TestBreakerHalfOpenAdmitsOneProbe(t *testing.T) {
	g := newGuard(t)
	cands := []Account{{UID: "a", Realm: "cn", Egress: "p1"}, {UID: "b", Realm: "cn", Egress: "p2"}}
	c := Classification{Outcome: OutcomeUnavailable, RetryAfter: 30 * time.Second}
	for i := 0; i < BreakerThreshold; i++ {
		record(g, "a", "p1", "m", c, Observation{}, t0.Add(time.Duration(i)*time.Second))
	}
	at := t0.Add(2*time.Second + BreakerBase)
	got := g.Select(cands, "m", at)
	if !got.Allowed || !got.Probe || got.Reason != "breaker-half-open" {
		t.Fatalf("half-open probe=%+v", got)
	}
	if again := g.Select(cands, "m", at); !again.Allowed || again.Probe || again.UID != "b" {
		t.Fatalf("half-open should admit only one probe for a and use healthy b: %+v", again)
	}
	record(g, "a", "p1", "m", c, Observation{}, at.Add(time.Second))
	g.ReleaseProbe("breaker\x00cn:a", "probe")
	if got := g.Select(cands, "m", at.Add(2*time.Second)); !got.Allowed || got.Probe || got.UID != "b" {
		t.Fatalf("failed half-open probe stayed open or blocked healthy account: %+v", got)
	}
}

func TestReconcileCredentialLiftsExclusionForNewSignIn(t *testing.T) {
	g := newGuard(t)
	revoked := Classification{Outcome: OutcomeCredentialRejected, Code: 12153}
	old := Observation{CredentialIssuedAt: t0.Add(-time.Hour).UnixMilli(), CredFingerprint: "refresh-old", Source: "chat"}
	record(g, "a", "p1", "m", revoked, old, t0)
	cands := []Account{{UID: "a", Realm: "cn", Egress: "p1"}}
	if ch := g.Select(cands, "m", t0.Add(time.Minute)); ch.Allowed || ch.Reason != "excluded" {
		t.Fatalf("rejected account admitted: %+v", ch)
	}
	// The same credential, or no credential at all, never lifts it.
	if g.ReconcileCredential("cn", "a", t0.Add(-time.Minute).UnixMilli(), "refresh-old") {
		t.Fatal("same credential cleared the exclusion")
	}
	if g.ReconcileCredential("cn", "a", 0, "") {
		t.Fatal("empty credential cleared the exclusion")
	}
	if ch := g.Select(cands, "m", t0.Add(time.Minute)); ch.Allowed {
		t.Fatalf("still-revoked account admitted: %+v", ch)
	}
	// A credential issued after the failure is a new sign-in: it lifts it
	// at once, before any request is sent.
	if !g.ReconcileCredential("cn", "a", t0.Add(time.Minute).UnixMilli(), "refresh-new") {
		t.Fatal("new sign-in did not clear the exclusion")
	}
	if h, ok := g.HealthOf("cn", "a"); ok {
		t.Fatalf("health left behind: %+v", h)
	}
	if ch := g.Select(cands, "m", t0.Add(2*time.Minute)); !ch.Allowed {
		t.Fatalf("re-signed-in account still refused: %+v", ch)
	}
}

func TestReconcileCredentialLiftsExclusionForReplacedFingerprint(t *testing.T) {
	g := newGuard(t)
	revoked := Classification{Outcome: OutcomeCredentialRejected, Code: 12153}
	record(g, "a", "p1", "m", revoked, Observation{CredFingerprint: "refresh-old", Source: "chat"}, t0)
	if g.ReconcileCredential("cn", "a", 0, "refresh-old") {
		t.Fatal("same fingerprint cleared the exclusion")
	}
	if !g.ReconcileCredential("cn", "a", 0, "refresh-new") {
		t.Fatal("replaced fingerprint did not clear the exclusion")
	}
}

func TestReconcileCredentialLeavesLegacyRecordUntilIssuedAtIsNewer(t *testing.T) {
	g := newGuard(t)
	revoked := Classification{Outcome: OutcomeCredentialRejected, Code: 12153}
	// A record written before the gateway filled fingerprints: a changed
	// fingerprint proves nothing against it, only a newer issued-at does.
	record(g, "a", "p1", "m", revoked, Observation{Source: "chat"}, t0)
	if g.ReconcileCredential("cn", "a", 0, "refresh-any") {
		t.Fatal("legacy record cleared without a newer issued-at")
	}
	if !g.ReconcileCredential("cn", "a", t0.Add(time.Second).UnixMilli(), "refresh-any") {
		t.Fatal("newer issued-at did not clear the legacy record")
	}
}

func TestReconcileCredentialClearsCooldownsAndBreaker(t *testing.T) {
	g := newGuard(t)
	record(g, "a", "p1", "m", Classification{Outcome: OutcomeRateLimited, RetryAfter: 30 * time.Second}, Observation{}, t0)
	record(g, "a", "p1", "m", Classification{Outcome: OutcomeCredentialRejected, Code: 12153}, Observation{CredFingerprint: "refresh-old", CredentialIssuedAt: t0.UnixMilli()}, t0.Add(time.Second))
	if _, ok := g.CooldownOf("cn", "a", "m", t0.Add(2*time.Second)); !ok {
		t.Fatal("setup: expected a cooldown")
	}
	if !g.ReconcileCredential("cn", "a", t0.Add(2*time.Second).UnixMilli(), "refresh-new") {
		t.Fatal("new credential did not clear the exclusion")
	}
	if _, ok := g.CooldownOf("cn", "a", "m", t0.Add(2*time.Second)); ok {
		t.Fatal("cooldown survived the new credential")
	}
	if failures, trips, open := g.BreakerState("cn", "a"); failures != 0 || trips != 0 || !open.IsZero() {
		t.Fatalf("breaker survived: failures=%d trips=%d open=%v", failures, trips, open)
	}
}

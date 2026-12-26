package frptunnel

import "testing"

func TestGateInvalidAuthLimiter(t *testing.T) {
	st := newGateState()
	n := 0
	for i := 0; i < 200; i++ {
		if st.allowInvalid() {
			n++
		}
	}
	if n < int(badBurst)-5 || n > int(badBurst)+5 {
		t.Fatalf("allowInvalid allowed %d, want about %d", n, int(badBurst))
	}
	if st.allowInvalid() {
		t.Fatal("bucket not exhausted")
	}
}

func TestGateGlobalFlightCap(t *testing.T) {
	st := newGateState()
	st.total = globalMaxFlight
	if st.acquire("k", 999) {
		t.Fatal("global cap not enforced")
	}
	st.total = 0
	if !st.acquire("k", 1) || st.acquire("k", 1) {
		t.Fatal("per-key cap")
	}
	st.release("k")
	if st.total != 0 || st.activeCount() != 0 {
		t.Fatal("release")
	}
}

func TestTryAcquireReservesMaxRequests(t *testing.T) {
	st := newGateState()
	k := &Key{ID: "k1", MaxConcurrency: 4, Limit: KeyLimit{MaxRequests: 1}}
	if code, ok := st.tryAcquire(k); code != "" || !ok {
		t.Fatalf("first: %q %v", code, ok)
	}
	if code, ok := st.tryAcquire(k); ok || code != "quota_exhausted" {
		t.Fatalf("second should be quota_exhausted: %q %v", code, ok)
	}
	st.release("k1")
	if code, ok := st.tryAcquire(k); code != "" || !ok {
		t.Fatalf("after release: %q %v", code, ok)
	}
	st.release("k1")
}

func TestReserveBodyBudget(t *testing.T) {
	st := newGateState()
	if !st.reserveBody(1 << 20) {
		t.Fatal("first body")
	}
	if st.reserveBody(globalBodyBudget) {
		t.Fatal("budget not enforced")
	}
	st.releaseBody(1 << 20)
	if !st.reserveBody(globalBodyBudget) {
		t.Fatal("budget after release")
	}
	st.releaseBody(globalBodyBudget)
}

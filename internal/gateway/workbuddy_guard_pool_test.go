package gateway

import (
	"slices"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/provider"
	"github.com/yetone/magpie/internal/wbguard"
)

// All magpie requests share the dedicated kernel's global proxy.  WorkBuddy
// accounts are not pinned to individual exits and no capacity ceiling applies.
func TestWorkBuddyEgressPoolSharedAutoSelect(t *testing.T) {
	ps := []provider.Provider{
		{ID: "workbuddy", Proxy: "http://127.0.0.1:17892", AccountProxies: map[string]string{
			"a": " http://127.0.0.1:17892 ",
			"b": "",
		}},
		{ID: "deepseek", Proxy: "http://127.0.0.1:19999"},
		{ID: provider.WorkBuddyAIID, AccountProxies: map[string]string{
			"c": "direct",
			"d": "http://127.0.0.1:17893",
		}},
	}
	got := workBuddyEgressPool("http://127.0.0.1:17892", ps)
	want := []string{"http://127.0.0.1:17892", "http://127.0.0.1:17893"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			if g.URL == w {
				found = true
			}
		}
		if !found {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	// Many accounts may share a single exit with no capacity refusal.
	g, err := wbguard.Open(t.TempDir() + "/health.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.SetEgressPool([]wbguard.EgressEndpoint{{URL: "http://127.0.0.1:17892"}}, false); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		b, err := g.BindEgress("cn", u, time.Now())
		if err != nil || b.URL != "http://127.0.0.1:17892" {
			t.Fatalf("account %q: got %v, %v", u, b, err)
		}
	}
	// A down egress is skipped until it recovers or EgressCheckEvery elapses.
	_ = g.SetEgressPool([]wbguard.EgressEndpoint{{URL: "p1"}, {URL: "p2"}}, false)
	_ = g.SetEgressHealth("p1", false, time.Now())
	for _, u := range []string{"a", "b", "c"} {
		b, err := g.BindEgress("cn", u, time.Now())
		if err != nil || !slices.Contains([]string{"p1", "p2"}, b.URL) || b.URL == "p1" {
			t.Fatalf("down exit was used: %+v err=%v", b, err)
		}
	}
}

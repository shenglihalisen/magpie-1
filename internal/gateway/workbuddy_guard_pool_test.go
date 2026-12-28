package gateway

import (
	"slices"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/provider"
	"github.com/yetone/magpie/internal/wbguard"
)

// Stored providers carry no Account, so the egress pool must be built from
// their IDs, not from isWorkBuddy (which requires a live Account).
func TestWorkBuddyEgressPoolFromStoredProviders(t *testing.T) {
	ps := []provider.Provider{
		{ID: "workbuddy", AccountProxies: map[string]string{
			"a": "http://127.0.0.1:17892",
			"b": " http://127.0.0.1:17893 ",
			"c": "",
		}},
		{ID: "deepseek", AccountProxies: map[string]string{"x": "http://127.0.0.1:19999"}},
		{ID: provider.WorkBuddyAIID, AccountProxies: map[string]string{
			"d": "http://127.0.0.1:17892", // duplicate is ignored
			"e": "http://127.0.0.1:17896",
		}},
	}
	got := workBuddyEgressPool(ps)
	want := []wbguard.EgressEndpoint{
		{URL: "http://127.0.0.1:17892", Capacity: 1},
		{URL: "http://127.0.0.1:17893", Capacity: 1},
		{URL: "http://127.0.0.1:17896", Capacity: 1},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	// Every WorkBuddy account can bind a distinct egress; an eighth has no room.
	g, err := wbguard.Open(t.TempDir() + "/health.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.SetEgressPool(got, false); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"a", "b", "c"} {
		b, err := g.BindEgress("cn", u, time.Now())
		if err != nil || !slices.Contains([]string{want[0].URL, want[1].URL, want[2].URL}, b.URL) {
			t.Fatalf("account %q: got %v, %v", u, b, err)
		}
	}
	if _, err := g.BindEgress("cn", "d", time.Now()); err != wbguard.ErrEgressNoRoom {
		t.Fatalf("fourth account: got %v, want ErrEgressNoRoom", err)
	}
}

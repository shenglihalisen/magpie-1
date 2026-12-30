package provider

import (
	"testing"
	"time"

	"github.com/yetone/magpie/internal/plugin"
)

func TestWorkBuddyCredentialStampReadsJWTIssuedAt(t *testing.T) {
	signIn(t)
	iat := time.Date(2026, 12, 30, 16, 0, 2, 0, time.UTC)
	access := fakeJWT(map[string]any{"iat": float64(iat.Unix()), "exp": float64(iat.Add(28 * 24 * time.Hour).Unix())})
	refresh := fakeJWT(map[string]any{"iat": float64(iat.Unix()), "exp": float64(iat.Add(30 * 24 * time.Hour).Unix())})
	writePluginAuth(t, map[string]any{
		"workbuddy": map[string]any{"type": "oauth", "access": access, "refresh": refresh, "expires": 9e15, "accountId": "香香软软小蛋糕", "uid": "u-1"},
		"workbuddy-ai": map[string]any{"type": "oauth", "access": "opaque", "refresh": "r-ai", "expires": 9e15, "accountId": "me@x.com", "uid": "u-2"},
	})
	pp := plugin.Provider{ID: "workbuddy"}
	p := Provider{ID: "workbuddy", Account: &Account{Agent: "plugin", User: "香香软软小蛋糕", plugin: &pp, pluginKey: "workbuddy"}}
	at, fp := p.WorkBuddyCredentialStamp()
	if at != iat.UnixMilli() || fp != refresh {
		t.Fatalf("stamp = %d, %q; want %d, refresh token", at, fp, iat.UnixMilli())
	}
	// A re-sign-in may file the account under another key: matched by name.
	pp2 := Provider{ID: "workbuddy", Account: &Account{Agent: "plugin", User: "香香软软小蛋糕", plugin: &pp, pluginKey: "workbuddy#other"}}
	if at2, fp2 := pp2.WorkBuddyCredentialStamp(); at2 != iat.UnixMilli() || fp2 != refresh {
		t.Fatalf("fallback stamp = %d, %q", at2, fp2)
	}
	// The international build has its own realm and sign-in.
	ppAI := plugin.Provider{ID: WorkBuddyAIID}
	ai := Provider{ID: WorkBuddyAIID, Account: &Account{Agent: "plugin", User: "me@x.com", plugin: &ppAI, pluginKey: "workbuddy-ai"}}
	if at, fp := ai.WorkBuddyCredentialStamp(); at != 0 || fp != "r-ai" {
		t.Fatalf("workbuddy-ai stamp = %d, %q; want 0, r-ai", at, fp)
	}
	// A provider that is not WorkBuddy has no stamp.
	other := plugin.Provider{ID: "other"}
	q := Provider{ID: "other", Account: &Account{Agent: "plugin", User: "u", plugin: &other, pluginKey: "other"}}
	if at, fp := q.WorkBuddyCredentialStamp(); at != 0 || fp != "" {
		t.Fatalf("non-WorkBuddy stamp = %d, %q", at, fp)
	}
}

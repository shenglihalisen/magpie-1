package provider

import "github.com/yetone/magpie/internal/plugin"

// WorkBuddyCredentialStamp describes the WorkBuddy sign-in p currently
// uses, for the wbguard ledger: the JWT issued-at (Unix milliseconds) of
// its access or refresh token, and the refresh token whose hash the
// ledger keeps as the credential's fingerprint.  Zero values when p is
// not a plugin WorkBuddy provider or its sign-in can't be read.
//
// The issued-at is what lets a conclusive 12153 exclusion lift itself
// after the account is signed in again: a new sign-in (or a successful
// refresh) carries a later iat than the failure's recorded time.
func (p Provider) WorkBuddyCredentialStamp() (issuedAt int64, fingerprint string) {
	if !p.IsPlugin() || p.Account == nil {
		return 0, ""
	}
	id := p.PluginProvider()
	if id != "workbuddy" && id != WorkBuddyAIID {
		return 0, ""
	}
	auths := plugin.Auths(id)
	a := auths[p.Account.pluginKey]
	if a == nil {
		// A re-sign-in may file the account under another key: find it by
		// the name the ledger keys the account by, or by its uid.
		for _, v := range auths {
			if who := str(v["accountId"]); who != "" && who == p.Account.User {
				a = v
				break
			}
			if uid := str(v["uid"]); uid != "" && uid == p.Account.User {
				a = v
				break
			}
		}
	}
	if a == nil {
		return 0, ""
	}
	access, refresh := str(a["access"]), str(a["refresh"])
	if at := wbJWTIssuedAt(access); at > issuedAt {
		issuedAt = at
	}
	if at := wbJWTIssuedAt(refresh); at > issuedAt {
		issuedAt = at
	}
	if refresh != "" {
		return issuedAt, refresh
	}
	return issuedAt, access
}

// wbJWTIssuedAt is a JWT's iat claim in Unix milliseconds, 0 when absent.
func wbJWTIssuedAt(tok string) int64 {
	iat, _ := jwtClaims(tok)["iat"].(float64)
	if iat <= 0 {
		return 0
	}
	return int64(iat * 1000)
}

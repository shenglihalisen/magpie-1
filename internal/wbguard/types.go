// Package wbguard keeps the health, pacing and identity state that sits
// between magpie and WorkBuddy.  It deliberately has no dependency on the
// gateway: every rule here is a pure decision over a snapshot of accounts,
// so the same rules can be replayed from disk after a restart and exercised
// without an upstream.
package wbguard

import (
	"net/http"
	"time"
)

// Outcome is what one answer meant for the account that received it.
// Conclusive outcomes take an account out of rotation until a new
// credential or a person brings it back.  Transient outcomes only rest an
// account for a while.  The remaining outcomes never blame the account.
type Outcome string

const (
	OutcomeOK                 Outcome = "ok"
	OutcomeRateLimited        Outcome = "rate-limited"
	OutcomeRequestRate        Outcome = "request-rate"
	OutcomeOutOfCredit        Outcome = "out-of-credit"
	OutcomeAccountFault       Outcome = "account-fault"
	OutcomeModelBusy          Outcome = "model-busy"
	OutcomeModelDisabled      Outcome = "model-disabled"
	OutcomeCredentialRejected Outcome = "credential-rejected"
	OutcomeAccountRestricted  Outcome = "account-restricted"
	OutcomeWAFBlocked         Outcome = "waf-blocked"
	OutcomeGatewayAuth        Outcome = "gateway-auth"
	OutcomeUnavailable        Outcome = "unavailable"
	OutcomeFailed             Outcome = "failed"
	OutcomeContentPolicy      Outcome = "policy-blocked"
	OutcomeContextOverflow    Outcome = "context-overflow"
	OutcomeClientError        Outcome = "client-error"
	OutcomeIgnored            Outcome = "ignored"
)

func (o Outcome) Conclusive() bool {
	return o == OutcomeCredentialRejected || o == OutcomeAccountRestricted
}

// Penalised reports whether an outcome belongs in the shared breaker and
// the account's failure history.  Prompt and caller faults do not.
func (o Outcome) Penalised() bool {
	switch o {
	case OutcomeRateLimited, OutcomeRequestRate, OutcomeOutOfCredit, OutcomeAccountFault,
		OutcomeModelBusy, OutcomeModelDisabled, OutcomeCredentialRejected,
		OutcomeAccountRestricted, OutcomeWAFBlocked, OutcomeGatewayAuth,
		OutcomeUnavailable, OutcomeFailed:
		return true
	}
	return false
}

// Health is one persisted account fact.  At is both the observation time
// and the credential baseline: only a credential issued strictly after it
// may clear a conclusive failure.  RetryAt is nil for conclusive outcomes
// (they never recover on a timer).
type Health struct {
	AccountKey         string     `json:"accountKey"`
	Outcome            Outcome    `json:"outcome"`
	At                 time.Time  `json:"at"`
	RetryAt            *time.Time `json:"retryAt,omitempty"`
	Source             string     `json:"source,omitempty"`
	CredFingerprint    string     `json:"credFingerprint,omitempty"`
	CredentialIssuedAt int64      `json:"credentialIssuedAt,omitempty"`
	Code               int        `json:"code,omitempty"`
	Reason             string     `json:"reason,omitempty"`
}

// Classification is Classify's answer.  RetryAfter is zero for outcomes
// that do not rest an account.  NoSwitch asks the caller to return the
// refusal without trying another account (queue full, client cancelled).
type Classification struct {
	Outcome     Outcome
	Code        int
	RetryAfter  time.Duration
	Reason      string
	NoSwitch    bool
	NoPenalty   bool
	ModelOnly   bool
	Permanent   bool
	DailyQuota  bool
	RequestRate bool
}

// Observation carries facts the HTTP answer does not.  CredentialIssuedAt
// is Unix milliseconds of the credential that was used.  A zero value is
// deliberately not treated as a fresh credential.
type Observation struct {
	CredentialIssuedAt int64
	CredFingerprint    string
	Source             string
	RetryAfter         time.Duration
	Code               int
	Reason             string
	Model              string
	Egress             string
	// StartedAt is when the request was sent.  A success that began before
	// the newest failure on the same account/model must not clear it.
	StartedAt time.Time
}

// Account is the minimum identity the admission gate needs.
type Account struct {
	UID    string
	Realm  string // "cn" or "global"
	Egress string // stable proxy id/url; empty means unknown
}

// Limits are per account.  Zero values select the realm defaults:
// cn=3, global=2, queue=30s.  MaxRPM and MaxTPM zero mean unlimited.
type Limits struct {
	MaxInFlight int           `json:"maxInFlight,omitempty"`
	MaxRPM      int           `json:"maxRPM,omitempty"`
	MaxTPM      int           `json:"maxTPM,omitempty"`
	Queue       time.Duration `json:"queue,omitempty"`
}

// Headers is the small slice of http.Header Classify reads.  It is a
// separate type so callers can pass nil or a synthetic map in tests.
type Headers http.Header

// Clock is passed explicitly to the deterministic functions.  A nil time
// means time.Now().UTC().
func at(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

func accountKey(realm, uid string) string {
	if realm == "" {
		realm = "cn"
	}
	return realm + ":" + uid
}

// AccountKey is the stable key used by the persisted ledger and the
// in-memory traffic pacer for one account.
func AccountKey(realm, uid string) string { return accountKey(realm, uid) }

func modelKey(realm, uid, model string) string {
	return accountKey(realm, uid) + "|" + model
}

func scopeKey(realm, egress string) string {
	if realm == "" {
		realm = "cn"
	}
	if egress == "" {
		egress = "direct"
	}
	return realm + "\x00" + egress
}

func ptrTime(t time.Time) *time.Time { return &t }

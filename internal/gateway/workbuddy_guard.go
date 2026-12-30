package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yetone/magpie/internal/provider"
	"github.com/yetone/magpie/internal/settings"
	"github.com/yetone/magpie/internal/wbguard"
)

// workBuddyGuardState is lazy so tests and installations that never send a
// WorkBuddy request do not create a ledger file.
type workBuddyGuardState struct {
	once sync.Once
	g    *wbguard.Guard
	err  error
}

func workBuddyRealm(p provider.Provider) string {
	if p.ID == provider.WorkBuddyAIID || strings.EqualFold(p.PluginProvider(), provider.WorkBuddyAIID) {
		return "global"
	}
	return "cn"
}

// workBuddyGuard opens ~/.config/magpie/workbuddy-health.json.  A corrupt
// ledger is reported, never overwritten.  MAGPIE_WBGUARD=off is an explicit
// operator escape hatch; the default is on for WorkBuddy requests only.
func (s *Server) workBuddyGuard() (*wbguard.Guard, error) {
	s.wbguard.once.Do(func() {
		if strings.EqualFold(strings.TrimSpace(os.Getenv("MAGPIE_WBGUARD")), "off") {
			return
		}
		path := filepath.Join(filepath.Dir(provider.Path()), "workbuddy-health.json")
		g, err := wbguard.Open(path)
		if err != nil {
			s.wbguard.err = err
			return
		}
		// The shared egress pool: magpie's own saved proxy first (so all
		// requests use the dedicated kernel, not the system proxy), plus
		// any WorkBuddy proxy settings in providers.json.  Accounts share
		// the pool; no one pins an exit and no capacity ceiling applies.
		// Direct is available only when the pool is empty and the operator
		// explicitly opts in (MAGPIE_WB_ALLOW_DIRECT=1).
		var pool []wbguard.EgressEndpoint
		if ps, e := provider.Stored(); e == nil {
			pool = workBuddyEgressPool(settings.Ref().Proxy, ps)
		}
		allowDirect := strings.TrimSpace(os.Getenv("MAGPIE_WB_ALLOW_DIRECT")) == "1"
		if err := g.SetEgressPool(pool, allowDirect); err != nil {
			s.wbguard.err = err
			return
		}
		s.wbguard.g = g
	})
	return s.wbguard.g, s.wbguard.err
}

// workBuddyEgressPool builds the shared egress pool from magpie's global
// proxy and the WorkBuddy providers' saved proxies.  Stored providers have
// no Account (Account is json:"-"), so isWorkBuddy cannot be used here:
// match the WorkBuddy provider IDs directly.
func workBuddyEgressPool(global string, ps []provider.Provider) []wbguard.EgressEndpoint {
	var pool []wbguard.EgressEndpoint
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || strings.EqualFold(v, "direct") || seen[v] {
			return
		}
		seen[v] = true
		pool = append(pool, wbguard.EgressEndpoint{URL: v})
	}
	add(global)
	for _, p := range ps {
		if p.ID != "workbuddy" && p.ID != provider.WorkBuddyAIID {
			continue
		}
		add(p.Proxy)
		for _, v := range p.AccountProxies {
			add(v)
		}
	}
	return pool
}

func wbguardEnvInt(name string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(os.Getenv(name)))
	if n < 0 {
		return 0
	}
	return n
}

// forwardOnce is the guarded entrance used by forward and its retries.
func (s *Server) forwardOnce(ctx context.Context, p provider.Provider, to provider.Protocol, path string, body []byte, in http.Header) (*http.Response, error) {
	if !isWorkBuddy(p) || p.Account == nil || strings.TrimSpace(p.Account.User) == "" {
		return s.forwardOnceUpstream(ctx, p, to, path, body, in)
	}
	g, err := s.workBuddyGuard()
	if err != nil {
		return wbguardLocalRefusal(http.StatusServiceUnavailable, "ledger unavailable: "+err.Error(), 5*time.Second), nil
	}
	if g == nil {
		return s.forwardOnceUpstream(ctx, p, to, path, body, in)
	}

	uid, realm := p.Account.User, workBuddyRealm(p)
	model := wbguardRequestModel(body)
	now := time.Now()
	credAt, credFP := p.WorkBuddyCredentialStamp()
	if credAt > 0 || credFP != "" {
		// Signing in again (or a successful refresh) replaces the revoked
		// credential.  Lift its 12153 exclusion before Select, so the
		// account is admitted on this request instead of staying excluded
		// until someone clears the ledger by hand.
		g.ReconcileCredential(realm, uid, credAt, credFP)
	}
	binding, berr := g.BindEgress(realm, uid, now)
	if berr != nil {
		// A dead or missing exit pauses this account.  It is not an account
		// fault, so nothing is recorded against its credential.
		return wbguardLocalRefusal(http.StatusTooManyRequests, berr.Error(), 30*time.Second), nil
	}
	acct := wbguard.Account{UID: uid, Realm: realm, Egress: binding.URL}
	choice := g.Select([]wbguard.Account{acct}, model, now)
	if !choice.Allowed {
		wait := choice.RetryAfter
		if wait <= 0 {
			wait = 5 * time.Second
		}
		why := choice.Reason
		if why == "" {
			why = "cooling"
		}
		return wbguardLocalRefusal(http.StatusTooManyRequests, "workbuddy guard: "+why, wait), nil
	}

	inflight := 3
	if realm == "global" {
		inflight = 2
	}
	if n := wbguardEnvInt("MAGPIE_WB_MAX_INFLIGHT_" + strings.ToUpper(realm)); n > 0 {
		inflight = n
	}
	rpm := p.MaxRPM
	if n := wbguardEnvInt("MAGPIE_WB_MAX_RPM"); n > 0 {
		rpm = n
	}
	g.SetLimits(wbguard.AccountKey(realm, uid), wbguard.Limits{
		MaxInFlight: inflight, MaxRPM: rpm, MaxTPM: wbguardEnvInt("MAGPIE_WB_MAX_TPM"), Queue: 30 * time.Second,
	})
	release, aerr := g.Acquire(ctx, wbguard.AccountKey(realm, uid), len(body)/4+1)
	if aerr != nil {
		if errors.Is(aerr, context.Canceled) || errors.Is(aerr, context.DeadlineExceeded) {
			return nil, aerr
		}
		return wbguardLocalRefusal(http.StatusTooManyRequests, "workbuddy guard: queue busy", 5*time.Second), nil
	}

	// Force the request's own transport choice to the pinned exit.  A
	// binding with an empty URL is direct only when the pool was empty and
	// the operator's compatibility default allowed it.
	exit := binding.URL
	if exit == "" {
		exit = "direct"
	}
	p.Proxy = exit
	p.AccountProxies = map[string]string{strings.ToLower(strings.TrimSpace(uid)): exit}

	started := time.Now()
	res, ferr := s.forwardOnceUpstream(ctx, p, to, path, body, in)
	ended := time.Now()
	c := wbguard.Classification{Outcome: wbguard.OutcomeFailed, Code: 0, RetryAfter: 60 * time.Second, Reason: "transport failure"}
	var hdr http.Header
	var errBody []byte
	status := 0
	if ferr != nil {
		errBody = []byte(ferr.Error())
	} else if res != nil {
		status, hdr = res.StatusCode, res.Header
		if status < 200 || status >= 300 {
			if res.Body != nil {
				errBody, _ = io.ReadAll(res.Body)
				_ = res.Body.Close()
				res.Body = io.NopCloser(bytes.NewReader(errBody))
			}
			c = wbguard.Classify(status, hdr, errBody, ended)
		} else {
			c = wbguard.Classify(status, hdr, nil, ended)
		}
	} else {
		c = wbguard.Classify(0, nil, errBody, ended)
	}
	if ferr != nil {
		c = wbguard.Classify(0, nil, errBody, ended)
	}
	obs := wbguard.Observation{Source: "chat", Model: model, Egress: binding.URL, StartedAt: started,
		CredentialIssuedAt: credAt, CredFingerprint: credFP}
	switch {
	case ferr != nil && (ctx.Err() != nil || errors.Is(ferr, context.Canceled) || errors.Is(ferr, context.DeadlineExceeded)):
		// Client cancellation is not an upstream outcome.
	case ferr != nil && binding.URL != "" && binding.URL != "direct" && g.EgressCount() > 1:
		// With multiple exits, pause only the failed one; never turn a
		// transport failure into an account penalty.  With a single shared
		// local kernel, node failover is the kernel's job, not the guard's.
		_ = g.SetEgressHealth(binding.URL, false, ended)
	default:
		if g.EgressCount() > 1 && binding.URL != "" {
			if _, down := g.EgressDownSince(binding.URL); down {
				_ = g.SetEgressHealth(binding.URL, true, ended)
			}
		}
		// A refresh during the request may have replaced the token: record
		// the credential that actually answered, so its issued-at can lift
		// a stale exclusion in the same step.
		if at2, fp2 := p.WorkBuddyCredentialStamp(); at2 > 0 || fp2 != "" {
			if at2 > obs.CredentialIssuedAt {
				obs.CredentialIssuedAt = at2
			}
			if fp2 != "" {
				obs.CredFingerprint = fp2
			}
		}
		_, _ = g.Record(uid, realm, binding.URL, model, c, obs, ended)
	}

	if ferr != nil || res == nil || res.Body == nil {
		release()
		return res, ferr
	}
	res.Body = &wbguardReleaseBody{ReadCloser: res.Body, release: release}
	return res, nil
}

// requestModel reads the model without requiring a valid whole JSON body;
// malformed bodies still reach the upstream and are classified there.
func wbguardRequestModel(body []byte) string {
	const key = `"model"`
	i := bytes.Index(body, []byte(key))
	if i < 0 {
		return ""
	}
	rest := bytes.TrimSpace(body[i+len(key):])
	if len(rest) == 0 || rest[0] != ':' {
		return ""
	}
	rest = bytes.TrimSpace(rest[1:])
	if len(rest) == 0 || rest[0] != '"' {
		return ""
	}
	j := 1
	for j < len(rest) {
		if rest[j] == '\\' {
			j += 2
			continue
		}
		if rest[j] == '"' {
			return string(rest[1:j])
		}
		j++
	}
	return ""
}

func wbguardLocalRefusal(status int, why string, wait time.Duration) *http.Response {
	if wait < time.Second {
		wait = time.Second
	}
	secs := int(math.Ceil(wait.Seconds()))
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	h.Set("Retry-After", strconv.Itoa(secs))
	h.Set("X-Magpie-WBGuard", "local")
	body := fmt.Sprintf(`{"code":14003,"msg":%q,"error":{"message":%q}}`, why, why)
	return &http.Response{StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)), Header: h,
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}

// wbguardIsolateCacheKey namespaces a prompt cache key by the account that
// serves the request and by its account-specific conversation id.  Bodies
// without the field are left byte-for-byte untouched.  RawMessage keeps
// every other top-level value intact.
func wbguardIsolateCacheKey(body []byte, realm, uid, conversation string) []byte {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return body
	}
	raw, ok := top["prompt_cache_key"]
	if !ok {
		return body
	}
	var old string
	if json.Unmarshal(raw, &old) != nil {
		old = string(raw)
	}
	sum := sha256.Sum256([]byte(realm + "\x00" + uid + "\x00" + conversation + "\x00" + old))
	top["prompt_cache_key"], _ = json.Marshal("wbg-" + hex.EncodeToString(sum[:16]))
	out, err := json.Marshal(top)
	if err != nil {
		return body
	}
	return out
}

// wbguardPrepareIdentity runs immediately before the body is put on the
// wire.  The WorkBuddy plugin would otherwise mint one conversation id for
// every account from the harness session, allowing a switched account to
// inherit the previous account's routing/cache identity.
func (s *Server) wbguardPrepareIdentity(p provider.Provider, req *http.Request, body []byte) []byte {
	if !isWorkBuddy(p) || p.Account == nil || strings.TrimSpace(p.Account.User) == "" {
		return body
	}
	g, err := s.workBuddyGuard()
	if err != nil || g == nil {
		return body
	}
	realm, uid := workBuddyRealm(p), p.Account.User
	conversation := req.Header.Get(provider.ConversationHeader)
	if conversation == "" {
		conversation = req.Header.Get("X-Session-Id")
	}
	if conversation != "" {
		if id, _ := g.ConversationIDFor(realm, uid, conversation, time.Now()); id != "" {
			req.Header.Set("X-Conversation-ID", id)
		}
	}
	return wbguardIsolateCacheKey(body, realm, uid, conversation)
}

type wbguardReleaseBody struct {
	io.ReadCloser
	once    sync.Once
	release func()
}

func (b *wbguardReleaseBody) done() {
	b.once.Do(func() {
		if b.release != nil {
			b.release()
		}
	})
}

func (b *wbguardReleaseBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.done()
	}
	return n, err
}

func (b *wbguardReleaseBody) Close() error {
	err := b.ReadCloser.Close()
	b.done()
	return err
}

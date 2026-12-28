package wbguard

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultRateLimit    = 30 * time.Minute
	defaultRequestRate  = 20 * time.Second
	defaultGatewayAuth  = 60 * time.Second
	defaultUnavailable  = 60 * time.Second
	defaultAccountFault = SoftBase
	defaultModelBusy    = 6 * time.Hour
	defaultModelLimit   = 30 * time.Second
)

var resetAtPattern = regexp.MustCompile(`(?i)(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\s*(?:UTC\+8)?\s*重置`)

// Classify maps one upstream answer to a WorkBuddy outcome.  It errs on
// the side of not blaming an account: only WorkBuddy's own conclusive
// codes may quarantine a credential or open the account-level hold.
func Classify(status int, header http.Header, body []byte, now time.Time) Classification {
	now = at(now)
	if status >= 200 && status < 300 {
		return Classification{Outcome: OutcomeOK}
	}
	text := string(body)
	lower := strings.ToLower(text)
	code := vendorCode(body)
	msg := strings.ToLower(vendorMessage(body))
	all := msg + " " + lower

	// A cancelled caller is not the vendor refusing the account.
	if status == 499 || strings.Contains(all, "context canceled") || strings.Contains(all, "context cancelled") ||
		strings.Contains(all, "client disconnected") || strings.Contains(all, "client closed request") {
		return Classification{Outcome: OutcomeIgnored, Code: code, Reason: "client cancelled", NoSwitch: true, NoPenalty: true}
	}
	// These codes are about this request's prompt or shape.  They must
	// reach the client unchanged and must not rest or switch an account.
	switch code {
	case 11115:
		return Classification{Outcome: OutcomeContextOverflow, Code: code, Reason: "context overflow", NoSwitch: true, NoPenalty: true}
	case 11101:
		return Classification{Outcome: OutcomeClientError, Code: code, Reason: "request parse error", NoSwitch: true, NoPenalty: true}
	case 11128:
		return Classification{Outcome: OutcomeContentPolicy, Code: code, Reason: "content policy", NoSwitch: true, NoPenalty: true}
	case 6020, 6021:
		return Classification{Outcome: OutcomeIgnored, Code: code, Reason: "queue/capacity notice", NoSwitch: true, NoPenalty: true}
	case 6022:
		// Capacity notice: move to another account, but do not blame
		// this one for the vendor being full.
		return Classification{Outcome: OutcomeIgnored, Code: code, Reason: "upstream capacity; try another account", NoPenalty: true}
	}
	if code == 12153 || strings.Contains(lower, "invalid_grant") || strings.Contains(lower, "refresh token revoked") ||
		strings.Contains(lower, "offline user session") {
		return Classification{Outcome: OutcomeCredentialRejected, Code: 12153, Reason: "credential revoked", NoPenalty: false}
	}
	if code == 11140 {
		if strings.Contains(msg, "rate-limiting") || strings.Contains(msg, "rate limiting") || strings.Contains(msg, "too many requests") {
			return Classification{Outcome: OutcomeRateLimited, Code: code, RetryAfter: defaultRateLimit, Reason: "11140 rate-limiting"}
		}
		if strings.Contains(msg, "账号存在异常") || strings.Contains(msg, "已被限制") || strings.Contains(msg, "unusual activity") ||
			strings.Contains(msg, "account restricted") || strings.Contains(msg, "account has been restricted") || strings.Contains(msg, "abnormal") {
			return Classification{Outcome: OutcomeAccountRestricted, Code: code, Reason: "11140 account restricted"}
		}
		if strings.Contains(msg, "内容未通过安全审核") || strings.Contains(msg, "content policy") || strings.Contains(msg, "request illegal") ||
			strings.Contains(msg, "safety") || strings.Contains(msg, "敏感") || strings.Contains(msg, "违规") {
			return Classification{Outcome: OutcomeContentPolicy, Code: code, Reason: "11140 content policy", NoSwitch: true, NoPenalty: true}
		}
		// 11140 without WorkBuddy's account wording is not enough to
		// quarantine: treat it as a short rate limit and let a repeated
		// account-worded answer classify it properly.
		return Classification{Outcome: OutcomeRateLimited, Code: code, RetryAfter: defaultRateLimit, Reason: "11140 unspecified"}
	}
	if code == 11102 {
		return Classification{Outcome: OutcomeModelBusy, Code: code, RetryAfter: defaultModelBusy, Reason: "model busy", ModelOnly: true}
	}
	if code == 11158 {
		return Classification{Outcome: OutcomeModelDisabled, Code: code, Reason: "model disabled", ModelOnly: true, Permanent: true}
	}
	if status == 402 || code == 14018 || code == 14001 || code == 14002 || code == 14012 || code == 14013 ||
		code == 14014 || code == 14019 ||
		strings.Contains(lower, "credits exhausted") || strings.Contains(lower, "insufficient credit") ||
		strings.Contains(lower, "额度已用尽") || strings.Contains(lower, "积分不足") || strings.Contains(lower, "余额不足") {
		d := defaultRateLimit
		if reset := resetFromText(text, now); !reset.IsZero() {
			d = clampDuration(reset.Sub(now), 90*time.Second, 90*time.Minute)
		}
		return Classification{Outcome: OutcomeOutOfCredit, Code: code, RetryAfter: d, Reason: "out of credit"}
	}
	if code >= 6000 && code <= 6008 {
		// These are model-level quotas/limits.  Resting the whole account
		// would throw away its access to every other model.
		if code == 6004 || code == 6008 {
			d := defaultRateLimit
			if reset := resetFromText(text, now); !reset.IsZero() {
				d = clampDuration(reset.Sub(now), 90*time.Second, 90*time.Minute)
			}
			return Classification{Outcome: OutcomeRateLimited, Code: code, RetryAfter: d, Reason: "daily model quota", ModelOnly: true, DailyQuota: true}
		}
		d := retryAfter(header, now)
		if reset := resetFromText(text, now); !reset.IsZero() {
			d = reset.Sub(now)
		}
		if d <= 0 {
			d = defaultModelLimit
		}
		return Classification{Outcome: OutcomeRequestRate, Code: code, RetryAfter: d, Reason: "model rate limit", ModelOnly: true, RequestRate: true}
	}
	if code == 14024 {
		d := retryAfter(header, now)
		if reset := resetFromText(text, now); !reset.IsZero() {
			d = reset.Sub(now)
		}
		return Classification{Outcome: OutcomeRateLimited, Code: code, RetryAfter: d, Reason: "model quota", ModelOnly: true}
	}
	if code == 10105 {
		return Classification{Outcome: OutcomeRateLimited, Code: code, RetryAfter: 60 * time.Second, Reason: "too many sessions"}
	}
	if code == 14015 || code == 14016 || code == 14017 {
		return Classification{Outcome: OutcomeAccountFault, Code: code, RetryAfter: defaultAccountFault, Reason: "account fault"}
	}
	if code == 14003 {
		return Classification{Outcome: OutcomeRequestRate, Code: code, RetryAfter: defaultRequestRate, Reason: "request rate", RequestRate: true}
	}
	if isWAFBlock(status, body, header) {
		return Classification{Outcome: OutcomeWAFBlocked, Code: code, RetryAfter: 30 * time.Minute, Reason: "edge WAF 403"}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		if isGatewayEdgeAuth(status, lower) {
			return Classification{Outcome: OutcomeGatewayAuth, Code: code, RetryAfter: defaultGatewayAuth, Reason: "gateway edge auth"}
		}
		// A bare 401 from WorkBuddy is not proof that its refresh token
		// is revoked.  Only 12153/invalid_grant is conclusive.
		return Classification{Outcome: OutcomeGatewayAuth, Code: code, RetryAfter: defaultGatewayAuth, Reason: "unclassified auth refusal"}
	}
	if status == http.StatusTooManyRequests {
		d := retryAfter(header, now)
		if d <= 0 {
			if reset := resetFromText(text, now); !reset.IsZero() {
				d = reset.Sub(now)
			}
		}
		if d <= 0 {
			d = defaultRateLimit
		}
		d = clampDuration(d, 90*time.Second, 90*time.Minute)
		return Classification{Outcome: OutcomeRateLimited, Code: code, RetryAfter: d, Reason: "http 429"}
	}
	if status >= 500 {
		return Classification{Outcome: OutcomeUnavailable, Code: code, RetryAfter: defaultUnavailable, Reason: "upstream 5xx"}
	}
	if status == http.StatusNotFound {
		return Classification{Outcome: OutcomeFailed, Code: code, RetryAfter: defaultUnavailable, Reason: "upstream 404"}
	}
	if status == 0 {
		return Classification{Outcome: OutcomeFailed, Code: code, RetryAfter: defaultUnavailable, Reason: "transport failure"}
	}
	return Classification{Outcome: OutcomeClientError, Code: code, Reason: "client/request error", NoSwitch: true, NoPenalty: true}
}

func isGatewayEdgeAuth(status int, lower string) bool {
	if status != 401 && status != 403 {
		return false
	}
	return strings.Contains(lower, "<html") || strings.Contains(lower, "openresty") || strings.Contains(lower, "apisix") ||
		strings.Contains(lower, "authorization required") || strings.Contains(lower, "<!doctype html")
}

func isWAFBlock(status int, body []byte, h http.Header) bool {
	if status != 403 {
		return false
	}
	if h != nil {
		for k, vs := range h {
			kl := strings.ToLower(k)
			if kl == "server" {
				for _, v := range vs {
					if strings.Contains(strings.ToLower(v), "openresty") || strings.Contains(strings.ToLower(v), "tengine") {
						return strings.Contains(strings.ToLower(string(body)), "waf") || strings.Contains(strings.ToLower(string(body)), "forbidden")
					}
				}
			}
			if strings.Contains(kl, "waf") || strings.Contains(kl, "sec") && strings.Contains(strings.ToLower(strings.Join(vs, " ")), "block") {
				return true
			}
		}
	}
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, "waf") || strings.Contains(lower, "web application firewall") ||
		strings.Contains(lower, "request blocked") || strings.Contains(lower, "访问被拒绝")
}

func vendorCode(body []byte) int {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return 0
	}
	for _, v := range []any{m["code"], m["internal_code"], m["errno"], nested(m, "data", "code"), nested(m, "error", "code"), nested(m, "error", "internal_code")} {
		if n := intOf(v); n != 0 {
			return n
		}
	}
	return 0
}

func vendorMessage(body []byte) string {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return string(body)
	}
	for _, v := range []any{m["msg"], m["message"], nested(m, "error", "message"), nested(m, "data", "msg"), nested(m, "data", "message"), m["error"]} {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return string(body)
}

func nested(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func intOf(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	}
	return 0
}

func retryAfter(h http.Header, now time.Time) time.Duration {
	if h == nil {
		return 0
	}
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return t.Sub(now)
	}
	return 0
}

func resetFromText(text string, now time.Time) time.Time {
	m := resetAtPattern.FindStringSubmatch(text)
	if len(m) != 2 {
		return time.Time{}
	}
	loc := time.FixedZone("UTC+8", 8*3600)
	for _, layout := range []string{"2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
		if t, err := time.ParseInLocation(layout, m[1], loc); err == nil && t.After(now) {
			return t
		}
	}
	return time.Time{}
}

func clampDuration(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}

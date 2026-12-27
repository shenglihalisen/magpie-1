package provider

import (
	"strings"
	"testing"
)

func TestWorkBuddyClientHeadersMatchClientShape(t *testing.T) {
	h := map[string]string{
		"accept":                       "*/*",
		"accept-encoding":              "gzip, deflate",
		"accept-language":              "zh-CN",
		"authorization":                "Bearer secret",
		"connection":                   "keep-alive",
		"content-length":               "123",
		"content-type":                 "application/json",
		"sec-fetch-mode":               "cors",
		"user-agent":                   "opencode/1.0",
		"x-bili-hop":                   "1",
		"x-bili-plugin":                "workbuddy",
		"x-bili-plugin-conversation":   "session-abc",
		"x-bili-plugin-model":          "deepseek-v4.1-flash",
		"x-bili-plugin-purpose":        "chat",
		"x-bili-plugin-context-window": "1",
		"x-bili-tunnel":                "1",
		"x-session-id":                 "session-abc",
		"x-stainless-retry-count":      "7",
	}

	workBuddyClientHeaders(h, "session-abc")

	for k := range h {
		if strings.HasPrefix(k, "x-bili-") || k == "accept-encoding" || k == "accept-language" ||
			k == "sec-fetch-mode" || k == "x-session-id" {
			t.Errorf("harness header kept: %s", k)
		}
	}
	if h["authorization"] != "Bearer secret" || h["content-type"] != "application/json" {
		t.Error("plugin-owned or ordinary request headers were changed")
	}
	want := map[string]string{
		"user-agent":                  "WorkBuddy/5.13.2 WorkBuddy/5.13.2 CLI/2.185.0",
		"accept":                      "application/json",
		"x-client-platform":           "windows",
		"x-client-product":            "WorkBuddy",
		"x-client-version":            "5.13.2",
		"x-agent-core":                "agent-cli",
		"x-agent-purpose":             "conversation",
		"x-agent-runtime":             "local-agent",
		"x-agent-type":                "main",
		"x-feature-module":            "local-task",
		"x-ide-name":                  "WorkBuddy",
		"x-ide-type":                  "WorkBuddy",
		"x-ide-version":               "5.13.2",
		"x-product":                   "SaaS",
		"x-stainless-arch":            "x64",
		"x-stainless-lang":            "js",
		"x-stainless-os":              "Windows",
		"x-stainless-package-version": "7.39.0",
		"x-stainless-retry-count":     "0",
		"x-stainless-runtime":         "node",
		"x-stainless-runtime-version": "v22.21.1",
	}
	for k, v := range want {
		if h[k] != v {
			t.Errorf("%s = %q, want %q", k, h[k], v)
		}
	}
	if _, ok := h["x-stainless-timeout"]; ok {
		t.Error("x-stainless-timeout is not in the captured WorkBuddy request")
	}

	for _, k := range []string{"x-conversation-id", "x-conversation-message-id", "x-conversation-request-id", "x-request-id", "x-root-request-id", "x-trace-id"} {
		v := h[k]
		if k == "x-conversation-id" {
			if len(v) != 36 || v[14] != '4' || (v[19] != '8' && v[19] != '9' && v[19] != 'a' && v[19] != 'b') {
				t.Errorf("%s = %q is not a v4 uuid", k, v)
			}
			continue
		}
		if len(v) != 32 || strings.Trim(v, "0123456789abcdef") != "" {
			t.Errorf("%s = %q is not 32 lowercase hex", k, v)
		}
	}
	if h["x-request-id"] != h["x-conversation-message-id"] {
		t.Error("X-Request-Id must equal X-Conversation-Message-Id")
	}
	if h["x-root-request-id"] != h["x-conversation-request-id"] {
		t.Error("X-Root-Request-Id must equal X-Conversation-Request-Id")
	}
	if h["x-trace-id"] != h["x-b3-traceid"] || !strings.HasPrefix(h["traceparent"], "00-"+h["x-trace-id"]+"-"+h["x-b3-spanid"]+"-01") {
		t.Error("trace headers disagree")
	}
	if h["b3"] != h["x-trace-id"]+"-"+h["x-b3-spanid"]+"-1-"+h["x-b3-parentspanid"] {
		t.Error("b3 header disagrees with X-B3 fields")
	}
}

func TestWorkBuddyClientHeaderIDsAcrossTurns(t *testing.T) {
	a := map[string]string{}
	b := map[string]string{}
	workBuddyClientHeaders(a, "session-same")
	workBuddyClientHeaders(b, "session-same")
	if a["x-conversation-id"] != b["x-conversation-id"] {
		t.Error("one session should keep its X-Conversation-Id")
	}
	if a["x-conversation-message-id"] == b["x-conversation-message-id"] || a["x-trace-id"] == b["x-trace-id"] {
		t.Error("per-request ids should be fresh")
	}
	other := map[string]string{}
	workBuddyClientHeaders(other, "session-other")
	if other["x-conversation-id"] == a["x-conversation-id"] {
		t.Error("two sessions got one conversation id")
	}
}

func TestWorkBuddyIsClient(t *testing.T) {
	if !workBuddyIsClient("workbuddy") || !workBuddyIsClient("workbuddy-ai") || workBuddyIsClient("opencode") {
		t.Error("WorkBuddy plugin-id scope is wrong")
	}
}

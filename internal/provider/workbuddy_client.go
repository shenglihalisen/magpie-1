package provider

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// WorkBuddy's desktop client names itself on every model request with the
// headers below. The values are from a WorkBuddy 5.13.2 request captured on
// 2026-12-27 (User-Agent: WorkBuddy/5.13.2 WorkBuddy/5.13.2 CLI/2.185.0).
// The client also carries an OpenAI SDK's X-Stainless-* block and the
// X-Client-* / X-Agent-* / X-IDE-* attribution fields: WorkBuddy counts a
// request without them as no client at all.
const (
	workBuddyClientVersion           = "5.13.2"
	workBuddyCLIVersion              = "2.185.0"
	workBuddyStainlessPackageVersion = "7.39.0"
	workBuddyStainlessRuntimeVersion = "v22.21.1"
	workBuddyClientPlatform          = "windows"
	workBuddyUserAgent               = "WorkBuddy/5.13.2 WorkBuddy/5.13.2 CLI/2.185.0"
)

// workBuddyClientHeaders makes h, the headers pluginFetch is about to hand
// to WorkBuddy's plugin, carry the request shape of WorkBuddy's own desktop
// client instead of the calling harness's.
//
// It adds what the client sends and magpie did not, takes out the harness
// headers an official client never sends, and gives the request the client's
// conversation, message, turn and trace ids. A conversation keeps one
// X-Conversation-Id across its turns; message, request and trace span ids
// are fresh for every request (X-Request-Id equals the message id and
// X-Root-Request-Id equals the conversation-request id, as in the client).
func workBuddyClientHeaders(h map[string]string, session string) {
	for k := range h {
		if strings.HasPrefix(k, "x-bili-") || k == "accept-encoding" || k == "accept-language" ||
			k == "sec-fetch-mode" || k == "x-session-id" {
			delete(h, k)
		}
	}

	conversation := h["x-conversation-id"]
	if conversation == "" {
		conversation = workBuddyConversationID(session)
	}
	message := workBuddyHex(32)
	request := workBuddyHex(32)
	trace := workBuddyHex(32)
	span := workBuddyHex(16)
	parent := workBuddyHex(16)

	h["user-agent"] = workBuddyUserAgent
	h["accept"] = "application/json"
	h["x-client-platform"] = workBuddyClientPlatform
	h["x-client-product"] = "WorkBuddy"
	h["x-client-version"] = workBuddyClientVersion
	h["x-agent-core"] = "agent-cli"
	h["x-agent-purpose"] = "conversation"
	h["x-agent-runtime"] = "local-agent"
	h["x-agent-type"] = "main"
	h["x-feature-module"] = "local-task"
	h["x-ide-name"] = "WorkBuddy"
	h["x-ide-type"] = "WorkBuddy"
	h["x-ide-version"] = workBuddyClientVersion
	h["x-product"] = "SaaS"
	h["x-conversation-id"] = conversation
	h["x-conversation-message-id"] = message
	h["x-conversation-request-id"] = request
	h["x-request-id"] = message
	h["x-root-request-id"] = request
	h["x-trace-id"] = trace
	h["b3"] = trace + "-" + span + "-1-" + parent
	h["x-b3-traceid"] = trace
	h["x-b3-spanid"] = span
	h["x-b3-parentspanid"] = parent
	h["x-b3-sampled"] = "1"
	h["traceparent"] = "00-" + trace + "-" + span + "-01"
	h["x-stainless-arch"] = "x64"
	h["x-stainless-lang"] = "js"
	h["x-stainless-os"] = "Windows"
	h["x-stainless-package-version"] = workBuddyStainlessPackageVersion
	h["x-stainless-retry-count"] = "0"
	h["x-stainless-runtime"] = "node"
	h["x-stainless-runtime-version"] = workBuddyStainlessRuntimeVersion
}

// workBuddyIsClient says whether this is a WorkBuddy plugin provider. Both
// builds' web and desktop clients send the same client shape.
func workBuddyIsClient(providerID string) bool {
	return providerID == "workbuddy" || providerID == WorkBuddyAIID
}

// workBuddyConversationID is the X-Conversation-Id for a magpie session:
// a version 4 UUID, stable for every turn of the session (WorkBuddy routes
// and caches by it). It is derived from the session, so a restarted magpie
// names the same conversation the same.
func workBuddyConversationID(session string) string {
	if session == "" {
		return randomUUID()
	}
	sum := sha256.Sum256([]byte("workbuddy-conversation\x00" + session))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// workBuddyHex is n lowercase hex digits from crypto/rand.
func workBuddyHex(n int) string {
	b := make([]byte, n/2)
	if _, err := rand.Read(b); err != nil {
		return strings.ReplaceAll(randomUUID(), "-", "")[:n]
	}
	return hex.EncodeToString(b)
}

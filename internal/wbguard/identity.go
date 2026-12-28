package wbguard

import (
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"
)

// newUUIDv7 builds an RFC 9562 UUIDv7: 48 bits of Unix milliseconds,
// version 7, variant 10 and 74 random bits.  It is used for every new
// account/conversation pair, so two accounts never share an id even when
// the harness sends them the same session name.
func newUUIDv7(now time.Time) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	ms := uint64(now.UnixMilli())
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// pruneIdentitiesLocked keeps the three most recently used accounts for
// seven days.  Older account records, and conversation ids no longer in
// an account's last-three window, are removed.  Caller holds g.mu.
func (g *Guard) pruneIdentitiesLocked(now time.Time) {
	ids := make([]*AccountID, 0, len(g.st.Identities))
	for _, a := range g.st.Identities {
		if a != nil {
			ids = append(ids, a)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i].LastSeen.After(ids[j].LastSeen) })
	for i, a := range ids {
		if i >= 3 && now.Sub(a.LastSeen) > 7*24*time.Hour {
			delete(g.st.Identities, accountKey(a.Realm, a.UID))
		}
	}
}

// ConversationIDFor returns a stable, account-specific UUIDv7 for one
// client conversation.  A new account/conversation pair gets fresh random
// bits; the id is persisted per account and reused on every turn and after
// restart.  It also records the conversation as the account's latest
// affinity.  The harness's raw conversation name is never sent.
func (g *Guard) ConversationIDFor(realm, uid, conversation string, now time.Time) (string, error) {
	if uid == "" || conversation == "" {
		return "", errors.New("wbguard: uid and conversation are required")
	}
	if realm == "" {
		realm = "cn"
	}
	now = at(now)
	g.mu.Lock()
	defer g.mu.Unlock()
	key := accountKey(realm, uid)
	a := g.st.Identities[key]
	if a == nil {
		a = &AccountID{UID: uid, Realm: realm}
		g.st.Identities[key] = a
	}
	if a.ConversationIDs == nil {
		a.ConversationIDs = map[string]string{}
	}
	id := a.ConversationIDs[conversation]
	if id == "" {
		var err error
		id, err = newUUIDv7(now)
		if err != nil {
			return "", err
		}
		a.ConversationIDs[conversation] = id
	}
	a.LastSeen = now
	a.LastConv = conversation
	a.Recent = slices.DeleteFunc(a.Recent, func(s string) bool { return s == conversation })
	a.Recent = append(a.Recent, conversation)
	if len(a.Recent) > 3 {
		a.Recent = a.Recent[len(a.Recent)-3:]
	}
	g.pruneIdentitiesLocked(now)
	if err := g.persistLocked(); err != nil {
		return id, err
	}
	return id, nil
}

// StickyUID names the account that most recently served conversation in
// realm.  Callers prefer it when it is otherwise admissible, which keeps
// a multi-turn session on one account and preserves its KV prefix.
func (g *Guard) StickyUID(realm, conversation string) (string, bool) {
	if conversation == "" {
		return "", false
	}
	if realm == "" {
		realm = "cn"
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var uid string
	var newest time.Time
	for _, a := range g.st.Identities {
		if a == nil || a.Realm != realm || a.LastConv != conversation {
			continue
		}
		if uid == "" || a.LastSeen.After(newest) {
			uid, newest = a.UID, a.LastSeen
		}
	}
	return uid, uid != ""
}

func (g *Guard) IdentityOf(realm, uid string) (AccountID, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.st.Identities[accountKey(realm, uid)]
	if a == nil {
		return AccountID{}, false
	}
	c := *a
	c.Recent = append([]string(nil), a.Recent...)
	c.ConversationIDs = make(map[string]string, len(a.ConversationIDs))
	for k, v := range a.ConversationIDs {
		c.ConversationIDs[k] = v
	}
	return c, true
}

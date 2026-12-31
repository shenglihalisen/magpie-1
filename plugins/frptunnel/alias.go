package frptunnel

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yetone/magpie/internal/access"
	"github.com/yetone/magpie/internal/provider"
)

// The tunnel never shows an upstream provider name to its clients. Magpie's
// catalog ids are "<provider>/<model>" (e.g. "workbuddy-ai/hy4std"), and the
// provider prefix names the upstream supplier; on the tunnel such a model is
// exposed by its model name alone ("hy4std"). Routing ids ("auto/...",
// "group/...") and bare ids are already free of a provider name and stay as
// they are.

// neutralModelID reports whether a model id carries no upstream provider
// name: a routing id ("auto/...", "group/...") or a bare model name.
func neutralModelID(id string) bool {
	i := strings.IndexByte(id, '/')
	if i < 0 {
		return true
	}
	switch strings.ToLower(id[:i]) {
	case "auto", "group":
		return true
	}
	return false
}

// aliasModelName is the model name alone of a provider-prefixed id
// ("workbuddy-ai/hy4std" -> "hy4std"); other ids are returned as they are.
func aliasModelName(id string) string {
	if i := strings.IndexByte(id, '/'); i >= 0 && !neutralModelID(id) {
		return id[i+1:]
	}
	return id
}

// modelAliasTable maps catalog model ids to the ids a tunnel client sees and
// back. All lookups are case-insensitive, like the gateway's model matching.
type modelAliasTable struct {
	// byReal: lower(real catalog id) -> exposed id (the bare model name for
	// provider-prefixed ids, the id itself for neutral ones).
	byReal map[string]string
	// byAlias: lower(exposed alias) -> real catalog id, only for ids that
	// were renamed (provider-prefixed ones). Neutral ids resolve to
	// themselves without an entry here.
	byAlias map[string]string
	// all holds every real catalog id the table knows, in catalog order.
	all []string
}

// buildAliasTable builds the alias table from the catalog ids. Neutral ids
// are reserved first so no provider model can shadow one; a provider model
// whose bare name is already taken (by a neutral id or an earlier provider's
// model of the same name) gets no alias and is not exposed on the tunnel.
func buildAliasTable(ids []string) *modelAliasTable {
	t := &modelAliasTable{byReal: make(map[string]string, len(ids)), byAlias: make(map[string]string)}
	for _, id := range ids {
		if id == "" || !neutralModelID(id) {
			continue
		}
		lk := strings.ToLower(id)
		if _, seen := t.byReal[lk]; !seen {
			t.byReal[lk] = id
			t.all = append(t.all, id)
		}
	}
	for _, id := range ids {
		if id == "" || neutralModelID(id) {
			continue
		}
		lk := strings.ToLower(id)
		if _, seen := t.byReal[lk]; seen {
			continue
		}
		name := aliasModelName(id)
		if name == "" {
			continue
		}
		lname := strings.ToLower(name)
		if _, clash := t.byReal[lname]; clash {
			continue
		}
		if _, taken := t.byAlias[lname]; taken {
			continue
		}
		t.byAlias[lname] = id
		t.byReal[lk] = name
		t.all = append(t.all, id)
	}
	return t
}

// exposed returns the id a tunnel client sees for a catalog id, with a
// trailing ":suffix" (a reasoning-level variant) carried along. ok is false
// when the id is not a model the tunnel exposes.
func (t *modelAliasTable) exposed(id string) (string, bool) {
	if t == nil || id == "" {
		return id, false
	}
	if a, ok := t.byReal[strings.ToLower(id)]; ok {
		return a, true
	}
	if i := strings.LastIndexByte(id, ':'); i > 0 {
		if a, ok := t.byReal[strings.ToLower(id[:i])]; ok {
			return a + id[i:], true
		}
	}
	if neutralModelID(id) {
		return id, true
	}
	return id, false
}

// resolve maps a model id a tunnel client sent to the real catalog id the
// main gateway takes. ok is false for a provider-prefixed id that is not
// exposed by the tunnel (the raw upstream id, which clients must not use, or
// a model with no alias).
func (t *modelAliasTable) resolve(model string) (real string, ok bool) {
	if model == "" {
		return "", false
	}
	if t != nil {
		if r, hit := t.byAlias[strings.ToLower(model)]; hit {
			return r, true
		}
		// Keep a ":variant" suffix on the real id for routing ids that need
		// no alias ("auto/x:high") and for aliases with one
		// ("hy4std:high" -> "workbuddy-ai/hy4std:high").
		if i := strings.LastIndexByte(model, ':'); i > 0 {
			base, tail := model[:i], model[i:]
			if r, hit := t.byAlias[strings.ToLower(base)]; hit {
				return r + tail, true
			}
			if neutralModelID(base) {
				return model, true
			}
			return "", false
		}
	}
	if neutralModelID(model) {
		return model, true
	}
	return "", false
}

// ids returns the real catalog ids the table knows (for pattern matching).
func (t *modelAliasTable) ids() []string {
	if t == nil {
		return nil
	}
	return append([]string(nil), t.all...)
}

// aliasKeys is byAlias' alias strings, sorted for deterministic expansion.
func (t *modelAliasTable) aliasKeys() []string {
	if t == nil {
		return nil
	}
	out := make([]string, 0, len(t.byAlias))
	for k := range t.byAlias {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// tunnelIdentityModels translates a tunnel key's model patterns into the
// concrete catalog ids the main gateway's access.Identity takes: a pattern
// naming a tunnel alias (e.g. "hy4std") stands for the real catalog id, a
// wildcard ("hy4*", "workbuddy-ai/*", "auto/*") is expanded to the catalog
// ids it matches. Universal wildcards ("*") stay. A pattern matching nothing
// is kept as it is (it matches nothing in the gateway either).
//
// Concrete ids keep the pattern itself out of who.Models, so
// /v1/magpie/limit never echoes a provider-prefixed pattern back.
func tunnelIdentityModels(patterns []string, t *modelAliasTable) []string {
	if len(patterns) == 0 {
		return nil
	}
	out := make([]string, 0, len(patterns))
	seen := make(map[string]bool, len(patterns))
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	aliasKeys := t.aliasKeys()
	reals := t.ids()
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// Universal wildcards already match every real id in the gateway.
		if p == "*" || p == "re:.*" || p == "re:^.*$" {
			add(p)
			continue
		}
		matched := false
		for _, lk := range aliasKeys {
			if access.ModelAllowed([]string{p}, lk) {
				add(t.byAlias[lk])
				matched = true
			}
		}
		for _, real := range reals {
			if access.ModelAllowed([]string{p}, real) {
				add(real)
				matched = true
			}
		}
		if !matched {
			add(p)
		}
	}
	if len(out) == 0 {
		// never hand the gateway an empty identity list: empty means every model
		return append([]string(nil), patterns...)
	}
	return out
}

var (
	aliasMu       sync.Mutex
	aliasCached   *modelAliasTable
	aliasCachedAt time.Time
	aliasTTL      = 15 * time.Second
	aliasSource   = servedModelIDs
)

// servedModelIDs is the catalog source for the alias table: every model id
// the gateway serves (routing groups and provider models).
func servedModelIDs() []string {
	es := provider.Served()
	ids := make([]string, 0, len(es))
	for _, e := range es {
		if e.ID != "" {
			ids = append(ids, e.ID)
		}
	}
	return ids
}

func resetAliasCache() {
	aliasMu.Lock()
	aliasCached, aliasCachedAt = nil, time.Time{}
	aliasMu.Unlock()
}

// aliasTableNow returns the current alias table, rebuilt at most once per
// aliasTTL from the gateway's served catalog.
func aliasTableNow() *modelAliasTable {
	aliasMu.Lock()
	defer aliasMu.Unlock()
	if aliasCached != nil && time.Since(aliasCachedAt) < aliasTTL {
		return aliasCached
	}
	aliasCached = buildAliasTable(aliasSource())
	aliasCachedAt = time.Now()
	return aliasCached
}

// resolveModelPath rewrites the model id in a GET model-path
// ("/v1/models/<id>", "/v1beta/models/<id>[:action]") from a tunnel alias to
// the real catalog id. ok is false when the path names a raw provider id the
// tunnel must refuse.
func resolveModelPath(path string, t *modelAliasTable) (string, bool) {
	var prefix string
	switch {
	case strings.HasPrefix(path, "/v1/models/"):
		prefix = "/v1/models/"
	case strings.HasPrefix(path, "/v1beta/models/"):
		prefix = "/v1beta/models/"
	default:
		return path, true
	}
	rest := strings.TrimPrefix(path, prefix)
	if rest == "" {
		return path, true
	}
	idPart, action := rest, ""
	if i := strings.IndexByte(rest, ':'); i > 0 {
		idPart, action = rest[:i], rest[i:]
	}
	real, ok := t.resolve(idPart)
	if !ok {
		return "", false
	}
	if real == idPart {
		return path, true
	}
	return prefix + real + action, true
}

// replaceBodyModel rewrites the top-level "model" field of a JSON request
// body and returns the new body.
func replaceBodyModel(body []byte, model string) ([]byte, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return body, false
	}
	if _, ok := m["model"]; !ok {
		return body, false
	}
	raw, err := json.Marshal(model)
	if err != nil {
		return body, false
	}
	m["model"] = raw
	out, err := json.Marshal(m)
	if err != nil {
		return body, false
	}
	return out, true
}

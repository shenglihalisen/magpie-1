package pluginrt

import (
	"net/http"
	"sort"
	"strings"
	"sync"
)

// A plugin may serve its own page's HTTP API: MountHTTP gives it a prefix
// (plus framework-level only, no auth of its own — the GUI server only
// answers this computer's same-origin page). It is removed when the plugin
// is disposed.
var (
	httpMu      sync.Mutex
	httpMounted = map[string]http.Handler{}
)

// MountHTTP mounts h at prefix for as long as this plugin is active.
func (c *Ctx) MountHTTP(prefix string, h http.Handler) {
	httpMu.Lock()
	httpMounted[prefix] = h
	httpMu.Unlock()
	c.OnDispose(func() {
		httpMu.Lock()
		delete(httpMounted, prefix)
		httpMu.Unlock()
	})
}

// HTTPHandler serves every mounted plugin HTTP prefix: the longest prefix
// that matches wins. No mount, 404.
func HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpMu.Lock()
		var best string
		var h http.Handler
		for p, x := range httpMounted {
			if strings.HasPrefix(r.URL.Path, p) && len(p) > len(best) {
				best, h = p, x
			}
		}
		httpMu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	})
}

var _ = sort.Strings

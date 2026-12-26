package gui

import (
	"net/http"

	"github.com/yetone/magpie/internal/pluginrt"
)

// frptunnelRoutes serves the FRP tunnel built-in plugin's own page API. The
// plugin mounts itself in pluginrt when active; when it isn't mounted this
// answers 404.
func frptunnelRoutes(mux *http.ServeMux) {
	mux.Handle("/api/frptunnel/", pluginrt.HTTPHandler())
}

package websession

import (
	"embed"
	"html/template"
	"net/http"
	"strings"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
)

//go:embed assets/*
var assets embed.FS

var loginTemplate = template.Must(template.ParseFS(assets, "assets/login.html"))
var staradvsLogoutTemplate = template.Must(template.ParseFS(assets, "assets/staradvs-logout.html"))

// Fixed staging logout confirmations: exact query, label and return origin.
// Never a query-supplied return URL or wildcard audience.
var logoutConsumers = map[string]struct {
	App              issuance.Application
	Label, ReturnURL string
}{
	"app=staradvs":    {issuance.StarAdventures, "Star Adventures", "https://staging.staradvs.shadowops.dpdns.org/"},
	"app=tactical":    {issuance.Tactical, "Tactical ShadowOps", "https://staging.tactical.shadowops.dpdns.org/"},
	"app=bridgesquad": {issuance.BridgeSquad, "Matthias Bridge Squad", "https://staging.bridgesquad.shadowops.dpdns.org/"},
}

func (h *Handler) page(w http.ResponseWriter, r *http.Request) bool {
	var asset, contentType string
	switch r.URL.Path {
	case "/login", "/logout":
	case "/assets/staradvs-logout.js":
		asset, contentType = "assets/staradvs-logout.js", "text/javascript; charset=utf-8"
	case "/assets/login.js":
		asset, contentType = "assets/login.js", "text/javascript; charset=utf-8"
	case "/assets/login.css":
		asset, contentType = "assets/login.css", "text/css; charset=utf-8"
	default:
		return false
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method denied", http.StatusMethodNotAllowed)
		return true
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	if asset != "" {
		data, err := assets.ReadFile(asset)
		if err != nil {
			http.Error(w, "asset unavailable", http.StatusServiceUnavailable)
			return true
		}
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(data)
		return true
	}
	// GET-only confirmation: never revoke a session through navigation.
	// Only an explicitly enabled staging consumer listed in logoutConsumers
	// may use its fixed return route.
	if r.URL.Path == "/logout" {
		consumer, ok := logoutConsumers[r.URL.RawQuery]
		if !ok || h.enabled == nil || !h.enabled[consumer.App] {
			http.Error(w, "application denied", http.StatusBadRequest)
			return true
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = staradvsLogoutTemplate.Execute(w, struct{ Label, Brand, ReturnURL string }{
			Label: consumer.Label, Brand: strings.ToUpper(consumer.Label), ReturnURL: consumer.ReturnURL,
		})
		return true
	}
	query := r.URL.Query()
	if len(query) != 1 || len(query["app"]) != 1 {
		http.Error(w, "application required", http.StatusBadRequest)
		return true
	}
	app := issuance.Application(query.Get("app"))
	var origin string
	for candidate, audience := range consumers {
		if audience == app {
			origin = candidate
		}
	}
	for candidate, audience := range h.registeredOrigins {
		if audience == app {
			origin = candidate
		}
	}
	labels := map[issuance.Application]string{issuance.ChessStudio: "Chess Studio", issuance.Chronicles: "Chronicles", issuance.CKASimulator: "CKA", issuance.Football: "Football of Matthias", issuance.PawnAction: "Pawn Action", issuance.Snooker: "Snooker of Matthias", issuance.StarAdventures: "Star Adventures", issuance.BridgeSquad: "Matthias Bridge Squad", issuance.CyberRadar: "Cyber Radar", issuance.Tactical: "Tactical ShadowOps"}
	if origin == "" || ((h.enabled != nil || app == issuance.CyberRadar || app == issuance.Tactical) && !h.enabled[app]) {
		http.Error(w, "application denied", http.StatusBadRequest)
		return true
	}
	label := labels[app]
	if label == "" {
		label = strings.ReplaceAll(string(app), "-", " ")
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = loginTemplate.Execute(w, struct{ Application, ReturnURL string }{label, origin + "/?shadowops=central"})
	return true
}

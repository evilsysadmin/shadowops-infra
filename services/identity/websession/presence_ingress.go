package websession

import (
	"context"
	"crypto/subtle"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
	"github.com/evilsysadmin/shadowops-infra/services/identity/presence"
)

// The sole pilot consumer is Pawn Action. Never accept browser-supplied
// audience, subject claims or timestamps without the trusted edge proof.
const PresencePath = "/api/identity/presence"

type presenceIngress struct {
	digest  [32]byte
	check   func(context.Context, string, int64, string) (issuance.ApplicationFreshnessEvidence, error)
	tracker *presence.Tracker
	limits  limiter
}

func (h *presenceIngress) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if h == nil || h.check == nil || h.tracker == nil || r.URL.Path != PresencePath || r.TLS == nil || r.Host != stagingHost || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 {
		http.Error(w, "service transport required", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method denied", 405)
		return
	}
	credential, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	digest, valid := consumerDigest(credential)
	if len(r.Header.Values("Authorization")) != 1 || !bearer || !valid || subtle.ConstantTimeCompare(digest[:], h.digest[:]) != 1 {
		failure(w, issuance.ErrDenied)
		return
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(peer) == nil || !h.limits.allow(peer, false, time.Now()) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "request limit", 429)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" || r.URL.RawQuery != "" {
		http.Error(w, "invalid service request", 400)
		return
	}
	var body struct {
		Subject        string `json:"subject"`
		SessionVersion int64  `json:"session_version"`
		TokenJTI       string `json:"token_jti"`
		Phase          string `json:"phase"`
	}
	if !decode(w, r, &body) {
		return
	}
	switch body.Phase {
	case "lobby", "playing", "results":
	default:
		http.Error(w, "invalid phase", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	evidence, err := h.check(ctx, body.Subject, body.SessionVersion, body.TokenJTI)
	if err != nil {
		failure(w, err)
		return
	}
	if evidence.Audience != issuance.PawnAction || evidence.Issuer != StagingOrigin || evidence.Subject != body.Subject || evidence.SessionVersion != body.SessionVersion || evidence.TokenJTI != body.TokenJTI || !evidence.AccountActive || !evidence.SessionActive || !evidence.TokenActive {
		failure(w, issuance.ErrDenied)
		return
	}
	if err := h.tracker.Touch(body.Subject, string(issuance.PawnAction), body.Phase); err != nil {
		http.Error(w, "presence unavailable", 503)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

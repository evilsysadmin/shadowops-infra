package websession

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net"
	"net/http"
	"time"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
	"github.com/evilsysadmin/shadowops-infra/services/identity/revocation"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

const AdminLifecyclePreparePath = "/api/identity/admin/accounts/manage/prepare"
const AdminLifecycleExecutePath = "/api/identity/admin/accounts/manage/execute"

type adminLifecycleHandler struct {
	service *issuance.StagingNativeLifecycle
	browser *Handler
}

// NewStagingAdminLifecycleHandler returns an explicitly opt-in handler for
// both exact paths. It shares the central login limiter and KDF capacity.
// No public runtime mounts the routes until the separate writer is provisioned
// and reviewed; without a mount they remain 404.
func (s *Service) NewStagingAdminLifecycleHandler(ctx context.Context, writer *mongo.Client) (http.Handler, error) {
	if s == nil || s.browser == nil || s.browser.issuer == nil {
		return nil, issuance.ErrDenied
	}
	m, err := issuance.NewStagingNativeLifecycle(ctx, s.browser.issuer, writer)
	if err != nil {
		return nil, err
	}
	return &adminLifecycleHandler{service: m, browser: s.browser}, nil
}

func (h *adminLifecycleHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if h == nil || h.service == nil || h.browser == nil || r.TLS == nil || r.Host != stagingHost ||
		(r.URL.Path != AdminLifecyclePreparePath && r.URL.Path != AdminLifecycleExecutePath) {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method denied", http.StatusMethodNotAllowed)
		return
	}
	if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != StagingOrigin ||
		r.Header.Get("Sec-Fetch-Site") == "cross-site" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" {
		http.Error(w, "request denied", http.StatusForbidden)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" {
		http.Error(w, "JSON required", http.StatusUnsupportedMediaType)
		return
	}
	execute := r.URL.Path == AdminLifecycleExecutePath
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(peer) == nil || !h.browser.limits.allow(peer, execute, time.Now()) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "request limit", http.StatusTooManyRequests)
		return
	}
	handle, ok := readCookie(r)
	if !ok {
		failure(w, issuance.ErrDenied)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if execute {
		var body struct {
			Challenge    string `json:"challenge"`
			Confirmation string `json:"confirmation"`
			Password     string `json:"password"`
		}
		if !decode(w, r, &body) {
			return
		}
		select {
		case h.browser.kdf <- struct{}{}:
			defer func() { <-h.browser.kdf }()
		default:
			w.Header().Set("Retry-After", "60")
			http.Error(w, "request limit", http.StatusTooManyRequests)
			return
		}
		err := h.service.Execute(ctx, handle, body.Challenge, body.Confirmation, body.Password)
		if err != nil {
			lifecycleFailure(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var body struct {
		Subject string                     `json:"subject"`
		Action  revocation.LifecycleAction `json:"action"`
	}
	if !decode(w, r, &body) {
		return
	}
	preview, err := h.service.Prepare(ctx, handle, body.Subject, body.Action)
	if err != nil {
		lifecycleFailure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(preview)
}

func lifecycleFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, issuance.ErrLifecycleConflict) {
		http.Error(w, "account lifecycle conflict", http.StatusConflict)
		return
	}
	failure(w, err)
}

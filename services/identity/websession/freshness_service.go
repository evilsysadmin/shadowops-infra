package websession

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
	"github.com/evilsysadmin/shadowops-infra/services/identity/presence"
)

const FreshnessPath = "/api/identity/freshness"

// ConsumerCredentials are independent 256-bit soc1_ secrets, provisioned by a
// trusted operator per application. They are not signing keys, user passwords,
// cookies or access tokens. Values never come from a browser or request body.
type ConsumerCredentials map[issuance.Application]string

type Service struct {
	browser  *Handler
	checkers map[[32]byte]*issuance.StagingAppFreshness
	limits   limiter
	presence *presenceIngress
}

// NewStagingServiceHandler enables the browser flow and an authenticated
// server-to-server freshness endpoint. An explicit nonempty credential map is
// required. Each credential is bound to one audience at construction; only a
// digest remains in the handler, and duplicate/cross-audience secrets fail.
// This does not provision credentials, change a consumer or deploy a listener.
func NewStagingServiceHandler(ctx context.Context, issuer *issuance.Issuer, seed []byte, credentials ConsumerCredentials) (*Service, error) {
	return NewStagingServiceHandlerWithRegisteredOrigins(ctx, issuer, seed, credentials, nil)
}

// RegisteredOrigins is private operator configuration, not an HTTP input.
// Every added origin must have one matching independent configured proof.
type RegisteredOrigins map[issuance.Application]string

const MaxStagingConsumers = 25

func registeredBindings(credentials ConsumerCredentials, origins RegisteredOrigins) (map[issuance.Application]issuance.RegisteredStagingApplication, error) {
	if len(credentials) == 0 || len(credentials) > MaxStagingConsumers || len(origins) > len(credentials) {
		return nil, issuance.ErrDenied
	}
	legacy := make(map[issuance.Application]bool)
	for _, app := range consumers {
		legacy[app] = true
	}
	bindings := make(map[issuance.Application]issuance.RegisteredStagingApplication)
	seenOrigins := make(map[string]bool)
	for app, origin := range origins {
		_, collision := consumers[origin]
		if legacy[app] || collision || seenOrigins[origin] || credentials[app] == "" {
			return nil, issuance.ErrDenied
		}
		binding, err := issuance.NewRegisteredStagingApplication(app, origin)
		if err != nil {
			return nil, err
		}
		bindings[app] = binding
		seenOrigins[origin] = true
	}
	seenProofs := make(map[[32]byte]bool)
	for app, credential := range credentials {
		digest, valid := consumerDigest(credential)
		_, registered := bindings[app]
		if !valid || seenProofs[digest] || (!legacy[app] && !registered) {
			return nil, issuance.ErrDenied
		}
		seenProofs[digest] = true
	}
	return bindings, nil
}

func ValidateStagingConsumers(credentials ConsumerCredentials, origins RegisteredOrigins) error {
	_, err := registeredBindings(credentials, origins)
	return err
}

func NewStagingServiceHandlerWithRegisteredOrigins(ctx context.Context, issuer *issuance.Issuer, seed []byte, credentials ConsumerCredentials, origins RegisteredOrigins, invitation ...RegistrationInvite) (*Service, error) {
	bindings, err := registeredBindings(credentials, origins)
	if err != nil {
		return nil, err
	}
	s := &Service{checkers: make(map[[32]byte]*issuance.StagingAppFreshness)}
	for app, credential := range credentials {
		digest, _ := consumerDigest(credential)
		var checker *issuance.StagingAppFreshness
		if registration, ok := bindings[app]; ok {
			checker, err = issuance.NewRegisteredStagingAppFreshness(issuer, registration)
		} else {
			checker, err = issuance.NewStagingAppFreshness(issuer, app)
		}
		if err != nil {
			return nil, issuance.ErrDenied
		}
		s.checkers[digest] = checker
		if app == issuance.PawnAction {
			tracker, err := presence.New()
			if err != nil {
				return nil, issuance.ErrStore
			}
			s.presence = &presenceIngress{digest: digest, check: checker.Check, tracker: tracker}
		}
	}
	s.browser, err = NewStagingBrowserHandler(ctx, issuer, seed, invitation...)
	if err != nil {
		return nil, err
	}
	s.browser.enabled = make(map[issuance.Application]bool)
	s.browser.registeredOrigins = make(map[string]issuance.Application)
	for app := range credentials {
		s.browser.enabled[app] = true
	}
	for app, registration := range bindings {
		signer, err := issuance.NewRegisteredStagingAppSigner(issuer, seed, registration)
		if err != nil {
			return nil, issuance.ErrDenied
		}
		s.browser.signers[app] = signer
		s.browser.registeredOrigins[origins[app]] = app
	}
	return s, nil
}

func consumerDigest(credential string) ([32]byte, bool) {
	if len(credential) != 48 || !strings.HasPrefix(credential, "soc1_") {
		return [32]byte{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(credential[5:])
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != credential[5:] {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte("shadowops-consumer-v1:staging:" + credential)), true
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == PresencePath {
		if s.presence == nil {
			http.NotFound(w, r)
			return
		}
		s.presence.ServeHTTP(w, r)
		return
	}
	if r.URL.Path != FreshnessPath {
		s.browser.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.TLS == nil || r.Host != stagingHost || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 {
		http.Error(w, "service transport required", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method denied", http.StatusMethodNotAllowed)
		return
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(peer) == nil || !s.limits.allow(peer, false, time.Now()) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "request limit", http.StatusTooManyRequests)
		return
	}
	credential, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	digest, canonical := consumerDigest(credential)
	if len(r.Header.Values("Authorization")) != 1 || !bearer || !canonical || s.checkers[digest] == nil {
		failure(w, issuance.ErrDenied)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" || r.URL.RawQuery != "" {
		http.Error(w, "invalid service request", http.StatusBadRequest)
		return
	}
	var body struct {
		Subject        string `json:"subject"`
		SessionVersion int64  `json:"session_version"`
		TokenJTI       string `json:"token_jti"`
	}
	if !decode(w, r, &body) {
		return
	}
	// The authenticated service selects the checker. A body cannot choose an
	// audience, issuer, state flags or timestamp. Each request rereads and
	// transactionally fences live account/session/token state, with no cache.
	evidence, err := s.checkers[digest].Check(r.Context(), body.Subject, body.SessionVersion, body.TokenJTI)
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(evidence)
}

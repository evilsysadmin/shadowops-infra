package websession

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
)

func TestTacticalLoginRequiresExplicitStagingConsumer(t *testing.T) {
	const origin = "https://staging.tactical.shadowops.dpdns.org"
	for _, enabled := range []bool{false, true} {
		h := &Handler{enabled: map[issuance.Application]bool{issuance.Tactical: enabled}}
		request := httptest.NewRequest("GET", StagingOrigin+"/login?app=tactical", nil)
		response := httptest.NewRecorder()
		if !h.page(response, request) {
			t.Fatal("Tactical login unhandled")
		}
		if !enabled && response.Code != 400 {
			t.Fatal("unprovisioned Tactical audience was admitted")
		}
		if enabled && (response.Code != 200 ||
			!strings.Contains(response.Body.String(), origin+"/?shadowops=central") ||
			strings.Contains(response.Body.String(), "token=")) {
			t.Fatal("Tactical return origin must be pinned and token-free")
		}
		cors := httptest.NewRequest("OPTIONS", StagingOrigin+"/api/identity/token", nil)
		cors.Header.Set("Origin", origin)
		cors.Header.Set("Access-Control-Request-Method", "POST")
		cors.Header.Set("Access-Control-Request-Headers", "content-type")
		out := httptest.NewRecorder()
		h.ServeHTTP(out, cors)
		if enabled && (out.Code != 204 || out.Header().Get("Access-Control-Allow-Origin") != origin) {
			t.Fatal("explicit Tactical origin not admitted")
		}
		if !enabled && (out.Code != 403 || out.Header().Get("Access-Control-Allow-Origin") != "") {
			t.Fatal("unprovisioned Tactical origin must not receive CORS access")
		}
	}
}

func TestTacticalCannotReuseStarAdventuresOrForeignStagingOrigin(t *testing.T) {
	h := &Handler{enabled: map[issuance.Application]bool{issuance.Tactical: true, issuance.StarAdventures: false}}
	for _, foreign := range []string{
		"https://staging.staradvs.shadowops.dpdns.org",
		"https://tactical.shadowops.dpdns.org",
		"https://staging.tactical.shadowops.dpdns.org.attacker.invalid",
		"http://staging.tactical.shadowops.dpdns.org",
	} {
		request := httptest.NewRequest("OPTIONS", StagingOrigin+"/api/identity/token", nil)
		request.Header.Set("Origin", foreign)
		request.Header.Set("Access-Control-Request-Method", "POST")
		request.Header.Set("Access-Control-Request-Headers", "content-type")
		response := httptest.NewRecorder()
		h.ServeHTTP(response, request)
		if response.Code != 403 || response.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("foreign origin admitted: %q", foreign)
		}
	}
	request := httptest.NewRequest("GET", StagingOrigin+"/login?app=staradvs", nil)
	response := httptest.NewRecorder()
	if !h.page(response, request) || response.Code != 400 {
		t.Fatal("Tactical must not activate Star Adventures")
	}
}

func TestTacticalLogoutConfirmationIsPinnedAndDefaultOff(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		h := &Handler{enabled: map[issuance.Application]bool{issuance.Tactical: enabled}}
		req := httptest.NewRequest(http.MethodGet, StagingOrigin+"/logout?app=tactical", nil)
		res := httptest.NewRecorder()
		if !h.page(res, req) {
			t.Fatal("Tactical logout unhandled")
		}
		if !enabled {
			if res.Code != 400 || strings.Contains(res.Body.String(), "data-return-url=") {
				t.Fatal("unprovisioned Tactical logout admitted")
			}
			continue
		}
		body := res.Body.String()
		for _, required := range []string{
			"Confirmar cierre de sesión", "id=\"logout-form\"",
			"data-return-url=\"https://staging.tactical.shadowops.dpdns.org/\"",
			"Volver a Tactical ShadowOps", "TACTICAL SHADOWOPS",
		} {
			if !strings.Contains(body, required) {
				t.Fatalf("missing logout field %q", required)
			}
		}
		if strings.Contains(body, "staradvs.shadowops") || res.Header().Get("Set-Cookie") != "" {
			t.Fatal("Tactical logout must not reuse Star Adventures origin or mutate state")
		}
	}
}

func TestTacticalLogoutRejectsForeignAndOpenRedirects(t *testing.T) {
	h := &Handler{enabled: map[issuance.Application]bool{issuance.Tactical: true}}
	for _, query := range []string{
		"?app=staradvs", "?app=tactical&next=https://evil.test",
		"?app=tactical&app=tactical", "?app=%62ridgesquad", "?app=BRIDGESQUAD",
	} {
		req := httptest.NewRequest(http.MethodGet, StagingOrigin+"/logout"+query, nil)
		res := httptest.NewRecorder()
		if !h.page(res, req) || res.Code != 400 || strings.Contains(res.Body.String(), "data-return-url=") {
			t.Fatalf("untrusted logout target accepted: %q", query)
		}
	}
}

func TestTacticalLegacyHandlerDeniesUnconfiguredOrigin(t *testing.T) {
	h := &Handler{}
	req := httptest.NewRequest(http.MethodOptions, StagingOrigin+"/api/identity/token", nil)
	req.Header.Set("Origin", "https://staging.tactical.shadowops.dpdns.org")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type")
	res := httptest.NewRecorder()
	h.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden || res.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("Tactical must require an explicit consumer even on a legacy handler")
	}
}

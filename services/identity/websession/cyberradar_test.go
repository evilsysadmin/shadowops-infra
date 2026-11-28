package websession

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
)

func TestCyberRadarDefaultOffAndExplicitOrigin(t *testing.T) {
	const origin = "https://staging.cyberradar.shadowops.dpdns.org"
	for _, enabled := range []map[issuance.Application]bool{
		nil,
		{issuance.Chronicles: true},
		{issuance.CyberRadar: false},
		{issuance.CyberRadar: true},
	} {
		h := &Handler{enabled: enabled}
		req := httptest.NewRequest(http.MethodGet, StagingOrigin+"/login?app=cyberradar", nil)
		res := httptest.NewRecorder()
		if !h.page(res, req) {
			t.Fatal("Radar login route unhandled")
		}
		if enabled[issuance.CyberRadar] {
			if res.Code != 200 || !strings.Contains(res.Body.String(), origin+"/?shadowops=central") || strings.Contains(res.Body.String(), "token=") {
				t.Fatal("Radar return origin must be pinned and token-free")
			}
		} else if res.Code != 400 {
			t.Fatal("Radar login must remain disabled without explicit consumer")
		}
		for _, candidate := range []string{origin, "http://staging.cyberradar.shadowops.dpdns.org", "https://cyberradar.shadowops.dpdns.org", origin + ".invalid", "https://staging.snooker.shadowops.dpdns.org"} {
			if candidate != origin && enabled == nil && strings.Contains(candidate, "snooker") {
				continue // Preserve legacy nil-map behavior for existing consumers.
			}
			req = httptest.NewRequest(http.MethodOptions, StagingOrigin+"/api/identity/token", nil)
			req.Header.Set("Origin", candidate)
			req.Header.Set("Access-Control-Request-Method", "POST")
			req.Header.Set("Access-Control-Request-Headers", "content-type")
			res = httptest.NewRecorder()
			h.ServeHTTP(res, req)
			if candidate == origin && enabled[issuance.CyberRadar] {
				if res.Code != 204 || res.Header().Get("Access-Control-Allow-Origin") != origin {
					t.Fatal("explicit Radar CORS denied")
				}
			} else if res.Code != 403 || res.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("untrusted origin admitted: %s", candidate)
			}
		}
	}
}

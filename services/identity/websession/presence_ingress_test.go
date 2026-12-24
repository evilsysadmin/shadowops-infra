package websession

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
	"github.com/evilsysadmin/shadowops-infra/services/identity/presence"
)

func TestPresenceOnlyAdmitsExactPilotAndFreshEvidence(t *testing.T) {
	credential := "soc1_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	digest, _ := consumerDigest(credential)
	const sub = "12345678-1234-4234-8234-123456789abc"
	const body = `{"subject":"` + sub + `","session_version":1,"token_jti":"synthetic","phase":"playing"}`
	cases := []struct {
		name, authorization, origin, input string
		deny, mismatch                     bool
		want                               int
	}{
		{"other-proof", "Bearer wrong", "", body, false, false, 401},
		{"browser", "Bearer " + credential, StagingOrigin, body, false, false, 403},
		{"unknown-phase", "Bearer " + credential, "", strings.Replace(body, "playing", "arbitrary", 1), false, false, 400},
		{"client-chooses-game", "Bearer " + credential, "", strings.Replace(body, "{", "{\"game\":\"tactical\",", 1), false, false, 400},
		{"expired", "Bearer " + credential, "", body, true, false, 401},
		{"wrong-audience", "Bearer " + credential, "", body, false, true, 401},
		{"admitted", "Bearer " + credential, "", body, false, false, 204},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := presence.New()
			h := &presenceIngress{digest: digest, tracker: tr, check: func(_ context.Context, s string, v int64, j string) (issuance.ApplicationFreshnessEvidence, error) {
				if tc.deny {
					return issuance.ApplicationFreshnessEvidence{}, issuance.ErrDenied
				}
				aud := issuance.PawnAction
				if tc.mismatch {
					aud = issuance.Tactical
				}
				return issuance.ApplicationFreshnessEvidence{Audience: aud, SessionFreshnessEvidence: issuance.SessionFreshnessEvidence{Issuer: StagingOrigin, Subject: s, SessionVersion: v, TokenJTI: j, AccountActive: true, SessionActive: true, TokenActive: true}}, nil
			}}
			r := httptest.NewRequest(http.MethodPost, StagingOrigin+PresencePath, strings.NewReader(tc.input))
			r.Header.Set("Authorization", tc.authorization)
			r.Header.Set("Content-Type", "application/json")
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			wantActive := 0
			if tc.want == 204 {
				wantActive = 1
			}
			if w.Code != tc.want || tr.Snapshot().ActiveUsers != wantActive || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal(w.Code, tr.Snapshot())
			}
		})
	}
}

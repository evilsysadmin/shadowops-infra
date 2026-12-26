package websession

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
)

const testInvitation = "synthetic-identity-invite-2026"

func syntheticInvitation(t *testing.T) RegistrationInvite {
	t.Helper()
	digest := sha256.Sum256([]byte(testInvitation))
	policy, err := ParseRegistrationInvite(hex.EncodeToString(digest[:]))
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestRegistrationInvitationDefaultClosedAndExact(t *testing.T) {
	closed, err := ParseRegistrationInvite("")
	if err != nil || closed.permits(testInvitation) || closed.permits("") {
		t.Fatal("unconfigured registration must remain closed")
	}
	policy := syntheticInvitation(t)
	if !policy.permits(testInvitation) {
		t.Fatal("valid invitation rejected")
	}
	for _, code := range []string{"", "wrong", " " + testInvitation, strings.ToUpper(testInvitation), strings.Repeat("x", 129)} {
		if policy.permits(code) {
			t.Fatal("invalid invitation accepted")
		}
	}
	for _, digest := range []string{"bad", strings.Repeat("A", 64), strings.Repeat("x", 64)} {
		if _, err := ParseRegistrationInvite(digest); err == nil {
			t.Fatal("invalid digest accepted")
		}
	}
}

func TestRegistrationDenialBeforeBackend(t *testing.T) {
	for _, tc := range []struct {
		policy RegistrationInvite
		body   string
	}{
		{RegistrationInvite{}, `{"username":"guest","password":"synthetic-password-2026","inviteCode":"synthetic-identity-invite-2026"}`},
		{syntheticInvitation(t), `{"username":"guest","password":"synthetic-password-2026"}`},
		{syntheticInvitation(t), `{"username":"guest","password":"synthetic-password-2026","inviteCode":"invalid-invitation-2026"}`},
	} {
		// No usable account issuer, password semaphore or Mongo backend is
		// installed: denied registration cannot reach any of those operations.
		h := &Handler{native: &issuance.NativeAccounts{}, registrationInvite: tc.policy}
		r := httptest.NewRequest(http.MethodPost, StagingOrigin+"/api/identity/register", strings.NewReader(tc.body))
		r.Header.Set("Origin", StagingOrigin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized || w.Header().Get("Set-Cookie") != "" ||
			w.Body.String() != "authentication denied\n" {
			t.Fatal("registration denial changed transport or exposed account information", w.Code)
		}
	}
}

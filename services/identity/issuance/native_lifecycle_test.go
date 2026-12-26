package issuance

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/evilsysadmin/shadowops-infra/services/identity/revocation"
)

func TestNativeStepUpChallengeBindsSessionPurposeAndExpiry(t *testing.T) {
	m := &StagingNativeLifecycle{key: [32]byte{1}}
	digest := [32]byte{2}
	now := time.Now().UTC()
	claim := stepUpClaim{
		Action: revocation.LifecycleRetire, Actor: "a1111111-1111-4111-8111-111111111111",
		Subject: "a2222222-2222-4222-8222-222222222222", Name: "fixture_target",
		ActorCredential: 1, ActorSession: 1, CredentialVersion: 1, SessionVersion: 2,
		State: "admin-suspended", Nonce: strings.Repeat("a", 32), ExpiresAt: now.Add(nativeStepUpTTL).Unix(),
	}
	claim.SessionBinding = hex.EncodeToString(m.mac("session", digest[:]))
	token := m.encode(claim)
	if got, ok := m.decode(token, digest, now); !ok || got != claim {
		t.Fatal("valid challenge rejected")
	}
	if _, ok := m.decode(token, [32]byte{3}, now); ok {
		t.Fatal("challenge accepted another session")
	}
	if _, ok := m.decode(token, digest, now.Add(nativeStepUpTTL)); ok {
		t.Fatal("expired challenge accepted")
	}
	if _, ok := (&StagingNativeLifecycle{key: [32]byte{4}}).decode(token, digest, now); ok {
		t.Fatal("challenge accepted by a different process key")
	}
	if _, ok := m.decode("x"+token, digest, now); ok {
		t.Fatal("tampered challenge accepted")
	}
	claim.State = "active"
	if got, ok := m.decode(m.encode(claim), digest, now); !ok || got.State != "active" {
		t.Fatal("direct ordinary-account retirement rejected")
	}
	if _, ok := revocation.NativeLifecycleTransition(revocation.LifecycleRetire, "active"); ok {
		t.Fatal("offline dual-signed guard changed")
	}
	claim.State = "credential-staged-disabled"
	if _, ok := m.decode(m.encode(claim), digest, now); ok {
		t.Fatal("incident account admitted")
	}
	claim.State = "admin-suspended"
	claim.Subject = claim.Actor
	if _, ok := m.decode(m.encode(claim), digest, now); ok {
		t.Fatal("self-management admitted")
	}
}

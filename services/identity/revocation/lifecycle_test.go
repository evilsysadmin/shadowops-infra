package revocation

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func lifecycleFixture(t *testing.T, action LifecycleAction, state string) (*ApprovalVerifier, SignedLifecycle, LifecycleAccount, LifecycleAccount, time.Time, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	op, opPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sec, secPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewApprovalVerifier(op, sec)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	actor := LifecycleAccount{
		Environment: "staging", Source: nativeSource, Subject: "12345678-1234-4234-8234-123456789abc",
		Name: "operator", Role: "admin", State: activeState, CredentialVersion: 3, SessionVersion: 5,
		HasCredential: true, HasRecovery: true,
	}
	target := LifecycleAccount{
		Environment: "staging", Source: nativeSource, Subject: "abcdef12-1234-4234-8234-123456789abc",
		Name: "fixture", Role: "user", State: state, CredentialVersion: 7, SessionVersion: 11,
		HasCredential: true, HasRecovery: true, CredentialsDisabled: state == suspendedState,
	}
	a := LifecycleApproval{
		Environment: "staging", Action: action, Actor: actor.Subject, ActorCredentialVersion: actor.CredentialVersion,
		ActorSessionVersion: actor.SessionVersion, Subject: target.Subject, ExpectedName: target.Name,
		Confirmation: target.Name, ExpectedState: state, ExpectedCredentialVersion: target.CredentialVersion,
		ExpectedSessionVersion: target.SessionVersion, PolicyGeneration: 1,
		ReviewIssue: "https://github.com/evilsysadmin/shadowops-infra/issues/123", EvidenceSHA256: strings.Repeat("a", 64),
		Nonce: strings.Repeat("b", 32), IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(),
	}
	return v, signLifecycle(t, a, opPrivate, secPrivate), actor, target, now, opPrivate, secPrivate
}

func signLifecycle(t *testing.T, a LifecycleApproval, op, sec ed25519.PrivateKey) SignedLifecycle {
	t.Helper()
	msg, err := LifecycleApprovalMessage(a)
	if err != nil {
		t.Fatal(err)
	}
	return SignedLifecycle{Approval: a, OperatorSignature: ed25519.Sign(op, msg), SecuritySignature: ed25519.Sign(sec, msg)}
}

func TestLifecycleTransitionsPreserveSubjectAndAlias(t *testing.T) {
	for _, tc := range []struct {
		action LifecycleAction
		before string
		after  string
		erase  bool
	}{
		{LifecycleSuspend, activeState, suspendedState, false},
		{LifecycleReactivate, suspendedState, activeState, false},
		{LifecycleRevoke, activeState, activeState, false},
		{LifecycleRetire, suspendedState, retiredState, true},
	} {
		t.Run(string(tc.action), func(t *testing.T) {
			v, signed, actor, target, now, _, _ := lifecycleFixture(t, tc.action, tc.before)
			plan, err := v.PreviewNativeLifecycle(signed, actor, target, now)
			if err != nil {
				t.Fatal(err)
			}
			want := target
			want.State = tc.after
			want.CredentialsDisabled = tc.after != activeState
			want.SessionVersion++
			if tc.erase {
				want.CredentialVersion++
				want.HasCredential = false
				want.HasRecovery = false
			}
			if plan.TargetBefore != target || plan.ActorBefore != actor || plan.TargetAfter != want ||
				!plan.RevokeSessions || plan.EraseCredentials != tc.erase {
				t.Fatalf("unexpected lifecycle plan: %+v", plan)
			}
			if _, err := v.PreviewNativeLifecycle(signed, actor, plan.TargetAfter, now); err == nil {
				t.Fatal("stale signed request passed with the next account version")
			}
		})
	}
}

func TestLifecycleRejectsIneligibleSnapshots(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*LifecycleAccount, *LifecycleAccount)
	}{
		{"actor role revoked", func(a, _ *LifecycleAccount) { a.Role = "user" }},
		{"actor session revoked", func(a, _ *LifecycleAccount) { a.SessionVersion++ }},
		{"actor password changed", func(a, _ *LifecycleAccount) { a.CredentialVersion++ }},
		{"actor disabled", func(a, _ *LifecycleAccount) { a.CredentialsDisabled = true }},
		{"actor legacy", func(a, _ *LifecycleAccount) { a.Source = "chess-studio" }},
		{"actor production", func(a, _ *LifecycleAccount) { a.Environment = "production" }},
		{"admin target", func(_, a *LifecycleAccount) { a.Role = "admin" }},
		{"missing target role", func(_, a *LifecycleAccount) { a.Role = "" }},
		{"legacy target", func(_, a *LifecycleAccount) { a.Source = "chess-studio" }},
		{"production target", func(_, a *LifecycleAccount) { a.Environment = "production" }},
		{"other uuid", func(a, b *LifecycleAccount) { b.Subject = a.Subject }},
		{"renamed target", func(_, a *LifecycleAccount) { a.Name = "changed" }},
		{"version drift", func(_, a *LifecycleAccount) { a.SessionVersion++ }},
		{"credential drift", func(_, a *LifecycleAccount) { a.CredentialVersion++ }},
		{"legacy disabled", func(_, a *LifecycleAccount) { a.State = "credential-staged-disabled"; a.CredentialsDisabled = true }},
		{"already retired", func(_, a *LifecycleAccount) { a.State = retiredState; a.CredentialsDisabled = true }},
		{"missing credential", func(_, a *LifecycleAccount) { a.HasCredential = false }},
		{"missing recovery", func(_, a *LifecycleAccount) { a.HasRecovery = false }},
		{"bad disabled flag", func(_, a *LifecycleAccount) { a.CredentialsDisabled = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, signed, actor, target, now, _, _ := lifecycleFixture(t, LifecycleRetire, suspendedState)
			tc.mutate(&actor, &target)
			if _, err := v.PreviewNativeLifecycle(signed, actor, target, now); err == nil {
				t.Fatal("ineligible snapshot accepted")
			}
		})
	}
}

func TestLifecycleRejectsMalformedOrSubstitutedApprovals(t *testing.T) {
	v, signed, actor, target, now, op, sec := lifecycleFixture(t, LifecycleRetire, suspendedState)
	for _, tc := range []struct {
		name   string
		mutate func(*LifecycleApproval)
	}{
		{"unconfirmed", func(a *LifecycleApproval) { a.Confirmation = "" }},
		{"self", func(a *LifecycleApproval) { a.Subject = a.Actor }},
		{"environment", func(a *LifecycleApproval) { a.Environment = "production" }},
		{"retire active", func(a *LifecycleApproval) { a.ExpectedState = activeState }},
		{"legacy", func(a *LifecycleApproval) { a.ExpectedState = "credential-staged-disabled" }},
		{"retired", func(a *LifecycleApproval) { a.ExpectedState = retiredState }},
		{"unknown action", func(a *LifecycleApproval) { a.Action = "purge" }},
		{"old action", func(a *LifecycleApproval) { a.Action = SuspendAndRevokeAction }},
		{"expiry", func(a *LifecycleApproval) { a.ExpiresAt += 600 }},
		{"invalid nonce", func(a *LifecycleApproval) { a.Nonce = "replay" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := signed.Approval
			tc.mutate(&a)
			if _, err := LifecycleApprovalMessage(a); err == nil {
				t.Fatal("invalid signing input accepted")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		mutate func(*SignedLifecycle)
	}{
		{"different action", func(s *SignedLifecycle) { s.Approval.Action = LifecycleReactivate }},
		{"different policy", func(s *SignedLifecycle) { s.Approval.PolicyGeneration++ }},
		{"different review", func(s *SignedLifecycle) { s.Approval.ReviewIssue += "4" }},
		{"different nonce", func(s *SignedLifecycle) { s.Approval.Nonce = strings.Repeat("c", 32) }},
		{"one signer", func(s *SignedLifecycle) { s.SecuritySignature = nil }},
		{"role substitution", func(s *SignedLifecycle) {
			s.OperatorSignature, s.SecuritySignature = s.SecuritySignature, s.OperatorSignature
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := signed
			tc.mutate(&bad)
			if _, err := v.PreviewNativeLifecycle(bad, actor, target, now); err == nil {
				t.Fatal("altered approval accepted")
			}
		})
	}
	if _, err := v.PreviewNativeLifecycle(signed, actor, target, now.Add(time.Minute)); err == nil {
		t.Fatal("expired approval accepted")
	}
	// The old suspension protocol cannot authorize a lifecycle transition.
	legacy := SuspensionApproval{
		Environment: "staging", Action: SuspendAndRevokeAction, Subject: target.Subject,
		ExpectedSessionVersion: target.SessionVersion, PolicyGeneration: signed.Approval.PolicyGeneration,
		ReviewIssue: signed.Approval.ReviewIssue, EvidenceSHA256: signed.Approval.EvidenceSHA256,
		Nonce: signed.Approval.Nonce, IssuedAt: signed.Approval.IssuedAt, ExpiresAt: signed.Approval.ExpiresAt,
	}
	msg, err := ApprovalMessage(legacy)
	if err != nil {
		t.Fatal(err)
	}
	bad := signed
	bad.OperatorSignature = ed25519.Sign(op, msg)
	bad.SecuritySignature = ed25519.Sign(sec, msg)
	if _, err := v.PreviewNativeLifecycle(bad, actor, target, now); err == nil {
		t.Fatal("old suspension signature accepted")
	}
}

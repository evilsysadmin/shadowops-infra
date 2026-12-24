package revocation

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math"
	"regexp"
	"time"
)

// These are distinct from the existing offline suspension authorization.
// No lifecycle signer policy, database mutator or HTTP route is installed yet.
type LifecycleAction string

const (
	LifecycleSuspend    LifecycleAction = "native-suspend"
	LifecycleReactivate LifecycleAction = "native-reactivate"
	LifecycleRevoke     LifecycleAction = "native-revoke-sessions"
	LifecycleRetire     LifecycleAction = "native-retire"

	lifecycleDomain = "shadowops-identity-native-lifecycle-v1\n"
	nativeSource    = "shadowops-identity"
	activeState     = "active"
	suspendedState  = "admin-suspended"
	retiredState    = "admin-retired"
)

var lifecycleName = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}$`)

// LifecycleApproval binds one human-confirmed command to exact snapshots of
// both the requesting admin and the target. An alias alone is never authority.
// The new per-action policy generation is NOT the old suspension policy.
type LifecycleApproval struct {
	Environment               string          `json:"environment"`
	Action                    LifecycleAction `json:"action"`
	Actor                     string          `json:"actor"`
	ActorCredentialVersion    int64           `json:"actor_credential_version"`
	ActorSessionVersion       int64           `json:"actor_session_version"`
	Subject                   string          `json:"subject"`
	ExpectedName              string          `json:"expected_name"`
	Confirmation              string          `json:"confirmation"`
	ExpectedState             string          `json:"expected_state"`
	ExpectedCredentialVersion int64           `json:"expected_credential_version"`
	ExpectedSessionVersion    int64           `json:"expected_session_version"`
	PolicyGeneration          int64           `json:"policy_generation"`
	ReviewIssue               string          `json:"review_issue"`
	EvidenceSHA256            string          `json:"evidence_sha256"`
	Nonce                     string          `json:"nonce"`
	IssuedAt                  int64           `json:"issued_at"`
	ExpiresAt                 int64           `json:"expires_at"`
}

type SignedLifecycle struct {
	Approval          LifecycleApproval
	OperatorSignature []byte
	SecuritySignature []byte
}

// LifecycleAccount is a non-secret, authoritative snapshot of a native account.
// Do not construct it from browser input. A later executor must read it inside
// the transaction and fence both account documents, including actor role/state.
type LifecycleAccount struct {
	Environment         string
	Source              string
	Subject             string
	Name                string
	Role                string
	State               string
	CredentialsDisabled bool
	CredentialVersion   int64
	SessionVersion      int64
	HasCredential       bool
	HasRecovery         bool
}

// LifecyclePlan describes an eligible transition only. It carries no authority
// to write Mongo. Its executor must authenticate the operator independently,
// verify the active action-specific signer policy, and consume the nonce.
type LifecyclePlan struct {
	ActorBefore      LifecycleAccount
	TargetBefore     LifecycleAccount
	TargetAfter      LifecycleAccount
	RevokeSessions   bool
	EraseCredentials bool
}

func lifecycleVersion(v int64) bool {
	return v > 0 && v < math.MaxInt64
}

func lifecycleTransition(action LifecycleAction, current string) (string, bool) {
	switch action {
	case LifecycleSuspend:
		return suspendedState, current == activeState
	case LifecycleReactivate:
		return activeState, current == suspendedState
	case LifecycleRevoke:
		return activeState, current == activeState
	case LifecycleRetire:
		// Retirement requires a prior reviewed suspension. Never reinterpret
		// an existing credential-staged-disabled legacy/incident account.
		return retiredState, current == suspendedState
	default:
		return "", false
	}
}

// LifecycleApprovalMessage is distinct from the existing suspension domain;
// signatures cannot be substituted between commands or protocol versions.
func LifecycleApprovalMessage(a LifecycleApproval) ([]byte, error) {
	_, valid := lifecycleTransition(a.Action, a.ExpectedState)
	if a.Environment != "staging" || !valid ||
		!subjectPattern.MatchString(a.Actor) || !subjectPattern.MatchString(a.Subject) || a.Actor == a.Subject ||
		!lifecycleName.MatchString(a.ExpectedName) || a.Confirmation != a.ExpectedName ||
		!lifecycleVersion(a.ActorCredentialVersion) || !lifecycleVersion(a.ActorSessionVersion) ||
		!lifecycleVersion(a.ExpectedCredentialVersion) || !lifecycleVersion(a.ExpectedSessionVersion) ||
		!lifecycleVersion(a.PolicyGeneration) || !approvalIssue.MatchString(a.ReviewIssue) ||
		!approvalSHA256.MatchString(a.EvidenceSHA256) || !approvalNonce.MatchString(a.Nonce) ||
		a.IssuedAt < 1577836800 || a.ExpiresAt > 4102444800 || a.ExpiresAt <= a.IssuedAt ||
		a.ExpiresAt-a.IssuedAt > int64(approvalLifetime.Seconds()) {
		return nil, ErrApprovalDenied
	}
	body, err := json.Marshal(a)
	if err != nil {
		return nil, ErrApprovalDenied
	}
	return append([]byte(lifecycleDomain), body...), nil
}

func lifecycleAccountValid(account LifecycleAccount) bool {
	return account.Environment == "staging" && account.Source == nativeSource &&
		subjectPattern.MatchString(account.Subject) && lifecycleName.MatchString(account.Name) &&
		lifecycleVersion(account.CredentialVersion) && lifecycleVersion(account.SessionVersion) &&
		account.HasCredential && account.HasRecovery
}

func (v *ApprovalVerifier) verifyLifecycleSignature(s SignedLifecycle, now time.Time) error {
	a := s.Approval
	message, err := LifecycleApprovalMessage(a)
	if err != nil || v == nil || len(v.operator) != ed25519.PublicKeySize ||
		len(v.security) != ed25519.PublicKeySize || bytes.Equal(v.operator, v.security) ||
		now.IsZero() || now.Unix() < a.IssuedAt-int64(approvalClockSkew.Seconds()) || now.Unix() >= a.ExpiresAt ||
		!ed25519.Verify(v.operator, message, s.OperatorSignature) ||
		!ed25519.Verify(v.security, message, s.SecuritySignature) {
		return ErrApprovalDenied
	}
	return nil
}

// PreviewNativeLifecycle verifies the two independently pinned signatures and
// current snapshots, then computes an immutable-identity transition. This pure
// function neither consumes a nonce nor checks the persisted signer policy:
// a preview, even a successful one, MUST NOT be executed as authorization.
func (v *ApprovalVerifier) PreviewNativeLifecycle(s SignedLifecycle, actor, target LifecycleAccount, now time.Time) (LifecyclePlan, error) {
	if err := v.verifyLifecycleSignature(s, now); err != nil {
		return LifecyclePlan{}, err
	}
	a := s.Approval
	if !lifecycleAccountValid(actor) || actor.Subject != a.Actor || actor.Role != "admin" ||
		actor.State != activeState || actor.CredentialsDisabled ||
		actor.CredentialVersion != a.ActorCredentialVersion || actor.SessionVersion != a.ActorSessionVersion {
		return LifecyclePlan{}, ErrApprovalDenied
	}
	// Protect EVERY admin, not merely the currently observed last admin.
	// An absent or unknown stored role is not admitted as a native user.
	if !lifecycleAccountValid(target) || target.Subject != a.Subject || target.Subject == actor.Subject ||
		target.Role != "user" || target.Name != a.ExpectedName || target.State != a.ExpectedState ||
		target.CredentialVersion != a.ExpectedCredentialVersion || target.SessionVersion != a.ExpectedSessionVersion ||
		target.CredentialsDisabled != (target.State == suspendedState) {
		return LifecyclePlan{}, ErrConflict
	}
	next, ok := lifecycleTransition(a.Action, target.State)
	if !ok {
		return LifecyclePlan{}, ErrConflict
	}
	after := target
	after.State = next
	after.CredentialsDisabled = next != activeState
	after.SessionVersion++
	erase := next == retiredState
	if erase {
		after.CredentialVersion++
		after.HasCredential = false
		after.HasRecovery = false
	}
	return LifecyclePlan{
		ActorBefore: actor, TargetBefore: target, TargetAfter: after,
		RevokeSessions: true, EraseCredentials: erase,
	}, nil
}

// NativeLifecycleTransition returns the allowed ordinary-user staging transition.
func NativeLifecycleTransition(action LifecycleAction, current string) (string, bool) {
	return lifecycleTransition(action, current)
}

package websession

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"

	"github.com/evilsysadmin/shadowops-infra/services/identity/issuance"
)

// RegistrationInvite is staging-only enrollment policy. The zero value closes
// registration. Only a fixed SHA-256 digest of a high-entropy operator code
// is retained; the original code is never part of config or diagnostics.
type RegistrationInvite struct {
	digest     [sha256.Size]byte
	configured bool
}

func ParseRegistrationInvite(digest string) (RegistrationInvite, error) {
	if digest == "" {
		return RegistrationInvite{}, nil
	}
	raw, err := hex.DecodeString(digest)
	if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != digest {
		return RegistrationInvite{}, issuance.ErrDenied
	}
	var policy RegistrationInvite
	copy(policy.digest[:], raw)
	policy.configured = true
	return policy, nil
}

func (p RegistrationInvite) permits(code string) bool {
	// No trimming, case normalization or fallback code. The policy's zero
	// value is never treated as an invitation, even for an empty request.
	if !p.configured || len(code) < 16 || len(code) > 128 {
		return false
	}
	digest := sha256.Sum256([]byte(code))
	return subtle.ConstantTimeCompare(digest[:], p.digest[:]) == 1
}

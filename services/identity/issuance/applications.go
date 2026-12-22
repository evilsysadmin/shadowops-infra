package issuance

import "regexp"

// Application is fixed trusted server configuration, never a user role.
type Application string

const (
	ChessStudio    Application = "chess-studio"
	Chronicles     Application = "chronicles"
	CKASimulator   Application = "cka-simulator"
	Football       Application = "football"
	PawnAction     Application = "pawn-action"
	Snooker        Application = "snooker"
	StarAdventures Application = "staradvs"
	BridgeSquad    Application = "bridgesquad"
	CyberRadar     Application = "cyberradar"
	Tactical       Application = "tactical"
)

func (a Application) valid() bool {
	switch a {
	case ChessStudio, Chronicles, CKASimulator, Football, PawnAction, Snooker, StarAdventures, BridgeSquad, CyberRadar, Tactical:
		return true
	}
	return false
}

// RegisteredStagingApplication is an explicit staging-only binding from
// trusted operator configuration. The legacy Application allowlist is unchanged.
type RegisteredStagingApplication struct {
	application Application
	origin      string
}

var registeredSlug = regexp.MustCompile("^[a-z][a-z0-9]*(-[a-z0-9]+)*$")

func NewRegisteredStagingApplication(application Application, origin string) (RegisteredStagingApplication, error) {
	expected := "https://staging." + string(application) + ".shadowops.dpdns.org"
	// The separate staging portal is a single explicit exception to the
	// per-game origin convention, not a wildcard for sibling domains.
	if application == "universe-portal" {
		expected = "https://staging.shadowops.dpdns.org"
	}
	if application.valid() || len(application) > 45 || !registeredSlug.MatchString(string(application)) ||
		origin != expected {
		return RegisteredStagingApplication{}, ErrDenied
	}
	return RegisteredStagingApplication{application: application, origin: origin}, nil
}

func (r RegisteredStagingApplication) validFor(application Application) bool {
	return r.application != "" && r.application == application && r.origin != ""
}

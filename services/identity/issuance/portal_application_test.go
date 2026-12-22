package issuance

import "testing"

func TestRegisteredPortalOriginIsExactAndStagingOnly(t *testing.T) {
	const portal Application = "universe-portal"
	const root = "https://staging.shadowops.dpdns.org"
	if portal.valid() {
		t.Fatal("portal must not become a legacy or production application")
	}
	r, err := NewRegisteredStagingApplication(portal, root)
	if err != nil || !r.validFor(portal) {
		t.Fatalf("exact portal registration rejected: %v", err)
	}
	for _, candidate := range []struct {
		app    Application
		origin string
	}{
		{portal, "https://shadowops.dpdns.org"},
		{portal, "https://staging.universe-portal.shadowops.dpdns.org"},
		{portal, root + ".example.org"},
		{portal, root + "/"},
		{portal, "http://staging.shadowops.dpdns.org"},
		{Application("other-game"), root},
		{Tactical, root},
	} {
		if _, err := NewRegisteredStagingApplication(candidate.app, candidate.origin); err == nil {
			t.Fatalf("unexpected binding: %s %s", candidate.app, candidate.origin)
		}
	}
}

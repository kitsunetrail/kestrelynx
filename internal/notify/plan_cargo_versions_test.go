package notify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/remediation"
)

// A fix target of a Cargo crate carries its version in the Webhook; one of
// anything else has no version key.
func TestWebhookFixTargetVersion(t *testing.T) {
	rustls := remediation.PackageCoord{Ecosystem: "cargo", Class: "lang", Name: "rustls"}
	u := remediation.PRUnit{FixTargets: []remediation.FixTarget{
		{Location: "svc/Cargo.lock", VulnID: "GHSA-R", Package: rustls, Version: "0.21.12"},
		{Location: "svc/Cargo.lock", VulnID: "GHSA-R", Package: rustls, Version: "0.23.40"},
		{Location: "services.api.image", VulnID: "CVE-1", Package: remediation.PackageCoord{Ecosystem: "debian", Class: "os-pkgs", Name: "libc"}},
	}}
	b, err := json.Marshal(prUnitPayloadOf(u).FixTargets)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, v := range []string{"0.21.12", "0.23.40"} {
		if !strings.Contains(s, `"vuln_id":"GHSA-R","package":"rustls","ecosystem":"cargo","version":"`+v+`"`) {
			t.Errorf("fix targets lack %s: %s", v, s)
		}
	}
	if strings.Count(s, `"version"`) != 2 {
		t.Errorf("fix targets = %s", s)
	}
}

// The entries of a pull request's view are matched to a Cargo crate by its
// version as well; for every other ecosystem the name is enough.
func TestSameCrateVersion(t *testing.T) {
	if !sameCrateVersion("cargo", "0.23.40", "0.23.40") || sameCrateVersion("cargo", "0.21.12", "0.23.40") || !sameCrateVersion("node-pkg", "1.0.0", "2.0.0") {
		t.Error("sameCrateVersion")
	}
}

package config

import (
	"fmt"
	"strings"
	"testing"
)

// removalConfig is a configuration with pull requests and the Sensor's
// evidence switched on, and the given package_removal lines (already
// indented under the key).
func removalConfig(runtime bool, pullRequests bool, removal string) []byte {
	y := minimal
	if runtime {
		y += "\nruntime:\n  enabled: true\n"
	}
	y += "\nremediation:\n"
	if !pullRequests {
		y += "  enabled: true\n  pull_requests:\n    enabled: false\n"
	}
	if pullRequests {
		y += "  enabled: true\n  pull_requests:\n    enabled: true\n  github:\n    token: ghp_default\n" +
			"  mappings:\n" + mapping("compose/p/web", "example/app", "main", composeRoute)
	}
	y += "  package_removal:\n" + removal
	return []byte(y)
}

func TestParse_PackageRemovalDefaults(t *testing.T) {
	c, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Remediation.PackageRemoval
	if p.Enabled || p.ObservationDays != 7 || len(p.Keep) != 0 {
		t.Errorf("PackageRemoval = %+v, want disabled with 7 observation days and no kept names", p)
	}
}

func TestParse_PackageRemovalValid(t *testing.T) {
	c, err := Parse(removalConfig(true, true, "    enabled: true\n    observation_days: 30\n    keep:\n      - busybox\n      - libc6-dev\n      - g++\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	p := c.Remediation.PackageRemoval
	if !p.Enabled || p.ObservationDays != 30 || len(p.Keep) != 3 || p.Keep[0] != "busybox" || p.Keep[2] != "g++" {
		t.Errorf("PackageRemoval = %+v", p)
	}
}

func TestParse_PackageRemovalObservationDaysBounds(t *testing.T) {
	for _, tc := range []struct {
		days int
		ok   bool
	}{{0, false}, {-1, false}, {1, true}, {90, true}, {91, false}} {
		t.Run(fmt.Sprint(tc.days), func(t *testing.T) {
			_, err := Parse(removalConfig(false, false, fmt.Sprintf("    observation_days: %d\n", tc.days)))
			if tc.ok && err != nil {
				t.Errorf("rejected: %v", err)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), "observation_days")) {
				t.Errorf("err = %v, want an observation_days error", err)
			}
		})
	}
}

// The values are checked even while the feature is off, so a mistake shows
// at load time.
func TestParse_PackageRemovalKeepIsChecked(t *testing.T) {
	names := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "      - pkg%d\n", i)
		}
		return b.String()
	}
	for _, tc := range []struct {
		name string
		keep string
		ok   bool
	}{
		{"256 names", names(256), true},
		{"257 names", names(257), false},
		{"a name starting with a dash", "      - \"-busybox\"\n", false},
		{"a name that looks like a package file", "      - foo.apk\n", false},
		{"a name with a space", "      - \"bus box\"\n", false},
		{"an empty name", "      - \"\"\n", false},
		{"a name with a slash", "      - a/b\n", false},
		{"a name twice", "      - busybox\n      - busybox\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(removalConfig(false, false, "    keep:\n"+tc.keep))
			if tc.ok && err != nil {
				t.Errorf("rejected: %v", err)
			}
			if !tc.ok && (err == nil || !strings.Contains(err.Error(), "package_removal.keep")) {
				t.Errorf("err = %v, want a package_removal.keep error", err)
			}
		})
	}
}

func TestParse_PackageRemovalEnabledNeedsPullRequestsAndRuntime(t *testing.T) {
	on := "    enabled: true\n"
	tests := []struct {
		name         string
		runtime, prs bool
		want         string
	}{
		{"without pull requests", true, false, "remediation.pull_requests.enabled"},
		{"without the runtime", false, true, "runtime.enabled"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(removalConfig(tc.runtime, tc.prs, on))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want one naming %s", err, tc.want)
			}
		})
	}
	// Left disabled, neither is needed.
	if _, err := Parse(removalConfig(false, false, "    enabled: false\n")); err != nil {
		t.Errorf("a disabled removal needs nothing, got %v", err)
	}
}

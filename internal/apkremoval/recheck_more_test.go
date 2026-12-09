package apkremoval

import (
	"reflect"
	"testing"
)

// Targets are the purged packages that have a finding: a vulnerable package
// that stays, and one that holds data only, are not among them.
func TestRecheckTargetsArePurgedPackagesWithAFinding(t *testing.T) {
	in := node24Input(t)
	fx := Recheck(in, node24Remove, node24Keep)
	if got := refNamesOf(fx.Targets); !reflect.DeepEqual(got, []string{"libcrypto3", "libssl3", "zlib"}) {
		t.Fatalf("targets %v (%+v)", got, fx)
	}

	for _, n := range []string{"busybox", "ca-certificates-bundle", "libapk"} {
		p, ok := in.DB.Lookup(n)
		if !ok {
			t.Fatalf("%s is not in the records", n)
		}
		in.Vulnerable[Ref{p.Name, p.Version}] = true
	}
	fx = Recheck(in, node24Remove, node24Keep)
	// busybox stays and the data package is kept; libapk is purged.
	if got := refNamesOf(fx.Targets); !reflect.DeepEqual(got, []string{"libapk", "libcrypto3", "libssl3", "zlib"}) {
		t.Fatalf("targets %v", got)
	}
	// Without the keep list the data package is purged but is still no target.
	fx = Recheck(in, node24Remove, nil)
	if got := refNamesOf(fx.Targets); !reflect.DeepEqual(got, []string{"libapk", "libcrypto3", "libssl3", "zlib"}) {
		t.Fatalf("targets with the data package purged %v", got)
	}
}

// Idle names a name to remove that reaches no package with a finding, and
// nothing else.
func TestRecheckNamesARemoveEntryThatReachesNoTarget(t *testing.T) {
	in := node24Input(t)
	fx := Recheck(in, node24Remove, node24Keep)
	if len(fx.Idle) != 0 {
		t.Fatalf("idle %v for the recorded removal", fx.Idle)
	}
	fx = Recheck(in, []string{"apk-tools", "musl-utils"}, node24Keep)
	if fx.Reason != "" || len(fx.NotInWorld) != 0 {
		t.Fatalf("%+v", fx)
	}
	if !reflect.DeepEqual(fx.Idle, []string{"musl-utils"}) {
		t.Fatalf("idle %v, want musl-utils (%+v)", fx.Idle, fx)
	}
	// Only the idle entry: nothing with a finding is purged at all.
	fx = Recheck(in, []string{"musl-utils"}, nil)
	if len(fx.Targets) != 0 || !reflect.DeepEqual(fx.Idle, []string{"musl-utils"}) {
		t.Fatalf("targets %v idle %v", fx.Targets, fx.Idle)
	}
}

// Unneeded names a name to keep that would stay without being added to the
// world, because an entry that remains needs it.
func TestRecheckNamesAKeepEntryThatWouldStayAnyway(t *testing.T) {
	in := node24Input(t)
	if fx := Recheck(in, node24Remove, node24Keep); len(fx.Unneeded) != 0 {
		t.Fatalf("unneeded %v for the recorded removal", fx.Unneeded)
	}
	// musl is needed by busybox, which stays.
	fx := Recheck(in, node24Remove, append(append([]string(nil), node24Keep...), "musl"))
	if fx.Reason != "" || len(fx.AlreadyInWorld)+len(fx.NotInstalled) != 0 {
		t.Fatalf("%+v", fx)
	}
	if !reflect.DeepEqual(fx.Unneeded, []string{"musl"}) {
		t.Fatalf("unneeded %v, want musl (%+v)", fx.Unneeded, fx)
	}
}

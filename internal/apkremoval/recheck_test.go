package apkremoval

import (
	"reflect"
	"testing"
)

// node24Removal is the removal recorded for the node24 case: the world entry
// it deletes and the data package it adds to the world first.
var (
	node24Remove = []string{"apk-tools"}
	node24Keep   = []string{"ca-certificates-bundle"}
)

func node24Input(t *testing.T) Input {
	t.Helper()
	in, _ := loadCase(t, "testdata/cases/node24")
	return in
}

func refNamesOf(refs []Ref) []string {
	out := []string{}
	for _, r := range refs {
		out = append(out, r.Name)
	}
	return out
}

func TestRecheckOfTheRecordedRemovalPurgesTheRecordedSet(t *testing.T) {
	in := node24Input(t)
	fx := Recheck(in, node24Remove, node24Keep)
	if fx.Reason != "" || len(fx.NotInWorld)+len(fx.NotInstalled)+len(fx.AlreadyInWorld) != 0 {
		t.Fatalf("the recorded removal does not stand: %+v", fx)
	}
	if len(fx.InUse)+len(fx.Unavailable)+len(fx.Kept)+len(fx.Data) != 0 {
		t.Fatalf("the recorded removal has something against it: %+v", fx)
	}
	res := Select(in)
	if res.Selection == nil {
		t.Fatalf("no selection: %s", res.Reason)
	}
	if !reflect.DeepEqual(fx.Removed, res.Selection.Removed) {
		t.Fatalf("purged %v, the selection removed %v", fx.Removed, res.Selection.Removed)
	}
	want := []string{"apk-tools", "libapk", "libcrypto3", "libssl3", "ssl_client", "zlib"}
	if got := refNamesOf(fx.Removed); !reflect.DeepEqual(got, want) {
		t.Fatalf("purged %v, want %v", got, want)
	}
}

func TestRecheckNamesWhatTheRecordsNoLongerHold(t *testing.T) {
	in := node24Input(t)
	if fx := Recheck(in, []string{"no-such-package"}, node24Keep); !reflect.DeepEqual(fx.NotInWorld, []string{"no-such-package"}) || len(fx.Removed) != 0 {
		t.Errorf("a name the world lacks: %+v", fx)
	}
	// A dependency the world does not list as an entry is not one to delete.
	if fx := Recheck(in, []string{"libssl3"}, node24Keep); !reflect.DeepEqual(fx.NotInWorld, []string{"libssl3"}) {
		t.Errorf("a package that is not a world entry: %+v", fx)
	}
	if fx := Recheck(in, node24Remove, []string{"not-installed"}); !reflect.DeepEqual(fx.NotInstalled, []string{"not-installed"}) || len(fx.Removed) != 0 {
		t.Errorf("a kept name that is not installed: %+v", fx)
	}
	if fx := Recheck(in, node24Remove, []string{"busybox"}); !reflect.DeepEqual(fx.AlreadyInWorld, []string{"busybox"}) || len(fx.Removed) != 0 {
		t.Errorf("a kept name the world holds already: %+v", fx)
	}
}

func TestRecheckReportsWhatStandsAgainstThePurgedPackages(t *testing.T) {
	t.Run("a purged package seen in use", func(t *testing.T) {
		in := node24Input(t)
		usage := in.Usage
		in.Usage = func(r Ref) Usage {
			if r.Name == "libssl3" {
				return UsageInUse
			}
			return usage(r)
		}
		fx := Recheck(in, node24Remove, node24Keep)
		if got := refNamesOf(fx.InUse); !reflect.DeepEqual(got, []string{"libssl3"}) {
			t.Fatalf("in use %v (%+v)", got, fx)
		}
	})
	t.Run("a purged package named in the kept set", func(t *testing.T) {
		in := node24Input(t)
		in.Kept = map[string]bool{"zlib": true}
		fx := Recheck(in, node24Remove, node24Keep)
		if got := refNamesOf(fx.Kept); !reflect.DeepEqual(got, []string{"zlib"}) {
			t.Fatalf("kept %v (%+v)", got, fx)
		}
	})
	t.Run("without the keep list the data package shows under data", func(t *testing.T) {
		fx := Recheck(node24Input(t), node24Remove, nil)
		if got := refNamesOf(fx.Data); !reflect.DeepEqual(got, []string{"ca-certificates-bundle"}) {
			t.Fatalf("data %v (%+v)", got, fx)
		}
		if len(fx.Removed) != 7 {
			t.Fatalf("purged %v", refNamesOf(fx.Removed))
		}
	})
	t.Run("use that cannot be judged for a purged code package", func(t *testing.T) {
		in := node24Input(t)
		usage := in.Usage
		in.Usage = func(r Ref) Usage {
			if r.Name == "libcrypto3" {
				return UsageUnavailable
			}
			return usage(r)
		}
		fx := Recheck(in, node24Remove, node24Keep)
		if got := refNamesOf(fx.Unavailable); !reflect.DeepEqual(got, []string{"libcrypto3"}) {
			t.Fatalf("unavailable %v (%+v)", got, fx)
		}
	})
}

func TestRecheckWithoutADatabaseGivesAReason(t *testing.T) {
	in := node24Input(t)
	in.DB = nil
	fx := Recheck(in, node24Remove, node24Keep)
	if fx.Reason == "" || len(fx.Removed) != 0 {
		t.Fatalf("%+v", fx)
	}
}

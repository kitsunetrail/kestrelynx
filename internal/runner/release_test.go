package runner

import (
	"context"
	"reflect"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/analyze"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
	"github.com/kitsunetrail/kestrelynx/internal/state"
)

// fakeRelease answers every lookup with the same release and notes when it
// was asked.
type fakeRelease struct {
	newer *analyze.NewRelease
	order *[]string
	calls int
}

func (f *fakeRelease) Check(context.Context) *analyze.NewRelease {
	f.calls++
	if f.order != nil {
		*f.order = append(*f.order, "release")
	}
	return f.newer
}

var newer = &analyze.NewRelease{Running: "0.3.0", Latest: "0.3.1", URL: "https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.3.1"}

func vulnScanner() *fakeScanner {
	return &fakeScanner{byImage: map[string]scanner.ImageScan{
		"vuln:1": {Image: "vuln:1", Findings: []scanner.Finding{
			{Image: "vuln:1", Class: scanner.ClassOS, Package: "libc", InstalledVer: "1", FixedVer: "2", Status: scanner.StatusFixed, Severity: scanner.SeverityCritical, VulnID: "CVE-1"},
		}},
	}}
}

// The newer release is on the report of a cycle that notifies, in both modes.
func TestRunOnce_StampsTheNewerReleaseOnTheReport(t *testing.T) {
	for name, store := range map[string]StateStore{"full": nil, "diff": &fakeStore{}} {
		t.Run(name, func(t *testing.T) {
			notif, rel := &fakeNotifier{}, &fakeRelease{newer: newer}
			r := Runner{Lister: fakeLister{containers: refs("vuln:1")}, Scanner: vulnScanner(), Notifier: notif, Now: clock, Release: rel, FullReportDay: NoFullReport}
			if store != nil {
				r.Store = store
			}
			if err := r.RunOnce(context.Background()); err != nil {
				t.Fatalf("RunOnce: %v", err)
			}
			if rel.calls != 1 {
				t.Fatalf("lookups = %d, want one per cycle", rel.calls)
			}
			if !notif.called || !reflect.DeepEqual(notif.msg.Report.NewRelease, newer) {
				t.Fatalf("called = %v, NewRelease = %+v, want %+v", notif.called, notif.msg.Report.NewRelease, newer)
			}
		})
	}
}

// A newer release is no reason to notify: a cycle with nothing to report
// stays quiet, but the lookup is still made.
func TestRunOnce_NewerReleaseAloneDoesNotNotify(t *testing.T) {
	for name, store := range map[string]*fakeStore{"full": nil, "diff": {st: state.State{}}} {
		t.Run(name, func(t *testing.T) {
			notif, rel := &fakeNotifier{}, &fakeRelease{newer: newer}
			r := Runner{Lister: fakeLister{containers: refs("clean:1")}, Scanner: &fakeScanner{}, Notifier: notif, Now: clock, Release: rel, FullReportDay: NoFullReport}
			if store != nil {
				r.Store = store
			}
			if err := r.RunOnce(context.Background()); err != nil {
				t.Fatalf("RunOnce: %v", err)
			}
			if notif.called {
				t.Fatal("a newer release alone sent a notification")
			}
			if rel.calls != 1 {
				t.Fatalf("lookups = %d, want one", rel.calls)
			}
		})
	}
}

// Without a newer release, and without the lookup, the report says nothing.
func TestRunOnce_NoNewerReleaseLeavesTheReportAlone(t *testing.T) {
	for name, rel := range map[string]ReleaseChecker{"up to date": &fakeRelease{}, "lookup off": nil} {
		t.Run(name, func(t *testing.T) {
			notif := &fakeNotifier{}
			r := Runner{Lister: fakeLister{containers: refs("vuln:1")}, Scanner: vulnScanner(), Notifier: notif, Now: clock, Release: rel}
			if err := r.RunOnce(context.Background()); err != nil {
				t.Fatalf("RunOnce: %v", err)
			}
			if !notif.called || notif.msg.Report.NewRelease != nil {
				t.Fatalf("called = %v, NewRelease = %+v, want nil", notif.called, notif.msg.Report.NewRelease)
			}
		})
	}
}

// The lookup is made before the containers are listed, so a cycle that stops
// at the listing has made it.
func TestRunOnce_LooksUpTheReleaseBeforeListing(t *testing.T) {
	var order []string
	r := Runner{
		Lister:      orderLister{order: &order},
		Now:         clock,
		BeforeCycle: []func(context.Context){func(context.Context) { order = append(order, "before") }},
		Release:     &fakeRelease{order: &order},
	}
	if err := r.RunOnce(context.Background()); err == nil {
		t.Fatal("the cycle went on past the listing")
	}
	if !reflect.DeepEqual(order, []string{"before", "release", "list"}) {
		t.Fatalf("order = %v", order)
	}
}

package imagefs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestEntriesAreAppliedInTheOrderOfTheLayer(t *testing.T) {
	below := []fe{
		sym("lib", "usr/lib"), dir("usr/lib/apk/db"), file("usr/lib/apk/db/installed", apkDB1), file("keep", "k"),
	}
	for name, upper := range map[string][]fe{
		"the update, then the link again": {file("lib/apk/db/installed", apkDB2), sym("lib", "usr/lib")},
		"the link again, then the update": {sym("lib", "usr/lib"), file("lib/apk/db/installed", apkDB2)},
	} {
		v := overlayOf(t, below, upper)
		wantUncertain(t, name, v)
		for _, p := range []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"} {
			if r := v.fileOf(p); r.Status != FileUnreadable {
				t.Errorf("%s: fileOf(%s) = %v", name, p, r.Status)
			}
		}
	}

	// A link replaced by a directory first, then files below it: nothing is lost.
	v := overlayOf(t, below, []fe{dir("lib"), file("lib/f", "x")})
	wantCertain(t, "directory then file", v)
	if r, ok := exists(t, v, "lib/f"); !ok || r.Type != TypeFile {
		t.Errorf("lib/f: %+v", r)
	}
	// A directory that is replaced by a link, after files were written below it.
	v = overlayOf(t,
		[]fe{dir("d"), file("d/x", "1"), file("keep", "k")},
		[]fe{file("d/y", "2"), sym("d", "keep")},
	)
	wantCertain(t, "files then link", v)
	if r, ok := exists(t, v, "d"); !ok || r.Type != TypeSymlink {
		t.Errorf("d: %+v", r)
	}
	mustNotExist(t, v, "d/y")
}

func TestDeletionsAreCheckedForDepthAndCancellationBeforeTheyAreSplit(t *testing.T) {
	deep := strings.Repeat("a/", maxPathDepth) + "b" // maxPathDepth+1 components
	for name, e := range map[string]Entry{
		"whiteout": {Path: deep, Type: TypeWhiteout},
		"opaque":   {Path: deep, Type: TypeOpaque},
	} {
		_, err := Overlay([]LayerRef{{DiffID: digestOf([]byte(name)), Summary: LayerSummary{Version: SummaryVersion, Entries: []Entry{e}}}})
		if !errors.Is(err, ErrOverlayLimit) {
			t.Errorf("%s: %v", name, err)
		}
	}

	var entries []Entry
	for i := 0; i < 5000; i++ {
		entries = append(entries, Entry{Path: fmt.Sprintf("d%d", i), Type: TypeWhiteout})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := OverlayContext(ctx, []LayerRef{{DiffID: digestOf([]byte("w")), Summary: LayerSummary{Version: SummaryVersion, Entries: entries}}})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("a layer of whiteouts and a cancelled context: %v", err)
	}
}

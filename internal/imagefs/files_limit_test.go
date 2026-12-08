package imagefs

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestNodeLimitIsJudgedWhenALayerIsApplied(t *testing.T) {
	defer func(n int) { maxOverlayNodes = n }(maxOverlayNodes)
	maxOverlayNodes = 3
	below := []fe{file("old/a", "1"), file("keep", "k")} // 3 nodes

	// "new" is added first and "old" with its child is replaced after: the tree
	// holds 4 nodes for a moment and 3 in the end.
	upper := []fe{file("new", "n"), file("old", "o")}
	v := overlayOf(t, below, upper)
	if v.nodes != 3 {
		t.Errorf("nodes %d", v.nodes)
	}

	img := buildImage(t, amd64, below, upper)
	e := newEnv(t, Limits{})
	idx := e.reg.add(img)
	rd := e.reader.Read(context.Background(), e.target(img, idx))
	if rd.Kind != Complete {
		t.Fatalf("Read: %v %q %q", rd.Kind, rd.Reason, rd.Detail)
	}
	out := e.newReader(NewBudget(e.limits)).ReadFiles(context.Background(), e.target(img, idx), []string{"etc/apk/world"})
	if out.Kind != Complete {
		t.Fatalf("ReadFiles: %v %q %q", out.Kind, out.Reason, out.Detail)
	}

	// One node more at the end of the layer is over the limit.
	refs := []LayerRef{summarize(t, tarOf(t, below...)), summarize(t, tarOf(t, file("new", "n")))}
	refs[0].DiffID, refs[1].DiffID = digestOf([]byte("0")), digestOf([]byte("1"))
	if _, err := Overlay(refs); !errors.Is(err, ErrOverlayLimit) {
		t.Errorf("one node over at the end: %v", err)
	}

	// A layer whose entries add far more nodes than it has entries is over the
	// limit for the time it is applied as well.
	deep := summarize(t, tarOf(t, file("a/b/c/d/e/f/g", "x")))
	deep.DiffID = digestOf([]byte("deep"))
	if _, err := Overlay([]LayerRef{deep}); !errors.Is(err, ErrOverlayLimit) {
		t.Errorf("past the limit during the layer: %v", err)
	}

	// A layer that needs more nodes on the way than the limit and its entries
	// allow fails even though it would end within the limit: "a/b/c/d/e/f"
	// takes 6 nodes, 5 are allowed while the layer is applied, and replacing
	// "a" by a file would have left 1.
	passing := summarize(t, tarOf(t, file("a/b/c/d/e/f", "x"), file("a", "y")))
	passing.DiffID = digestOf([]byte("passing"))
	if _, err := Overlay([]LayerRef{passing}); !errors.Is(err, ErrOverlayLimit) {
		t.Errorf("past the limit only during the layer: %v", err)
	}

	// The same layer read through Read is permanent, as before.
	imgOver := buildImage(t, amd64, below, []fe{file("new", "n")})
	e = newEnv(t, Limits{})
	idx = e.reg.add(imgOver)
	rd = e.reader.Read(context.Background(), e.target(imgOver, idx))
	if rd.Kind != Permanent || rd.Reason != ReasonOverlayLimit {
		t.Errorf("Read of a layer over the limit: %v %q", rd.Kind, rd.Reason)
	}
}

// cancelAfter is a context that reports cancellation from the nth call of Err.
type cancelAfter struct {
	context.Context
	left int
}

func (c *cancelAfter) Err() error {
	if c.left--; c.left < 0 {
		return context.Canceled
	}
	return nil
}

func TestDeletionsStopWithTheContext(t *testing.T) {
	// 2048 whiteouts: the scan before the deletions looks at the context twice,
	// so a cancellation from the third look is met in the loop of deletions.
	var entries []Entry
	for i := 0; i < 2048; i++ {
		entries = append(entries, Entry{Path: fmt.Sprintf("d%d", i), Type: TypeWhiteout})
	}
	ref := LayerRef{DiffID: digestOf([]byte("w")), Summary: LayerSummary{Version: SummaryVersion, Entries: entries}}
	if _, err := OverlayContext(&cancelAfter{Context: context.Background(), left: 2}, []LayerRef{ref}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled during the deletions: %v", err)
	}
	if _, err := OverlayContext(context.Background(), []LayerRef{ref}); err != nil {
		t.Errorf("not cancelled: %v", err)
	}
}

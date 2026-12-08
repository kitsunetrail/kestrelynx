package imagefs

import (
	"testing"
)

func TestHardlinkKindIsFixedWhenTheLinkIsApplied(t *testing.T) {
	const fifo = '6'
	// The name a hardlink names is replaced by a regular file in a later layer:
	// the link stays what it was made to.
	v := overlayOf(t,
		[]fe{{name: "libx", typ: fifo}, hard("libx.so", "libx"), file("t", "x"), hard("h", "t")},
		[]fe{file("libx", "real"), wh(".", "t")},
	)
	fs := &FS{v: v}
	for p, want := range map[string]PathKind{
		"libx":    KindFile, // replaced by a regular file
		"libx.so": KindOther,
		"h":       KindFile, // its name was removed, the link was a file when made
		"t":       KindMissing,
	} {
		if st, err := fs.Lstat(p); err != nil || st.Kind != want {
			t.Errorf("Lstat(%s) = %+v, %v; want %s", p, st, err, want)
		}
	}
	// Within a layer a name that comes after the link is not there yet.
	v = overlayOf(t, []fe{hard("early", "late"), file("late", "x"), hard("ok", "late")})
	fs = &FS{v: v}
	if st, _ := fs.Lstat("early"); st.Kind != KindOther {
		t.Errorf("a link to a later name is %s", st.Kind)
	}
	if st, _ := fs.Lstat("ok"); st.Kind != KindFile {
		t.Errorf("a link to an earlier name is %s", st.Kind)
	}
	// A link to a hardlink that was a file when the link was made is a file.
	v = overlayOf(t,
		[]fe{file("t", "x"), hard("h1", "t")},
		[]fe{hard("h2", "h1")},
		[]fe{wh(".", "h1")},
	)
	if st, _ := (&FS{v: v}).Lstat("h2"); st.Kind != KindFile {
		t.Errorf("a link to a link is %s", st.Kind)
	}
}

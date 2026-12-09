package apkremoval

import (
	"reflect"
	"testing"
)

func TestWorldNamesReadsEntriesAsTheWorldParserSplitsThem(t *testing.T) {
	cases := []struct {
		name     string
		world    string
		plain    map[string]bool
		conflict bool
		ok       bool
	}{
		{"one entry on each line", "busybox\nmusl\n", map[string]bool{"busybox": true, "musl": true}, false, true},
		{"entries on one line", "busybox musl\tzlib\r\n", map[string]bool{"busybox": true, "musl": true, "zlib": true}, false, true},
		{"an exact version is plain", "musl=1.2.5-r9\n", map[string]bool{"musl": true}, false, true},
		{"a tag or a range is not plain", "musl@edge\nzlib>=1.3\n", map[string]bool{"musl": false, "zlib": false}, false, true},
		{"an entry that excludes a package names none", "busybox\n!foo\n", map[string]bool{"busybox": true}, true, true},
		{"an incomplete entry leaves nothing said", "busybox\nmusl=\n", nil, false, false},
		{"an incomplete entry that excludes a package leaves nothing said", "busybox !musl=\n", nil, true, false},
		{"a tag sign without a tag leaves nothing said", "busybox\nmusl@\n", nil, false, false},
		{"an empty file", "", map[string]bool{}, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			plain, conflict, ok := WorldNames([]byte(c.world))
			if !reflect.DeepEqual(plain, c.plain) || conflict != c.conflict || ok != c.ok {
				t.Errorf("WorldNames = %v, %v, %v", plain, conflict, ok)
			}
		})
	}
}

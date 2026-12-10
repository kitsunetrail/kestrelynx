package main

import "testing"

func TestMountCovers(t *testing.T) {
	info := `1200 1100 0:50 / / rw,relatime - overlay overlay rw
1201 1200 0:53 / /proc rw,nosuid - proc proc rw
1202 1200 8:1 /var/lib/docker/volumes/x/_data /var/lib/kestrelynx-runtime ro,relatime - ext4 /dev/sda1 rw
1203 1200 8:1 /a /with\040space rw - ext4 /dev/sda1 rw
1204 1200 8:1 /srv/data /data rw - ext4 /dev/sda1 rw
short line
`
	tests := []struct {
		dir  string
		want bool
	}{
		{"/var/lib/kestrelynx-runtime", true},
		{"/var/lib/kestrelynx-runtime/", true},
		{"/var/lib/kestrelynx-runtime/../kestrelynx-runtime", true},
		{"/var/lib/kestrelynx-runtime/sub", true},
		{"/data/runtime", true},
		{"/data", true},
		{"/with space/x", true},
		{"/proc", true},
		{"/var/lib/kestrelynx", false},
		{"/var/lib", false},
		{"/database", false},
		{"/", false},
		{"/rw", false},
	}
	for _, tt := range tests {
		if got := mountCovers(info, tt.dir); got != tt.want {
			t.Errorf("mountCovers(%q) = %v, want %v", tt.dir, got, tt.want)
		}
	}
	if mountCovers("", "/x") {
		t.Error("an empty table covers nothing")
	}
	if mountCovers("1200 1100 0:50 / / rw - overlay overlay rw\n", "/var/lib/kestrelynx-runtime") {
		t.Error("the root mount alone covers nothing")
	}
}

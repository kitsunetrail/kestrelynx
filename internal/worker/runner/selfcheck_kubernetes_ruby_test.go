//go:build unix

package runner

import (
	"io/fs"
	"strings"
	"testing"
	"time"
)

// k8sRubyImage is k8sImage with the part of an official ruby image that matters
// to the check: the gem directory, which the image makes writable by everyone
// (mode 1777, owned by root). On the read-only root of a work Pod access(2)
// reports it as not writable, so the fake says the same.
func k8sRubyImage() fakeFS {
	img := k8sImage()
	img["/"].children = append(img["/"].children, "usr")
	img["/usr"] = dir("local")
	img["/usr/local"] = dir("bundle", "etc")
	img["/usr/local/bundle"] = &fakeEntry{mode: fs.ModeDir | 0o1777}
	img["/usr/local/etc"] = dir("gemrc")
	img["/usr/local/etc/gemrc"] = &fakeEntry{mode: 0o644}
	return img
}

// The gem directory of a ruby image needs no cover in a work Pod: the root
// filesystem is read only, so it cannot be written although its mode allows
// everyone to.
func TestKubernetesSelfCheckAcceptsTheGemDirectoryOfARubyImage(t *testing.T) {
	if err := k8sCfg(t, k8sMountInfo, k8sRubyImage(), fakeProbe{}).selfCheck(); err != nil {
		t.Fatal(err)
	}
}

func TestKubernetesSelfCheckStillRefusesWhatItRefusesForARubyImage(t *testing.T) {
	cases := map[string]struct {
		mounts string
		mod    func(fakeFS)
		probe  fakeProbe
		want   string
	}{
		"gem directory writable":        {k8sMountInfo, func(f fakeFS) { f["/usr/local/bundle"].writable = true }, fakeProbe{}, "/usr/local/bundle is writable"},
		"gem directory of the job user": {k8sMountInfo, func(f fakeFS) { f["/usr/local/bundle"].uid = 10001 }, fakeProbe{}, "owned by the job user"},
		"gem directory creatable":       {k8sMountInfo, nil, fakeProbe{create: map[string]bool{"/usr/local/bundle/.kestrelynx-selfcheck": true}}, "can be created"},
		// A Docker container covers the directory with a tmpfs; a work Pod has
		// no such volume, so a mount there is not the Pod's own.
		"gem directory mounted": {k8sMountInfo + "11 1 0:31 / /usr/local/bundle rw,relatime - tmpfs tmpfs rw,size=1024k\n", nil, fakeProbe{}, "unexpected mount at /usr/local/bundle"},
		"gem file writable":     {k8sMountInfo, func(f fakeFS) { f["/usr/local/etc/gemrc"].writable = true }, fakeProbe{}, "gemrc is writable"},
	}
	for name, c := range cases {
		img := k8sRubyImage()
		if c.mod != nil {
			c.mod(img)
		}
		cfg := k8sCfg(t, c.mounts, img, c.probe)
		cfg.MaxTime = time.Minute
		err := cfg.selfCheck()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to contain %q", name, err, c.want)
		}
	}
}

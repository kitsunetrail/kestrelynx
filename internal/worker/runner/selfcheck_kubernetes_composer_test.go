//go:build unix

package runner

import (
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/kitsunetrail/kestrelynx/internal/worker"
)

// k8sComposerImage is k8sImage with the part of an official composer image
// that matters to the check: the web root, which the image makes writable by
// everyone (mode 1777, owned by root). On the read-only root of a work Pod
// access(2) reports it as not writable, so the fake says the same.
func k8sComposerImage() fakeFS {
	img := k8sImage()
	img["/"].children = append(img["/"].children, "var")
	img["/var"] = dir("www")
	img["/var/www"] = dir("html")
	img["/var/www/html"] = &fakeEntry{mode: fs.ModeDir | 0o1777}
	return img
}

// The web root of a composer image needs no cover in a work Pod: the root
// filesystem is read only, so it cannot be written although its mode allows
// everyone to.
func TestKubernetesSelfCheckAcceptsTheWebRootOfAComposerImage(t *testing.T) {
	if err := k8sCfg(t, k8sMountInfo, k8sComposerImage(), fakeProbe{}).selfCheck(); err != nil {
		t.Fatal(err)
	}
}

func TestKubernetesSelfCheckProbesTheWebRoot(t *testing.T) {
	probe := worker.ComposerWebRoot + "/.kestrelynx-selfcheck"
	found := false
	for _, p := range DefaultKubernetesCheck().WriteProbes {
		found = found || p == probe
	}
	if !found {
		t.Errorf("no write probe at %s", probe)
	}
}

func TestKubernetesSelfCheckStillRefusesWhatItRefusesForAComposerImage(t *testing.T) {
	root := worker.ComposerWebRoot
	cases := map[string]struct {
		mounts string
		mod    func(fakeFS)
		probe  fakeProbe
		want   string
	}{
		"web root writable":        {k8sMountInfo, func(f fakeFS) { f[root].writable = true }, fakeProbe{}, root + " is writable"},
		"web root of the job user": {k8sMountInfo, func(f fakeFS) { f[root].uid = 10001 }, fakeProbe{}, "owned by the job user"},
		"web root creatable":       {k8sMountInfo, nil, fakeProbe{create: map[string]bool{root + "/.kestrelynx-selfcheck": true}}, "can be created"},
		// A Docker container covers the directory with a tmpfs; a work Pod has
		// no such volume, so a mount there is not the Pod's own.
		"web root mounted": {k8sMountInfo + "11 1 0:31 / " + root + " rw,relatime - tmpfs tmpfs rw,size=1024k\n", nil, fakeProbe{}, "unexpected mount at " + root},
		"file in web root": {k8sMountInfo, func(f fakeFS) {
			f[root].children = []string{"index.php"}
			f[root+"/index.php"] = &fakeEntry{mode: 0o644, writable: true}
		}, fakeProbe{}, "index.php is writable"},
	}
	for name, c := range cases {
		img := k8sComposerImage()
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

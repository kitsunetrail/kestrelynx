package kubernetes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/registry"
)

func hexDigest(c byte) string { return "sha256:" + strings.Repeat(string(c), 64) }

func registryDigest(c byte) inventory.Digest {
	d, _ := inventory.ParseDigest(inventory.DigestRegistry, hexDigest(c))
	return d
}

// fakeResolver answers by "<repository>|<tag or digest>". Two builds of one
// image are two indexes over one image manifest, as a build that changes
// nothing in the image makes them.
type fakeResolver struct {
	res   map[string]registry.Resolution
	err   map[string]error
	calls []string
}

func (f *fakeResolver) Resolve(_ context.Context, repo, tagOrDigest string, p inventory.Platform) (registry.Resolution, error) {
	k := repo + "|" + tagOrDigest
	f.calls = append(f.calls, k+"|"+p.OS+"/"+p.Architecture+"/"+p.Variant)
	if err := f.err[k]; err != nil {
		return registry.Resolution{}, err
	}
	r, ok := f.res[k]
	if !ok {
		return registry.Resolution{}, fmt.Errorf("%s: not found", k)
	}
	return r, nil
}

const appRepo = "ghcr.io/example/app"

// twoBuilds has the tags old and new on the indexes 'a' and 'b' over the one
// image manifest 'm', and the tag other on another image.
func twoBuilds() *fakeResolver {
	same := func(top byte) registry.Resolution {
		return registry.Resolution{TopDigest: hexDigest(top), ManifestDigest: hexDigest('m'), ConfigDigest: hexDigest('c')}
	}
	return &fakeResolver{res: map[string]registry.Resolution{
		appRepo + "|old":               same('a'),
		appRepo + "|new":               same('b'),
		appRepo + "|" + hexDigest('a'): same('a'),
		appRepo + "|" + hexDigest('b'): same('b'),
		appRepo + "|other":             {TopDigest: hexDigest('d'), ManifestDigest: hexDigest('e'), ConfigDigest: hexDigest('f')},
	}}
}

var amd64 = inventory.Platform{OS: "linux", Architecture: "amd64"}

// reported is a container whose status reports the tag old of the index 'a'.
func reported(name, spec string) inventory.Container {
	return inventory.Container{
		Name: name,
		Image: inventory.RunningImage{
			Ref:      appRepo + ":old",
			Registry: inventory.RegistryRef{Repository: appRepo, Digest: registryDigest('a')},
			Platform: amd64,
		},
		Declared: &inventory.Declared{Ref: spec, PullPolicy: "IfNotPresent"},
	}
}

func named(t *testing.T, c *Client, cs ...inventory.Container) []string {
	t.Helper()
	c.nameAsSpecs(context.Background(), cs)
	var out []string
	for _, ct := range cs {
		out = append(out, ct.Image.Ref)
	}
	return out
}

func TestNameAsSpecs(t *testing.T) {
	t.Run("another tag of the image that runs", func(t *testing.T) {
		r := twoBuilds()
		c := &Client{Resolver: r}
		if got := named(t, c, reported("ns/pod/app", appRepo+":new")); got[0] != appRepo+":new" {
			t.Errorf("ref = %q", got[0])
		}
		// The spec's tag and the running digest are both asked for.
		if len(r.calls) != 2 || r.calls[0] != appRepo+"|new|linux/amd64/" || r.calls[1] != appRepo+"|"+hexDigest('a')+"|linux/amd64/" {
			t.Errorf("calls = %v", r.calls)
		}
	})
	t.Run("the tag of the running index needs one request", func(t *testing.T) {
		r := twoBuilds()
		ct := reported("ns/pod/app", appRepo+":new")
		ct.Image.Registry.Digest = registryDigest('b')
		if got := named(t, &Client{Resolver: r}, ct); got[0] != appRepo+":new" || len(r.calls) != 1 {
			t.Errorf("ref = %q, calls = %v", got[0], r.calls)
		}
	})
	t.Run("a tag of another image", func(t *testing.T) {
		if got := named(t, &Client{Resolver: twoBuilds()}, reported("ns/pod/app", appRepo+":other")); got[0] != appRepo+":old" {
			t.Errorf("ref = %q", got[0])
		}
	})
	t.Run("the registry cannot be asked", func(t *testing.T) {
		r := twoBuilds()
		r.err = map[string]error{appRepo + "|new": errors.New("denied")}
		c := &Client{Resolver: r}
		if got := named(t, c, reported("ns/pod/app", appRepo+":new")); got[0] != appRepo+":old" {
			t.Errorf("ref = %q", got[0])
		}
		// The second half failing is a failure as well.
		r = twoBuilds()
		r.err = map[string]error{appRepo + "|" + hexDigest('a'): errors.New("denied")}
		if got := named(t, &Client{Resolver: r}, reported("ns/pod/app", appRepo+":new")); got[0] != appRepo+":old" {
			t.Errorf("after the running digest failed: ref = %q", got[0])
		}
	})
	t.Run("without a resolver", func(t *testing.T) {
		if got := named(t, &Client{}, reported("ns/pod/app", appRepo+":new")); got[0] != appRepo+":old" {
			t.Errorf("ref = %q", got[0])
		}
	})
	t.Run("the same name is not asked about", func(t *testing.T) {
		r := twoBuilds()
		if got := named(t, &Client{Resolver: r}, reported("ns/pod/app", "ghcr.io/example/app:old")); got[0] != appRepo+":old" || len(r.calls) != 0 {
			t.Errorf("ref = %q, calls = %v", got[0], r.calls)
		}
	})
	t.Run("another repository is not asked about", func(t *testing.T) {
		r := twoBuilds()
		if got := named(t, &Client{Resolver: r}, reported("ns/pod/app", "ghcr.io/example/mirror:new")); got[0] != appRepo+":old" || len(r.calls) != 0 {
			t.Errorf("ref = %q, calls = %v", got[0], r.calls)
		}
		ct := reported("ns/pod/app", appRepo+":new")
		ct.Image.Registry.Repository = "ghcr.io/example/mirror"
		if got := named(t, &Client{Resolver: r}, ct); got[0] != appRepo+":old" || len(r.calls) != 0 {
			t.Errorf("pulled from another repository: ref = %q, calls = %v", got[0], r.calls)
		}
	})
	t.Run("what the status lacks", func(t *testing.T) {
		r := twoBuilds()
		noDigest := reported("ns/pod/a", appRepo+":new")
		noDigest.Image.Registry = inventory.RegistryRef{}
		noPlatform := reported("ns/pod/b", appRepo+":new")
		noPlatform.Image.Platform = inventory.Platform{}
		noSpec := reported("ns/pod/c", "")
		for i, got := range named(t, &Client{Resolver: r}, noDigest, noPlatform, noSpec) {
			if got != appRepo+":old" {
				t.Errorf("%d: ref = %q", i, got)
			}
		}
		if len(r.calls) != 0 {
			t.Errorf("calls = %v", r.calls)
		}
	})
	t.Run("the digest the spec names is the running one", func(t *testing.T) {
		r := twoBuilds()
		got := named(t, &Client{Resolver: r},
			reported("ns/pod/a", appRepo+"@"+hexDigest('a')),
			reported("ns/pod/b", appRepo+":new@"+hexDigest('a')))
		if got[0] != appRepo+"@"+hexDigest('a') || got[1] != appRepo+":new@"+hexDigest('a') || len(r.calls) != 0 {
			t.Errorf("refs = %v, calls = %v", got, r.calls)
		}
	})
	t.Run("another digest of the image that runs", func(t *testing.T) {
		r := twoBuilds()
		if got := named(t, &Client{Resolver: r}, reported("ns/pod/app", appRepo+"@"+hexDigest('b'))); got[0] != appRepo+"@"+hexDigest('b') {
			t.Errorf("ref = %q", got[0])
		}
	})
	t.Run("a spec without a tag names latest", func(t *testing.T) {
		r := twoBuilds()
		r.res[appRepo+"|latest"] = r.res[appRepo+"|new"]
		if got := named(t, &Client{Resolver: r}, reported("ns/pod/app", appRepo)); got[0] != appRepo+":latest" {
			t.Errorf("ref = %q", got[0])
		}
	})
	t.Run("the repository keeps the spelling of the status", func(t *testing.T) {
		const hub = "docker.io/library/nginx"
		r := &fakeResolver{res: map[string]registry.Resolution{
			hub + "|1.27":              {TopDigest: hexDigest('b'), ManifestDigest: hexDigest('m')},
			hub + "|" + hexDigest('a'): {TopDigest: hexDigest('a'), ManifestDigest: hexDigest('m')},
		}}
		ct := reported("ns/pod/app", "nginx:1.27")
		ct.Image.Ref, ct.Image.Registry.Repository = hub+":mainline", hub
		if got := named(t, &Client{Resolver: r}, ct); got[0] != hub+":1.27" {
			t.Errorf("ref = %q", got[0])
		}
	})
	t.Run("a variant is not asked for", func(t *testing.T) {
		r := twoBuilds()
		ct := reported("ns/pod/app", appRepo+":new")
		ct.Image.Platform.Variant = "v8"
		named(t, &Client{Resolver: r}, ct)
		if len(r.calls) == 0 || !strings.HasSuffix(r.calls[0], "|linux/amd64/") {
			t.Errorf("calls = %v", r.calls)
		}
		if ct.Image.Platform.Variant != "v8" {
			t.Errorf("the platform of the image changed: %+v", ct.Image.Platform)
		}
	})
}

func TestNameAsSpecsAsksOnce(t *testing.T) {
	r := twoBuilds()
	c := &Client{Resolver: r}
	got := named(t, c, reported("ns/pod-1/app", appRepo+":new"), reported("ns/pod-2/app", appRepo+":new"), reported("ns/pod-3/app", appRepo+":other"), reported("ns/pod-4/app", appRepo+":other"))
	if got[0] != appRepo+":new" || got[1] != appRepo+":new" || got[2] != appRepo+":old" || got[3] != appRepo+":old" {
		t.Errorf("refs = %v", got)
	}
	// Two names, two requests each.
	if len(r.calls) != 4 {
		t.Errorf("calls = %v", r.calls)
	}
	// A confirmed name is not asked about again in a later listing, whatever
	// the registry says by then; a name that was not confirmed is.
	r.calls = nil
	r.err = map[string]error{appRepo + "|new": errors.New("gone")}
	got = named(t, c, reported("ns/pod-1/app", appRepo+":new"), reported("ns/pod-3/app", appRepo+":other"))
	if got[0] != appRepo+":new" || got[1] != appRepo+":old" || len(r.calls) != 2 {
		t.Errorf("later listing: refs = %v, calls = %v", got, r.calls)
	}
}

func TestNameAsSpecsLimit(t *testing.T) {
	r := twoBuilds()
	var cs []inventory.Container
	for i := 0; i < maxSpecNameChecks+3; i++ {
		tag := fmt.Sprintf("t%d", i)
		r.res[appRepo+"|"+tag] = r.res[appRepo+"|new"]
		cs = append(cs, reported(fmt.Sprintf("ns/pod-%d/app", i), appRepo+":"+tag))
	}
	c := &Client{Resolver: r}
	got := named(t, c, cs...)
	changed := 0
	for _, ref := range got {
		if ref != appRepo+":old" {
			changed++
		}
	}
	if changed != maxSpecNameChecks {
		t.Errorf("%d names taken, want %d", changed, maxSpecNameChecks)
	}
	// The ones left over have their turn in the next listing.
	for i := range cs {
		cs[i].Image.Ref = appRepo + ":old"
	}
	for i, ref := range named(t, c, cs...) {
		if ref == appRepo+":old" {
			t.Errorf("container %d still under the reported name", i)
		}
	}
}

func TestNameAsSpecsInitContainers(t *testing.T) {
	r := twoBuilds()
	desc := &inventory.PodInit{Containers: []inventory.InitObservation{
		{Name: "migrate", HasStatus: true, Declared: inventory.Declared{Ref: appRepo + ":new"}, Image: reported("", "").Image},
		{Name: "waiting", Declared: inventory.Declared{Ref: appRepo + ":new"}},
	}}
	a, b := reported("ns/pod/app", appRepo+":old"), reported("ns/pod/side", appRepo+":old")
	a.PodInit, b.PodInit = desc, desc
	named(t, &Client{Resolver: r}, a, b)
	if got := desc.Containers[0].Image.Ref; got != appRepo+":new" {
		t.Errorf("init container: ref = %q", got)
	}
	if got := desc.Containers[1].Image.Ref; got != "" {
		t.Errorf("init container without a status: ref = %q", got)
	}
	if len(r.calls) != 2 {
		t.Errorf("calls = %v", r.calls)
	}
}

// The listing itself names the containers, before they are sorted by their
// names.
func TestRunningContainersNamesAsSpecs(t *testing.T) {
	pod := func(name, spec string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{
  "metadata": {"namespace": "default", "name": %q},
  "spec": {"nodeName": "node-amd64-1", "containers": [{"name": "app", "image": %q}]},
  "status": {"containerStatuses": [{
    "name": "app", "image": "ghcr.io/example/app:old", "imageID": "ghcr.io/example/app@%s",
    "state": {"running": {"startedAt": "2026-01-01T00:00:00Z"}}}]}
}`, name, spec, hexDigest('a')))
	}
	for _, observe := range []bool{false, true} {
		f := newFakeServer(t)
		if observe {
			serveK3s(f, map[string][]byte{})
		}
		f.on("/api/v1/nodes", ok(envelope("", loadFixture(t, "node_amd64.json"))))
		f.on("/api/v1/pods", ok(envelope("", pod("a", appRepo+":old"), pod("b", appRepo+":new"), pod("c", appRepo+":other"))))
		c := newTestClient(t, f.start(), nil)
		c.Resolver = twoBuilds()
		var cs []inventory.Container
		var err error
		if observe {
			cs, _, err = c.Observe(context.Background())
		} else {
			cs, err = c.RunningContainers(context.Background())
		}
		if err != nil {
			t.Fatalf("observe %v: %v", observe, err)
		}
		got := map[string]string{}
		var order []string
		for _, ct := range cs {
			got[ct.Name] = ct.Image.Ref
			order = append(order, ct.Image.Ref)
		}
		want := map[string]string{"default/a/app": appRepo + ":old", "default/b/app": appRepo + ":new", "default/c/app": appRepo + ":old"}
		for name, ref := range want {
			if got[name] != ref {
				t.Errorf("observe %v: %s runs %q, want %q", observe, name, got[name], ref)
			}
		}
		if len(order) != 3 || order[0] != appRepo+":new" {
			t.Errorf("observe %v: order = %v", observe, order)
		}
	}
}

// Whichever name is not used is kept as the other one, confirmed or not, and
// nothing is kept where there is one name.
func TestNameAsSpecsKeepsTheOtherName(t *testing.T) {
	failing := twoBuilds()
	failing.err = map[string]error{appRepo + "|new": errors.New("denied")}
	noDigest := reported("ns/pod/app", appRepo+":new")
	noDigest.Image.Registry = inventory.RegistryRef{}
	for _, tc := range []struct {
		name       string
		c          *Client
		ct         inventory.Container
		ref, other string
	}{
		{"the spec's name is used", &Client{Resolver: twoBuilds()}, reported("ns/pod/app", appRepo+":new"), appRepo + ":new", appRepo + ":old"},
		{"a tag of another image", &Client{Resolver: twoBuilds()}, reported("ns/pod/app", appRepo+":other"), appRepo + ":old", appRepo + ":other"},
		{"the registry cannot be asked", &Client{Resolver: failing}, reported("ns/pod/app", appRepo+":new"), appRepo + ":old", appRepo + ":new"},
		{"the status has no digest", &Client{Resolver: twoBuilds()}, noDigest, appRepo + ":old", appRepo + ":new"},
		{"a spec without a tag", &Client{Resolver: twoBuilds()}, reported("ns/pod/app", appRepo), appRepo + ":old", appRepo + ":latest"},
		{"the same name", &Client{Resolver: twoBuilds()}, reported("ns/pod/app", "ghcr.io/example/app:old"), appRepo + ":old", ""},
		{"another repository", &Client{Resolver: twoBuilds()}, reported("ns/pod/app", "ghcr.io/example/mirror:new"), appRepo + ":old", ""},
		{"no spec", &Client{Resolver: twoBuilds()}, reported("ns/pod/app", ""), appRepo + ":old", ""},
	} {
		cs := []inventory.Container{tc.ct}
		tc.c.nameAsSpecs(context.Background(), cs)
		if got := cs[0].Image; got.Ref != tc.ref || got.OtherRef != tc.other {
			t.Errorf("%s: ref = %q, other = %q, want %q and %q", tc.name, got.Ref, got.OtherRef, tc.ref, tc.other)
		}
	}
}

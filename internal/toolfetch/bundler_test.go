package toolfetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// gem makes a .gem file: a tar of metadata.gz, data.tar.gz and
// checksums.yaml.gz, where data.tar.gz holds the given files.
func gem(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var data bytes.Buffer
	zw := gzip.NewWriter(&data)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	zw.Close()
	return outerGem(t, []gemMember{{name: "metadata.gz", body: []byte("m")}, {name: "data.tar.gz", body: data.Bytes()}, {name: "checksums.yaml.gz", body: []byte("c")}})
}

type gemMember struct {
	name string
	typ  byte
	link string
	body []byte
}

func outerGem(t *testing.T, members []gemMember) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, m := range members {
		typ := m.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: m.name, Typeflag: typ, Mode: 0o444, Linkname: m.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(m.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write(m.body)
		}
	}
	tw.Close()
	return buf.Bytes()
}

// bundlerPkg describes a fake release of the bundler gem.
type bundlerPkg struct {
	version   string
	files     map[string]string // the gem's files; the default has the entry
	body      []byte            // the .gem, instead of one made from files
	published time.Time
	checksum  string // the sha256 the index lists; the file's when empty
	noTime    bool
	extra     []string // lines added to the index before the one of the release
}

// addBundler registers the compact index of bundler and the gem file, and
// returns the file's bytes.
func (f *fakeRegistry) addBundler(p bundlerPkg) []byte {
	f.t.Helper()
	body := p.body
	if body == nil {
		files := p.files
		if files == nil {
			files = map[string]string{"exe/bundle": "#!/usr/bin/env ruby\n", "lib/bundler.rb": "x"}
		}
		body = gem(f.t, files)
	}
	sum := p.checksum
	if sum == "" {
		sum = hexOf("sha256", body)
	}
	lastBundlerSum = sum
	attrs := "checksum:" + sum + ",ruby:>= 3.2.0,rubygems:>= 3.4.1"
	if !p.noTime {
		attrs += ",created_at:" + p.published.UTC().Format("2006-01-02T15:04:05Z")
	}
	lines := append([]string{"---", "2.0.0 |checksum:" + strings.Repeat("0", 64) + ",created_at:2020-01-01T00:00:00Z"}, p.extra...)
	lines = append(lines, p.version+" |"+attrs)
	f.serveBytes("/info/bundler", []byte(strings.Join(lines, "\n")+"\n"))
	f.serveBytes("/gems/bundler-"+p.version+".gem", body)
	return body
}

// lastBundlerSum is the sha256 the index of the last release added lists; the
// requests of the tests carry it as the one they expect.
var lastBundlerSum string

func bundlerReq(version string) Request {
	return Request{Manager: ManagerBundler, Version: version, Platform: PlatformAmd64, ExpectSHA256: lastBundlerSum}
}

func TestBundlerFetchAndCacheHit(t *testing.T) {
	f := newFakeRegistry(t)
	pub := time.Date(2025, 5, 13, 10, 57, 19, 0, time.UTC)
	body := f.addBundler(bundlerPkg{version: "2.6.9", published: pub})
	dir := t.TempDir()
	p := f.provider(t, dir, nil)

	a, err := p.Provide(context.Background(), bundlerReq("2.6.9"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Manager != ManagerBundler || a.Version != "2.6.9" || a.Format != FormatGem || a.Entry != "exe/bundle" || a.RunWithNode || a.Size != int64(len(body)) {
		t.Fatalf("artifact = %+v", a)
	}
	if a.SHA256 != hexOf("sha256", body) || a.SHA512 != hexOf("sha512", body) || a.RegistryDigest != "sha256-"+a.SHA256 {
		t.Fatalf("hashes = %+v", a)
	}
	if !a.PublishedAt.Equal(pub) || a.SpecHashChecked != "" || a.Wrapper != nil {
		t.Fatalf("published %v, spec %q, wrapper %v", a.PublishedAt, a.SpecHashChecked, a.Wrapper)
	}
	data, err := os.ReadFile(a.Path)
	if err != nil || !bytes.Equal(data, body) {
		t.Fatalf("file: %v", err)
	}
	if f.count("/info/bundler") != 1 || f.count("/gems/bundler-2.6.9.gem") != 1 {
		t.Fatalf("requests: %v", f.hits)
	}

	// A hit hashes the file again and makes no request; a Node.js version
	// given besides is not asked about.
	before := f.total()
	r := bundlerReq("2.6.9")
	r.NodeVersion = "not a version"
	b, err := p.Provide(context.Background(), r)
	if err != nil || b.Path != a.Path || b.SHA256 != a.SHA256 || f.total() != before {
		t.Fatalf("hit: %+v %v, %d requests", b, err, f.total()-before)
	}
	// The same file serves the other platform's request after a fetch of its own.
	arm := bundlerReq("2.6.9")
	arm.Platform = PlatformArm64
	c, err := p.Provide(context.Background(), arm)
	if err != nil || c.SHA256 != a.SHA256 {
		t.Fatalf("arm64: %+v %v", c, err)
	}
}

func TestBundlerRequestRefusals(t *testing.T) {
	f := newFakeRegistry(t)
	p := f.provider(t, t.TempDir(), nil)
	for _, v := range []string{"", "2.6", "2", "2.6.9.1", "4.1.0.beta3", "2.6.9-rc1", "2.6.9+b", "v2.6.9", "~> 2.6", "02.6.9", "2.6.x"} {
		_, err := p.Provide(context.Background(), bundlerReq(v))
		wantErr(t, err, ClassManual, CodeVersionUnsupported)
	}
	r := bundlerReq("2.6.9")
	r.Platform = "linux/s390x"
	wantErr(t, mustErr(p.Provide(context.Background(), r)), ClassManual, CodeVersionUnsupported)
	// A hash the project declared is not a thing for bundler.
	r = bundlerReq("2.6.9")
	r.SpecHash = "sha256." + strings.Repeat("a", 64)
	wantErr(t, mustErr(p.Provide(context.Background(), r)), ClassManual, CodeHashUnsupported)
	if f.total() != 0 {
		t.Fatalf("refusals made %d requests", f.total())
	}
	if ok, why := CheckVersion(ManagerBundler, "2.6.9"); !ok {
		t.Errorf("2.6.9: %s", why)
	}
	if ok, _ := CheckVersion(ManagerBundler, "2.6"); ok {
		t.Error("2.6 accepted")
	}
	if DefaultVersion(ManagerBundler, "ruby3.4") != "" {
		t.Error("bundler has a default version")
	}
}

func TestBundlerIndexLines(t *testing.T) {
	sum := strings.Repeat("a", 64)
	cases := map[string]struct {
		doc  string
		want string // "" for a line found
		code Code
		cls  Class
	}{
		"found": {doc: "---\n2.6.9 |checksum:" + sum + ",ruby:>= 3.1.0,created_at:2025-05-13T10:57:19Z\n"},
		"platform and content-address lines are other files": {
			doc: "---\n2.6.9-java |checksum:" + strings.Repeat("b", 64) + "\n2.6.9-" + strings.Repeat("c", 64) + " |checksum:" + strings.Repeat("d", 64) +
				",platform:x86_64-linux\n2.6.9 |checksum:" + sum + ",created_at:2025-05-13T10:57:19Z\n"},
		"a longer version is not the version": {doc: "---\n2.6.90 |checksum:" + strings.Repeat("b", 64) + "\n2.6.9 |checksum:" + sum + "\n"},
		"the platform ruby":                   {doc: "2.6.9 |checksum:" + sum + ",platform:ruby\n"},
		"no line":                             {doc: "---\n2.6.8 |checksum:" + sum + "\n", want: "not in the registry", code: CodeVersionNotFound, cls: ClassManual},
		"only a platform line":                {doc: "---\n2.6.9-java |checksum:" + sum + "\n", want: "not in the registry", code: CodeVersionNotFound, cls: ClassManual},
		"two lines":                           {doc: "2.6.9 |checksum:" + sum + "\n2.6.9 |checksum:" + sum + "\n", want: "2 times", code: CodeMetadataInvalid, cls: ClassManual},
		"another platform":                    {doc: "2.6.9 |checksum:" + sum + ",platform:java\n", want: "platform", code: CodeMetadataInvalid, cls: ClassManual},
		"no separator":                        {doc: "2.6.9 checksum:" + sum + "\n", want: "cannot be read", code: CodeMetadataInvalid, cls: ClassManual},
		"no checksum":                         {doc: "2.6.9 |ruby:>= 3.1.0\n", want: "no sha256", code: CodeMetadataInvalid, cls: ClassManual},
		"a short checksum":                    {doc: "2.6.9 |checksum:abcd\n", want: "no sha256", code: CodeMetadataInvalid, cls: ClassManual},
		"an upper case checksum":              {doc: "2.6.9 |checksum:" + strings.ToUpper(sum) + "\n", want: "no sha256", code: CodeMetadataInvalid, cls: ClassManual},
		"a checksum that is not hex":          {doc: "2.6.9 |checksum:" + strings.Repeat("g", 64) + "\n", want: "no sha256", code: CodeMetadataInvalid, cls: ClassManual},
		"an empty document":                   {doc: "", want: "not in the registry", code: CodeVersionNotFound, cls: ClassManual},
	}
	for name, c := range cases {
		line, e := compactIndexLine([]byte(c.doc), "2.6.9")
		if c.want == "" {
			if e != nil || len(line.checksum) != 64 {
				t.Errorf("%s: %+v %v", name, line, e)
			}
			if name == "found" && (line.checksum != sum || !line.created.Equal(time.Date(2025, 5, 13, 10, 57, 19, 0, time.UTC))) {
				t.Errorf("%s: %+v", name, line)
			}
			continue
		}
		if e == nil || e.Code != c.code || e.Class != c.cls || !strings.Contains(e.Detail, c.want) {
			t.Errorf("%s: %v, want %s/%s containing %q", name, e, c.cls, c.code, c.want)
		}
	}
	// The line that is not the one wanted is not read at all: a broken line
	// for a platform release does not matter.
	if _, e := compactIndexLine([]byte("2.6.9-java |checksum:zz\n2.6.9 |checksum:"+sum+"\n"), "2.6.9"); e != nil {
		t.Errorf("a broken line of another release: %v", e)
	}
}

func TestBundlerChecksumMismatchLeavesNothing(t *testing.T) {
	f := newFakeRegistry(t)
	f.addBundler(bundlerPkg{version: "2.6.9", published: old, checksum: strings.Repeat("a", 64)})
	dir := t.TempDir()
	p := f.provider(t, dir, nil)
	wantErr(t, mustErr(p.Provide(context.Background(), bundlerReq("2.6.9"))), ClassManual, CodeHashMismatch)
	ents, _ := os.ReadDir(dir + "/tools/blobs")
	tmp, _ := os.ReadDir(dir + "/tools/tmp")
	if len(ents) != 0 || len(tmp) != 0 {
		t.Fatalf("left %d blobs and %d temporary files", len(ents), len(tmp))
	}
	// A file that is another file than the one the index lists, whatever it
	// holds, is refused the same way.
	f.addBundler(bundlerPkg{version: "2.6.9", published: old})
	f.serveBytes("/gems/bundler-2.6.9.gem", gem(t, map[string]string{"exe/bundle": "evil"}))
	p = f.provider(t, t.TempDir(), nil)
	wantErr(t, mustErr(p.Provide(context.Background(), bundlerReq("2.6.9"))), ClassManual, CodeHashMismatch)
}

func TestBundlerAge(t *testing.T) {
	f := newFakeRegistry(t)
	now := time.Now()
	f.addBundler(bundlerPkg{version: "2.6.9", published: now.Add(-71 * time.Hour)})
	p := f.provider(t, t.TempDir(), nil)
	e := wantErr(t, mustErr(p.Provide(context.Background(), bundlerReq("2.6.9"))), ClassDeferred, CodeTooNew)
	if !strings.Contains(e.Detail, "can be used from") {
		t.Errorf("detail = %s", e.Detail)
	}
	if f.count("/gems/bundler-2.6.9.gem") != 0 {
		t.Error("a release that is too new was downloaded")
	}
	// No time at all is deferred too, and a release past its period is taken.
	f.addBundler(bundlerPkg{version: "2.6.9", noTime: true})
	wantErr(t, mustErr(p.Provide(context.Background(), bundlerReq("2.6.9"))), ClassDeferred, CodeTooNew)
	f.addBundler(bundlerPkg{version: "2.6.9", published: now.Add(-73 * time.Hour)})
	if _, err := p.Provide(context.Background(), bundlerReq("2.6.9")); err != nil {
		t.Fatal(err)
	}
	// A hit applies the period again, with the waiting period of the provider.
	strict := f.provider(t, p.cache.dir[:len(p.cache.dir)-len("/tools")], func(c *Config) { c.MinReleaseAge = 1000 * time.Hour })
	wantErr(t, mustErr(strict.Provide(context.Background(), bundlerReq("2.6.9"))), ClassDeferred, CodeTooNew)
}

func TestBundlerNotFound(t *testing.T) {
	f := newFakeRegistry(t)
	p := f.provider(t, t.TempDir(), nil)
	// The index of the gem is not there.
	wantErr(t, mustErr(p.Provide(context.Background(), bundlerReq("2.6.9"))), ClassManual, CodeVersionNotFound)
	// The index lists the release and the file is not served.
	f.addBundler(bundlerPkg{version: "2.6.9", published: old})
	f.handle("/gems/bundler-2.6.9.gem", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	wantErr(t, mustErr(p.Provide(context.Background(), bundlerReq("2.6.9"))), ClassManual, CodeVersionNotFound)
	// The server is out of order: deferred, and the index asked for twice.
	f.handle("/info/bundler", func(w http.ResponseWriter, r *http.Request) { http.Error(w, "busy", http.StatusServiceUnavailable) })
	before := f.count("/info/bundler")
	wantErr(t, mustErr(p.Provide(context.Background(), bundlerReq("2.6.9"))), ClassDeferred, CodeFetchFailed)
	if got := f.count("/info/bundler") - before; got != 2 {
		t.Errorf("the index was requested %d times, want 2", got)
	}
}

func TestBundlerRedirects(t *testing.T) {
	f := newFakeRegistry(t)
	body := f.addBundler(bundlerPkg{version: "2.6.9", published: old})
	f.serveBytes("/real.gem", body)

	// The host of rubygems.org is the only one a request goes to; any other is
	// refused, and so are plain HTTP, user information and another port.
	for _, to := range []string{
		"https://evil.example/x.gem", "https://production.cf.rubygems.org/x.gem", "http://" + strings.TrimPrefix(f.srv.URL, "https://") + "/real.gem",
		"https://u:p@" + strings.TrimPrefix(f.srv.URL, "https://") + "/real.gem", "https://127.0.0.1:1/real.gem",
	} {
		f.handle("/gems/bundler-2.6.9.gem", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusFound) })
		p := f.provider(t, t.TempDir(), nil)
		wantErr(t, mustErr(p.Provide(context.Background(), bundlerReq("2.6.9"))), ClassDeferred, CodeFetchFailed)
	}
	// Within the host it is fine.
	f.handle("/gems/bundler-2.6.9.gem", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/real.gem", http.StatusFound) })
	p := f.provider(t, t.TempDir(), nil)
	if _, err := p.Provide(context.Background(), bundlerReq("2.6.9")); err != nil {
		t.Fatal(err)
	}
}

func TestBundlerAllowedHosts(t *testing.T) {
	// The real addresses of the two places the files come from.
	u := func(s string) *url.URL { x, _ := url.Parse(s); return x }
	// Each manager has the hosts of its own: rubygems.org is no host for the
	// registries of npm, pnpm and uv, and theirs are none for bundler.
	for _, h := range []string{"index.rubygems.org", "rubygems.org", "production.cf.rubygems.org", "evil.example"} {
		if allowedHosts[h] || defaultNetPolicy.check(u("https://"+h+"/x")) == nil {
			t.Errorf("%s is a host of npm, pnpm and uv", h)
		}
	}
	for _, h := range []string{"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"} {
		if !allowedHosts[h] || defaultNetPolicy.check(u("https://"+h+"/x")) != nil {
			t.Errorf("%s is no host of npm, pnpm and uv", h)
		}
		if gemIndexPolicy.check(u("https://"+h+"/x")) == nil || gemFilePolicy.check(u("https://"+h+"/x")) == nil {
			t.Errorf("%s is a host of bundler", h)
		}
	}
	if gemIndexPolicy.check(u("https://index.rubygems.org/info/bundler")) != nil || gemIndexPolicy.check(u("https://rubygems.org/info/bundler")) != nil == false {
		t.Error("the policy of the index")
	}
	if gemFilePolicy.check(u("https://rubygems.org/gems/bundler-2.6.9.gem")) != nil || gemFilePolicy.check(u("https://index.rubygems.org/x")) == nil ||
		gemFilePolicy.check(u("https://production.cf.rubygems.org/x")) == nil || gemFilePolicy.check(u("http://rubygems.org/x")) == nil {
		t.Error("the policy of the gem file")
	}
	p, err := New(Config{StorageDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if p.gemIndexNet.policy.hosts["rubygems.org"] || !p.gemIndexNet.noRedirect || p.gemFileNet.noRedirect {
		t.Error("the fetchers of the gem are not set as they should be")
	}
	if p.gemsIndex != "https://index.rubygems.org" || p.gems != "https://rubygems.org" {
		t.Errorf("addresses %s %s", p.gemsIndex, p.gems)
	}
}

func TestBundlerOversizedBodies(t *testing.T) {
	f := newFakeRegistry(t)
	big := func(n int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			chunk := bytes.Repeat([]byte(" "), 1<<20)
			for i := 0; i < n; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		}
	}
	f.addBundler(bundlerPkg{version: "2.6.9", published: old})
	f.handle("/gems/bundler-2.6.9.gem", big(65))
	p := f.provider(t, t.TempDir(), nil)
	wantErr(t, mustErr(p.Provide(context.Background(), bundlerReq("2.6.9"))), ClassManual, CodeArtifactInvalid)
	f.handle("/info/bundler", big(9))
	p = f.provider(t, t.TempDir(), nil)
	wantErr(t, mustErr(p.Provide(context.Background(), bundlerReq("2.6.9"))), ClassManual, CodeMetadataInvalid)
}

func TestBundlerGemShapes(t *testing.T) {
	f := newFakeRegistry(t)
	p := f.provider(t, t.TempDir(), nil)
	n := 0
	try := func(body []byte, files map[string]string) error {
		n++
		v := fmt.Sprintf("2.6.%d", n)
		f.addBundler(bundlerPkg{version: v, published: old, body: body, files: files})
		p.NewCycle()
		return mustErr(p.Provide(context.Background(), bundlerReq(v)))
	}
	if err := try(nil, nil); err != nil {
		t.Fatalf("a good gem: %v", err)
	}
	// No exe/bundle.
	wantErr(t, try(nil, map[string]string{"lib/bundler.rb": "x"}), ClassManual, CodeArtifactInvalid)
	// A path that leaves the directory, an absolute path and a dot path.
	for _, name := range []string{"../exe/bundle", "/exe/bundle", "./exe/bundle", "lib/../exe/bundle", "lib//x"} {
		wantErr(t, try(nil, map[string]string{"exe/bundle": "x", name: "y"}), ClassManual, CodeArtifactInvalid)
	}
	// A symbolic link in the data, and members of the outer tar that are not
	// plain files.
	data := func(entries func(*tar.Writer)) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		entries(tw)
		tw.Close()
		zw.Close()
		return buf.Bytes()
	}
	reg := func(tw *tar.Writer, name, body string) {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	wantErr(t, try(outerGem(t, []gemMember{{name: "data.tar.gz", body: data(func(tw *tar.Writer) {
		reg(tw, "exe/bundle", "x")
		tw.WriteHeader(&tar.Header{Name: "lib/link", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
	})}}), nil), ClassManual, CodeArtifactInvalid)
	wantErr(t, try(outerGem(t, []gemMember{{name: "data.tar.gz", body: data(func(tw *tar.Writer) {
		reg(tw, "exe/bundle", "x")
		tw.WriteHeader(&tar.Header{Name: "lib/hard", Linkname: "exe/bundle", Typeflag: tar.TypeLink})
	})}}), nil), ClassManual, CodeArtifactInvalid)
	good := data(func(tw *tar.Writer) { reg(tw, "exe/bundle", "x") })
	wantErr(t, try(outerGem(t, []gemMember{{name: "metadata.gz", typ: tar.TypeSymlink, link: "/etc/passwd"}, {name: "data.tar.gz", body: good}}), nil), ClassManual, CodeArtifactInvalid)
	wantErr(t, try(outerGem(t, []gemMember{{name: "x/metadata.gz", body: []byte("m")}, {name: "data.tar.gz", body: good}}), nil), ClassManual, CodeArtifactInvalid)
	wantErr(t, try(outerGem(t, []gemMember{{name: "metadata.gz", body: []byte("m")}}), nil), ClassManual, CodeArtifactInvalid)
	wantErr(t, try(outerGem(t, []gemMember{{name: "data.tar.gz", body: good}, {name: "data.tar.gz", body: good}}), nil), ClassManual, CodeArtifactInvalid)
	wantErr(t, try(outerGem(t, []gemMember{{name: "data.tar.gz", body: []byte("not gzip")}}), nil), ClassManual, CodeArtifactInvalid)
	// The entry twice, as a directory, too many files, too much once expanded
	// (170 MiB of zeros compresses to a few hundred kB), and not a tar at all.
	wantErr(t, try(outerGem(t, []gemMember{{name: "data.tar.gz", body: data(func(tw *tar.Writer) { reg(tw, "exe/bundle", "x"); reg(tw, "exe/bundle", "y") })}}), nil), ClassManual, CodeArtifactInvalid)
	wantErr(t, try(outerGem(t, []gemMember{{name: "data.tar.gz", body: data(func(tw *tar.Writer) {
		tw.WriteHeader(&tar.Header{Name: "exe/bundle", Mode: 0o755, Typeflag: tar.TypeDir})
	})}}), nil), ClassManual, CodeArtifactInvalid)
	many := map[string]string{"exe/bundle": "x"}
	for i := 0; i < maxArchiveFile; i++ {
		many["lib/f"+itoa(i)] = ""
	}
	wantErr(t, try(nil, many), ClassManual, CodeArtifactInvalid)
	wantErr(t, try(nil, map[string]string{"exe/bundle": "x", "lib/big": strings.Repeat("\x00", 170<<20)}), ClassManual, CodeArtifactInvalid)
	wantErr(t, try([]byte("not an archive"), nil), ClassManual, CodeArtifactInvalid)
}

func TestBundlerAndTheOtherManagersDoNotShareAnEntry(t *testing.T) {
	// The files of two managers with the same version number are two entries.
	f := newFakeRegistry(t)
	f.addBundler(bundlerPkg{version: "11.21.0", published: old})
	f.addNpm(npmPkg{name: "npm", version: "11.21.0", files: map[string]string{"bin/npm-cli.js": "x"}, published: old})
	p := f.provider(t, t.TempDir(), nil)
	a, err := p.Provide(context.Background(), bundlerReq("11.21.0"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Provide(context.Background(), npmReq("11.21.0"))
	if err != nil || a.Path == b.Path || a.Format != FormatGem || b.Format != FormatNpmTgz {
		t.Fatalf("%+v %+v %v", a, b, err)
	}
}

func TestBundlerIndexIsNeverRedirected(t *testing.T) {
	f := newFakeRegistry(t)
	body := f.addBundler(bundlerPkg{version: "2.6.9", published: old})
	f.serveBytes("/elsewhere", []byte("---\n"))
	for _, to := range []string{"https://registry.npmjs.org/bundler", "https://rubygems.org/info/bundler", "/elsewhere"} {
		f.handle("/info/bundler", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, http.StatusFound) })
		p := f.provider(t, t.TempDir(), nil)
		wantErr(t, mustErr(p.Provide(context.Background(), bundlerReq("2.6.9"))), ClassDeferred, CodeFetchFailed)
		if f.count("/elsewhere") != 0 || f.count("/gems/bundler-2.6.9.gem") != 0 {
			t.Errorf("a redirect of the index to %s was followed", to)
		}
	}
	_ = body
}

func TestNpmTarballOnRubygemsIsRefused(t *testing.T) {
	// The address of a file of npm is checked against the hosts of npm, which
	// rubygems.org is not one of (the real policy is checked in
	// TestBundlerAllowedHosts; here the one host of the fake registry stands
	// for them).
	f := newFakeRegistry(t)
	body := tgz(t, map[string]string{"package/bin/npm-cli.js": "x"})
	f.addNpmBytes(npmPkg{name: "npm", version: "11.21.0", published: old}, body)
	f.serveJSON("/npm/11.21.0", map[string]any{"name": "npm", "version": "11.21.0", "dist": map[string]any{"tarball": "https://rubygems.org/gems/npm-11.21.0.tgz", "integrity": sha512b64(body)}})
	p := f.provider(t, t.TempDir(), nil)
	wantErr(t, mustErr(p.Provide(context.Background(), npmReq("11.21.0"))), ClassManual, CodeMetadataInvalid)
}

func TestBundlerExpectedSHA256(t *testing.T) {
	f := newFakeRegistry(t)
	body := f.addBundler(bundlerPkg{version: "2.6.9", published: old})
	good := hexOf("sha256", body)
	p := f.provider(t, t.TempDir(), nil)
	req := func(sum string) Request {
		r := bundlerReq("2.6.9")
		r.ExpectSHA256 = sum
		return r
	}
	// Required, and in the form of a sha256.
	for _, sum := range []string{"", good[:63], strings.ToUpper(good), strings.Repeat("g", 64), good + "0"} {
		wantErr(t, mustErr(p.Provide(context.Background(), req(sum))), ClassManual, CodeHashUnsupported)
	}
	if f.total() != 0 {
		t.Fatalf("refusals made %d requests", f.total())
	}
	// Another sha256 than the index lists: nothing is downloaded.
	wantErr(t, mustErr(p.Provide(context.Background(), req(strings.Repeat("a", 64)))), ClassManual, CodeHashMismatch)
	if f.count("/gems/bundler-2.6.9.gem") != 0 {
		t.Error("the file was downloaded")
	}
	// The index lists the expected one and the file is another.
	f.serveBytes("/gems/bundler-2.6.9.gem", gem(t, map[string]string{"exe/bundle": "evil"}))
	wantErr(t, mustErr(p.Provide(context.Background(), req(good))), ClassManual, CodeHashMismatch)
	f.serveBytes("/gems/bundler-2.6.9.gem", body)
	a, err := p.Provide(context.Background(), req(good))
	if err != nil || a.SHA256 != good {
		t.Fatalf("%+v %v", a, err)
	}
	// A hit with the same sha256 is served from the cache, and a hit with
	// another one is not handed out.
	before := f.total()
	if _, err := p.Provide(context.Background(), req(good)); err != nil || f.total() != before {
		t.Fatalf("hit: %v, %d requests", err, f.total()-before)
	}
	wantErr(t, mustErr(p.Provide(context.Background(), req(strings.Repeat("b", 64)))), ClassManual, CodeHashMismatch)
	// The other managers take none.
	r := npmReq("11.21.0")
	r.ExpectSHA256 = good
	wantErr(t, mustErr(p.Provide(context.Background(), r)), ClassManual, CodeHashUnsupported)
	u := Request{Manager: ManagerUv, Version: "0.13.0", Platform: PlatformAmd64, ExpectSHA256: good}
	wantErr(t, mustErr(p.Provide(context.Background(), u)), ClassManual, CodeHashUnsupported)
}

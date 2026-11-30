package remediation

import (
	"errors"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/github"
)

// cargoConfigCheck checks the files in order, as one unit's configuration.
func cargoConfigCheck(files ...string) error {
	var cs cargoConfigs
	for i, data := range files {
		if err := cs.add([]string{"svc/.cargo/config.toml", ".cargo/config.toml", "svc/.cargo/config"}[i], []byte(data)); err != nil {
			return err
		}
	}
	return nil
}

func TestCargoConfig_Accepted(t *testing.T) {
	for name, files := range map[string][]string{
		"empty":               {""},
		"empty build and env": {"[build]\n[env]\n"},
		"targets":             {"[target.x86_64-pc-windows-msvc]\nrustflags = [\"-C\", \"target-feature=+crt-static\"]\n[target.'cfg(all())']\nrustflags = \"-Dwarnings\"\n"},
		"alias":               {"[alias]\nxtask = \"run --package xtask --\"\n"},
		"env": {"[env]\nLIBSQLITE3_FLAGS = \"-DSQLITE_ENABLE_MATH_FUNCTIONS\"\nCFLAGS_aarch64_unknown_linux_gnu = \"-mno-outline-atomics\"\n" +
			"RUST_MIN_STACK = { value = \"8388608\", force = true }\nCXXFLAGS = \"-O2\"\nLDFLAGS = { value = \"-L.\", relative = true }\n"},
		"build":           {"[build]\nrustflags = [\"--cfg\", \"tokio_unstable\"]\nrustdocflags = [\"--cfg\", \"tokio_unstable\"]\njobs = 4\nincremental = false\ntarget = \"x86_64-unknown-linux-gnu\"\n"},
		"sparse":          {"[registries.crates-io]\nprotocol = \"sparse\"\n"},
		"other tables":    {"[profile.release]\nlto = true\n[term]\ncolor = \"always\"\n[doc]\nbrowser = \"firefox\"\n[cargo-new]\nvcs = \"none\"\n[install]\nroot = \"/x\"\n[cache]\nauto-clean-frequency = \"never\"\n[future-incompat-report]\nfrequency = \"never\"\n[credential-alias]\nmy = \"cargo:token\"\n"},
		"quoted date":     {"[env]\nLIBSQLITE3_FLAGS = \"2026-11-30\"\n"},
		"plain string":    {"[env]\nCFLAGS = '-O2'\n"},
		"crlf":            {"[build]\r\njobs = 4\r\n"},
		"different items": {"[build]\nrustflags = \"-Dwarnings\"\n", "[env]\nRUST_MIN_STACK = \"8388608\"\n[build]\njobs = 2\n"},
		// The keys of an item are compared one by one, not as a dotted text.
		"a dot in a key":              {"[target.\"x.y\"]\nlinker = \"cc\"\n", "[target.x.y]\nlinker = \"ld\"\n"},
		"_FLAGS alone":                {"[env]\n_FLAGS = \"x\"\n"},
		"crlf in a multi-line string": {"[env]\nCFLAGS = \"\"\"-O2 \\\r\n  -g\"\"\"\r\n"},
	} {
		if err := cargoConfigCheck(files...); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCargoConfig_Refused(t *testing.T) {
	for name, c := range map[string]struct {
		files  []string
		reason Reason // empty: not valid TOML
		want   string
	}{
		"source":                     {[]string{"[source.crates-io]\nreplace-with = \"mirror\"\n"}, ReasonUnsupportedSource, "[source] is set"},
		"paths":                      {[]string{"paths = [\"../x\"]\n"}, ReasonUnsupportedSource, "paths is not a table"},
		"patch":                      {[]string{"[patch.crates-io]\nfoo = { path = \"x\" }\n"}, ReasonUnsupportedSource, "[patch] is set"},
		"include":                    {[]string{"include = [\"a.toml\"]\n"}, ReasonUnsupportedSource, "include is not a table"},
		"resolver":                   {[]string{"[resolver]\nincompatible-rust-versions = \"allow\"\n"}, ReasonUnsupportedSource, "[resolver] is set"},
		"http":                       {[]string{"[http]\nproxy = \"host:3128\"\n"}, ReasonUnsupportedSource, "[http] is set"},
		"net":                        {[]string{"[net]\nretry = 3\n"}, ReasonUnsupportedSource, "[net] is set"},
		"registry":                   {[]string{"[registry]\ndefault = \"x\"\n"}, ReasonUnsupportedSource, "[registry] is set"},
		"unknown key":                {[]string{"parallel-compiler = true\n"}, ReasonUnsupportedSource, "parallel-compiler is not a table"},
		"unknown table":              {[]string{"[unstable]\nx = true\n"}, ReasonUnsupportedSource, "[unstable] is set"},
		"build.rustc":                {[]string{"[build]\nrustc = \"/opt/rustc\"\n"}, ReasonUnsupportedSource, "build.rustc"},
		"build wrapper":              {[]string{"[build]\nrustc-wrapper = \"sccache\"\n"}, ReasonUnsupportedSource, "build.rustc-wrapper"},
		"target-dir":                 {[]string{"[build]\ntarget-dir = \"out\"\n"}, ReasonUnsupportedSource, "build.target-dir"},
		"incremental type":           {[]string{"[build]\nincremental = []\n"}, ReasonUnsupportedSource, "build.incremental"},
		"jobs type":                  {[]string{"[build]\njobs = \"4\"\n"}, ReasonUnsupportedSource, "build.jobs"},
		"jobs range":                 {[]string{"[build]\njobs = 2147483648\n"}, ReasonUnsupportedSource, "build.jobs"},
		"rustflags type":             {[]string{"[build]\nrustflags = [1]\n"}, ReasonUnsupportedSource, "build.rustflags"},
		"env PATH":                   {[]string{"[env]\nPATH = \"/opt/bin\"\n"}, ReasonUnsupportedSource, "env.PATH"},
		"env rustup":                 {[]string{"[env]\nRUSTUP_TOOLCHAIN = \"stable\"\n"}, ReasonUnsupportedSource, "env.RUSTUP_TOOLCHAIN"},
		"env asdf":                   {[]string{"[env]\nASDF_RUST_VERSION = \"1.85.0\"\n"}, ReasonUnsupportedSource, "env.ASDF_RUST_VERSION"},
		"env cargo":                  {[]string{"[env]\nCARGO_NET_OFFLINE = \"true\"\n"}, ReasonUnsupportedSource, "env.CARGO_NET_OFFLINE"},
		"env rust flags":             {[]string{"[env]\nRUST_FLAGS = \"x\"\n"}, ReasonUnsupportedSource, "env.RUST_FLAGS"},
		"env not a table":            {[]string{"env = []\n"}, ReasonUnsupportedSource, "env is not a table"},
		"env number":                 {[]string{"[env]\nCFLAGS = 2\n"}, ReasonUnsupportedSource, "env.CFLAGS is not a string"},
		"env other key":              {[]string{"[env]\nCFLAGS = { value = \"x\", other = true }\n"}, ReasonUnsupportedSource, "env.CFLAGS is not a string"},
		"env force type":             {[]string{"[env]\nCFLAGS = { value = \"x\", force = \"yes\" }\n"}, ReasonUnsupportedSource, "env.CFLAGS is not a string"},
		"git protocol":               {[]string{"[registries.crates-io]\nprotocol = \"git\"\n"}, ReasonUnsupportedSource, "protocol = \"sparse\""},
		"another registry":           {[]string{"[registries.mine]\nindex = \"https://x\"\n"}, ReasonUnsupportedSource, "protocol = \"sparse\""},
		"registry token":             {[]string{"[registries.crates-io]\nprotocol = \"sparse\"\ntoken = \"x\"\n"}, ReasonUnsupportedSource, "protocol = \"sparse\""},
		"open table value":           {[]string{"alias = 1\n"}, ReasonUnsupportedSource, "alias is not a table"},
		"same env twice":             {[]string{"[env]\nRUST_MIN_STACK = \"8388608\"\n", "[env]\nRUST_MIN_STACK = { value = \"8388608\" }\n"}, ReasonUnsupportedSource, "both set env.RUST_MIN_STACK"},
		"same build twice":           {[]string{"[build]\nrustflags = \"a\"\n", "[build]\nrustflags = [\"b\"]\n"}, ReasonUnsupportedSource, "both set build.rustflags"},
		"same target twice":          {[]string{"[target.x]\nlinker = \"a\"\n", "[target.x]\nlinker = \"b\"\n"}, ReasonUnsupportedSource, "both set target.x.linker"},
		"a value and a table":        {[]string{"[doc]\nbrowser = \"firefox\"\n", "[doc.browser]\nprogram = \"firefox\"\n"}, ReasonUnsupportedSource, "both set doc.browser"},
		"a table and a value":        {[]string{"[doc.browser]\nprogram = \"firefox\"\n", "[doc]\nbrowser = \"firefox\"\n"}, ReasonUnsupportedSource, "both set doc.browser"},
		"an empty table and a value": {[]string{"[profile.dev]\n", "[profile.dev]\nopt-level = 1\n"}, ReasonUnsupportedSource, "both set profile.dev"},
		"env target blank":           {[]string{"[env]\n\"CFLAGS_ \" = \"-O2\"\n"}, ReasonUnsupportedSource, "env.CFLAGS_ "},
		"empty registries":           {[]string{"[registries]\n"}, ReasonUnsupportedSource, "registries is set without"},
		"empty build above":          {[]string{"[build]\njobs = 4\n", "[build]\n"}, ReasonUnsupportedSource, "both set build"},
		"empty build below":          {[]string{"[build]\n", "[build]\njobs = 4\n"}, ReasonUnsupportedSource, "both set build"},
		"empty env":                  {[]string{"[env]\n", "[env]\nCFLAGS = \"-O2\"\n"}, ReasonUnsupportedSource, "both set env"},
		"registries named":           {[]string{"[registries.mine]\nindex = \"https://x\"\n"}, ReasonUnsupportedSource, "registries.mine"},
		"both names":                 {[]string{"[alias]\nb = \"build\"\n", "[term]\ncolor = \"always\"\n", "[term]\nverbose = true\n"}, ReasonUnsupportedSource, "has both config and config.toml"},
		"CR in a continued string":   {[]string{"[env]\nCFLAGS = \"\"\"-O2 \\\n\rX\"\"\"\n"}, "", "carriage return"},
		"bare date":                  {[]string{"[env]\nLIBSQLITE3_FLAGS = 2026-11-30\n"}, "", "date"},
		"delete in literal":          {[]string{"[env]\nCFLAGS = '-O2\x7f'\n"}, "", "control character"},
		"delete in multi":            {[]string{"[env]\nCFLAGS = '''-O2\x7f'''\n"}, "", "control character"},
		"lone CR":                    {[]string{"\r[build]\njobs = 4\n"}, "", "carriage return"},
		"CR in comment":              {[]string{"# a\r\n[build]\n# b\rc\njobs = 4\n"}, "", "carriage return"},
		"not TOML":                   {[]string{"[build\n"}, "", "toml"},
	} {
		err := cargoConfigCheck(c.files...)
		var ue *UnsupportedError
		switch {
		case err == nil:
			t.Errorf("%s: accepted", name)
		case c.reason == "" && errors.As(err, &ue):
			t.Errorf("%s: %v, want a parse error", name, err)
		case c.reason != "" && (!errors.As(err, &ue) || ue.Reason != c.reason):
			t.Errorf("%s: %v, want %s", name, err, c.reason)
		case !strings.Contains(err.Error(), c.want):
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// The strict reading is only for the configuration: a lockfile or manifest
// with a bare date or a lone carriage return reads as before.
func TestParseTOML_StrictOnlyWhenAsked(t *testing.T) {
	doc := "a = 2026-11-30\n\rb = 'x\x7f'\n"
	if _, err := parseTOML([]byte(doc)); err != nil {
		t.Errorf("parseTOML: %v", err)
	}
	if _, err := parseStrictTOML([]byte(doc)); err == nil {
		t.Error("parseStrictTOML accepted it")
	}
}

func TestLanguagePlan_CargoConfig(t *testing.T) {
	tok := rustFinding("CVE-1", typeCargo, "app/Cargo.lock", "tokio", "1.18.0", tokioFixes)
	plan := func(t *testing.T, extra map[string]string) LanguageItem {
		t.Helper()
		gh := newFakeGitHub()
		exp2Repo(t, gh)
		for p, c := range extra {
			cargoPut(gh, "ex/app", p, c)
		}
		return cargoItem(t, cargoPlan(t, gh, langInput("shop", "api", tok)))
	}
	t.Run("settings that do not change the resolution", func(t *testing.T) {
		it := plan(t, map[string]string{
			"svc/.cargo/config.toml": "[target.x86_64-pc-windows-msvc]\nrustflags = [\"-C\", \"target-feature=+crt-static\"]\n[alias]\nxtask = \"run -p xtask --\"\n",
			".cargo/config.toml":     "[env]\nRUST_MIN_STACK = \"8388608\"\n[build]\nrustflags = [\"--cfg\", \"tokio_unstable\"]\n[registries.crates-io]\nprotocol = \"sparse\"\n",
		})
		if it.Category != CategoryDependencyUpdateCandidate {
			t.Fatalf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
		read := map[string]bool{}
		for _, f := range it.Source.Files {
			read[f.Path] = true
		}
		for _, p := range []string{"svc/.cargo/config.toml", ".cargo/config.toml"} {
			if !read[p] || containsString(it.Source.Absent, p) {
				t.Errorf("%s: read %v, absent %v", p, read[p], it.Source.Absent)
			}
		}
		for _, p := range []string{"svc/.cargo/config", ".cargo/config"} {
			if !containsString(it.Source.Absent, p) {
				t.Errorf("%s is not recorded as looked for: %v", p, it.Source.Absent)
			}
		}
	})
	t.Run("a setting that may change the resolution, above", func(t *testing.T) {
		it := plan(t, map[string]string{".cargo/config.toml": "[net]\noffline = true\n"})
		if it.Category != CategoryManual || it.Reason != ReasonUnsupportedSource || !strings.Contains(it.Detail, ".cargo/config.toml: [net] is set") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("the same item in two directories", func(t *testing.T) {
		it := plan(t, map[string]string{
			"svc/.cargo/config.toml": "[env]\nRUST_MIN_STACK = { value = \"8388608\" }\n",
			".cargo/config.toml":     "[env]\nRUST_MIN_STACK = \"8388608\"\n",
		})
		if it.Reason != ReasonUnsupportedSource || !strings.Contains(it.Detail, "svc/.cargo/config.toml and .cargo/config.toml both set env.RUST_MIN_STACK") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("both names in one directory", func(t *testing.T) {
		it := plan(t, map[string]string{"svc/.cargo/config.toml": "[alias]\nb = \"build\"\n", "svc/.cargo/config": "[term]\ncolor = \"always\"\n"})
		if it.Reason != ReasonUnsupportedSource || !strings.Contains(it.Detail, "svc/.cargo has both config and config.toml") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("a configuration that is not TOML", func(t *testing.T) {
		it := plan(t, map[string]string{"svc/.cargo/config.toml": "[build\n"})
		if it.Reason != ReasonUnparsableSource || !strings.Contains(it.Detail, "svc/.cargo/config.toml") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
	t.Run("a configuration that is a link", func(t *testing.T) {
		gh := newFakeGitHub()
		exp2Repo(t, gh)
		gh.putEntry("ex/app", "svc", github.Entry{Name: ".cargo", Type: github.EntryDir})
		gh.putEntry("ex/app", "svc/.cargo", github.Entry{Name: "config.toml", Type: github.EntrySymlink})
		it := cargoItem(t, cargoPlan(t, gh, langInput("shop", "api", tok)))
		if it.Reason != ReasonUnsupportedSource || !strings.Contains(it.Detail, "svc/.cargo/config.toml is a symlink") {
			t.Errorf("item = %s %s (%s)", it.Category, it.Reason, it.Detail)
		}
	})
}

func TestLanguagePlan_CargoEmptyPatch(t *testing.T) {
	tok := rustFinding("CVE-1", typeCargo, "app/Cargo.lock", "tokio", "1.18.0", tokioFixes)
	// A patch that starts with a table header is appended; one that is a
	// top-level value goes first, before the tables.
	single := func(t *testing.T, patch string) LanguageItem {
		t.Helper()
		manifest := cargoFixture(t, "exp2.Cargo.toml") + patch
		if !strings.HasPrefix(patch, "\n[") {
			manifest = patch + cargoFixture(t, "exp2.Cargo.toml")
		}
		gh := newFakeGitHub()
		cargoRepo(gh, "ex/app", "svc", map[string]string{
			"Cargo.toml": manifest,
			"Cargo.lock": cargoFixture(t, "exp2.Cargo.lock"),
		})
		return cargoItem(t, cargoPlan(t, gh, langInput("shop", "api", tok)))
	}
	for name, patch := range map[string]string{
		"empty patch.crates-io": "\n[patch.crates-io]\n",
		"empty patch":           "\n[patch]\n",
		"empty inline patch":    "patch = {}\n",
	} {
		if it := single(t, patch); it.Category != CategoryDependencyUpdateCandidate {
			t.Errorf("%s: %s %s (%s)", name, it.Category, it.Reason, it.Detail)
		}
	}
	for name, patch := range map[string]string{
		"another registry":  "\n[patch.no-such-registry]\n",
		"crates-io a value": "patch = { crates-io = false }\n",
		"something patched": "\n[patch.crates-io]\ntokio = { path = \"../tokio\" }\n",
		"patch a value":     "patch = 1\n",
		"two tables":        "\n[patch.crates-io]\n[patch.other]\n",
	} {
		if it := single(t, patch); it.Category != CategoryManual || it.Reason != ReasonUnsupportedSource || !strings.Contains(it.Detail, "[patch]") {
			t.Errorf("%s: %s %s (%s)", name, it.Category, it.Reason, it.Detail)
		}
	}

	// The root of a virtual workspace, which may have no other key than
	// workspace and profile, may have an empty one too.
	tokio := rustFinding("CVE-TOKIO", typeCargo, "app/Cargo.lock", "tokio", "1.18.0", "1.18.4")
	gh := newFakeGitHub()
	cargoRepo(gh, "ex/app", "svc", map[string]string{
		"Cargo.toml":          "[workspace]\nmembers = [\"crates/a\"]\n\n[patch.crates-io]\n",
		"crates/a/Cargo.toml": cargoFixture(t, "exp1.Cargo.toml"),
		"crates/a/src/lib.rs": cargoLibRS,
		"Cargo.lock":          cargoFixture(t, "check_tokio_1_18_0.Cargo.lock"),
	})
	if it := cargoItem(t, cargoPlan(t, gh, langInput("shop", "api", tokio))); it.Category != CategoryDependencyUpdateCandidate {
		t.Errorf("virtual workspace: %s %s (%s)", it.Category, it.Reason, it.Detail)
	}

	// A Cargo.toml above the unit is read only for a [workspace]; a patch in
	// it does not stop the unit, as before.
	gh = newFakeGitHub()
	exp2Repo(t, gh)
	cargoPut(gh, "ex/app", "Cargo.toml", "[package]\nname = \"top\"\nversion = \"1.0.0\"\n\n[patch.crates-io]\ntokio = { path = \"x\" }\n")
	if it := cargoItem(t, cargoPlan(t, gh, langInput("shop", "api", tok))); it.Category != CategoryDependencyUpdateCandidate {
		t.Errorf("patch above: %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
}

// The update is made from a unit with a configuration it accepts, without
// giving the configuration to the work container; a configuration that is
// not accepted now stops it even when its blob is the one the plan recorded.
func TestCargoUpdate_Config(t *testing.T) {
	files := singleCargoFiles(t)
	files[".cargo/config.toml"] = "[term]\nx = 1\n"
	f := newCargoFlow(t, files, realTokioIndex(t), tokioInput(), nil)
	it := f.run()
	if it.Category != CategoryPRCandidate {
		t.Fatalf("got %s %s (%s)", it.Category, it.Reason, it.Detail)
	}
	for _, in := range f.work.jobs[0].Inputs {
		if strings.Contains(in.Path, ".cargo") {
			t.Errorf("the job was given %s", in.Path)
		}
	}

	// The same blob (the stand-in blob is made of the length and the first
	// byte), with a table that is not accepted.
	f = newCargoFlow(t, files, realTokioIndex(t), tokioInput(), nil)
	if blobOf("[http]\nx = 1\n") != blobOf(files[".cargo/config.toml"]) {
		t.Fatal("the stand-in blobs differ")
	}
	f.gh.files["ex/app/svc/.cargo/config.toml"] = "[http]\nx = 1\n"
	wantCargoOutcome(t, f.run(), CategoryManual, ReasonUnsupportedSource, "svc/.cargo/config.toml: [http] is set")
	if len(f.work.jobs) != 0 {
		t.Error("a job was run")
	}

	// Both names in one directory, as a plan made by another version might
	// have recorded them.
	f = newCargoFlow(t, files, realTokioIndex(t), tokioInput(), nil)
	var absent []string
	for _, p := range f.item.Source.Absent {
		if p != "svc/.cargo/config" {
			absent = append(absent, p)
		}
	}
	f.item.Source.Absent = absent
	f.gh.put("ex/app", "svc/.cargo", "config", "[alias]\nb = \"build\"\n")
	f.item.Source.Files = append(f.item.Source.Files, SourceFile{Path: "svc/.cargo/config", BlobSHA: blobOf("[alias]\nb = \"build\"\n")})
	wantCargoOutcome(t, f.run(), CategoryManual, ReasonUnsupportedSource, "svc/.cargo has both config and config.toml")

	// A configuration changed since the plan.
	f = newCargoFlow(t, files, realTokioIndex(t), tokioInput(), nil)
	f.gh.files["ex/app/svc/.cargo/config.toml"] = "[term]\ncolor = \"always\"\n"
	wantCargoOutcome(t, f.run(), CategoryFailed, ReasonSourceChanged, "svc/.cargo/config.toml")
}

package notify

import (
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

func guavaFinding(path string) scanner.Finding {
	return scanner.Finding{Image: baseWaitImage, Class: scanner.ClassLang, Package: "com.google.guava:guava", InstalledVer: "32.0.1-jre", FixedVer: "33.7.2-android",
		Status: scanner.StatusFixed, Severity: scanner.SeverityCritical, VulnID: "CVE-2031-4444", Type: "jar", PkgPath: path, LayerDiffID: baseLayer}
}

func linesWith(out, prefix string) []string {
	var got []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix) {
			got = append(got, l)
		}
	}
	return got
}

// A Java package names the archives it was found in: the same library is
// shipped in several components, and inside the archive of another.
func TestCardPlace_JavaPackageNamesItsArchives(t *testing.T) {
	one := upgradeReport(t, guavaFinding("usr/share/elasticsearch/modules/apm/elastic-apm-agent-java8-1.55.6.jar"))
	for _, c := range []struct {
		lang Language
		want string
	}{
		{LanguageJA, "場所: `/usr/share/elasticsearch/modules/apm/elastic-apm-agent-java8-1.55.6.jar`"},
		{LanguageEN, "Location: `/usr/share/elasticsearch/modules/apm/elastic-apm-agent-java8-1.55.6.jar`"},
	} {
		out := renderChannelWithPlan(one, nil, c.lang)
		if got := linesWith(out, strings.SplitN(c.want, ":", 2)[0]+": "); len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: got %q, want %q", c.lang, got, c.want)
		}
	}

	var fs []scanner.Finding
	for _, m := range []string{"x-pack-watcher", "repository-gcs", "x-pack-security", "x-pack-inference", "x-pack-identity-provider"} {
		fs = append(fs, guavaFinding("usr/share/elasticsearch/modules/"+m+"/guava-32.0.1-jre.jar"))
	}
	want := "場所: `/usr/share/elasticsearch/modules/repository-gcs/guava-32.0.1-jre.jar`, " +
		"`/usr/share/elasticsearch/modules/x-pack-identity-provider/guava-32.0.1-jre.jar`, " +
		"`/usr/share/elasticsearch/modules/x-pack-inference/guava-32.0.1-jre.jar` (ほか +2件)"
	r := upgradeReport(t, fs...)
	channel := renderChannelWithPlan(r, nil, LanguageJA)
	if got := linesWith(channel, "場所: "); len(got) != 1 || got[0] != want {
		t.Errorf("channel: got %q, want %q", got, want)
	}
	thread := allBlocksText(buildThreadBlockMessagesWithPlan(r, Ages{}, nil, jaMessages, defaultRenderLimits))
	if got := linesWith(thread, "場所: "); len(got) != 1 || got[0] != want {
		t.Errorf("thread: got %q, want %q", got, want)
	}
	// The line follows the versions and precedes the counts.
	fixed, place, counts := strings.Index(thread, "\n修正版: "), strings.Index(thread, "\n"+want+"\n検出件数: "), strings.Index(thread, "\n検出件数: ")
	if fixed < 0 || place < fixed || counts < place {
		t.Errorf("thread: the line is not between the versions and the counts:\n%s", thread)
	}
}

func TestCardPlace_OnlyJavaPackagesWithAPlace(t *testing.T) {
	node := scanner.Finding{Image: baseWaitImage, Class: scanner.ClassLang, Package: "tar", InstalledVer: "7.5.1", FixedVer: "7.5.3",
		Status: scanner.StatusFixed, Severity: scanner.SeverityCritical, VulnID: "CVE-2031-5555", Type: "node-pkg", PkgPath: "app/node_modules/tar/package.json", LayerDiffID: baseLayer}
	for name, fs := range map[string][]scanner.Finding{
		"a package of another language": {node},
		"an OS package":                 libsslFindings(),
		"a Java package without a path": {guavaFinding("")},
	} {
		r := upgradeReport(t, fs...)
		out := renderChannelWithPlan(r, nil, LanguageJA) + "\n" + allBlocksText(buildThreadBlockMessagesWithPlan(r, Ages{}, nil, jaMessages, defaultRenderLimits))
		if got := linesWith(out, "場所: "); len(got) != 0 {
			t.Errorf("%s: got %q, want no line", name, got)
		}
	}
}

// A path is an external text: its markup is not Slack's, and one longer than
// any real path is shortened.
func TestCardPlace_PathIsLiteral(t *testing.T) {
	r := upgradeReport(t, guavaFinding("opt/*bold*/<!channel>/`x`/"+strings.Repeat("a", 400)+".jar"))
	got := linesWith(renderChannelWithPlan(r, nil, LanguageJA), "場所: ")
	if len(got) != 1 {
		t.Fatalf("got %q", got)
	}
	l := got[0]
	if strings.Contains(l, "<!channel>") || strings.Count(l, "`") != 2 || !strings.HasSuffix(l, "…`") {
		t.Errorf("the path is not shown as a literal, shortened text: %q", l)
	}
	// The path is cut to 200 characters, the ellipsis among them.
	shown := strings.TrimSuffix(strings.TrimPrefix(l, "場所: `"), "`")
	if n := len([]rune(unescapeMrkdwn(shown))); n != 200 {
		t.Errorf("the path is shown in %d characters, want 200: %q", n, shown)
	}
}

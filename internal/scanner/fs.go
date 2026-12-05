package scanner

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// fsAnalysisBase identifies the scan settings KestreLynx fixes for a
// filesystem scan of dependency files: the vulnerability scanner only, every
// package listed, development dependencies included, and no configuration,
// ignore or VEX input. A change to the arguments that alters what is reported
// must change this value.
const fsAnalysisBase = "fs;scanners=vuln;pkg-types=default;ignore-unfixed=false;list-all-pkgs=true;dev-deps=included;config=none;ignorefile=none;vex=none"

// Limits of a filesystem scan.
const (
	maxFSFiles       = 128
	maxFSPathParts   = 8
	maxFSPathBytes   = 255
	maxFSFileBytes   = 32 << 20
	maxFSReportBytes = 64 << 20
)

var (
	// ErrConditionsUnknown: the conditions the scan was to be taken under are
	// incomplete, so nothing can be compared with them.
	ErrConditionsUnknown = errors.New("scan conditions are not known")
	// ErrConditionsDiffer: Trivy, its databases or its settings are not those
	// of the prepared conditions.
	ErrConditionsDiffer = errors.New("scan conditions differ from the prepared conditions")
)

// FSScan is the result of scanning a set of dependency files.
type FSScan struct {
	// Conditions are the conditions measured immediately before the scan. Its
	// AnalysisSettings names the filesystem settings; every other field is
	// equal to the prepared conditions the scan was checked against.
	Conditions ScanConditions
	// Report is the parsed report: Findings and Packages are the filesystem
	// scan's. It carries no image identity.
	Report ImageScan
	// LogRead says the scan's log was read (FSOptions.ReadLog). Warned says it
	// held a warning or an error other than the benign lines in logAllowed, or
	// a line that is not a log line, or that it could not be read to the end;
	// nothing in the report can then be relied on. Warnings are the first few
	// such lines, each cut short.
	LogRead  bool
	Warned   bool
	Warnings []string
}

// fsSegmentRE is one path segment of a scanned file: no leading dot, so
// neither "." nor ".." nor hidden files.
var fsSegmentRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

// fsMirrorRE is the only Maven mirror address a scan takes: the loopback
// address with a port and the fixed path.
var fsMirrorRE = regexp.MustCompile(`^http://127\.0\.0\.1:([0-9]{1,5})/maven2$`)

// FSOptions are settings of one filesystem scan.
type FSOptions struct {
	// MavenMirror, when set, is the base URL (http://127.0.0.1:port/maven2) every Maven repository request of the scan goes to.
	MavenMirror string
	// ReadLog runs Trivy with its log on (still without progress bars) and
	// reads all of it, so that a warning Trivy gives while matching versions
	// (it then reports nothing for the package instead of failing) is seen.
	// The log changes nothing Trivy reports, so the analysis settings stay
	// the same. FSScan.LogRead, Warned and Warnings tell what the log held.
	ReadLog bool
}

// checkFSName reports why name is not a relative path the scan takes: at most
// maxFSPathParts segments of plain characters, within maxFSPathBytes.
func checkFSName(name string) error {
	if name == "" || len(name) > maxFSPathBytes {
		return fmt.Errorf("filesystem scan file name %q is empty or over %d bytes", name, maxFSPathBytes)
	}
	parts := strings.Split(name, "/")
	if len(parts) > maxFSPathParts {
		return fmt.Errorf("filesystem scan file name %q has more than %d segments", name, maxFSPathParts)
	}
	for _, seg := range parts {
		if !fsSegmentRE.MatchString(seg) {
			return fmt.Errorf("filesystem scan file name %q is not a plain relative path", name)
		}
	}
	return nil
}

// checkFSMirror reports why mirror is not the loopback Maven address a scan
// takes.
func checkFSMirror(mirror string) error {
	m := fsMirrorRE.FindStringSubmatch(mirror)
	if m == nil {
		return fmt.Errorf("maven mirror %q is not http://127.0.0.1:<port>/maven2", mirror)
	}
	port := 0
	for _, c := range m[1] {
		port = port*10 + int(c-'0')
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("maven mirror %q has no valid port", mirror)
	}
	return nil
}

// withEnv returns env with each key set to the given value, replacing any
// inherited one (case-sensitive match, as the environment is).
func withEnv(env []string, set map[string]string) []string {
	out := make([]string, 0, len(env)+len(set))
	for _, e := range env {
		k, _, _ := strings.Cut(e, "=")
		if _, replaced := set[k]; !replaced {
			out = append(out, e)
		}
	}
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	return out
}

// noProxyWith returns the NO_PROXY list v with the loopback address added.
func noProxyWith(v string) string {
	if v == "" {
		return "127.0.0.1"
	}
	return v + ",127.0.0.1"
}

// ScanFS scans dependency files that the caller holds in memory (name to
// content) for vulnerabilities, under the databases, severities and Trivy of
// prepared (the conditions of the cycle's image scans). Only the given files
// are put in a private temporary directory and scanned; Trivy runs in another
// empty directory with no TRIVY_* variable, and its configuration file and
// ignore file are pointed at empty files, so nothing from the repository the
// files came from or from the host can change what is reported. Databases are
// never updated. It fails with ErrConditionsUnknown or ErrConditionsDiffer
// when the conditions cannot be shown to be those of prepared.
//
// t must be in comparison mode (SkipDBUpdate).
func (t Trivy) ScanFS(ctx context.Context, files map[string][]byte, prepared ScanConditions) (FSScan, error) {
	return t.ScanFSWith(ctx, files, prepared, FSOptions{})
}

// ScanFSWith is ScanFS with the settings in opts. File names may be relative
// paths of up to maxFSPathParts plain segments; the directories are created
// inside the private scan directory. With opts.MavenMirror, Trivy runs with
// a HOME and MAVEN_HOME of its own whose only Maven setting is a mirror of
// every repository to that address and an empty local repository, so Maven
// requests go nowhere else and nothing persists; the analysis settings name
// that. With opts.ReadLog the scan reads Trivy's log to its end and says what
// warnings it held (see FSScan.Warned).
func (t Trivy) ScanFSWith(ctx context.Context, files map[string][]byte, prepared ScanConditions, opts FSOptions) (FSScan, error) {
	if !t.SkipDBUpdate {
		return FSScan{}, errors.New("filesystem scans need the comparison mode (databases fixed)")
	}
	if len(files) == 0 || len(files) > maxFSFiles {
		return FSScan{}, fmt.Errorf("filesystem scan needs 1..%d files, got %d", maxFSFiles, len(files))
	}
	for name, content := range files {
		if err := checkFSName(name); err != nil {
			return FSScan{}, err
		}
		if len(content) > maxFSFileBytes {
			return FSScan{}, fmt.Errorf("filesystem scan file %q is over %d bytes", name, maxFSFileBytes)
		}
	}
	if opts.MavenMirror != "" {
		if err := checkFSMirror(opts.MavenMirror); err != nil {
			return FSScan{}, err
		}
	}
	if !prepared.Known() {
		return FSScan{}, ErrConditionsUnknown
	}
	rt, err := t.resolved()
	if err != nil {
		return FSScan{}, err
	}
	now, err := rt.current(ctx)
	if err != nil {
		return FSScan{}, err
	}
	now.Severities = normalizeSeverities(strings.Split(rt.severity(), ","))
	// The prepared conditions come from image scans in comparison mode; the
	// filesystem settings are the only field allowed to differ from them.
	if prepared.AnalysisSettings != analysisBase+";env=sanitized;workdir=isolated"+rt.settingsSuffix() {
		return FSScan{}, fmt.Errorf("%w: the prepared analysis settings are not those of a comparison-mode scan", ErrConditionsDiffer)
	}
	now.AnalysisSettings = fsAnalysisBase + ";env=sanitized;workdir=isolated" + rt.settingsSuffix()
	if opts.MavenMirror != "" {
		now.AnalysisSettings += ";maven=relay"
	}
	want := prepared
	want.AnalysisSettings = now.AnalysisSettings
	if !now.Equal(want) {
		return FSScan{}, ErrConditionsDiffer
	}

	root, err := os.MkdirTemp("", "kestrelynx-trivyfs-")
	if err != nil {
		return FSScan{}, fmt.Errorf("create scan directory: %w", err)
	}
	defer os.RemoveAll(root)
	scanDir := filepath.Join(root, "scan")
	cwd := filepath.Join(root, "cwd")
	for _, d := range []string{scanDir, cwd} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return FSScan{}, fmt.Errorf("create scan directory: %w", err)
		}
	}
	for name, content := range files {
		path := filepath.Join(scanDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return FSScan{}, fmt.Errorf("create scan directory: %w", err)
		}
		if err := os.WriteFile(path, content, 0o600); err != nil {
			return FSScan{}, fmt.Errorf("write scan file: %w", err)
		}
	}
	cfgPath := filepath.Join(root, "config.yaml")
	ignorePath := filepath.Join(root, "ignore")
	for _, p := range []string{cfgPath, ignorePath} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			return FSScan{}, fmt.Errorf("write scan settings: %w", err)
		}
	}

	args := []string{"fs"}
	if !opts.ReadLog {
		args = append(args, "--quiet")
	}
	args = append(args,
		"--format", "json",
		"--severity", rt.scanSeverity(),
		"--scanners", "vuln",
		"--list-all-pkgs", "--include-dev-deps",
		"--skip-db-update", "--skip-java-db-update", "--skip-vex-repo-update",
		"--skip-version-check", "--disable-telemetry", "--no-progress",
		"--cache-dir", rt.CacheDir,
		"--config", cfgPath, "--ignorefile", ignorePath,
		scanDir,
	)
	cmd := exec.CommandContext(ctx, rt.bin(), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, n: maxFSReportBytes}
	excerpt := &limitedWriter{w: &stderr, n: 64 << 10}
	var log *logChecker
	if opts.ReadLog {
		// The whole log goes through the checker; only an excerpt of it is
		// kept, for an error message.
		log = &logChecker{}
		cmd.Stderr = io.MultiWriter(log, excerpt)
	} else {
		cmd.Stderr = excerpt
	}
	cmd.Dir = cwd
	cmd.Env = withoutTrivyEnv(os.Environ())
	if opts.MavenMirror != "" {
		home := filepath.Join(root, "home")
		mavenHome := filepath.Join(root, "mavenhome")
		repo := filepath.Join(root, "m2repo")
		for _, d := range []string{filepath.Join(home, ".m2"), mavenHome, repo} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				return FSScan{}, fmt.Errorf("create maven settings: %w", err)
			}
		}
		if err := os.WriteFile(filepath.Join(home, ".m2", "settings.xml"), []byte(mavenSettingsXML(repo, opts.MavenMirror)), 0o600); err != nil {
			return FSScan{}, fmt.Errorf("write maven settings: %w", err)
		}
		cmd.Env = withEnv(cmd.Env, map[string]string{
			"HOME":       home,
			"MAVEN_HOME": mavenHome,
			"NO_PROXY":   noProxyWith(os.Getenv("NO_PROXY")),
			"no_proxy":   noProxyWith(os.Getenv("no_proxy")),
		})
	}
	if err := cmd.Run(); err != nil {
		return FSScan{}, fmt.Errorf("trivy fs scan: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	report, err := ParseReport(stdout.Bytes())
	if err != nil {
		return FSScan{}, fmt.Errorf("trivy fs scan: %w", err)
	}
	if report.TrivyVersion != now.TrivyVersion {
		return FSScan{}, fmt.Errorf("%w: the report names Trivy %q, not %q", ErrConditionsDiffer, report.TrivyVersion, now.TrivyVersion)
	}
	report.Findings = rt.fillUnscored(ctx, report.Findings)
	out := FSScan{Conditions: now, Report: report}
	if log != nil {
		out.LogRead = true
		out.Warned, out.Warnings = log.result()
	}
	return out, nil
}

// Limits of the reading of Trivy's log.
const (
	// maxLogLine is the longest log line read whole; a longer one is not
	// understood and counts as a warning.
	maxLogLine = 64 << 10
	// maxLogWarnings is how many warning lines are kept, and maxLogWarningLen
	// how much of each.
	maxLogWarnings   = 5
	maxLogWarningLen = 300
)

// logAllowed lists the WARN messages of a filesystem scan of lockfiles that
// say nothing about the versions Trivy compared, as whole-message patterns
// (anchored, so nothing may come before or after). They were seen in scans of
// the Gemfile.lock of eleven public applications with Trivy 0.71.2 and 0.77.0,
// which gave no other line above INFO. Only the version of the documentation
// page differs between the two; a message that differs in any other way is a
// warning.
var logAllowed = []*regexp.Regexp{
	// Trivy says where a vulnerability's severity came from when it was not
	// the data source's own; it concerns which severity is shown.
	regexp.MustCompile(`^Using severities from other vendors for some vulnerabilities\. Read https://trivy\.dev/docs/v[0-9]+\.[0-9]+/guide/scanner/vulnerability#severity-selection for details\.$`),
}

// logTimeRE is the time a line of Trivy's log starts with, as seen: RFC 3339
// with a numeric offset or Z.
var logTimeRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$`)

// logChecker reads Trivy's log as it is written, line by line, whatever its
// size, and notes the lines that are not benign. Trivy writes a line as
// "<time>\t<LEVEL>\t<message>"; a line of DEBUG or INFO is benign, as is a
// WARN line whose message is one of logAllowed. Every other line is a warning: WARN, ERROR and
// FATAL lines, and a line of another form (a panic, a stack trace).
type logChecker struct {
	line    []byte
	long    bool // the line being read is over maxLogLine
	warned  bool
	samples []string
}

// Write reads bytes of the log; it never fails.
func (l *logChecker) Write(p []byte) (int, error) {
	for _, b := range p {
		if b == '\n' {
			l.endLine()
			continue
		}
		if len(l.line) < maxLogLine {
			l.line = append(l.line, b)
		} else {
			l.long = true
		}
	}
	return len(p), nil
}

// endLine judges the line read.
func (l *logChecker) endLine() {
	line := strings.TrimRight(string(l.line), "\r")
	long := l.long
	l.line, l.long = l.line[:0], false
	if strings.TrimSpace(line) == "" && !long {
		return
	}
	if long || !logLineBenign(line) {
		l.note(line)
	}
}

func (l *logChecker) note(line string) {
	l.warned = true
	if len(l.samples) < maxLogWarnings {
		if len(line) > maxLogWarningLen {
			line = line[:maxLogWarningLen] + "..."
		}
		l.samples = append(l.samples, line)
	}
}

// result is whether any line was a warning, and the first few of them. A last
// line that was not ended is judged as a line.
func (l *logChecker) result() (bool, []string) {
	if len(l.line) > 0 || l.long {
		l.endLine()
	}
	return l.warned, l.samples
}

// logLineBenign reports whether a log line is one of the harmless kinds. A
// line has to be "<time>\t<LEVEL>\t<message>" with the time in the form seen,
// a level Trivy has and a message; a line of any other form is not understood
// and so not harmless.
func logLineBenign(line string) bool {
	parts := strings.SplitN(line, "\t", 3)
	if len(parts) != 3 || !logTimeRE.MatchString(parts[0]) || parts[2] == "" {
		return false
	}
	// The form is not enough: a month 99 is not a time.
	if _, err := time.Parse(time.RFC3339Nano, parts[0]); err != nil {
		return false
	}
	switch parts[1] {
	case "DEBUG", "INFO":
		return true
	case "WARN":
		for _, a := range logAllowed {
			if a.MatchString(parts[2]) {
				return true
			}
		}
	}
	return false
}

// CurrentConditions reads the conditions of Trivy, its databases and its
// settings as they are now, with the severities this Trivy scans, without
// downloading or changing anything. In comparison mode (SkipDBUpdate) the
// result equals what PrepareDB returned when the databases have not changed
// since.
func (t Trivy) CurrentConditions(ctx context.Context) (ScanConditions, error) {
	if !t.SkipDBUpdate {
		return ScanConditions{}, errors.New("current conditions are read in the comparison mode (databases fixed)")
	}
	rt, err := t.resolved()
	if err != nil {
		return ScanConditions{}, err
	}
	c, err := rt.current(ctx)
	if err != nil {
		return ScanConditions{}, err
	}
	c.Severities = normalizeSeverities(strings.Split(rt.severity(), ","))
	return c, nil
}

// mavenSettingsXML is the whole Maven settings of a relayed scan: an empty
// local repository and one mirror of every repository.
func mavenSettingsXML(localRepo, mirrorURL string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<settings>
  <localRepository>` + xmlEscape(localRepo) + `</localRepository>
  <mirrors>
    <mirror>
      <id>kestrelynx</id>
      <mirrorOf>*</mirrorOf>
      <url>` + xmlEscape(mirrorURL) + `</url>
    </mirror>
  </mirrors>
</settings>
`
}

func xmlEscape(s string) string {
	var b strings.Builder
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		return ""
	}
	return b.String()
}

package remediation

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// maxListedEntries caps the lists of lockfile entries in the body.
const maxListedEntries = 20

// languageBodyInput is what the body of a language pull request describes.
type languageBodyInput struct {
	Repo, BaseBranch, BaseSHA string
	// LockPath is the lockfile and Root the dependency directory.
	LockPath, Root        string
	Item                  *LanguageItem
	Record                *LangRecord
	Files                 []FileChange // the files the commit changes
	Workloads             []string
	UpdateKey, AttemptKey string
	Marker                string
	Language              BodyLanguage
}

// registryName is the public registry a manager's packages come from.
func registryName(t *prText, m DependencyManager) string {
	switch m {
	case ManagerUv, ManagerPip:
		return t.RegistryPyPI
	case ManagerNpm, ManagerPnpm:
		return t.RegistryNpm
	case ManagerGo:
		return t.RegistryGo
	case ManagerMaven, ManagerGradle:
		return t.RegistryMaven
	case ManagerCargo:
		return t.RegistryCrates
	case ManagerBundler:
		return t.RegistryRubyGems
	case ManagerComposer:
		return t.RegistryPackagist
	}
	return string(m)
}

// installCheck is an example of a CI step that installs from the changed
// files; for Go and Cargo, one that builds and tests with go.mod or Cargo.lock
// as it is. A Bundler update has a script of several lines instead (see
// bundlerCheckScript), and so has a Composer update (see composerCheckScript).
func installCheck(m DependencyManager) string {
	switch m {
	case ManagerNpm:
		return "npm ci"
	case ManagerPnpm:
		return "pnpm install --frozen-lockfile"
	case ManagerUv:
		return "uv sync --locked"
	case ManagerPip:
		return "pip install -r requirements.txt"
	case ManagerGo:
		return "go build -mod=readonly ./... && go test -mod=readonly ./..."
	case ManagerMaven:
		return "mvn -B dependency:tree && mvn -B verify"
	case ManagerGradle:
		return "./gradlew dependencies && ./gradlew build"
	case ManagerCargo:
		return "cargo build --locked && cargo test --locked"
	}
	return ""
}

// buildLanguagePRBody renders the body of a language package pull request. It
// says what was run and checked, and ends by asking for a CI run that installs
// from the changed files. The text is cut like buildPRBody's and ends with the
// marker.
func buildLanguagePRBody(in languageBodyInput) (string, error) {
	t := textFor(in.Language)
	it := in.Item
	var b strings.Builder
	b.WriteString("## " + t.HeadWhat + "\n\n")
	fmt.Fprintf(&b, t.LWhat,
		len(in.Record.Packages), entryWord(t, len(in.Record.Packages)), mdCode(in.LockPath), mdCode(in.Repo), mdCode(string(it.Manager)),
		mdCode(in.BaseBranch), mdCode(in.BaseSHA))
	fmt.Fprintf(&b, t.LDir, mdCode(in.Root))
	fmt.Fprintf(&b, t.LManager, mdCode(string(it.Manager)))
	fmt.Fprintf(&b, t.LWorkloads, codeListIn(t, in.Workloads, maxListedNames))
	keep := 0
	if anyStandalone(in.Workloads) {
		b.WriteString(t.sourceNote(it.Source.Origin == OriginAutomatic))
		keep = utf8.RuneCountInString(b.String())
	}
	var paths []string
	for _, f := range in.Files {
		paths = append(paths, f.Path)
	}
	fmt.Fprintf(&b, t.LFiles, codeListIn(t, paths, maxListedNames))

	pkgs := updatedPackages(it)
	var majorPkgs, majorEdits int
	for _, p := range pkgs {
		if majorChanged(p.Installed, p.AdoptedVersion) {
			majorPkgs++
		}
	}
	for _, e := range in.Record.ManifestEdits {
		if e.Major {
			majorEdits++
		}
	}
	if majorPkgs+majorEdits > 0 {
		b.WriteString("\n")
		if majorPkgs > 0 {
			fmt.Fprintf(&b, t.LMajorPkgs, majorPkgs)
		}
		if majorEdits > 0 {
			fmt.Fprintf(&b, t.LMajorEdits, majorEdits)
		}
	}

	b.WriteString("\n## " + t.HeadChange + "\n\n")
	b.WriteString(t.LChangeIntro)
	for i, p := range pkgs {
		if i == maxListedNames {
			fmt.Fprintf(&b, t.LineMore, len(pkgs)-maxListedNames)
			break
		}
		// A crate of a dependents update names the direct dependencies that moved
		// with it, in place of how the project requires it.
		with := ""
		if it.Manager == ManagerCargo {
			with = cargoThroughText(t, in.Record, it.Update, p.Through)
		}
		switch {
		case p.Removed && with != "":
			fmt.Fprintf(&b, t.LCargoRemovedWithLine, mdCode(p.Name), mdCode(p.Installed), with)
			b.WriteString("\n")
			continue
		case p.Removed:
			fmt.Fprintf(&b, t.LCargoRemovedLine, mdCode(p.Name), mdCode(p.Installed))
			b.WriteString("\n")
			continue
		case with != "":
			fmt.Fprintf(&b, t.LCargoPkgWithLine, mdCode(p.Name), mdCode(p.Installed), mdCode(p.AdoptedVersion), with)
		default:
			fmt.Fprintf(&b, t.LPkgLine, mdCode(p.Name), mdCode(p.Installed), mdCode(p.AdoptedVersion), relationText(t, p.Relation))
		}
		if majorChanged(p.Installed, p.AdoptedVersion) {
			b.WriteString(t.LMajor)
		}
		b.WriteString("\n")
	}
	var planned []LangRemaining
	for _, x := range in.Record.Remaining {
		if x.Planned {
			planned = append(planned, x)
		}
	}
	others := cargoOtherVersions(it, pkgs)
	// A crate the plan left to a person is listed in its own section only.
	kept := others[:0:0]
	for _, p := range others {
		dup := false
		for _, x := range planned {
			dup = dup || (x.Name == p.matchName() && x.From == cargoFrom(p))
		}
		if !dup {
			kept = append(kept, p)
		}
	}
	if others = kept; len(others) > 0 {
		b.WriteString(t.LOtherVersions)
		for i, p := range others {
			if i == maxListedNames {
				fmt.Fprintf(&b, t.LineMore, len(others)-maxListedNames)
				break
			}
			fmt.Fprintf(&b, t.LOtherVersionLine, mdCode(p.Name), mdCode(p.Installed), mdCode(string(p.Reason)))
		}
	}

	if len(planned) > 0 {
		switch it.Manager {
		case ManagerBundler:
			b.WriteString(t.LBundlerPlannedRemaining)
		case ManagerComposer:
			b.WriteString(t.LComposerPlannedRemaining)
		default:
			b.WriteString(t.LCargoPlannedRemaining)
		}
		for i, x := range planned {
			if i == maxListedNames {
				fmt.Fprintf(&b, t.LineMore, len(planned)-maxListedNames)
				break
			}
			if it.Manager == ManagerBundler {
				fmt.Fprintf(&b, t.LBundlerPlannedLine, mdCode(x.Name), mdCode(string(x.Reason)))
				continue
			}
			if it.Manager == ManagerComposer {
				fmt.Fprintf(&b, t.LComposerPlannedLine, mdCode(x.Name), mdCode(string(x.Reason)))
				continue
			}
			fmt.Fprintf(&b, t.LOtherVersionLine, mdCode(x.Name), mdCode(x.From), mdCode(string(x.Reason)))
		}
	}

	b.WriteString("\n### " + t.HeadVulnTargets + "\n\n")
	for i, p := range pkgs {
		if i == maxListedNames {
			fmt.Fprintf(&b, t.LineMorePkgs, len(pkgs)-maxListedNames)
			break
		}
		for j, c := range p.CVEs {
			if j == maxListedVulns {
				fmt.Fprintf(&b, t.LineMoreFor, len(p.CVEs)-maxListedVulns, mdCode(p.Name))
				break
			}
			fmt.Fprintf(&b, t.VulnLineLang, mdCode(c.VulnID), mdCode(p.Name))
			if c.Severity != "" {
				fmt.Fprintf(&b, t.VulnSeverity, mdCode(string(c.Severity)))
			}
			if c.KEV {
				b.WriteString(t.VulnKEV)
			}
			if c.Priority != PriorityNone {
				fmt.Fprintf(&b, t.VulnPriority, mdCode(string(c.Priority)))
			}
			b.WriteString("\n")
		}
	}

	if chain := in.Record.Chain; len(chain) > 0 {
		b.WriteString("\n### " + t.HeadChain + "\n\n")
		cargo := it.Manager == ManagerCargo
		intro := t.LChainIntro
		if cargo {
			intro = t.LCargoChainIntro
		}
		fmt.Fprintf(&b, intro, mdCode(manifestFileName(it.Manager)))
		for i, m := range chain {
			if i == maxListedEntries {
				fmt.Fprintf(&b, t.LineMore, len(chain)-maxListedEntries)
				break
			}
			format := t.LChainLine
			switch {
			case cargo:
				// The crates were not held back by a requirement: the line does
				// not say what range was asked for.
				format = t.LCargoChainLine
			case m.HeldBy != "":
				format = t.LChainViaLine
			}
			line := fmt.Sprintf(format, mdCode(m.Name), mdCode(m.From), mdCode(m.To), mdCode(m.Held), mdCode(m.HeldRange), mdCode(m.HeldBy))
			if majorChanged(m.From, m.To) {
				line = strings.TrimSuffix(line, "\n") + t.LMajor + "\n"
			}
			b.WriteString(line)
		}
	}

	if edits := in.Record.ManifestEdits; len(edits) > 0 {
		b.WriteString("\n### " + t.HeadManifestEdits + "\n\n")
		b.WriteString(t.LEditsIntro)
		var major []LangEdit
		for _, e := range edits {
			if e.Major {
				major = append(major, e)
			}
		}
		if len(major) > 0 {
			fmt.Fprintf(&b, t.LEditsMajor, len(major))
		}
		for i, e := range edits {
			if i == maxListedNames {
				fmt.Fprintf(&b, t.LineMore, len(edits)-maxListedNames)
				break
			}
			fmt.Fprintf(&b, t.LEditLine, mdCode(e.File), mdCode(e.Section), mdCode(e.Name), mdCode(e.From), mdCode(e.To))
			if e.Major {
				b.WriteString(t.LMajor)
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("\n## " + t.HeadVerification + "\n\n")
	if it.Manager == ManagerMaven {
		// A Maven update runs no package manager: this program edits the pom
		// files, and what it did is described below.
		b.WriteString(t.LMavenNoTool)
	} else {
		writeEnvironment(t, &b, in.Record)
	}
	if up := it.Update; up != nil {
		if it.Manager != ManagerMaven {
			b.WriteString(t.LOps)
			if len(up.Steps) == 0 {
				b.WriteString(t.LNoOps)
			}
		}
		for _, s := range up.Steps {
			fmt.Fprintf(&b, t.LStep, mdCode(s.Op), s.ExitCode)
			if s.Scratch {
				b.WriteString(t.LScratch)
			}
		}
		if d := up.Diff; d != nil {
			fmt.Fprintf(&b, t.LEntries, len(d.Added), len(d.Changed), len(d.Removed))
			if d.Truncated {
				b.WriteString(t.LTruncated)
			}
			b.WriteString("\n")
			writeEntryList(t, &b, t.LTitleChanged, d.Changed)
			writeEntryList(t, &b, t.LTitleAdded, d.Added)
			writeEntryList(t, &b, t.LTitleRemoved, d.Removed)
			fmt.Fprintf(&b, t.LLookup, registryName(t, it.Manager))
		}
		if notes := in.Record.deprecatedNotes(); len(notes) > 0 {
			b.WriteString("\n")
			for i, n := range notes {
				if i == maxListedEntries {
					fmt.Fprintf(&b, t.LineMore, len(notes)-maxListedEntries)
					break
				}
				format := t.LDeprecatedChanged
				switch n.Kind {
				case DeprecationGained:
					format = t.LDeprecatedGained
				case DeprecationLost:
					format = t.LDeprecatedLost
				case DeprecationPresent:
					format = t.LDeprecatedPresent
				}
				fmt.Fprintf(&b, format, mdCode(n.Name+"@"+n.Version))
			}
		}
		if f := in.Record.followed(); len(f) > 0 {
			fmt.Fprintf(&b, "\n**%s (%d)**\n\n", t.LFollowedTitle, len(f))
			for i, e := range f {
				if i == maxListedEntries {
					fmt.Fprintf(&b, t.LineMore, len(f)-maxListedEntries)
					break
				}
				fmt.Fprintf(&b, t.LFollowedLine, mdCode(e.Entry))
				for _, m := range e.Moves {
					fmt.Fprintf(&b, t.LFollowedMove, mdCode(m.Name), mdCode(m.From), mdCode(m.To))
				}
			}
		}
		if g := up.Go; g != nil {
			writeGoUpdate(t, &b, g, it.GoBuiltWith)
		}
		if m := up.Maven; m != nil {
			writeMavenUpdate(t, &b, m)
		}
		if g := up.Gradle; g != nil {
			writeGradleUpdate(t, &b, g, up)
		}
		if c := up.Cargo; c != nil {
			writeCargoUpdate(t, &b, c, registryName(t, it.Manager), dependentsRunAdopted(up), len(in.Record.Chain) > 0)
		}
		if c := up.Bundler; c != nil {
			writeBundlerUpdate(t, &b, c, it.Ruby, registryName(t, it.Manager), bundlerRubySide(it, pkgs, c))
		}
		if c := up.Composer; c != nil {
			writeComposerUpdate(t, &b, in.Language, c, it.Composer, up.Runtime, registryName(t, it.Manager), composerSeveralCopies(pkgs))
		}
		for _, n := range up.Notes {
			fmt.Fprintf(&b, t.LNote, mdCode(n))
		}
	}

	if sc := it.SourceCheck; sc != nil {
		b.WriteString(t.LSourceHead)
		if it.Manager == ManagerComposer && len(sc.SourceBefore) > 0 && len(sc.SourceAfter) > 0 {
			// The files scanned hold only the names and versions of the
			// lockfiles of the repository and of the pull request, which are
			// given by their own hashes.
			fmt.Fprintf(&b, t.LComposerSourceScanned, hashedFileList(t, sc.Before), hashedFileList(t, sc.After))
			fmt.Fprintf(&b, t.LComposerSourceLock, hashedFileList(t, sc.SourceBefore), hashedFileList(t, sc.SourceAfter))
		} else {
			fmt.Fprintf(&b, t.LBefore, hashedFileList(t, sc.Before))
			fmt.Fprintf(&b, t.LAfter, hashedFileList(t, sc.After))
		}
		fmt.Fprintf(&b, t.LSourceCounts, sc.Counts[0], sc.Counts[1], sc.Counts[2])
		switch sc.Basis {
		case "":
		case chainScanPositionsBasis:
			b.WriteString(t.LSourceBasisPositions)
		default:
			b.WriteString(t.LSourceBasis)
		}
		if len(sc.ChainCarried) > 0 {
			c := sc.ChainCarried[0]
			fmt.Fprintf(&b, t.LChainCarried, len(sc.ChainCarried), mdCode(c.VulnID), mdCode(c.Package), mdCode(c.From), mdCode(c.To))
		}
		if sc.Truncated {
			b.WriteString(t.LListCut)
		}
		writeSourceVulns(t, &b, t.TitleResolved, sc.Resolved, sc.Counts[0])
		writeSourceVulns(t, &b, t.TitleRemaining, sc.Remaining, sc.Counts[1])
		writeSourceVulns(t, &b, t.TitleIntroduced, sc.Introduced, sc.Counts[2])
		fmt.Fprintf(&b, t.LBothScans, mdCode(sc.Conditions.TrivyVersion))
		if at := sc.Conditions.VulnerabilityDB.UpdatedAt; !at.IsZero() {
			fmt.Fprintf(&b, t.LDBBuilt, at.UTC().Format(time.RFC3339))
		}
		fmt.Fprintf(&b, t.LScanTail, codeListIn(t, sc.Conditions.Severities, 10))
	}

	if !strings.HasSuffix(b.String(), "\n\n") {
		b.WriteString("\n")
	}
	switch it.Manager {
	case ManagerGo:
		fmt.Fprintf(&b, t.LGoBuildCheck, mdCode(installCheck(it.Manager)))
	case ManagerMaven:
		fmt.Fprintf(&b, t.LMavenBuildCheck, mdCode(installCheck(it.Manager)))
	case ManagerGradle:
		fmt.Fprintf(&b, t.LGradleBuildCheck, mdCode(installCheck(it.Manager)))
	case ManagerCargo:
		fmt.Fprintf(&b, t.LCargoBuildCheck, mdCode(installCheck(it.Manager)))
	case ManagerBundler:
		fmt.Fprintf(&b, t.LBundlerBuildCheck, bundlerCheckScript(in.Root))
	case ManagerComposer:
		fmt.Fprintf(&b, t.LComposerBuildCheck, composerCheckScript(in.Root, t.LComposerScriptNote))
	case ManagerNpm, ManagerPnpm, ManagerUv, ManagerPip:
		fmt.Fprintf(&b, t.LInstallCheck, mdCode(installCheck(it.Manager)))
	default:
		return "", fmt.Errorf("no CI check is worded for the manager %q", it.Manager)
	}

	return assembleBodyKeeping(b.String(), in.Marker, t.CutNote, keep)
}

// entryWord is the word for n lockfile entries.
func entryWord(t *prText, n int) string {
	if n == 1 {
		return t.LEntryOne
	}
	return t.LEntryMany
}

func relationText(t *prText, r Relation) string {
	switch r {
	case RelationDirect:
		return t.RelDirect
	case RelationTransitive:
		return t.RelTransitive
	case RelationMixed:
		return t.RelMixed
	}
	return t.RelUnknown
}

// updatedPackages are the item's packages the update changed, sorted.
func updatedPackages(it *LanguageItem) []LanguagePackage {
	var out []LanguagePackage
	for _, p := range it.Packages {
		if p.Action == ActionUpdate {
			out = append(out, p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Installed < out[j].Installed
	})
	return out
}

// cargoOtherVersions are, for a Cargo update, the item's crates the update
// leaves as they are that share a name with an updated one: other versions of
// the name, which Cargo.lock keeps and which may have the same
// vulnerabilities. They are sorted like updatedPackages.
func cargoOtherVersions(it *LanguageItem, updated []LanguagePackage) []LanguagePackage {
	if it.Manager != ManagerCargo {
		return nil
	}
	names := map[string]bool{}
	for _, p := range updated {
		names[p.Name] = true
	}
	// A run with the crates on the way of the dependents targets can move or
	// take away another version of a name too; the crates the change lists are
	// then in its list of the other crates.
	changed := map[string]bool{}
	if dependentsRunAdopted(it.Update) && it.Update.Cargo != nil {
		for _, list := range [][]CargoCrateChange{it.Update.Cargo.Targets, it.Update.Cargo.Others} {
			for _, c := range list {
				if c.From != "" && c.To != c.From {
					changed[c.Name+"@"+c.From] = true
				}
			}
		}
	}
	var out []LanguagePackage
	for _, p := range it.Packages {
		if p.Action == ActionUpdate || !names[p.Name] || changed[p.Name+"@"+p.Installed] {
			continue
		}
		// Only a version the plan found in Cargo.lock is one the file keeps.
		for _, o := range p.Occurrences {
			if o.Matched {
				out = append(out, p)
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Installed < out[j].Installed
	})
	return out
}

func writeEntryList(t *prText, b *strings.Builder, title string, entries []string) {
	if len(entries) == 0 {
		return
	}
	fmt.Fprintf(b, "%s:\n\n", title)
	for i, e := range entries {
		if i == maxListedEntries {
			fmt.Fprintf(b, t.LineMore, len(entries)-maxListedEntries)
			break
		}
		fmt.Fprintf(b, "- %s\n", mdCode(e))
	}
	b.WriteString("\n")
}

func hashedFileList(t *prText, files []HashedFile) string {
	if len(files) == 0 {
		return t.NoFiles
	}
	var parts []string
	for _, f := range files {
		h := f.SHA256
		if len(h) > 12 {
			h = h[:12]
		}
		parts = append(parts, f.Path+" sha256:"+h)
	}
	return codeListIn(t, parts, maxListedNames)
}

func writeSourceVulns(t *prText, b *strings.Builder, title string, vs []SourceVuln, total int) {
	fmt.Fprintf(b, t.ListTitle, title, total)
	if len(vs) == 0 && total == 0 {
		b.WriteString(t.None)
		return
	}
	shown := len(vs)
	if shown > maxListedVulns {
		shown = maxListedVulns
	}
	for _, v := range vs[:shown] {
		fmt.Fprintf(b, t.SourceVulnLine, mdCode(v.VulnID), mdCode(v.Package), mdCode(v.Version))
		if v.Severity != "" {
			fmt.Fprintf(b, t.VulnSeverity, mdCode(string(v.Severity)))
		}
		if v.KEV {
			b.WriteString(t.VulnKEV)
		}
		if v.FixedVer != "" {
			fmt.Fprintf(b, t.SourceFixed, mdCode(v.FixedVer))
		}
		b.WriteString("\n")
	}
	if total > shown {
		fmt.Fprintf(b, t.LineMore, total-shown)
	}
}

// writeEnvironment lists the runtime and the package manager the update ran
// with, or says there is no record of them.
func writeEnvironment(t *prText, b *strings.Builder, rec *LangRecord) {
	if rec == nil || (rec.Runtime == nil && rec.Tool == nil) {
		b.WriteString(t.LEnvNone + "\n")
		return
	}
	if r := rec.Runtime; r != nil {
		fmt.Fprintf(b, t.LEnvRuntime, mdCode(r.ID), mdCode(r.Version), mdCode(r.Image))
		for _, why := range runtimeWhy(t, r) {
			fmt.Fprintf(b, "  - %s\n", why)
		}
		if r.Pip != "" {
			fmt.Fprintf(b, t.LEnvPip, mdCode(r.Pip))
		}
		if r.EnginesFloor != "" {
			fmt.Fprintf(b, t.LEnvFloor, mdCode(r.EnginesFloor))
		}
	}
	if tl := rec.Tool; tl != nil {
		var source string
		switch tl.Source {
		case toolSourceDefault:
			source = t.LEnvToolDefault
		case toolSourceDeclared:
			source = t.LEnvToolDeclared
		case toolSourceDefaultInRange:
			source = t.LEnvToolInRange
		default:
			source = fmt.Sprintf(t.LEnvToolSource, mdCode(tl.Source))
		}
		fmt.Fprintf(b, t.LEnvTool, mdCode(tl.Name), mdCode(tl.Version), source, mdCode(tl.SHA256))
	}
	b.WriteString("\n")
}

// runtimeWhy words how the runtime was chosen from its record, one line of the
// body for each reason, or returns nothing for a record that says nothing of it.
func runtimeWhy(t *prText, r *RuntimeRecord) []string {
	var decls []string
	for _, d := range r.Declared {
		decls = append(decls, mdCode(d.Source)+" "+mdCode(d.Value))
	}
	python := strings.HasPrefix(r.ID, "python")
	pick := func(node, py string) string {
		if python {
			return py
		}
		return node
	}
	var parts []string
	switch r.Basis {
	case RuntimeBasisFile:
		parts = append(parts, fmt.Sprintf(pick(t.LEnvBasisFile, t.LEnvPyBasisFile), strings.Join(decls, t.ListSep)))
	case RuntimeBasisLowestInRange:
		parts = append(parts, fmt.Sprintf(pick(t.LEnvBasisRange, t.LEnvPyBasisRange), strings.Join(decls, t.ListSep)))
	case RuntimeBasisDefault:
		parts = append(parts, t.LEnvBasisDefault)
	case RuntimeBasisGoLines:
		parts = append(parts, t.LEnvGoBasis)
	default:
		return nil
	}
	for _, x := range r.Excluded {
		series := strings.TrimPrefix(strings.TrimPrefix(x.ID, "node"), "python")
		switch x.Why {
		case ExcludedEndOfLife:
			parts = append(parts, fmt.Sprintf(pick(t.LEnvExcludedEOL, t.LEnvPyExcludedEOL), mdCode(series), mdCode(x.EOL)))
		case ExcludedManagerEngines:
			parts = append(parts, fmt.Sprintf(t.LEnvExcludedEngines, mdCode(series), mdCode(x.Manager), mdCode(x.ManagerVersion), mdCode(x.Engines)))
		default:
			parts = append(parts, fmt.Sprintf(pick(t.LEnvExcludedDecl, t.LEnvPyExcludedDecl), mdCode(series)))
		}
	}
	return parts
}

// manifestFileName is the file a manager's direct dependencies are declared in.
func manifestFileName(m DependencyManager) string {
	switch m {
	case ManagerUv:
		return "pyproject.toml"
	case ManagerNpm, ManagerPnpm:
		return "package.json"
	case ManagerPip:
		return "requirements.txt"
	case ManagerGo:
		return "go.mod"
	case ManagerMaven:
		return "pom.xml"
	case ManagerGradle:
		return "build.gradle"
	case ManagerCargo:
		return "Cargo.toml"
	case ManagerBundler:
		return "Gemfile"
	case ManagerComposer:
		return "composer.json"
	}
	return ""
}

// writeMavenUpdate describes the edits of a Maven update, how it was
// checked, and the packages that moved with the targets.
func writeMavenUpdate(t *prText, b *strings.Builder, m *MavenUpdate) {
	b.WriteString(t.LMavenHead)
	overrides := false
	for i, e := range m.Edits {
		if i == maxListedEntries {
			fmt.Fprintf(b, t.LineMore, len(m.Edits)-maxListedEntries)
			break
		}
		switch e.Kind {
		case MavenEditVersion:
			fmt.Fprintf(b, t.LMavenEditVersion, mdCode(e.File), mdCode(e.Package), mdCode(e.From), mdCode(e.To))
		case MavenEditProperty:
			fmt.Fprintf(b, t.LMavenEditProperty, mdCode(e.File), mdCode(e.Property), mdCode(e.From), mdCode(e.To), mdCode(e.Package))
		case MavenEditPropertyOverride:
			overrides = true
			fmt.Fprintf(b, t.LMavenEditOverride, mdCode(e.File), mdCode(e.Property), mdCode(e.From), mdCode(e.To), mdCode(e.Package))
		case MavenEditManagedPin:
			overrides = true
			fmt.Fprintf(b, t.LMavenEditPin, mdCode(e.File), mdCode(e.Package), mdCode(e.From), mdCode(e.To))
		}
	}
	fmt.Fprintf(b, t.LMavenResolvedBy, t.RegistryMaven)
	if overrides {
		b.WriteString(t.LMavenOverrideNote)
	}
	if len(m.Moves) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LMavenMovesTitle, len(m.Moves))
		list := func(vs []string) string {
			if len(vs) == 0 {
				return t.LMavenMoveNone
			}
			var out []string
			for _, v := range vs {
				out = append(out, mdCode(v))
			}
			return strings.Join(out, ", ")
		}
		for i, mv := range m.Moves {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(m.Moves)-maxListedEntries)
				break
			}
			fmt.Fprintf(b, t.LMavenMove, mdCode(mv.Name), list(mv.From), list(mv.To))
		}
	}
}

// writeGoUpdate describes what a Go module update did besides moving its
// targets: the go and toolchain lines, the modules the targets' new versions
// required, the go.sum lines taken from the checksum database and which
// versions the scans cover.
func writeGoUpdate(t *prText, b *strings.Builder, g *GoUpdate, builtWith string) {
	b.WriteString(t.LGoHead)
	if g.GoAfter != g.GoBefore {
		before, _ := parseGoRelease(g.GoBefore)
		after, _ := parseGoRelease(g.GoAfter)
		if after.compare(before) == 0 {
			// The same release, written in another form.
			fmt.Fprintf(b, t.LGoLineForm, mdCode(g.GoBefore), mdCode(g.GoAfter))
		} else {
			fmt.Fprintf(b, t.LGoLine, mdCode(g.GoBefore), mdCode(g.GoAfter), mdCode(builtWith))
		}
	}
	if g.ToolchainAfter != g.ToolchainBefore {
		from, to := t.LGoNoToolchain, t.LGoNoToolchain
		if g.ToolchainBefore != "" {
			from = mdCode(g.ToolchainBefore)
		}
		if g.ToolchainAfter != "" {
			to = mdCode(g.ToolchainAfter)
		}
		fmt.Fprintf(b, t.LGoToolchain, from, to)
	}
	fmt.Fprintf(b, t.LGoProxyChecked, t.RegistryGo)
	fmt.Fprintf(b, t.LGoSumChecked, t.RegistryGoSum)
	b.WriteString(t.LGoScanned)
	if len(g.Collateral) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LGoCollateralTitle, len(g.Collateral))
		for i, m := range g.Collateral {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(g.Collateral)-maxListedEntries)
				break
			}
			if m.From == "" {
				fmt.Fprintf(b, t.LGoAdded, mdCode(m.Path), mdCode(m.To))
			} else {
				fmt.Fprintf(b, t.LGoRaised, mdCode(m.Path), mdCode(m.From), mdCode(m.To))
			}
		}
	}
	if len(g.SumAdded) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LGoSumAddedTitle, len(g.SumAdded))
		for i, l := range g.SumAdded {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(g.SumAdded)-maxListedEntries)
				break
			}
			fmt.Fprintf(b, "- %s\n", mdCode(l))
		}
	}
}

// writeGradleUpdate describes the edits of a Gradle update, how the lockfile
// was made and checked, and the packages that moved with the targets.
func writeGradleUpdate(t *prText, b *strings.Builder, g *GradleUpdate, up *LanguageUpdate) {
	b.WriteString(t.LGradleHead)
	// Whether an override or a constraint is among the edits is judged over all
	// of them, not only the ones listed.
	overrides, constraints := false, false
	for _, e := range g.Edits {
		switch e.Kind {
		case GradleEditProperty:
			overrides = overrides || g.BOM != ""
		case GradleEditPropertyOverride:
			overrides = true
		case GradleEditConstraint:
			constraints = true
		}
	}
	for i, e := range g.Edits {
		if i == maxListedEntries {
			fmt.Fprintf(b, t.LineMore, len(g.Edits)-maxListedEntries)
			break
		}
		switch e.Kind {
		case GradleEditCatalogVersion:
			fmt.Fprintf(b, t.LGradleEditCatalogVersion, mdCode(e.File), mdCode(e.Property), mdCode(e.From), mdCode(e.To), mdCode(e.Package))
		case GradleEditCatalogLibrary:
			fmt.Fprintf(b, t.LGradleEditCatalogLibrary, mdCode(e.File), mdCode(e.Package), mdCode(e.From), mdCode(e.To))
		case GradleEditDeclaration:
			fmt.Fprintf(b, t.LGradleEditDeclaration, mdCode(e.File), mdCode(e.Package), mdCode(e.From), mdCode(e.To))
		case GradleEditProperty:
			fmt.Fprintf(b, t.LGradleEditProperty, mdCode(e.File), mdCode(e.Property), mdCode(e.From), mdCode(e.To), mdCode(e.Package))
		case GradleEditPropertyOverride:
			fmt.Fprintf(b, t.LGradleEditOverride, mdCode(e.File), mdCode(e.Property), mdCode(e.From), mdCode(e.To), mdCode(e.Package))
		case GradleEditConstraint:
			fmt.Fprintf(b, t.LGradleEditConstraint, mdCode(e.File), mdCode(e.Package), mdCode(e.From), mdCode(e.To))
		}
	}
	version := ""
	if up.Runtime != nil {
		version = up.Runtime.Version
	}
	fmt.Fprintf(b, t.LGradleChecked, mdCode(version), t.RegistryMaven)
	if overrides {
		b.WriteString(t.LGradleOverrideNote)
	}
	if constraints {
		b.WriteString(t.LGradleConstraintNote)
	}
	if len(g.Companions) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LGradleCompanionsTitle, len(g.Companions))
		for i, c := range g.Companions {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(g.Companions)-maxListedEntries)
				break
			}
			var names []string
			for _, p := range c.Packages {
				names = append(names, mdCode(p))
			}
			fmt.Fprintf(b, t.LGradleCompanion, mdCode(c.Key), mdCode(c.Value), strings.Join(names, ", "))
		}
	}
	if len(g.Moves) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LGradleMovesTitle, len(g.Moves))
		list := func(vs []string) string {
			if len(vs) == 0 {
				return t.LGradleMoveNone
			}
			var out []string
			for _, v := range vs {
				out = append(out, mdCode(v))
			}
			return strings.Join(out, ", ")
		}
		for i, mv := range g.Moves {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(g.Moves)-maxListedEntries)
				break
			}
			fmt.Fprintf(b, t.LGradleMove, mdCode(mv.Name), list(mv.From), list(mv.To))
		}
	}
}

// dependentsRunAdopted reports whether the update adopted a run with the crates
// on the way of the dependents targets, not the retry of the candidates alone.
func dependentsRunAdopted(up *LanguageUpdate) bool {
	if up == nil || up.CargoDependents == nil {
		return false
	}
	d := up.CargoDependents
	return d.Adopted >= 0 && d.Adopted < len(d.Runs) && !d.Runs[d.Adopted].Precise
}

// cargoThroughText names the direct dependencies a Cargo package was brought to
// its version through, each as "name from → to": the move the record's chain
// has, else the one the update's Cargo.lock change has, else the crate as it
// was.
func cargoThroughText(t *prText, rec *LangRecord, up *LanguageUpdate, through []string) string {
	var parts []string
	for _, k := range through {
		name, from, _ := strings.Cut(k, "@")
		var m *LangChainMove
		for i := range rec.Chain {
			if rec.Chain[i].Name == name && rec.Chain[i].From == from {
				m = &rec.Chain[i]
				break
			}
		}
		if m == nil && up != nil {
			if mv := up.Cargo.MovesOf(k); len(mv) > 0 {
				m = &LangChainMove{Name: mv[0].Name, From: mv[0].From, To: mv[0].To}
			}
		}
		if m == nil {
			parts = append(parts, mdCode(name)+" "+mdCode(from))
			continue
		}
		parts = append(parts, fmt.Sprintf(t.LCargoMove, mdCode(m.Name), mdCode(m.From), mdCode(m.To)))
	}
	return strings.Join(parts, t.ListSep)
}

// writeCargoUpdate describes what ran in the work container for a Cargo
// update, what was checked of the Cargo.lock it returned, and what the file
// changed besides the targets: the format version, the other crates that
// moved, were added or were removed, and the Rust versions the new crates
// declare.
func writeCargoUpdate(t *prText, b *strings.Builder, c *CargoLockChange, registry string, dependents, chainShown bool) {
	b.WriteString(t.LCargoHead)
	b.WriteString(t.LCargoRan)
	allMoved := len(c.Targets) > 0
	for _, x := range c.Targets {
		allMoved = allMoved && x.To != "" && x.To != x.From
	}
	// Only an update made to the versions asked for (with --precise) has every
	// target at its release; the result of a run with the crates on the way of
	// the dependents targets says what became of each.
	targetsLine := t.LCargoCheckedListed
	if !dependents && (allMoved || len(c.Targets) == 0) {
		targetsLine = t.LCargoCheckedMoved
	}
	fmt.Fprintf(b, t.LCargoChecked, registry, targetsLine)
	if c.LockVersionFrom != c.LockVersionTo {
		fmt.Fprintf(b, t.LCargoLockVersion, mdCode(strconv.Itoa(c.LockVersionFrom)), mdCode(strconv.Itoa(c.LockVersionTo)))
	}
	if c.MaxRustVersion != "" {
		fmt.Fprintf(b, t.LCargoRustMax, registry, mdCode(c.MaxRustVersion))
	}
	if len(c.Moved) > 0 {
		// The count is given when it is 0 too, so that the highest version
		// above is read as covering every crate it could.
		fmt.Fprintf(b, t.LCargoRustNone, c.NoRustVersion, len(c.Moved), registry)
	}
	if len(c.Targets) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LCargoTargetsTitle, len(c.Targets))
		for i, x := range c.Targets {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(c.Targets)-maxListedEntries)
				break
			}
			switch {
			case x.To == "":
				fmt.Fprintf(b, t.LCargoTargetRemoved, mdCode(x.Name), mdCode(x.From))
			case x.To == x.From:
				fmt.Fprintf(b, t.LCargoTargetRemained, mdCode(x.Name), mdCode(x.From))
			default:
				fmt.Fprintf(b, t.LCargoTarget, mdCode(x.Name), mdCode(x.From), mdCode(x.To))
			}
		}
	}
	if len(c.Others) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LCargoOthersTitle, len(c.Others))
		if dependents && !chainShown {
			// With a chain the section of the direct dependencies says it.
			b.WriteString(t.LCargoOthersNote)
		}
		for i, x := range c.Others {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(c.Others)-maxListedEntries)
				break
			}
			switch {
			case x.From == "":
				fmt.Fprintf(b, t.LCargoAdded, mdCode(x.Name), mdCode(x.To))
			case x.To == "":
				fmt.Fprintf(b, t.LCargoRemoved, mdCode(x.Name), mdCode(x.From))
			default:
				fmt.Fprintf(b, t.LCargoChanged, mdCode(x.Name), mdCode(x.From), mdCode(x.To))
			}
		}
	}
}

// bundlerCheckScript is the example of a CI job for a Bundler update: it runs
// Bundler with BUNDLE_FROZEN=true from its first start, installs, checks that
// the lockfile the same Bundler uses is the Gemfile.lock of the dependency
// directory, and checks that Gemfile.lock is as it was. Each line is indented to sit in a fenced block of a list item.
func bundlerCheckScript(root string) string {
	lines := []string{"set -e", "export BUNDLE_FROZEN=true"}
	if root != "" && root != "." {
		lines = append(lines, "cd "+shellWord("./"+root))
	}
	lines = append(lines,
		"bundle install",
		`test "$(bundle exec ruby -e 'puts Bundler.definition.lockfile')" = "$PWD/Gemfile.lock"`,
		"git diff --exit-code -- Gemfile.lock",
	)
	var b strings.Builder
	b.WriteString("    ```sh\n")
	for _, l := range lines {
		b.WriteString("    " + l + "\n")
	}
	b.WriteString("    ```\n")
	return b.String()
}

// shellWord quotes a path for a shell line: as it is when it has only
// characters a shell leaves alone, else in single quotes.
func shellWord(s string) string {
	if s != "" && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/+@-") == "" && !strings.HasPrefix(s, "-") {
		return s
	}
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// bundlerRubySide lists the item's copies of the gems the update moves that
// Ruby itself bundles: findings the image keeps whatever Gemfile.lock says,
// sorted by name and version without repeats.
func bundlerRubySide(it *LanguageItem, updated []LanguagePackage, c *BundlerLockChange) []LanguagePackage {
	names := map[string]bool{}
	for _, p := range updated {
		names[p.Name] = true
	}
	// A gem that moved along with the targets can have a copy of Ruby's too.
	for _, o := range c.Others {
		if o.From != "" && o.To != "" {
			names[o.Name] = true
		}
	}
	var out []LanguagePackage
	seen := map[string]bool{}
	for _, p := range it.Packages {
		if p.Action != ActionManual || p.Reason != ReasonRubyBundledGem || !names[p.Name] {
			continue
		}
		if k := p.Name + "\x00" + p.Installed; !seen[k] {
			seen[k] = true
			out = append(out, p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Installed < out[j].Installed
	})
	return out
}

// writeBundlerUpdate describes what ran in the work container for a Bundler
// update, what was checked of the Gemfile.lock it returned, and what the file
// changed: the gems asked for, the other gems that moved, were added or were
// removed, the highest RubyGems version the new versions require, and the
// copies of the updated gems that Ruby itself bundles, which stay.
func writeBundlerUpdate(t *prText, b *strings.Builder, c *BundlerLockChange, ruby *RubyRecord, registry string, rubySide []LanguagePackage) {
	b.WriteString(t.LBundlerHead)
	b.WriteString(t.LBundlerRan)
	fmt.Fprintf(b, t.LBundlerChecked, registry)
	if ruby != nil && ruby.RubyVersion != "" {
		fmt.Fprintf(b, t.LBundlerRuby, mdCode(ruby.RubyVersion))
	}
	if ruby != nil && ruby.CooldownDays > 0 {
		fmt.Fprintf(b, t.LBundlerCooldown, ruby.CooldownDays)
	}
	if c.MaxRubyGems != "" {
		req := c.MaxRubyGems
		if c.MaxRubyGemsOp != "" {
			req = c.MaxRubyGemsOp + " " + req
		}
		fmt.Fprintf(b, t.LBundlerRubyGemsMax, mdCode(req))
	}
	if len(c.Targets) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LBundlerTargetsTitle, len(c.Targets))
		for i, x := range c.Targets {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(c.Targets)-maxListedEntries)
				break
			}
			fmt.Fprintf(b, t.LBundlerTarget, mdCode(x.Name), mdCode(x.From), mdCode(x.To))
		}
	}
	if len(c.Others) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LBundlerOthersTitle, len(c.Others))
		for i, x := range c.Others {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(c.Others)-maxListedEntries)
				break
			}
			switch {
			case x.From == "":
				fmt.Fprintf(b, t.LBundlerAdded, mdCode(x.Name), mdCode(x.To))
			case x.To == "":
				fmt.Fprintf(b, t.LBundlerRemoved, mdCode(x.Name), mdCode(x.From))
			default:
				fmt.Fprintf(b, t.LBundlerChanged, mdCode(x.Name), mdCode(x.From), mdCode(x.To))
			}
		}
	}
	if len(rubySide) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LBundlerRubySideTitle, len(rubySide))
		b.WriteString(t.LBundlerRubySideIntro)
		for i, p := range rubySide {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(rubySide)-maxListedEntries)
				break
			}
			fmt.Fprintf(b, t.LBundlerRubySideLine, mdCode(p.Name), mdCode(p.Installed))
		}
	}
}

// composerCheckScript is the example of a CI job for a Composer update: it
// validates composer.json against composer.lock, installs from the lock, and
// checks the platform requirements, which belongs in the image that runs the
// project (note says so). Each line is indented to sit in a fenced block of a
// list item.
func composerCheckScript(root, note string) string {
	lines := []string{"set -e"}
	if root != "" && root != "." {
		lines = append(lines, "cd "+shellWord("./"+root))
	}
	lines = append(lines,
		"composer validate --no-check-publish",
		"composer install",
		note,
		"composer check-platform-reqs",
	)
	var b strings.Builder
	b.WriteString("    ```sh\n")
	for _, l := range lines {
		b.WriteString("    " + l + "\n")
	}
	b.WriteString("    ```\n")
	return b.String()
}

// SeveralCopies reports whether the package was found, at the version it has,
// in more than one installed.json of one running image (entity names the
// image; "" asks of any image). A lock update cannot tell which of the copies
// it fixes.
func (p *LanguagePackage) SeveralCopies(entity string) bool {
	targets := map[string]map[string]bool{}
	for _, o := range p.Origins {
		if o.Target == "" || (entity != "" && o.Entity != entity) {
			continue
		}
		if targets[o.Entity] == nil {
			targets[o.Entity] = map[string]bool{}
		}
		targets[o.Entity][o.Target] = true
	}
	for _, t := range targets {
		if len(t) > 1 {
			return true
		}
	}
	return false
}

// composerSeveralCopies lists the updated packages that were found in more
// than one installed.json of one running image.
func composerSeveralCopies(updated []LanguagePackage) []LanguagePackage {
	var out []LanguagePackage
	for i := range updated {
		if updated[i].SeveralCopies("") {
			out = append(out, updated[i])
		}
	}
	return out
}

// composerPeriodIn words a cooldown period in the language of the body.
func composerPeriodIn(lang BodyLanguage, seconds int64) string {
	if lang != BodyJA {
		return composerPeriodText(seconds)
	}
	for _, u := range []struct {
		n    int64
		name string
	}{{86400, "日"}, {3600, "時間"}, {60, "分"}} {
		if seconds%u.n == 0 {
			return fmt.Sprintf("%d %s", seconds/u.n, u.name)
		}
	}
	return fmt.Sprintf("%d 秒", seconds)
}

// writeComposerUpdate describes what ran in the work container for a Composer
// update, what was checked of the composer.lock it returned, and what the file
// changed: the packages asked for, the other packages that moved, were added
// or were removed, the extensions and the requirements on Composer the new
// versions ask for, and the packages that were found in more than one
// installed.json of one image.
func writeComposerUpdate(t *prText, b *strings.Builder, lang BodyLanguage, c *ComposerLockChange, rec *ComposerRecord, rt *RuntimeRecord, registry string, several []LanguagePackage) {
	b.WriteString(t.LComposerHead)
	b.WriteString(t.LComposerRan)
	if rt != nil && rt.Version != "" {
		fmt.Fprintf(b, t.LComposerVersion, mdCode(rt.Version))
	}
	b.WriteString(t.LComposerInputs)
	if rec != nil && rec.PHPVersion != "" {
		var from string
		switch rec.PHPVersionFrom {
		case phpVersionFromConfig:
			from = t.LComposerPHPConfig
		case phpVersionFromLock:
			from = t.LComposerPHPLock
		case phpVersionFromImage:
			from = t.LComposerPHPImage
		default:
			from = mdCode(rec.PHPVersionFrom)
		}
		fmt.Fprintf(b, t.LComposerPHP, mdCode(rec.PHPVersion), from)
		if rec.PHPVersionFrom == phpVersionFromImage {
			b.WriteString(t.LComposerPHPImageNote)
		}
	}
	if rec != nil && rec.HasRepositories {
		b.WriteString(t.LComposerRepos)
	}
	fmt.Fprintf(b, t.LComposerChecked, registry)
	if rec != nil && rec.CooldownSeconds > 0 {
		fmt.Fprintf(b, t.LComposerCooldown, composerPeriodIn(lang, rec.CooldownSeconds))
	}
	if c.PluginAPIFrom != "" && c.PluginAPITo != "" && c.PluginAPIFrom != c.PluginAPITo {
		fmt.Fprintf(b, t.LComposerPluginAPI, mdCode(c.PluginAPIFrom), mdCode(c.PluginAPITo))
	}
	if len(c.Targets) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LComposerTargetsTitle, len(c.Targets))
		for i, x := range c.Targets {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(c.Targets)-maxListedEntries)
				break
			}
			fmt.Fprintf(b, t.LComposerTarget, mdCode(x.Name), mdCode(x.From), mdCode(x.To))
		}
	}
	if len(c.Others) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LComposerOthersTitle, len(c.Others))
		for i, x := range c.Others {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(c.Others)-maxListedEntries)
				break
			}
			switch {
			case x.From == "":
				fmt.Fprintf(b, t.LComposerAdded, mdCode(x.Name), mdCode(x.To))
			case x.To == "":
				fmt.Fprintf(b, t.LComposerRemoved, mdCode(x.Name), mdCode(x.From))
			default:
				fmt.Fprintf(b, t.LComposerChanged, mdCode(x.Name), mdCode(x.From), mdCode(x.To))
			}
		}
	}
	if len(c.NewExtensions) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LComposerExtTitle, len(c.NewExtensions))
		b.WriteString(t.LComposerExtIntro)
		for i, x := range c.NewExtensions {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(c.NewExtensions)-maxListedEntries)
				break
			}
			fmt.Fprintf(b, t.LComposerExtLine, mdCode(x))
		}
	}
	if len(c.ComposerRequirements) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LComposerToolTitle, len(c.ComposerRequirements))
		b.WriteString(t.LComposerToolIntro)
		for i, x := range c.ComposerRequirements {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(c.ComposerRequirements)-maxListedEntries)
				break
			}
			fmt.Fprintf(b, t.LComposerToolLine, mdCode(x.Package), mdCode(x.Version), mdCode(x.Name), mdCode(x.Constraint))
		}
	}
	if len(several) > 0 {
		fmt.Fprintf(b, "\n**%s (%d)**\n\n", t.LComposerSeveralTitle, len(several))
		b.WriteString(t.LComposerSeveralIntro)
		for i, p := range several {
			if i == maxListedEntries {
				fmt.Fprintf(b, t.LineMore, len(several)-maxListedEntries)
				break
			}
			fmt.Fprintf(b, t.LComposerSeveralLine, mdCode(p.Name), mdCode(p.Installed))
		}
	}
}

package remediation

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// removalText is the wording of the pull request of a removal and of the
// comments left on it, in one language.
type removalText struct {
	What, Observed, Workloads      string
	HeadPackages, Packages         string
	ChangeAt, ChangeDel, ChangeAdd string
	HeadFindings, FindingsNote     string
	FindingsNone, FindingsRemain   string
	CheckedAt, Image, Container    string
	VerSensor, VerApk, VerKept     string
	HeadNotVerified                string
	NotVerified                    []string
	BaseMoved                      string
	HeadBefore                     string
	Before                         []string
	HeadKeep, Keep                 string
	More                           string

	NoteHead, NoteInUse, NoteBroken, NoteDiffers string
	// NoteBrokenReason is NoteBroken without the detail of the reason.
	NoteBrokenReason                          string
	NoteNowAdded, NoteNowPurged, NoteNoLonger string
	NoteFoot                                  string
}

var enRemovalText = removalText{
	What:           "- Removes %d apk packages from the image that build stage %s of %s builds, in %s on %s at %s\n",
	Observed:       "- No container that runs the image was seen to use these packages during at least %d days of observation from the start of each container\n",
	Workloads:      "- Workloads that run the image: %s\n",
	HeadPackages:   "Packages removed",
	Packages:       "apk removes these %d packages together:\n\n",
	ChangeAt:       "Adds these instructions at line %d, the end of the build stage:\n\n",
	ChangeDel:      "- Given to `apk del`: %s\n",
	ChangeAdd:      "- Given to `apk add` first, so that they stay: %s. They hold data only, and the removal would otherwise take them along\n",
	HeadFindings:   "Findings expected to go",
	FindingsNote:   "These findings were reported for the packages above by the scan of the running image. The image built from the changed Dockerfile was not built or scanned.\n\n",
	FindingsNone:   "No finding is cleared by this change alone: every vulnerability reported for the packages above is also reported for a package that stays.\n",
	FindingsRemain: "\nAlso reported for a package that stays, so not cleared by this change:\n\n",
	CheckedAt:      "- Checked at %s on:\n",
	Image:          "    - running image %s (%s%s): package records `installed` sha256 %s, `world` sha256 %s\n",
	Container:      "        - container %s: observed from its start, since %s\n",
	VerSensor:      "- The Sensor reported every container above as observed from its start. During the observation it recorded no execution of a file of the removed packages and no mapping of one as executable\n",
	VerApk:         "- apk (%s, in the work image %s), run on the package records of the image without starting the image, reports that the removal purges exactly the packages listed above\n",
	VerKept:        "- Kept because they hold no executable file or shared library, only data: %s\n",

	HeadNotVerified: "Not verified",
	NotVerified: []string{
		"That the changed Dockerfile builds, and that the image built from it starts and works",
		"Reads of data files, and scripts read by a shell: the Sensor does not observe them",
		"The content of files: whether a package can be executed is judged by the kind, name, place and permission of its files",
		"Work that runs only outside the observation period, such as a monthly job or manual work during an incident",
		"Commands a person runs in the container, with `docker exec` for example",
		"What the removal does when the base image has changed by the time the image is rebuilt",
		"That the packages of the running containers are those of the image",
		"What the scripts that run when a package is removed change, such as users they defined or files they generated",
	},
	BaseMoved:  "- The base image the Dockerfile names is no longer the one the running image was built from, so a rebuild starts from other packages than those checked here\n",
	HeadBefore: "Before merging",
	Before: []string{
		"Build the image and start it the way it runs in production",
		"Check that no procedure of yours uses a command of the removed packages",
	},
	HeadKeep: "Keeping a package",
	Keep:     "To keep a package out of these proposals, name it under `remediation.package_removal.keep` in the KestreLynx configuration:\n\n```yaml\nremediation:\n  package_removal:\n    keep:\n      - <package name>\n```\n",
	More:     "and %d more",

	NoteHead:         "KestreLynx checked this removal again on what runs now.",
	NoteInUse:        "A container that runs the image was seen to use packages this pull request removes: %s. Merging it may break the workload.",
	NoteBroken:       "It found a reason for which it would not propose this removal now (%s): %s",
	NoteBrokenReason: "It found a reason for which it would not propose this removal now: %s",
	NoteDiffers:      "Worked out again, the removal is not the one this pull request proposes.",
	NoteNowAdded:     "The instructions it would add now:\n\n",
	NoteNowPurged:    "- Also purged now: %s\n",
	NoteNoLonger:     "- No longer purged: %s\n",
	NoteFoot:         "This pull request was not changed or closed. Its description says what was confirmed when it was opened.",
}

var jaRemovalText = removalText{
	What:           "- %[5]s の %[4]s(%[6]s)にある %[3]s のビルドステージ %[2]s が作るイメージから、apk パッケージを %[1]d 個削除する\n",
	Observed:       "- このイメージを動かすコンテナは、各コンテナの起動時から %d 日以上の観測のあいだ、これらのパッケージの使用を記録されていない\n",
	Workloads:      "- このイメージを動かすワークロード: %s\n",
	HeadPackages:   "削除されるパッケージ",
	Packages:       "apk は次の %d 個のパッケージをまとめて削除する。\n\n",
	ChangeAt:       "%d 行目(ビルドステージの末尾)に次の命令を足す。\n\n",
	ChangeDel:      "- `apk del` に渡す名前: %s\n",
	ChangeAdd:      "- 残すために先に `apk add` に渡す名前: %s。データだけを持つパッケージで、足さなければ削除に巻き込まれる\n",
	HeadFindings:   "この変更で消える見込みの所見",
	FindingsNote:   "稼働イメージのスキャンが、上のパッケージについて報告した所見である。変更後の Dockerfile から作ったイメージは、ビルドもスキャンもしていない。\n\n",
	FindingsNone:   "この変更だけで消える所見はない。上のパッケージについて報告された脆弱性は、どれも残るパッケージにも報告されている。\n",
	FindingsRemain: "\n残るパッケージにも報告されているため、この変更では消えない所見:\n\n",
	CheckedAt:      "- 確認した時刻 %s、対象:\n",
	Image:          "    - 稼働イメージ %s(%s%s): パッケージの記録 `installed` の sha256 %s、`world` の sha256 %s\n",
	Container:      "        - コンテナ %s: 起動時から観測(%s から)\n",
	VerSensor:      "- Sensor は、上の各コンテナを起動時から観測していたと報告した。観測のあいだ、削除されるパッケージのファイルの実行と、実行できる形での読み込みを記録していない\n",
	VerApk:         "- apk(%s、作業用イメージ %s)を、イメージを起動せずにイメージのパッケージの記録の上で動かし、この削除が上の一覧のパッケージをちょうど削除すると確かめた\n",
	VerKept:        "- 実行ファイルも共有ライブラリも持たず、データだけを持つため残したパッケージ: %s\n",

	HeadNotVerified: "確認していないこと",
	NotVerified: []string{
		"変更後の Dockerfile がビルドできること、作り直したイメージが起動して動くこと",
		"データファイルの読み取りと、シェルが読むスクリプト(Sensor の観測の対象外)",
		"ファイルの中身(実行できるパッケージかどうかは、ファイルの種類・名前・置き場所・権限で判定している)",
		"観測期間の外でだけ動く処理(月次のジョブ、障害対応のときの手作業など)",
		"`docker exec` などで人がコンテナの中で使うコマンド",
		"作り直すときに元イメージが変わっていた場合の結果",
		"稼働中のコンテナのパッケージが、イメージのパッケージと同じであること",
		"パッケージの削除のときに動くスクリプトが行う変更(定義した利用者、生成したファイルなど)",
	},
	BaseMoved:  "- Dockerfile が指す元イメージは、稼働イメージのビルド時のものから変わっている。作り直しは、ここで確かめたものとは別のパッケージから始まる\n",
	HeadBefore: "マージ前の確認",
	Before: []string{
		"イメージをビルドし、本番と同じ方法で起動する",
		"削除されるパッケージのコマンドを、運用の手順で使っていないことを確かめる",
	},
	HeadKeep: "パッケージを残す設定",
	Keep:     "パッケージをこの提案の対象から外すには、KestreLynx の設定の `remediation.package_removal.keep` に名前を書く。\n\n```yaml\nremediation:\n  package_removal:\n    keep:\n      - <パッケージ名>\n```\n",
	More:     "ほか %d 件",

	NoteHead:         "KestreLynx が、今動いているものでこの削除を確かめ直した。",
	NoteInUse:        "このイメージを動かすコンテナで、この Pull Request が削除するパッケージの使用を観測した: %s。マージするとワークロードが動かなくなるおそれがある。",
	NoteBroken:       "今ならこの削除を提案しない理由が見つかった(%s): %s",
	NoteBrokenReason: "今ならこの削除を提案しない理由が見つかった: %s",
	NoteDiffers:      "求め直した結果は、この Pull Request の提案と同じではない。",
	NoteNowAdded:     "今なら足す命令:\n\n",
	NoteNowPurged:    "- 今は追加で削除されるパッケージ: %s\n",
	NoteNoLonger:     "- 今は削除されないパッケージ: %s\n",
	NoteFoot:         "この Pull Request は変更もクローズもしていない。説明は、作成時に確かめた内容の記録である。",
}

func removalTextFor(l BodyLanguage) *removalText {
	if l == BodyJA {
		return &jaRemovalText
	}
	return &enRemovalText
}

// maxListedPackages caps each list of packages in a body or a comment.
const maxListedPackages = 100

// removalBodyInput is what the body of the pull request of a removal
// describes.
type removalBodyInput struct {
	Repo, BaseBranch, BaseSHA, Path string
	Workloads                       []string
	Management                      []WorkloadChains
	Item                            *RemovalItem
	Change                          DockerfileRemovalEdit
	// BaseMoved says the base image the Dockerfile names is known not to be
	// the one the running images were built from.
	BaseMoved             bool
	CheckedAt             time.Time
	UpdateKey, AttemptKey string
	Marker                string
	Language              BodyLanguage
}

// fencedDockerfile renders instructions as a code block. The fence is longer
// than any run of backquotes in them, so they cannot end it.
func fencedDockerfile(lines []string) string {
	text := strings.Join(lines, "\n")
	fence := "```"
	for strings.Contains(text, fence) {
		fence += "`"
	}
	return fence + "dockerfile\n" + text + "\n" + fence + "\n"
}

// packageList renders packages as name and version, cut at the cap.
func packageList(rt *removalText, pkgs []RemovalPackage) string {
	var parts []string
	for i, p := range pkgs {
		if i == maxListedPackages {
			parts = append(parts, fmt.Sprintf(rt.More, len(pkgs)-i))
			break
		}
		parts = append(parts, mdCode(p.Name+" "+p.Version))
	}
	return strings.Join(parts, ", ")
}

// buildRemovalPRBody renders the body of the pull request of a removal. It
// says what was confirmed and on what, and as plainly what was not: the image
// is neither built nor started with the change. The text is cut like
// buildPRBody's and ends with the marker.
func buildRemovalPRBody(in removalBodyInput) (string, error) {
	t, rt := textFor(in.Language), removalTextFor(in.Language)
	it := in.Item
	var b strings.Builder
	b.WriteString("## " + t.HeadWhat + "\n\n")
	stage := mdCode(dockerfileStageLocation(in.Change.Stage, it.Source.StageName))
	fmt.Fprintf(&b, rt.What, len(it.Removed), stage, mdCode(in.Path), mdCode(in.Repo), mdCode(in.BaseBranch), mdCode(in.BaseSHA))
	fmt.Fprintf(&b, rt.Observed, it.ObservationDays)
	fmt.Fprintf(&b, rt.Workloads, codeListIn(t, in.Workloads, maxListedNames))
	keep := 0
	if anyStandalone(in.Workloads) {
		b.WriteString(t.sourceNote(it.Source.Automatic))
		keep = utf8.RuneCountInString(b.String())
	}

	b.WriteString("\n## " + t.HeadChange + "\n\n")
	fmt.Fprintf(&b, rt.ChangeAt, in.Change.Line)
	b.WriteString(fencedDockerfile(in.Change.Added))
	b.WriteString("\n")
	fmt.Fprintf(&b, rt.ChangeDel, codeListIn(t, it.Remove, maxListedNames))
	if len(it.Keep) > 0 {
		fmt.Fprintf(&b, rt.ChangeAdd, codeListIn(t, it.Keep, maxListedNames))
	}

	b.WriteString("\n## " + rt.HeadPackages + "\n\n")
	fmt.Fprintf(&b, rt.Packages, len(it.Removed))
	b.WriteString(packageList(rt, it.Removed) + "\n")

	b.WriteString("\n## " + rt.HeadFindings + "\n\n")
	var gone, remain []RemovalFinding
	for _, f := range it.Findings {
		if f.Remains {
			remain = append(remain, f)
		} else {
			gone = append(gone, f)
		}
	}
	list := func(fs []RemovalFinding) {
		for i, f := range fs {
			if i == maxListedVulns {
				b.WriteString("- " + fmt.Sprintf(rt.More, len(fs)-i) + "\n")
				break
			}
			line := "- " + mdCode(f.VulnID) + ": " + mdCode(f.Package.Name+" "+f.Version)
			if f.Severity != "" {
				line += " (" + mdCode(f.Severity) + ")"
			}
			b.WriteString(line + "\n")
		}
	}
	if len(gone) > 0 {
		b.WriteString(rt.FindingsNote)
		list(gone)
	} else {
		b.WriteString(rt.FindingsNone)
	}
	if len(remain) > 0 {
		b.WriteString(rt.FindingsRemain)
		list(remain)
	}

	b.WriteString("\n## " + t.HeadVerification + "\n\n")
	fmt.Fprintf(&b, rt.CheckedAt, in.CheckedAt.UTC().Format(time.RFC3339))
	for _, img := range it.Images {
		platform := ""
		if img.Image.Platform != "" {
			platform = ", " + mdCode(img.Image.Platform)
		}
		fmt.Fprintf(&b, rt.Image, mdCode(img.Image.Ref), mdCode(img.Image.Entity), platform, mdCode(img.InstalledSHA256), mdCode(img.WorldSHA256))
		for _, c := range img.Containers {
			fmt.Fprintf(&b, rt.Container, mdCode(c.Name), c.ObservedSince.UTC().Format(time.RFC3339))
		}
	}
	b.WriteString(rt.VerSensor)
	fmt.Fprintf(&b, rt.VerApk, mdCode(it.ApkVersion), mdCode(it.Runtime))
	if len(it.Keep) > 0 {
		fmt.Fprintf(&b, rt.VerKept, codeListIn(t, it.Keep, maxListedNames))
	}

	b.WriteString("\n## " + rt.HeadNotVerified + "\n\n")
	for _, l := range rt.NotVerified {
		b.WriteString("- " + l + "\n")
	}
	if in.BaseMoved {
		b.WriteString(rt.BaseMoved)
	}

	b.WriteString("\n## " + rt.HeadBefore + "\n\n")
	for _, l := range rt.Before {
		b.WriteString("- " + l + "\n")
	}
	if anyKubernetes(in.Workloads) {
		writeKubernetesDeploy(t, &b, in.Workloads, in.Management)
	}

	b.WriteString("\n## " + rt.HeadKeep + "\n\n")
	b.WriteString(rt.Keep)

	return assembleBodyKeeping(b.String(), in.Marker, t.CutNote, keep)
}

// publicRemovalCheck is a check as the comment on a pull request of a public
// repository says it: the outcome, the reason, the packages seen in use and
// what the removal would be now. The detail of a reason may name a container
// and is left out. What is said twice is told by the same check, so the
// fingerprint of the comment is made of this one too.
func publicRemovalCheck(ch RemovalCheck) RemovalCheck {
	ch.Detail = ""
	return ch
}

// removalCheckComment is the comment that says what checking an open pull
// request of a removal again found. Names and instructions come from the
// image and the source and are written as code.
func removalCheckComment(l BodyLanguage, ch RemovalCheck) string {
	t, rt := textFor(l), removalTextFor(l)
	var b strings.Builder
	b.WriteString(rt.NoteHead + "\n\n")
	switch ch.Outcome {
	case RemovalCheckInUse:
		fmt.Fprintf(&b, rt.NoteInUse, codeListIn(t, ch.InUse, maxListedNames))
		b.WriteString("\n")
	case RemovalCheckBroken:
		if ch.Detail == "" {
			fmt.Fprintf(&b, rt.NoteBrokenReason, mdCode(string(ch.Reason)))
		} else {
			fmt.Fprintf(&b, rt.NoteBroken, mdCode(string(ch.Reason)), mdCode(ch.Detail))
		}
		b.WriteString("\n")
	case RemovalCheckDiffers:
		b.WriteString(rt.NoteDiffers + "\n\n")
		if len(ch.NowAdded) > 0 {
			b.WriteString(rt.NoteNowAdded)
			b.WriteString(fencedDockerfile(ch.NowAdded))
			b.WriteString("\n")
		}
		if len(ch.NowPurged) > 0 {
			fmt.Fprintf(&b, rt.NoteNowPurged, codeListIn(t, ch.NowPurged, maxListedNames))
		}
		if len(ch.NoLongerPurged) > 0 {
			fmt.Fprintf(&b, rt.NoteNoLonger, codeListIn(t, ch.NoLongerPurged, maxListedNames))
		}
	}
	b.WriteString("\n" + rt.NoteFoot)
	return b.String()
}

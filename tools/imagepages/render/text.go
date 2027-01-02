package render

// texts holds every string the pages show in one language. A %s takes a value
// that is filled in when the page is built.
type texts struct {
	Crumb  string
	ITitle string // image name
	ILead  string // image name
	IDesc  string // image name

	Source, Scanned, Updated, Arch string

	Current, CurrentLead, CurrentNote string

	Tag, OS, CVE, Critical, High, Fixable, Released string

	Line, Variant, DefaultVariant string

	Past, PastLead            string
	PastToBefore, PastToAfter string // around the tag; before takes line and variant
	VariantName               string // variant name, in that sentence
	DefaultVariantName        string // the default variant, in that sentence
	NoPast                    string
	PanelLine, PanelVariant   string // headings of the panels
	PanelSep                  string

	From, Resolved, Remaining, New, Share string
	ResolvedSevere                        string // among the resolved

	Upgrade, UpgradeLead, To string

	CTAHead, CTAText, CTASetup, CTAGitHub string

	IndexTags string

	NotesHead   string
	Notes       []string
	SourcesHead string
	SourcesText string
	SourcesMore string

	LTitle, LLead, LDesc, LSource, LUse, LLicense, LTable string
	LRows                                                 []sourceRow
	LHow                                                  string
	LItems                                                []string

	TTitle                         string // image:tag
	TLead, TDesc                   string
	Targets                        string
	SameLine, NextLine, NewestLine string
	RHead, SHead, NHead            string // take the target tag
	RLead, InHead                  string
	VulnerabilityID                string
	Package, Severity, EPSS, KEV   string
	More                           string // number of rows left out
	Digest                         string

	XTitle string
	XLead  string // number of images
	XDesc  string // number of images
	XFind  string
	XCount string // total, then shown
	Image  string
	Newest string
}

// sourceRow is one row of the table of data sources.
type sourceRow struct {
	Name, Use, License, URL string
}

const (
	urlAlpine   = "https://secdb.alpinelinux.org/"
	urlUbuntu   = "https://ubuntu.com/security/cves"
	urlDebian   = "https://security-tracker.debian.org/tracker/"
	urlRedHat   = "https://access.redhat.com/security/data"
	urlGHSA     = "https://github.com/advisories"
	urlGo       = "https://pkg.go.dev/vuln/"
	urlNode     = "https://github.com/nodejs/security-wg"
	urlNodeBlog = "https://nodejs.org/en/blog/vulnerability"
	urlPSF      = "https://github.com/psf/advisory-database"
	urlNVD      = "https://nvd.nist.gov/"
	urlCVE      = "https://www.cve.org/"
	urlEPSS     = "https://www.first.org/epss/"
	urlKEV      = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
)

var textJA = texts{
	Crumb:  "イメージ",
	ITitle: "%s のタグごとの脆弱性",
	ILead:  "%s イメージのタグを毎日スキャンし、タグの更新で解消する脆弱性と残る脆弱性を示します。",
	IDesc:  "%s イメージのタグを毎日スキャンし、系列と種類ごとに脆弱性の件数を示しています。同じ系列内でタグを更新する場合も、新しい系列に更新する場合も、同じ種類のタグ同士で更新前後の件数を比べます。",

	Source: "取得元", Scanned: "最終スキャン", Updated: "最終更新", Arch: "linux/amd64",

	Current: "現行のタグ", CurrentLead: "いま配布されている系列と種類ごとの件数です。",
	CurrentNote: "種類の間では検出の範囲が違うため、比べるときは同じ種類のタグを使ってください。",

	Tag: "タグ", OS: "OS", CVE: "CVE", Critical: "Critical", High: "High", Fixable: "修正版あり", Released: "イメージ作成日",

	Line: "系列", Variant: "種類", DefaultVariant: "既定",

	Past: "過去のタグから最新への更新", PastLead: "選んだ系列と種類で、過去のタグから最新のタグに更新したときの差です。",
	PastToBefore: "%s 系・%sの最新は ", PastToAfter: " です。",
	VariantName: "%s の種類", DefaultVariantName: "既定の種類",
	NoPast:    "この組み合わせで比較できる過去のタグはありません。",
	PanelLine: "系列 %s", PanelVariant: "種類 %s", PanelSep: "・",

	From: "更新前のタグ", Resolved: "解消", Remaining: "残る", New: "新しく出る", Share: "内訳",
	ResolvedSevere: "うち Critical・High",

	Upgrade: "系列の引き上げ", UpgradeLead: "各系列の最新のタグから、新しい系列の同じ種類の最新のタグに更新したときの差です。", To: "更新先",

	CTAHead:  "動かしているイメージで同じ比較を自動で行う",
	CTAText:  "KestreLynx は稼働中のコンテナのイメージをスキャンし、更新先を比べて修正 PR を作成します。",
	CTASetup: "セットアップ", CTAGitHub: "GitHub",

	IndexTags: "配布中のタグ数",

	NotesHead: "数え方",
	Notes: []string{
		"同じ CVE が複数のパッケージに見つかっても、1 件と数えます。CVE ID がない場合は、勧告の ID ごとに 1 件と数えます。",
		"Trivy のスキャン結果に、言語ランタイム本体の脆弱性を照合した結果を加えています。実際に悪用できるかどうかは判定していません。",
	},
	SourcesHead: "データの出典",
	SourcesText: "脆弱性の情報は、Alpine secdb・Debian Security Tracker・Ubuntu CVE Tracker・GitHub Advisory Database ほかのデータを Trivy で読み取り、集計したものです。EPSS は FIRST、KEV は CISA のデータです。",
	SourcesMore: "出典とライセンス",

	LTitle:  "データの出典とライセンス",
	LLead:   "このサイトでは、以下の配布元のデータを使って脆弱性を調べ、イメージのタグごとに結果を集計して比較しています。",
	LDesc:   "公開 Docker イメージの脆弱性をタグごとに集計し、比較する際に使うデータの出典をまとめました。配布元ごとに、使用する情報とライセンスを示し、このサイトでのデータの扱いを説明します。",
	LSource: "配布元", LUse: "このサイトで使う情報", LLicense: "ライセンス", LTable: "配布元ごとのライセンス",
	LRows: []sourceRow{
		{"Alpine Linux security database", "Alpine のパッケージの CVE と修正版", "CC BY-SA 4.0", urlAlpine},
		{"Ubuntu CVE Tracker(Canonical)", "Ubuntu のパッケージの CVE と修正版", "CC BY-SA 4.0", urlUbuntu},
		{"Debian Security Tracker", "Debian のパッケージの CVE と修正版", "明記なし", urlDebian},
		{"Red Hat Security Data", "Red Hat 系のパッケージの CVE と修正版", "CC BY 4.0", urlRedHat},
		{"GitHub Advisory Database", "npm・PyPI・Maven・Go のパッケージの CVE と修正版", "CC BY 4.0", urlGHSA},
		{"Go Vulnerability Database", "Go のモジュールの CVE と修正版", "CC BY 4.0", urlGo},
		{"Node.js Security WG", "Node.js 本体の CVE", "MIT", urlNode},
		{"Node.js セキュリティリリースのお知らせ", "Node.js 本体の CVE ID・深刻度・影響を受けるバージョン", "MIT", urlNodeBlog},
		{"PSF Advisory Database", "Python 本体の CVE", "CC BY 4.0", urlPSF},
		{"NVD(NIST)", "深刻度", "パブリックドメイン", urlNVD},
		{"CVE(MITRE)", "CVE ID", "CVE の利用規約", urlCVE},
		{"EPSS(FIRST)", "悪用される確率", "出典の表示", urlEPSS},
		{"KEV(CISA)", "悪用が確認された CVE", "CC0 1.0", urlKEV},
	},
	LHow: "このサイトでの扱い",
	LItems: []string{
		"配布元のデータは、タグごとの集計と比較のために加工しています。",
		"Alpine と Ubuntu のデータから作った部分は、CC BY-SA 4.0 の条件で利用できます。",
		"CVE の説明文は載せていません。",
		"配布元は、このサイトの内容を保証も推奨もしていません。",
	},

	TTitle:   "%s の脆弱性と更新先",
	TLead:    "このタグに含まれる既知の脆弱性と、タグを更新したときに解消するものを示します。",
	TDesc:    "このタグで見つかった脆弱性の総数と、Critical、High、修正版ありの各件数を示します。更新先がある場合は、タグを更新すると解消する脆弱性、残る脆弱性、新たに見つかる脆弱性の件数を比較できます。",
	Targets:  "更新先ごとの差",
	SameLine: "同じ系列の最新", NextLine: "1つ新しい系列", NewestLine: "最新の系列",
	RHead: "%s で解消する CVE", SHead: "%s でも残る CVE", NHead: "%s で新しく出る CVE",
	RLead: "深刻度の高い順に表示しています。", InHead: "このタグに含まれる CVE",
	VulnerabilityID: "CVE・勧告 ID",
	Package:         "パッケージ", Severity: "深刻度", EPSS: "EPSS", KEV: "KEV",
	More:   "ほか %s 件",
	Digest: "ダイジェスト",

	XTitle: "公開 Docker イメージのタグごとの脆弱性",
	XLead:  "主要な公開 Docker イメージ %s 個を毎日スキャンし、タグの更新で解消する脆弱性と残る脆弱性を示します。",
	XDesc:  "広く使われている公開 Docker イメージ %s 個の現行タグと過去のタグを毎日スキャンしています。イメージごとに、タグを更新すると解消する脆弱性、更新後も残る脆弱性、新たに見つかる脆弱性を確認できます。",
	XFind:  "イメージ名で絞り込む",
	XCount: "%s 個のうち %s 個を表示",
	Image:  "イメージ", Newest: "最新のタグ",
}

var textEN = texts{
	Crumb:  "Images",
	ITitle: "Vulnerabilities in %s image tags",
	ILead:  "We scan %s image tags daily to show vulnerabilities resolved by a tag update and those that remain.",
	IDesc:  "We scan %s tags daily and list vulnerability counts by release line and variant. We compare tags of the same variant within and across release lines.",

	Source: "Source", Scanned: "Last scanned", Updated: "Last updated", Arch: "linux/amd64",

	Current: "Current tags", CurrentLead: "Counts for each release line and variant distributed today.",
	CurrentNote: "Variants differ in what can be detected, so compare tags of the same variant.",

	Tag: "Tag", OS: "OS", CVE: "CVEs", Critical: "Critical", High: "High", Fixable: "Fix available", Released: "Image created",

	Line: "Line", Variant: "Variant", DefaultVariant: "Default",

	Past: "Updating past tags to the latest", PastLead: "Compare each past tag with the latest tag in the selected release line and variant.",
	PastToBefore: "The latest tag of line %s in %s is ", PastToAfter: ".",
	VariantName: "the %s variant", DefaultVariantName: "the default variant",
	NoPast:    "No past tags are available for comparison for this combination.",
	PanelLine: "Line %s", PanelVariant: "Variant %s", PanelSep: " · ",

	From: "Before update", Resolved: "Resolved", Remaining: "Remaining", New: "New", Share: "Breakdown",
	ResolvedSevere: "Resolved Critical + High",

	Upgrade: "Moving to a newer line", UpgradeLead: "Compare the latest tag in each release line with the latest tag of the same variant in a newer line.", To: "Update target",

	CTAHead:  "Automatically compare updates for your running container images",
	CTAText:  "KestreLynx scans the images of running containers, compares update targets, and creates fix pull requests.",
	CTASetup: "Setup", CTAGitHub: "GitHub",

	IndexTags: "Tags distributed",

	NotesHead: "How counts work",
	Notes: []string{
		"Each CVE counts once, even if it affects several packages. When a CVE ID is unavailable, each advisory ID counts once.",
		"Results combine Trivy scans with checks for vulnerabilities in language runtimes. They do not establish whether a vulnerability is exploitable in your environment.",
	},
	SourcesHead: "Data sources",
	SourcesText: "Vulnerability data is read with Trivy from Alpine secdb, Debian Security Tracker, Ubuntu CVE Tracker, GitHub Advisory Database and others, then aggregated. EPSS comes from FIRST, and KEV from CISA.",
	SourcesMore: "Sources and licenses",

	LTitle:  "Data sources and licenses",
	LLead:   "This site uses data from the sources below to identify vulnerabilities, then aggregates and compares the results across image tags.",
	LDesc:   "See which data sources we use to compare vulnerabilities across public Docker image tags, how we use the data and which licenses apply.",
	LSource: "Source", LUse: "Data used on this site", LLicense: "License", LTable: "License of each source",
	LRows: []sourceRow{
		{"Alpine Linux security database", "CVEs and fixed versions of Alpine packages", "CC BY-SA 4.0", urlAlpine},
		{"Ubuntu CVE Tracker (Canonical)", "CVEs and fixed versions of Ubuntu packages", "CC BY-SA 4.0", urlUbuntu},
		{"Debian Security Tracker", "CVEs and fixed versions of Debian packages", "None stated", urlDebian},
		{"Red Hat Security Data", "CVEs and fixed versions of Red Hat family packages", "CC BY 4.0", urlRedHat},
		{"GitHub Advisory Database", "CVEs and fixed versions of npm, PyPI, Maven and Go packages", "CC BY 4.0", urlGHSA},
		{"Go Vulnerability Database", "CVEs and fixed versions of Go modules", "CC BY 4.0", urlGo},
		{"Node.js Security WG", "CVEs in Node.js itself", "MIT", urlNode},
		{"Node.js security release announcements", "CVE IDs, severity ratings and affected versions of Node.js", "MIT", urlNodeBlog},
		{"PSF Advisory Database", "CVEs in Python itself", "CC BY 4.0", urlPSF},
		{"NVD (NIST)", "Severity", "Public domain", urlNVD},
		{"CVE (MITRE)", "CVE IDs", "CVE Terms of Use", urlCVE},
		{"EPSS (FIRST)", "Probability of exploitation", "Attribution", urlEPSS},
		{"KEV (CISA)", "CVEs known to be exploited", "CC0 1.0", urlKEV},
	},
	LHow: "How this site handles the data",
	LItems: []string{
		"Source data is modified: it is aggregated and compared for each tag.",
		"The parts derived from Alpine and Ubuntu data are available under CC BY-SA 4.0.",
		"CVE descriptions are not reproduced.",
		"The data providers do not guarantee the accuracy of this site's content or endorse this site.",
	},

	TTitle:   "Vulnerabilities in %s and its update targets",
	TLead:    "Known vulnerabilities in this tag, and the ones an update resolves.",
	TDesc:    "See how many vulnerabilities this tag has, how many are Critical or High and how many have fixes. Compare resolved, remaining and new counts for each update.",
	Targets:  "Difference by update target",
	SameLine: "Latest in the same line", NextLine: "Next newer line", NewestLine: "Newest line",
	RHead: "CVEs resolved by %s", SHead: "CVEs remaining in %s", NHead: "CVEs new in %s",
	RLead: "Vulnerabilities are listed in descending order of severity.", InHead: "CVEs in this tag",
	VulnerabilityID: "CVE or advisory ID",
	Package:         "Package", Severity: "Severity", EPSS: "EPSS", KEV: "KEV",
	More:   "%s more",
	Digest: "Digest",

	XTitle: "Vulnerabilities in public Docker image tags",
	XLead:  "We scan %s widely used public Docker images daily to show vulnerabilities resolved by a tag update and those that remain.",
	XDesc:  "We scan %s widely used public Docker images daily. Compare tags to see which vulnerabilities are resolved, which remain and which are newly detected.",
	XFind:  "Filter by image name",
	XCount: "Showing %[2]s of %[1]s",
	Image:  "Image", Newest: "Newest tag",
}

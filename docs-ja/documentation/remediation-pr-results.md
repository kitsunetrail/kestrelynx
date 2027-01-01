---
title: 修正PRの内容
description: "Composeの例で、KestreLynxが作成する修正PRの本文の読み方を説明します。更新で解消する所見、残る所見、新たに検出された所見のほか、公開リポジトリのPRに載せない情報も確認できます。"
---

# 修正PRの内容

KestreLynxが作成したPRの本文に何が書いてあるかを説明します。
Slackの通知の読み方は[Slackの修正計画](remediation-results.md#reading-results-in-slack-and-webhooks)、用語は[用語](index.md#terms)を参照してください。

## PR本文の内容 {#pr-body-and-checks}

非公開リポジトリに作るPRの本文には「概要」「変更内容」「確認したこと」の3つの節があります。
Kubernetes向けのPRには、[KubernetesのPR](#kubernetes-pr-results)で説明する「この変更の前提」と「マージ後」の節が加わります（Dockerfileは「マージ後」のみ）。

公開リポジトリでは本文の構成が異なるため、[公開リポジトリのPR](#public-repository-pr)を参照してください。

次は、ComposeのPR本文の例です。

> **概要**
>
> KestreLynx は、`example/app` の `compose.yml` にある 2 件の Compose サービスについて、新しいイメージタグを提案します。
>
> - 稼働中のイメージ: `nginx:1.25.3`
> - 編集したサービス: `web`、`worker`
> - これらを実行しているワークロード: `compose/app/web`、`compose/app/worker`
> - 同じイメージを実行していますが編集していないもの (Compose の対応付けなし): `app/extra (app-extra-1)`、`loose`
>
> **変更内容**
>
> - `services.web.image`: `nginx:1.25.3` から `nginx:1.25.4` へ
> - `services.worker.image`: `nginx:1.25.3` から `nginx:1.25.4` へ
>
> **確認したこと**
>
> - 稼働中: `nginx:1.25.3`
>     - config digest: `sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
>     - プラットフォーム: `linux/amd64`
>     - 稼働中の digest はコンテナランタイムから得たもので、イメージの config digest か、index または manifest の digest かは確認していません。
> - 候補: `nginx:1.25.4`
>     - タグの digest: `sha256:1111111111111111111111111111111111111111111111111111111111111111`
>     - プラットフォームの manifest: `sha256:2222222222222222222222222222222222222222222222222222222222222222`
>     - config digest: `sha256:3333333333333333333333333333333333333333333333333333333333333333`
>     - プラットフォーム: `linux/amd64`
> - 場所: `services.web.image`、`services.worker.image`
> - 確認の記録
>     - 計画の生成時刻: 2026-10-09T04:00:00Z
>     - 変更前のスキャン: `scan-base-1`
>     - 候補のスキャン: `scan-cand-1`
> - この更新が対象とする所見 (稼働中のイメージの修正可能な所見)
>     - 解消: 2 件
>     - 残存: 1 件
> - 稼働中のイメージのその他の所見 (この更新の対象外。修正版の報告がないものなど)
>     - 候補のイメージで検出されなくなるもの: 1 件
>     - 候補のイメージに残るもの: 1 件
> - 候補のイメージで新たに入る所見: 0 件
>
> **解消 (2)**
>
> - `libc6` の `CVE-2026-0001` (`debian`、`os`)、重大度 `CRITICAL`、CISA KEV カタログに掲載、優先度 `act_now`
> - `openssl` の `CVE-2026-0002` (`debian`、`os`)、重大度 `HIGH`
>
> **対象の所見のうち残存 (1)**
>
> - `zlib1g` の `CVE-2026-0003` (`debian`、`os`)、重大度 `HIGH`
>
> **候補のイメージで検出されなくなるその他の所見 (1)**
>
> - `libheif1` の `CVE-2026-0005` (`debian`、`os`)、重大度 `HIGH`
>
> **候補のイメージに残るその他の所見 (1)**
>
> - `tar` の `CVE-2026-0004` (`debian`、`os`)
>
> **新規 (0)**
>
> - なし
>
> 両方のイメージを次の条件でスキャンしました。
>
> - Trivy: `0.71.2`
> - 脆弱性データベースの作成時刻: 2026-10-09T01:02:03Z
> - 重大度の範囲: `CRITICAL`、`HIGH`
> - 対象範囲: `os packages`

各節には、次の情報が載ります。

| 節 | 書いてあること |
| --- | --- |
| 概要 | 変更するファイル、稼働中またはベースのイメージ、編集対象、ワークロード |
| 変更内容 | イメージタグやパッケージの変更前後の版、変更箇所 |
| 確認したこと | 比較したイメージや依存ファイル、スキャン結果、言語パッケージでマージ前にCIで実行するコマンドの案内 |

言語パッケージのメジャーバージョン変更（0.xではマイナーバージョン変更）は、「概要」に太字の警告で示します。
許可するメジャーバージョンを切り替える版指定の編集も、太字の警告で示します。

計画した更新の一部だけがPRに含まれる場合の読み方は[部分PR](remediation-update-results.md#partial-pull-requests)を参照してください。

依存元も更新したPRの「あわせて更新したパッケージ」には、版が変わった直接依存と変更前後の版、更新を妨げていた指定が載ります。
例えば、`mkdirp`の更新で`minimist`を修正版に上げる場合の記載は「`mkdirp`: `0.5.1` から `0.5.6` へ（`minimist` `0.0.8` を要求していた）」です。

更新後も持ち越す脆弱性がある場合は、件数と例が1件載ります（[脆弱性の持ち越し](remediation-reresolution-logic.md#dependent-reresolution-carried-findings)）。

### KubernetesのPR {#kubernetes-pr-results}

Kubernetes向けのPRは、リポジトリのファイルを変えるだけで、クラスターへの反映はしません。
本文の「この変更の前提」と「マージ後」に、KestreLynxが確かめていない点が載ります。

PRの種類ごとに、次の内容が載ります。

| PRの種類 | 本文に書いてあること |
| --- | --- |
| すべて（Dockerfileを含む） | マージすると、自動同期やCIによって変更がそのまま配備される場合がある |
| マニフェスト・Kustomize・Helmのvalues | 変更するファイルが配備に使われているかは確かめていない |
| マニフェスト・Kustomize・Helmのvalues（CronJob・Jobを含む場合） | すでにあるJobには変更が反映されない |
| マニフェスト | 対象と同じイメージを使っているが変更しないワークロードとコンテナ |
| Kustomize | kustomizationを描画しておらず、一覧のコンテナ以外への影響は確かめていない |
| Helmのvalues | チャートを描画しておらず、変更するキーが最終的な値になるかは確かめていない |
| Helmのvalues（二重引用符を足す場合） | 新しいタグを文字列として読ませるため、二重引用符で囲んで書くこと |

管理ツール（Argo CD・Flux・Helm）の表示は、ラベルやアノテーションによる[管理元の推定](remediation-kubernetes-logic.md#management-markers)です。

KustomizeとHelmのvaluesのPR本文のコンテナ一覧は、設定の`workload`と`affects`に書いたコンテナです。

PRで変更するコンテナは、KestreLynxの設定で変えられます。

- マニフェストのPRで変更しないと記載された通常のコンテナ・ネイティブsidecarもKestreLynxに更新させるには、そのコンテナの[対応付け](remediation-setup-kubernetes-tags.md#kubernetes-pull-requests)を足す
- マニフェストのPRでは、通常のinit containerは、対応付けを足してもKestreLynxは編集しない（[マニフェストの形式](remediation-source-formats.md#manifest-formats)）
- [Kustomize](remediation-setup-kubernetes-tags.md#kustomize-pull-requests)・[Helmのvalues](remediation-setup-kubernetes-tags.md#helm-values-pull-requests)で一覧にないコンテナにも変更が効く場合は、`affects`に足す

確認範囲の仕組みは[KustomizeのPR](remediation-kubernetes-logic.md#kustomize-prs)と[HelmのvaluesのPR](remediation-kubernetes-logic.md#helm-values-prs)を参照してください。

### GoのPR {#go-pull-requests}

GoのPRは、`go.mod`と`go.sum`の更新を提案します。
「確認したこと」には、次の情報が載ります。

- 「Go モジュールの更新」
    - `proxy.golang.org`での版の確認と、`sum.golang.org`とのハッシュの照合
    - `go`・`toolchain`の変更と、言語の機能や`GODEBUG`の既定値が変わる可能性
- 「対象の新しい版が要求するため、あわせて上がったモジュール」
    - 付随して版が上がった、または追加されたモジュール（ある場合だけ載る）
- 「更新後の版について checksum database から補った go.sum の行」
    - `sum.golang.org`の記録から補った行（ある場合だけ載る）
- 「マージ前に、CI で go.mod をそのまま使うビルドとテストを実行してください」
    - `go build -mod=readonly ./... && go test -mod=readonly ./...`というコマンドの例
    - ビルドとテストの前に`go get`・`go mod tidy`・`-mod=mod`のビルドを実行しない案内
    - 必要なモジュールが`go.mod`に足りなければビルドが止まる、Goコマンドの既定の動きに基づく確認

KestreLynxは`go.mod`に書かれた版の所見を比べますが、アプリケーションのビルド・テスト・動作は確かめていません。
採用条件は[Goの更新結果の検査](remediation-go-logic.md#go-update-validation)を参照してください。

### MavenのPR {#maven-pull-requests}

MavenのPRは、`pom.xml`の更新を提案します。
「確認したこと」には、次の情報が載ります。

- 「Maven の更新」
    - Mavenの実行なしでの版・プロパティの編集や上書き、`dependencyManagement`の固定
    - Maven Centralでの版の確認と、Trivyによる依存の解決・スキャン
    - 親を修正版を含む版へ更新するときに、プロパティの上書きと`dependencyManagement`の固定を外す案内
- 「あわせて解決後の版が変わったパッケージ」
    - 対象以外で版が変わった、または追加・削除されたパッケージ（ある場合だけ載る）
- 「マージ前に、Maven が解決する依存を確かめ、ビルドを実行してください」
    - `mvn -B dependency:tree && mvn -B verify`というコマンドの例
    - KestreLynxの確認で使ったのは、MavenではなくTrivyによるPOMファイルの依存の解決であること

KestreLynxはTrivyがPOMから解決した依存と所見を確かめますが、Mavenによるビルド・検証やアプリケーションの動作は確かめていません。
採用条件は[Mavenの更新結果の検査](remediation-maven-logic.md#maven-update-validation)を参照してください。

### GradleのPR {#gradle-pull-requests}

GradleのPRは、版の宣言と`gradle.lockfile`の更新を提案します。
「確認したこと」には、次の情報が載ります。

- 「Gradle の更新」
    - catalog・依存宣言・プロパティの編集とconstraintsの追記
    - 作業用コンテナのGradleの版
    - lockfileのエントリ削除・構成変更がないこと
    - 各構成の対象が選んだ公開版以上で、追加・変更した版の`.pom`がMaven Centralにあること
    - Spring Bootプラグインを修正版を含む版へ更新するときに、BOMのプロパティの上書きを外す案内
    - 依存元が修正版を要求する版に上がったときに、constraintsを外す案内
- 「同じ値で版が決まるパッケージ (Maven Central で確認済み)」
    - 編集したプロパティやcatalogの値を共有し、Maven Centralで版を確かめたパッケージ（ある場合だけ載る）
- 「あわせて lock された版が変わった、または追加されたパッケージ」
    - 対象以外でlockされた版が変わった、または追加されたパッケージ（ある場合だけ載る）
- 「マージ前に、CI で依存の一覧の表示と、gradle.lockfile をそのまま使うビルドとテストを実行してください」
    - `./gradlew dependencies && ./gradlew build`というコマンドの例
    - ビルドとテストの前に`--write-locks`・`--update-locks`を実行しない案内
    - `--write-locks`・`--update-locks`は、KestreLynxが確かめた`gradle.lockfile`を置き換えること

KestreLynxは更新後のlockfileの版と更新前後の所見を確かめますが、アプリケーションのビルド・テスト・動作は確かめていません。
採用条件は[Gradleの更新結果の検査](remediation-gradle-logic.md#gradle-update-validation)を参照してください。

### RustのPR {#cargo-pull-requests}

RustのPRは`Cargo.lock`だけを更新し、「変更内容」に修正するcrateの版を示します。題名には、対象が1つなら版を、複数なら最初のcrate名と残りの件数をパスとともに示します。
対象が1つの場合の題名と本文の例は次のとおりです。

| 題名 | 「変更内容」の行 |
| --- | --- |
| `Update rand 0.8.5 to 0.8.6 in rustrand/Cargo.lock` | `rand`: `0.8.5` から `0.8.6` へ (直接依存) |
| `Update protobuf 3.7.1 to 3.7.2 in rustpb/Cargo.lock` | `protobuf` `3.7.1` → `3.7.2`（`protobuf-codegen` `3.7.1` → `3.7.2` も更新） |
| `Stop using remove_dir_all 0.5.3 in rusttf/Cargo.lock` | `remove_dir_all` `0.5.3` を使わなくなる（`tempfile` `3.3.0` → `3.27.0` も更新） |

RustのPR本文には、該当するcrateがあると次の一覧が加わります。

| 一覧の見出し | 本文の場所 | 載るもの |
| --- | --- | --- |
| 「あわせて更新したパッケージ」 | 変更内容 | 修正のために一緒に上げた直接依存（PR #49では`protobuf-codegen`） |
| 「この PR で上げない、同じ名前のほかの版です。」 | 変更内容 | 対象crateと同名の別の版のうち、このPRで上げない版とその理由 |
| 「この PR の修正対象には数えていない、他の系の版で直る crate です」 | 変更内容 | ほかの系の版でしか直らず、このPRでは修正対象に含めないcrateとその理由 |
| 「あわせて版が変わった、追加された、または削除された crate」 | 確認したこと | 更新対象以外で版が変わったcrateや、追加・削除されたcrate |

「残存」には、稼働イメージの所見に含まれるかどうかにかかわらず、更新前後の`Cargo.lock`の検査で共通するcrate名・版・脆弱性が載ります。

「確認したこと」には次の内容が載ります。

- 作業用のRustの版、公式イメージ、`cargo.update`または`cargo.unlock`の終了コード
- ビルド対象を空のファイルで渡し、ビルドせずに`cargo update`だけを実行したこと
- 各`Cargo.toml`とワークスペース内のパッケージが変わらず、目標版を指定した回ではすべての対象が目標版になったこと
- 依存元も更新した回では、対象ごとに採用した版・使わなくなった版・元の版に残った対象の一覧
- 新しく入った版について、crates.ioの索引で公開・チェックサム・取り下げの有無を確認したこと
- 形式が変わる場合の`Cargo.lock`の新旧の形式番号
- 新しく入った版について読み取れた`rust-version`の最大値と、読み取れないものがある場合の件数
- 対象のcrateの新旧の版と、付随して版が変わった・追加された・削除されたcrateの一覧
- 更新前後の`Cargo.lock`のスキャンで解消・残存・新規となった所見

マージ前に、CIで`cargo build --locked && cargo test --locked`を実行してください。
採用条件は[Rustの更新結果の検査](remediation-cargo-logic.md#cargo-update-validation)を参照してください。

### RubyのPR {#bundler-pull-requests}

RubyのPRは`Gemfile.lock`だけを更新します。
題名には、対象が1つならgem名と更新前後の版を、複数なら最初のgem名と残りの件数を、`Gemfile.lock`のパスとともに示します。

「変更内容」には、更新するgemごとに1行で、更新前の版、更新後の版、直接依存か推移的依存かを示します。
更新するgemが50件を超える場合、51件目以降は件数だけを示します。

次の表は、1つのgemを更新したPRと2つのgemを更新したPRの実際の題名と「変更内容」の行です。

| 題名 | 「変更内容」の行 |
| --- | --- |
| `Update rexml 3.3.8 to 3.4.2 in rubycool/Gemfile.lock` | `rexml`: `3.3.8` から `3.4.2` へ (直接依存) |
| `Update rack and 1 more packages in rubyapp/Gemfile.lock` | `rack`: `3.1.8` から `3.1.24` へ (直接依存)<br>`rexml`: `3.2.5` から `3.4.2` へ (直接依存) |

RubyのPR本文には、該当するgemがあると次の一覧が加わります。

| 一覧の見出し | 本文の場所 | 載るもの |
| --- | --- | --- |
| 「この PR で更新しない gem です。修正する版を選べませんでした (括弧内は理由)。」 | 変更内容 | 目標版を選べなかったgemの名前と理由コード |
| 「更新の対象にした gem」 | 確認したこと | 対象のgemの名前と更新前後の版（20件を超える分は件数だけ） |
| 「あわせて版が変わった、追加された、または削除された gem」 | 確認したこと | 対象以外で版が変わったgemや、追加・削除されたgem |
| 「Ruby 本体にも同梱されている gem」 | 確認したこと | 版を上げたgemと同名で、イメージに所見が残るRuby本体側のgemの名前と版 |

「確認したこと」には次の内容が載ります。

- 作業用のRubyの版、Bundlerの版、`bundler.pin`・`bundler.relock`の終了コード
- KestreLynxが[Rubyの更新結果の検査](remediation-bundler-logic.md#bundler-update-validation)で確かめた内容
- `Gemfile`のcooldownの日数、新しく入った版が求めるRubyGemsの下限のうち最も高いもの（それぞれ該当する場合だけ）
- 更新前後の`Gemfile.lock`全体のスキャンで解消・残存・新規となった所見
- 「マージ前に、CI で Gemfile.lock をそのまま使うインストールを実行してください」という案内とコマンドの例

KestreLynxは、プロジェクトの`Gemfile`を使ったインストールや、アプリケーションのビルド・テスト・動作は確かめていません。

### PHPのPR {#composer-pull-requests}

PHPのPRは`composer.lock`だけを更新します。
題名には、対象が1つならパッケージ名と更新前後の版を、複数なら最初のパッケージ名と残りの件数を、`composer.lock`のパスとともに示します。

「変更内容」には、パッケージごとに1行で、更新前後の版と直接依存か間接依存かを示し、依存から外れた場合は使わなくなる名前と版を示します。
対象が50件を超える場合、51件目以降は件数だけを示します。

| 題名 | 「変更内容」の行 |
| --- | --- |
| `Update laminas/laminas-diactoros 2.8.0 to 2.18.1 in phpcool/composer.lock` | `laminas/laminas-diactoros`: `2.8.0` から `2.18.1` へ (直接依存) |
| `Update guzzlehttp/guzzle and 2 more packages in phpapp/composer.lock` | `guzzlehttp/guzzle`: `7.4.0` から `7.15.2` へ (直接依存)<br>`guzzlehttp/psr7`: `2.1.0` から `2.13.0` へ (間接依存)<br>`laminas/laminas-diactoros`: `2.8.0` から `2.18.1` へ (直接依存) |

PHPのPR本文には、該当する項目があると次の一覧が加わります。
表のうち「確認したこと」にある一覧は、それぞれ20件を超えた分を件数だけで示します。

| 一覧の見出し | 本文の場所 | 載るもの |
| --- | --- | --- |
| 「この PR で脆弱性の解消を確認できなかったパッケージです (括弧内は理由)。」 | 変更内容 | 手動対応に残ったパッケージの名前と理由コード |
| 「更新の対象にしたパッケージ」 | 確認したこと | 目標版を指定したパッケージの名前と更新前後の版 |
| 「あわせて版が変わった、追加された、または削除されたパッケージ」 | 確認したこと | 対象以外で版が変わったパッケージの更新前後の版、追加・削除されたパッケージの名前と版 |
| 「新しく要求される PHP の拡張とライブラリ」 | 確認したこと | 更新前の`composer.json`や`composer.lock`のパッケージが要求していなかった拡張とライブラリの名前 |
| 「更新または追加されたパッケージが Composer に求めるもの」 | 確認したこと | 要求元のパッケージ名と版、Composer本体やAPIに対して追加・変更された版の条件 |
| 「ほかの場所にある同じ版」 | 確認したこと | 同じイメージの異なる`installed.json`から所見が報告された対象の名前と稼働版 |

「確認したこと」には次の内容が載ります。

- 作業用の実行環境、Composerの版、`composer.update`の終了コード
- 解決に使ったPHPの版とその取得元
- KestreLynxが[PHPの更新結果の検査](remediation-composer-logic.md#composer-checks)で確かめた内容
- `repositories`の指定、cooldownの期間、`plugin-api-version`の変更（それぞれ該当する場合だけ）
- Trivyに渡したファイルと`composer.lock`全体の更新前後のハッシュ、更新前後のスキャンで解消・残存・新規となった所見
- 「マージ前に、CI で composer.lock を確かめるジョブを実行してください」という案内とコマンドの例

KestreLynxは、プロジェクトのイメージで依存をインストールできるか、必要なPHPの拡張やライブラリがあるか、アプリケーションをビルド・テスト・実行できるかは確かめていません。

### パッケージ削除のPR {#removal-pull-requests}

このPRの変更は、Dockerfileのビルド対象のステージの末尾にパッケージを削除するための命令を足すだけです。
題名には、削除されるパッケージの数とDockerfileのパスを示します。

PR本文では、削除の内容と確認の範囲を次の見出しで確認できます。

| 本文の見出し | 載るもの |
| --- | --- |
| 「概要」 | 対象のビルドステージ、ワークロード、観測期間 |
| 「変更内容」 | Dockerfileに足す命令とその行番号 |
| 「削除されるパッケージ」 | 依存関係で一緒に削除される分を含むパッケージの名前と版 |
| 「この変更で消える見込みの所見」 | 稼働イメージのスキャン結果から求めた所見 |
| 「確認したこと」 | Sensorの観測結果とapkによる削除の試算結果 |
| 「確認していないこと」 | ビルドと起動、Sensorが観測できない使い方など |
| 「マージ前の確認」 | マージ前に利用者が行う確認 |
| 「マージ後」 | 外部ツールによる自動デプロイの可能性（Kubernetesの場合） |
| 「パッケージを残す設定」 | `remediation.package_removal.keep`の書き方 |

KestreLynxは変更後のイメージをビルドしないため、消える見込みの所見は、作り直したイメージをスキャンした結果ではありません。
確認していないこととマージ前に行うことは、[PRをマージする前の確認](remediation-removal.md#removal-before-merge)を参照してください。

KestreLynxはスキャンのたびに、現在の稼働イメージとSensorの観測結果を使って、開いている削除PRの内容を確かめ直します。
PRを作った後に次のいずれかが分かると、KestreLynxはPRにコメントを付けます。

- コンテナがPRの削除対象のパッケージを使ったことをSensorが観測した
- PRを作ったときの削除の条件を満たさなくなった（たとえば、削除対象のパッケージを`remediation.package_removal.keep`に追加した）
- 現在の稼働イメージで計算し直すと、削除されるパッケージやDockerfileに足す命令がPRの内容と違う

コメントが付いてもPRは変更もクローズもされないので、コメントを読んでマージするかを判断してください。

## 公開リポジトリのPR {#public-repository-pr}

公開リポジトリに作るPRの本文は短く、稼働環境の情報を載せません。
自動で決まった修正先でも、`remediation.mappings`に書いた修正先でも同じです。

### 本文に載せない情報 {#public-pr-omitted-information}

編集するファイルに書かれたサービス名やイメージの参照は、変更箇所や変更前後の値として載ります。
稼働環境から得た次の情報は、本文に載せません。

- ワークロードの名前、namespace、コンテナ名
- 稼働中のイメージの参照とdigest
- Kubernetesのワークロードの管理元
- 変更前と候補のスキャンの識別子
- Sensorの観測対象と観測時刻

非公開にしていたリポジトリを後から公開に変えても、それまでに作ったPRの本文は書き換えません。

### 本文の例 {#public-pr-body-example}

次は、公開リポジトリでComposeのイメージタグを更新するPRの本文の例です。

> **変更内容**
>
> - ファイル: `compose.yml` (ブランチ `main`、コミット `0123456789abcdef0123456789abcdef01234567`)
> - `services.web.image`: `nginx:1.25.3` → `nginx:1.25.4`
> - `services.worker.image`: `nginx:1.25.3` → `nginx:1.25.4`
> - 候補: `1.25.4` (`sha256:1111111111111111111111111111111111111111111111111111111111111111`)
>
> **脆弱性**
>
> この変更で解消するもの (2 件):
>
> - `CVE-2026-0001`: `libc6` (`CRITICAL`)
> - `CVE-2026-0002`: `openssl` (`HIGH`)
>
> この変更の後も残るもの (1 件):
>
> - `CVE-2026-0003`: `zlib1g` (`MEDIUM`)
>
> **スキャン**
>
> - Trivy: `0.70.0`
> - 脆弱性データベースの作成時刻: 2026-10-09T00:00:00Z

### PRの種類ごとの違い {#public-pr-kinds}

上のComposeのタグ更新の例と比べて、「変更内容」と「スキャン」がどう違うかをPRの種類ごとに示します。

| PRの種類 | 「変更内容」に載る変更 | 候補のタグとdigestの行 | 「スキャン」の節 |
| --- | --- | --- | --- |
| Composeのタグ更新（上の例） | `services.web.image`のようなファイル内の位置 | あり | あり |
| Dockerfileのベースイメージ更新 | Dockerfileの行番号（例 `line 3`） | あり | あり |
| 言語パッケージの更新 | パッケージごとの`パッケージ名`: `今の版` → `更新後の版`の行 | なし | あり |
| パッケージの削除 | 「次の命令を追加します。」に続くDockerfileに足す命令と、削除するパッケージごとの`パッケージ名`: `版` → 削除の行 | なし | なし |

PRの種類によっては、上の例の「脆弱性」に次の文が加わります。

| PRの種類 | 「脆弱性」に加わる文 |
| --- | --- |
| パッケージの削除 | 「脆弱性」の最後に載る、使用を観測しなかった日数を示す文（例「削除するパッケージの使用は、14 日以上の観測のあいだ記録されませんでした。」） |
| KubernetesマニフェストのJob・CronJob | すでにあるJobには変更が反映されないという注意 |

### ブランチ名・PRの題名・コミットメッセージ {#public-pr-names}

ブランチ名、PRの題名、コミットメッセージにも、編集するファイルの情報を使います。
公開リポジトリでの各項目の作り方は次のとおりです。

| 項目 | 公開リポジトリでの作り方 |
| --- | --- |
| ブランチ名の表示部分 | 編集するファイルのパスから作る（非公開リポジトリではサービス名やワークロード名から作る） |
| ブランチ名の先頭の`kestrelynx/…/`と末尾の12桁 | 非公開リポジトリと同じ付け方 |
| PRの題名とコミットメッセージに載せるイメージ名 | 編集したファイルに書かれたイメージ名を使う |

## 解消・残存・新規と、KestreLynxが確かめていないこと {#verification-results}

PR本文の「解消」「残存」「新規」とSlackの修正計画の解消件数は、次の表に示す更新前後のスキャンの比較結果です。

| 表示 | 意味 |
| --- | --- |
| 解消・`Resolved` | 更新前に検出され、更新後には検出されなかった所見 |
| 残存・`Remaining` | 更新後にも残っている所見 |
| 新規・`Introduced` | 更新前にはなく、更新後に検出された所見 |

更新の種類によって、スキャンして比べるものが異なります。

| 更新の種類 | 更新前としてスキャンしたもの | 更新後としてスキャンしたもの |
| --- | --- | --- |
| 配布イメージ | 稼働イメージ | 候補のタグが指す、レジストリから取得したイメージ |
| ベースイメージ（Dockerfileの`FROM`） | 現在の`FROM`のタグが指す、レジストリから取得したイメージ | 候補のタグが指す、レジストリから取得したベースイメージ |
| 言語パッケージ | リポジトリから取得した更新前の依存ファイル | PRで提案する更新後の依存ファイル |
| [パッケージの削除](#removal-pull-requests) | 稼働イメージ | 変更後のイメージはスキャンせず、本文には消える見込みの所見を記載 |

比較方法は[スキャンの比較条件](remediation-logic.md#comparison-conditions)、DockerfileでNode.js・Python・Java本体の所見を含める条件は[ランタイム本体の扱い](remediation-base-image-logic.md#base-runtime-findings)を参照してください。

「確認したこと」の所見の項目の例は、[PR本文の内容](#pr-body-and-checks)に載っています。

Compose・Kubernetesマニフェスト・Kustomize・Helmのvaluesでは、「確認したこと」の所見が次の項目に分かれます。
表の項目名では、括弧内の説明と件数を省略しています。

| 本文の項目 | 書いてあること | 所見の一覧の見出し |
| --- | --- | --- |
| この更新が対象とする所見 | 更新で解消を目指す、修正版が報告されている所見の解消と残存 | 解消、対象の所見のうち残存 |
| 稼働中のイメージのその他の所見 | 修正版の報告がないものなど、対象外の所見が候補で消える件数と残る件数 | 候補のイメージで検出されなくなるその他の所見、候補のイメージに残るその他の所見 |
| 候補のイメージで新たに入る所見 | 更新前にはなく、候補で検出された所見 | 新規 |

件数の後に所見の一覧が続き、「候補のイメージで検出されなくなるその他の所見」は該当する所見がある場合だけ載ります。
Dockerfileでは「比較した両ベースイメージのその他の所見」に、候補のベースに残る件数と新たに入る件数が載ります。

言語パッケージでは、依存ファイル内の全パッケージについて解消・残存・新規が載ります。

KestreLynxは、次の結果を確かめていません。

- 変更後のDockerfileからビルドしたイメージでの所見の解消
- 配置後の稼働中のコンテナでの所見の解消
- 更新後の依存ファイルを使った実際の依存のインストール
- アプリケーションのビルド・テストの成功や動作

配置後のスキャンで所見が解消と判定される条件は[解消の判定](diff-logic.md#resolved-findings)を参照してください。

検査範囲と採用条件は[対象別の検証範囲](remediation-logic.md#verification-scope)を参照してください。

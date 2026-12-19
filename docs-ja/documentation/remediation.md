---
description: "KestreLynxが稼働イメージの所見を基に、配布イメージのタグ、Dockerfileのベースイメージ、依存パッケージの更新を提案する仕組みを説明します。どの更新がGitHubの修正PRの対象になるかも示します。"
---

# 修正計画と修正PR

!!! warning "実験的な機能"

    修正計画と修正PRは実験的な機能です。設定・通知・PRの形式は今後変わることがあります。

## 機能の概要 {#overview}

修正計画は稼働イメージの所見を基に対応を提案します。修正PRを有効にすると、指定のGitHubリポジトリにPRを作成します。

提案とPRの状態はSlackの「修正計画」に表示されます。
<span id="terms"></span>このページで使う用語は[用語](index.md#terms)を参照してください。

### 有効にする機能 {#overview-features}

修正計画を有効にした後、修正PRと再ビルドの起動は別々に選べます。
有効にする機能ごとに、KestreLynxが行うことと利用者が行うことを示します。

| 有効にする機能 | KestreLynxが行うこと | 利用者が行うこと |
| --- | --- | --- |
| 修正計画のみ | 指定のソースを読み、候補を選び、イメージのスキャン結果を比較する | 提案を確認し、イメージを取得・ビルドして配置後に確認する |
| 修正PRも有効 | 計画の処理に加え、言語パッケージを更新・検査し、条件を満たす変更のPRを作成・管理する | 変更を確認・マージし、イメージを取得・ビルドして配置後に確認する |
| [再ビルドの起動](remediation-setup-rebuild.md)も有効 | 指定されたGitHub Actionsのworkflowを起動し、実行の結果と稼働中のイメージでの所見の解消を確かめる | workflowで行う作業を決め、配布やデプロイが残る場合は実施する |
| [パッケージの削除PR](remediation-removal.md#removal-overview)も有効 | Sensorが観測期間に使用を確認しなかった脆弱性のあるapkパッケージを、Dockerfileで削除するPRを作る | マージ前に変更を確認し、イメージをビルドして配置する |

計画だけの場合は、パッケージマネージャーの実行やGitHubへの書き込みを行いません。処理範囲の詳細は[計画とPRの実行範囲](remediation-logic.md#plan-and-pr-execution)を参照してください。

### 対象 {#overview-targets}

既製イメージをそのまま使う場合は配布イメージのタグが更新対象です。自分たちのソースからビルドする場合は、レジストリ登録の有無を問わず、Dockerfileのベースイメージと依存ファイルを更新対象に設定します。

対象ごとに、修正計画が示す内容と、修正PRを有効にした場合の変更内容を示します。

| 対象 | 例 | 修正計画が示すこと | 修正PR |
| --- | --- | --- | --- |
| 配布イメージの固定タグ | `nginx:1.27.0` | タグ候補とスキャンの比較結果 | Compose・Kubernetesマニフェスト・Kustomize・Helmのvaluesのタグ変更 |
| 配布イメージの浮動タグ | `latest` | 同じタグの新しい内容を再取得する案内 | 作成なし |
| Dockerfileのベースイメージ | `FROM python:3.12.3-slim` | 更新候補とスキャンの比較結果 | `FROM`の固定タグ変更 |
| 言語パッケージ（npm・pnpm・pip・uv・Go・Maven・Gradle・Rust・Ruby・PHP） | `pnpm-lock.yaml`・`pom.xml`・`Cargo.lock`・`Gemfile.lock`・`composer.lock` | 更新候補 | 依存ファイルの変更 |
| apkパッケージ（Alpine・Wolfi・Chainguard） | `curl` | 削除候補 | Dockerfileに削除命令を追加（パッケージの削除PRを有効にした場合） |

上の表の更新対象のうち、条件や例外があるものは次のとおりです。

- Rustの依存パッケージを更新対象にするには、cargo-auditableの`cargo auditable build`でバイナリをビルドする（通常の`cargo build`で作ったバイナリだけを含むイメージでは、Trivyが依存を検出できないため）
- `docker run`ではDockerfileと依存パッケージの更新PRを作れるが、起動時のイメージタグを変更するPRは作らない

### 通知の例 {#overview-example}

依存パッケージの更新PRを作成した例です。Slackで変更先のファイル、PR番号、更新前後の版を確認できます。

```text
🔧 修正計画

イメージ: example/app:latest
修正するファイル: example/application の pnpm-lock.yaml
Pull Request: #12 (今回作成)
更新: package-a 1.2.3 → 1.2.4
```

項目・件数の意味と詳細な結果の確認先は[通知の読み方](remediation-results.md)を参照してください。

### 利用できる環境 {#overview-environments}

修正計画と修正PRは、Dockerモード（Compose・`docker run`）とKubernetesモードで使えます。ソースホストはGitHubのみ、言語パッケージの取得元は公開レジストリのみです。

Sensorは[パッケージの削除PR](remediation-removal.md#removal-requirements)にのみ必要です。環境ごとの前提と対象は[対応範囲](remediation-reference.md#scope-and-requirements)を参照してください。

## ページの案内 {#contents}

この章のページを、調べたい内容別に案内します。

有効化の方法は、セットアップの[環境ごとの手順](getting-started.md#environments)を参照してください。
機能の概要と有効化に必要な準備の詳細は、次のページにあります。

| 知りたいこと | ページ |
| --- | --- |
| 機能の全体像と利用者が行う作業 | [修正計画と修正PR（概要）](#overview) |
| GitHubアクセス、ソースの対応付け、非公開イメージの認証、PR作成の前提 | [修正計画と修正PRの準備](remediation-setup.md) |
| Kubernetesのイメージタグを書き換えるファイルとベースイメージを書き換えるDockerfileの指定方法 | [Kubernetesのイメージタグ更新の準備](remediation-setup-kubernetes-tags.md) |
| Kubernetesでパッケージマネージャーを実行する使い捨てPodの設定 | [Kubernetesの作業用Pod](remediation-setup-work-pods.md) |
| GitHub Actionsのworkflowの準備とDockerfileの対応付け | [再ビルド用のworkflowの準備とDockerfileの対応付け](remediation-setup-rebuild.md) |
| apkパッケージの削除PRの対象と前提、設定、マージ前の確認 | [パッケージの削除PR](remediation-removal.md#removal-requirements) |

通知の読み方は、導入時に結果を確認するために読みます。
更新結果やPRの確認、問題の切り分けに必要なページも合わせて示します。

| 知りたいこと | ページ |
| --- | --- |
| Slackの表示と詳細な結果の確認先 | [通知の読み方](remediation-results.md) |
| 更新結果と「再pull」「再ビルド」などの案内 | [更新結果と案内の読み方](remediation-update-results.md) |
| PR本文 | [PRの内容](remediation-pr-results.md) |
| 脆弱性情報が修正済みと報告する版へ更新できない理由 | [修正版に上げられないときの案内](remediation-fix-hints.md) |
| 診断情報の取得と、計画・更新・PR・再ビルドの起動・記録の問題の確認 | [候補やPRが出ない場合](remediation-troubleshooting.md) |

候補の選定やPR処理の仕組みを詳しく知りたい場合は、次のページを参照してください。

| 知りたいこと | ページ |
| --- | --- |
| 計画とPRの実行範囲、比較の条件 | [処理の流れ](remediation-logic.md) |
| 配布イメージの更新候補の選び方 | [配布イメージ](remediation-image-logic.md) |
| マニフェスト・Kustomize・Helmのvaluesの変更 | [Kubernetesのタグ更新PR](remediation-kubernetes-logic.md) |
| Dockerfileの更新候補の選び方 | [ベースイメージ](remediation-base-image-logic.md) |
| workflowを起動する項目と、実行の結果や所見の解消の確認方法 | [再ビルドの起動と稼働中のイメージの確認](remediation-rebuild-logic.md) |
| 削除候補の条件とapkによる試算 | [パッケージの削除の候補とPRの決め方](remediation-removal-logic.md#removal-candidate-conditions) |
| パッケージの候補・実行環境の選定と更新結果の採用 | [言語パッケージの共通の規則](remediation-package-logic.md) |
| Node.js・Pythonの依存更新の規則 | [npm・pnpm・uv・pip](remediation-node-python-logic.md) |
| 対象を依存先に持つパッケージも更新する処理 | [依存元からの再解決](remediation-reresolution-logic.md) |
| Goモジュールの更新候補と検査 | [Go](remediation-go-logic.md) |
| Mavenの更新候補と検査 | [Maven](remediation-maven-logic.md) |
| Gradleの更新候補と検査 | [Gradle](remediation-gradle-logic.md) |
| Rustの更新候補と検査 | [Rust](remediation-cargo-logic.md) |
| Rubyの更新候補と検査 | [Ruby](remediation-bundler-logic.md) |
| PHPの更新候補と検査 | [PHP](remediation-composer-logic.md) |
| 案内を出す条件と公開版の確認方法 | [修正版に上げられないときの案内の仕組み](remediation-fix-hints-logic.md) |
| パッケージマネージャーを実行する使い捨てコンテナの動作 | [作業用コンテナ](remediation-worker-logic.md) |
| 既存PRの扱いとPR処理の記録 | [PRの管理と記録](remediation-pr-logic.md) |

対応範囲、ファイルの制約、結果の値や理由コードを調べる場合は、次のページを参照してください。

| 知りたいこと | ページ |
| --- | --- |
| 利用環境・更新対象・対応する実行環境 | [対応範囲](remediation-reference.md) |
| Compose・マニフェスト・Kustomize・Helmのvalues・Dockerfileの記述条件 | [イメージを指定するファイルの形式](remediation-source-formats.md) |
| 依存ファイルと版の指定方法の条件 | [依存ファイルと版宣言の形式](remediation-dependency-formats.md) |
| 結果の値と、処理が進まなかった理由 | [結果の値と理由コード](remediation-reason-codes.md) |
| イメージの候補選定と変更対象ファイルに関する理由 | [イメージとソースの理由コード](remediation-image-reason-codes.md) |
| パッケージ更新・PR処理・再ビルドの起動や確認が進まなかった理由 | [更新・PR処理・再ビルドの理由コード](remediation-update-reason-codes.md) |
| パッケージの削除を提案しなかった理由 | [パッケージの削除の理由コード](remediation-removal-reason-codes.md#removal-reason-codes) |
| Webhookで削除の提案とPRの確認結果を読むための項目 | [Webhookのパッケージの削除の項目](webhook-remediation-removal-reference.md#removal-items) |
| Webhookで再ビルドの起動と確認の結果を読むための項目 | [Webhookの再ビルドのフィールド](webhook-remediation-rebuild-reference.md) |

関連する設定と仕様は、次のページにあります。

- [設定：修正計画と修正PR](configuration-remediation.md)
- [仕組み：スキャン通知の送信条件](notification-conditions.md#notification-conditions)
- [仕組み：修正計画の共通フィールド](webhook-remediation-reference.md#remediation-fields)
- [仕組み：通信先一覧](outbound-communication.md#outbound-communication)

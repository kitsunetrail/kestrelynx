# KestreLynx

[English](README.md) | **日本語**

[![CI](https://github.com/kitsunetrail/kestrelynx/actions/workflows/ci.yml/badge.svg)](https://github.com/kitsunetrail/kestrelynx/actions/workflows/ci.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub_Sponsors-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/kitsunetrail)

[ドキュメント](https://kestrelynx.dev/ja/) ·
[セットアップ手順](docs-ja/documentation/getting-started.md) ·
[設定リファレンス](docs-ja/documentation/configuration.md) ·
[動作報告](https://github.com/kitsunetrail/kestrelynx/discussions/categories/trying-kestrelynx)

> KestreLynxは、Docker・Kubernetesの稼働中のコンテナが使うイメージをTrivyでスキャンし、深刻度・CISA KEV・EPSSに基づいて脆弱性に優先度を付け、新たな脆弱性の検出や修正版の公開などの変化をSlack・メール・Webhookで自動通知するOSSです。
> 更新候補を同じ条件で再スキャンして比較し、利用中のイメージタグと依存ファイルを更新する修正PRをGitHubに作成できます。
> 利用者がマージ・デプロイした後、次のスキャンで保存済みの履歴と比較し、検出されなくなった脆弱性を確かめます。

[他のツールとの比較](docs-ja/documentation/comparison.md)では、稼働中のnginxコンテナを例に、更新PRの作成・イメージへのパッチ適用と、更新前後の脆弱性の確認を比較します。

## 主な機能

### 修正

稼働中のイメージで検出した所見に対して、次の機能を利用できます。

- **更新候補の比較**：更新前後を同じ条件で再スキャンし、解消する所見・残る所見・新たに入る所見を比較
- **イメージタグと依存ファイルの更新PR**：対応付けたGitHubリポジトリで次のイメージタグ・依存ファイルを更新し、版指定を新しい設定ファイルや別の管理方法へ移さずに修正PRを作成
    - Composeファイルの配布イメージのタグ
    - Kubernetesのプレーンなマニフェストのイメージタグ、Kustomizeの`images[].newTag`、Helmのvaluesのイメージタグ
    - Dockerfileのベースイメージのタグ
    - npm・pnpm・pip・uv・Go・Maven(`pom.xml`)・Gradle(`gradle.lockfile`)・Rust(`Cargo.lock`)・Ruby(`Gemfile.lock`)・PHP(`composer.lock`)の依存ファイル
- **依存元からの再解決**：npm・pnpm・uvでは、対応する条件の下で依存元のパッケージも更新して依存関係を再解決
- [**再ビルドの起動**](docs-ja/documentation/remediation-setup-rebuild.md)
    - 再ビルドだけで所見が消える見込みがある場合に、指定したGitHub Actionsのworkflowを起動
    - 次の周期以降に、実行の結果と稼働中のイメージでの所見の解消を確認
- **マージ・デプロイ後の解消確認**：次のスキャンで更新前からの履歴を引き継ぎ、稼働イメージで検出されなくなった所見と現在の未解決を通知

### スキャンと通知

- **イメージスキャン**：[Trivy](https://github.com/aquasecurity/trivy)のイメージスキャンで識別できるOSパッケージと言語パッケージのHIGH／CRITICALの検出（既定）
- **Node.js・Python・Java（Temurin）本体の照合**：Trivyが報告しない公式`node`・`python`・`eclipse-temurin`イメージのランタイム本体を、各プロジェクトのセキュリティ情報と照合して所見に追加
- **重複スキャンの抑制**：同一と確認できたイメージの結果共有
- **優先順位付け**：深刻度・CISA KEV・EPSSに基づく今すぐ対応／要監視／低優先度の分類
- **稼働時の使用状況（実験的）**：DockerまたはKubernetesに追加できる任意のSensorで使用中のパッケージの所見に印を付け、優先度を変えずに同じ区分内で先に表示（[稼働時の使用状況](docs-ja/documentation/runtime-usage.md)）
- **パッケージ単位の集約**：修正版の有無・バージョン・アップグレード時の注意度
- **未修正の脆弱性**：修正版がない項目も通知対象
- **ベースOS・パッケージのEOL**：サポート終了したベースOS（EOL base）と、ベンダーがこのリリースではサポート対象外と報告したCVEを持つパッケージ（EOL package）を、CVEの優先度とは別に最上部で強調して通知
- **差分通知**：新規検出・CVE追加・修正版公開・優先度昇格・解消
- **環境の識別**：Slack見出しへの任意の環境名の表示
- **対象コンテナの識別**：汎用Webhookへのコンテナ名・Composeプロジェクト／サービス・Kubernetes Workload情報の付加
- **稼働イメージの検証**：digestなどによるスキャン対象の固定と実体の一致確認

## 修正計画と修正PR（実験的）

修正計画で更新候補を確認し、必要に応じて修正PRと再ビルドの起動を有効にできます。

- 更新前後のスキャン結果を同じ条件で比較する
    - 配布イメージとDockerfileのベースイメージは、現在と更新先のイメージを再スキャン
    - 言語パッケージは更新前後の依存ファイルを再スキャン
    - 解消する所見・残る所見・新たに入る所見を比較
- すでに使っているファイルの次の部分を更新する修正PRをGitHubに作る
    - Composeファイルの配布イメージのタグ
    - Kubernetesのプレーンなマニフェストのイメージタグ、[Kustomizeの`images[].newTag`](docs-ja/documentation/remediation-setup-kubernetes.md#kustomize-pull-requests)、[Helmのvaluesのイメージタグ](docs-ja/documentation/remediation-setup-kubernetes.md#helm-values-pull-requests)
    - Dockerfileのベースイメージのタグ
    - npm・pnpm・pip・uv・Go・Maven(`pom.xml`)・Gradle(`gradle.lockfile`)・Rust(`Cargo.lock`)・Ruby(`Gemfile.lock`)・PHP(`composer.lock`)の依存ファイル
    - npm・pnpm・uvでは、対応する条件の下で依存元のパッケージも更新して再解決
    - Kubernetesでnpm・pnpm・pip・uv・Go・Gradle・Rust・Ruby・PHPを更新するには、[作業用Podの設定](docs-ja/documentation/remediation-setup-work-pods.md#kubernetes-language-updates)が必要
- ソースを変更せずに所見が消える見込みがある場合に、[再ビルドを起動する](docs-ja/documentation/remediation-setup-rebuild.md)
    - 現在のベースイメージの再取得やDockerfileのOSパッケージの全件更新で所見が消える見込みのイメージが対象
    - 対応付けで指定したGitHub Actionsのworkflow全体を起動
    - 次の周期以降に、実行の結果と稼働中のイメージでの所見の解消を確認
- マージ・デプロイ後の次のスキャンで解消を確かめる
    - 利用者が変更内容を確認し、マージ前のCI、マージ、再ビルド、デプロイを実施
    - KestreLynxが更新前からの履歴を引き継ぎ、所見の解消を通知

候補やPRがあることは、稼働イメージが修正済みであることを意味しません。
マージ前に比較した範囲を確認し、CIを実行してください。

KestreLynx自身はビルドもデプロイも行いません。
ビルド・配布・デプロイのどこまでをworkflowで行うかを決め、残る作業は利用者が行ってください。

ソースホストと言語パッケージの取得元には次の制約があります。

- 言語パッケージの取得元は公開npm・公開PyPI・公開Go module proxy・Maven Central・crates.io・RubyGems・Packagistのみ
- 非公開の言語パッケージのレジストリは対象外
- ソースホストはGitHubのみ

以下は古いイメージと依存を意図的に固定した[デモ用リポジトリ](https://github.com/kitsunetrail/kestrelynx-demo)での実際の出力（英語UI）で、[作成されたPR](https://github.com/kitsunetrail/kestrelynx-demo/pulls)も公開しています。

Slackの修正計画には作成された3件のPRと、新たな所見が入るため「Needs a decision」となったDockerfileのベースイメージの更新候補が表示されています。

![Compose・pip・npmの更新PRと、判断が必要なDockerfileのベースイメージの更新候補を示すSlackの修正計画](docs/assets/screenshots/slack-fix-plan.png)

[PR #1](https://github.com/kitsunetrail/kestrelynx-demo/pull/1)はnginx 1.27.0から1.27.5への更新を提案し、候補のスキャン比較結果として、更新対象の所見のうち17件が解消、86件が残ることを記載しています。

![What・Change・Verificationを記載したGitHubのPR本文で、対象外の所見は94件残り、新たな所見は0件](docs/assets/screenshots/pr-compose-body.png)

PR #1をマージして稼働中の`proxy`コンテナをnginx 1.27.5に入れ替えた後、次のスキャンでは履歴を引き継ぎ、4パッケージの所見の解消が通知されています。

![nginxのイメージ更新と、libabsl20220623・libavif15・libfreetype6・liblzma5の所見の解消を示すSlackのスキャン通知](docs/assets/screenshots/slack-resolved.png)

| 知りたいこと | 詳細ページ |
| --- | --- |
| 目的に合うページを探す | [ページの案内](docs-ja/documentation/remediation.md#contents) |
| 修正計画と修正PRを有効にする | [有効化の手順](docs-ja/documentation/remediation-setup.md) |
| GitHub Actionsで再ビルドを起動する | [再ビルドの起動の有効化](docs-ja/documentation/remediation-setup-rebuild.md) |
| 再ビルドの起動対象と所見の確認方法を調べる | [再ビルドの起動と稼働中のイメージの確認](docs-ja/documentation/remediation-rebuild-logic.md) |
| 候補やPRが出ない原因を切り分ける | [候補やPRが出ない場合](docs-ja/documentation/remediation-troubleshooting.md) |
| SlackやPRの内容を読む | [通知の読み方](docs-ja/documentation/remediation-results.md)・[PRの内容](docs-ja/documentation/remediation-pr-results.md) |
| 候補の選定とPRの処理を確認する | [処理の流れ](docs-ja/documentation/remediation-logic.md) |
| 対応する入力と理由コードを調べる | [対応範囲](docs-ja/documentation/remediation-reference.md)・[結果の値と理由コード](docs-ja/documentation/remediation-reason-codes.md) |
| 設定値と必要な権限を調べる | [設定リファレンス](docs-ja/documentation/configuration.md) |
| 通知条件、Webhook仕様、外向きの通信を確認する | [KestreLynxの仕組み](docs-ja/documentation/how-it-works.md) |

## 対応環境

| 対象 | 動作と範囲 |
| --- | --- |
| Docker | ホストごとに1インスタンス、全Composeプロジェクト・単独コンテナの稼働イメージ |
| Kubernetes | クラスタ内配置、スキャンは読み取り専用、全namespaceまたは指定namespace、言語パッケージ更新時は作業用namespaceに限定した追加権限 |

- **Kubernetesの所属取得**：Deployment・StatefulSet・DaemonSet・Job・CronJob（管理元不明は`unknown`）
- **スキャン対象**：取得時点で稼働中のコンテナ、Kubernetesのnative sidecar
- **対象外**：通常のinit container・ephemeral container
- **Kubernetesの検証済み構成**：Ubuntu／linux/amd64、単一ノードK3s 1.36＋containerd 2.3
- **Kubernetesの未検証構成**：複数ノード・混在アーキテクチャ・arm64・EKS／GKE／AKS・CRI-O
- **詳細**：[検証記録と制約](docs-ja/development/kubernetes-support.md)

## 通知の例

以下は既定の`diff`モードで、`notify.language: ja`を設定したときの例です。SlackではBlock Kitのカードを使い、パッケージの見出しとラベル付きの行で表示します。

```text
🛡️ KestreLynx [prod-vps] — 2026-06-28 09:00のスキャン結果
イメージ12件をスキャン、3件に影響あり
前回のスキャンからの変化
───
🆕 前回のスキャンからの新規検出 (2件)
イメージ: nginx:1.25.3

◆ libnghttp2-14
現在: 1.52.0-1
修正版: 1.52.0-1+deb12u1
更新の注意度: 🟢 ディストリのセキュリティパッチ
検出件数: CRITICAL 0 / HIGH 1

CVE:
• CVE-2023-44487 · HIGH · EPSS >99% · CISA KEV (実際の攻撃で悪用あり) · HTTP/2: Multiple HTTP/2 enabled web servers are vulnerable to a DDoS attack (Rapid Reset Attack) · ベンダーのアドバイザリ
───
イメージ: myapp:latest
◆ webpack [npm-pkg]
現在: 4.46.0 · 修正版: 5.89.0 (🟠 メジャーバージョン更新 — 要注意)
検出件数: CRITICAL 0 / HIGH 1
CVE: CVE-2024-37890 (EPSS 0.1%)
───
✅ 前回のスキャンからの解消 (1件)
• myapp:latest: postcss
───
📌 現在の未解決: 🚨 今すぐ対応1件 / 👀 要監視2件 / 🔕 低優先度4件
今すぐ対応/要監視の未解決の最長期間12日
```

長い通知は複数のメッセージに分け、続きには区分とイメージの見出しを繰り返します。各メッセージには、通知のプレビューと画面読み上げ用の短い要約も付けます。

- **変更あり**：変化した項目と未解決件数（KEV追加などによる優先度昇格も対象）
- **未解決項目あり・変更なし**：短い概要
- **問題なし・変更なし**：既定では通知なし（`notify.notify_on_clean`で変更可能）
- **週次レポート**：全体レポート（既定：月曜日、曜日変更・無効化も可能）
- **参考リンク**：アドバイザリ・KEVのベンダーガイダンス

### 通知先の選択

| 通知先 | 内容 | 必要な設定 |
| --- | --- | --- |
| Slack Incoming Webhook | チャンネルに概要を投稿 | `notify.slack_webhook_url` |
| Slack Bot | 概要に加え、diffモードではスレッドに未解決項目の詳細を投稿 | `notify.slack_bot_token`と`notify.slack_channel` |
| 汎用Webhook | 現在のスキャン結果と、diffモードでの差分を構造化JSONとしてPOST | `notify.generic_webhook_url` |
| メール | TLS必須のSMTPでプレーンテキストの概要を送信 | `notify.email`（`host`・`port`・`tls`・`from`・`to`） |

- **Slack Botの詳細**：今すぐ対応／要監視の根拠・参照情報・未解決期間、低優先度の件数
- **詳細レポートの更新**：変更時・週次レポートの日
- **変更のない日のSlack Bot通知**：直近の詳細レポートへのリンク
- **Slack Botの必要条件**：`chat:write`スコープ、通知先チャンネルへの招待
- **メールのTLS**：`starttls`または`tls`のみ。暗号化なしのSMTPは拒否
- **併用可能**：Slack Incoming WebhookまたはSlack Botと、汎用Webhookおよび／またはメール
- **併用不可**：Slack Incoming WebhookとSlack Bot

## クイックスタート：Docker

Dockerが動作するホストが必要です。配布イメージにはTrivyを同梱しています。

1. 作業用のディレクトリを作成して移動する

    ```sh
    mkdir -p kestrelynx
    cd kestrelynx
    ```

2. 同じディレクトリに`config.yml`を作成し、Slackに通知する場合は次の2行を保存して、URLを通知先のWebhook URLに置き換える

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    通知先を設定しない場合は、空の`config.yml`を作成してください。

3. KestreLynxを起動し、ログで起動とスキャン結果を確認する

    ```sh
    docker run -d --name kestrelynx \
      --restart unless-stopped \
      -v /var/run/docker.sock:/var/run/docker.sock:ro \
      -v "$PWD/config.yml:/etc/kestrelynx/config.yml:ro" \
      -v kestrelynx-state:/var/lib/kestrelynx \
      ghcr.io/kitsunetrail/kestrelynx:latest

    docker logs -f kestrelynx
    ```

- **実行タイミング**：`schedule.daily_at`を省略すると、起動時に1回スキャンし、以後は前回のスキャン終了から24時間後に実行
- **タイムゾーン**：`config.yml`の`schedule.timezone`で指定（省略時はコンテナのタイムゾーンで、既定はUTC）
- **永続化先**：`kestrelynx-state`ボリューム
- **保存内容**：差分通知の履歴・初回検出日・脅威情報キャッシュ
- **再作成・更新時**：既存ボリュームの引き継ぎ
- **配置単位**：ホストごとに1インスタンス（コンテナ・Composeプロジェクトごとの配置は不要）

### 修正計画の有効化

修正計画、修正PR、再ビルドの起動は既定で無効です。
修正計画を確認した後、修正PRと再ビルドの起動は別々に選べます。

1. [修正計画を有効にする](docs-ja/documentation/remediation-setup.md#enable-fix-plans)
2. 通知で対象のワークロードとソース、更新候補を確認する
3. 必要な機能を有効にする

    - GitHubに修正PRを作る場合は[修正PRの有効化](docs-ja/documentation/remediation-setup.md#enable-pull-requests)に進む
    - GitHub Actionsで再ビルドを起動する場合は[再ビルドの起動の有効化](docs-ja/documentation/remediation-setup-rebuild.md)に進む

修正計画だけならGitHubへの書き込みは行いません。
再ビルドの起動を有効にすると、修正PRが無効でも指定したworkflowを起動し、次の周期以降に実行の結果と稼働中のイメージでの所見の解消を確かめます。

動作報告は[Discussions](https://github.com/kitsunetrail/kestrelynx/discussions/categories/trying-kestrelynx)で受け付けています。

### Docker Composeでの実行

1. 作業用のディレクトリを作成して移動し、`docker-compose.yml`を取得する

    ```sh
    mkdir -p kestrelynx
    cd kestrelynx
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/docker-compose.yml
    ```

2. 同じディレクトリに`config.yml`を作成し、Slackに通知する場合は次の2行を保存して、URLを通知先のWebhook URLに置き換える

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    通知先を設定しない場合は、空の`config.yml`を作成してください。

3. KestreLynxを起動し、ログで起動とスキャン結果を確認する

    ```sh
    docker compose up -d
    docker compose logs -f
    ```

- **使用ファイル**：作業用ディレクトリに取得した[docker-compose.yml](docker-compose.yml)と`config.yml`

### Dockerソケットへのアクセス

- **対象取得**：`GET /containers/json`による稼働中コンテナの一覧取得
- **使用状況**：`runtime.enabled: true`では本体が`GET /containers/{id}/json`を使い、Sensorのコンテナを作成・起動・削除し、そのコンテナから証拠ファイルを取得する
- **イメージ読み取り**：TrivyからDocker APIへのアクセス
- **コンテナ操作**：修正PR有効時に、言語パッケージ更新用の所有する作業用コンテナを作成・起動・削除し、監視対象のアプリケーションコンテナは変更しない
- **作業用コンテナの制限**：非root、全capabilityの削除、no-new-privileges、資源と時間の上限
- **作業用コンテナの書き込み先**：配布作業用イメージでは容量制限付きtmpfsに限定し、上書きイメージにも同じ所有者・権限の制約が必要で、イメージ内の全ファイルの権限は実行時には検査しない
- **作業用コンテナの認証情報**：GitHub token・本体の設定・Docker socketを渡さず、出力はKestreLynxが検査
- **`:ro`の制約**：Docker APIの操作権限は制限対象外で、PRのためにソケットを`:rw`へ変更する必要もない
- **マウント先**：信頼できるイメージのみ

## Kubernetesでの実行

1. 作業用のディレクトリに`config.yml`を作成し、通知先を設定する

    Slackに通知する場合の最小設定です。URLは通知先のWebhook URLに置き換えてください。

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    通知先を設定しない場合は、空の`config.yml`を作成してください。

    必要に応じて、`config.yml`に`kubernetes.namespaces`と`environment.name`も設定してください。

2. 名前空間を作成し、`config.yml`からSecret `kestrelynx-config`を作成してマニフェストを適用する

    PVCを変更する場合は、[クラスタ内で実行](docs-ja/documentation/getting-started.md#kubernetes-steps)に従って[deploy/kubernetes.yaml](deploy/kubernetes.yaml)を取得し、編集したファイルを次のコマンドのURLの代わりに指定してください。
    タイムゾーンは`config.yml`の`schedule.timezone`で指定します。設定例は[実行時刻とタイムゾーン](docs-ja/documentation/getting-started.md#schedule)を参照してください。

    ```sh
    kubectl create namespace kestrelynx
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --save-config
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes.yaml
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    kubectl logs -n kestrelynx deployment/kestrelynx -f
    ```

- **有効化**：Pod内でKestreLynxを起動した時点で`/var/run/docker.sock`がなければ、設定不要で自動的にクラスタをスキャンする
- **不要な構成要素**：Dockerソケット・ノードごとのエージェント
- **接続要件**：スキャナPodから対象レジストリへのアクセス（Trivyによるイメージ取得）
- **非公開レジストリの認証**：`config.yml`の`registries`に設定（[設定手順](docs-ja/documentation/getting-started.md#kubernetes-private-registry)、単一ノードK3sと`ghcr.io`の非公開イメージでスキャン確認済み）
- **認証情報の引き継ぎ**：アプリ側の`imagePullSecrets`からの自動引き継ぎなし
- **対応範囲外**：ノード上にしか存在しないイメージ・削除済みdigest・K3sの`registries.yaml`によるミラー／書き換え・エアギャップ環境
- **履歴の保存先**：PVC（同じstateファイルへの複数インスタンスからの同時書き込み不可）
- **同梱Deploymentの構成**：1レプリカ・`Recreate`方式

## 主な設定

全設定の例は[config.example.yml](config.example.yml)、通知やスケジュールの詳細は[設定リファレンス](docs-ja/documentation/configuration.md)を参照してください。

| 設定 | 内容 |
| --- | --- |
| `schedule.daily_at` | 毎日の実行時刻（設定例：`09:00`、省略・空文字列：24時間間隔） |
| `schedule.run_on_start` | 起動直後のスキャン（既定：`true`） |
| `scan.severity` | 対象の深刻度（既定：`[HIGH, CRITICAL]`） |
| `notify.language` | Slackおよびメール通知とPR本文の言語：`en`（既定）または`ja`、それ以外は設定エラーで、汎用Webhookは英語のまま |
| `notify.mode` | `diff`：差分通知（既定）、`full`：毎回全体レポート |
| `notify.full_report_day` | diffモードの週次レポートの曜日（既定：`monday`、無効化：`never`） |
| `notify.notify_on_clean` | 問題・変更のない場合の通知（既定：`false`） |
| `environment.name` | 通知元を見分ける任意の環境名（例：`prod-vps`） |
| `state.path` | 履歴ファイル（既定：`/var/lib/kestrelynx/state.json`） |
| `triage.enabled` | `true`：KEV／EPSSによる優先順位付け（既定）、`false`：深刻度に基づく通知 |
| `triage.act_now_epss` / `triage.watch_epss` | EPSSの判定しきい値（既定：`0.10`／`0.01`） |

- **環境名の文字種**：小文字英数字・ハイフン、先頭と末尾は英数字
- **環境名の長さ**：1〜63文字、未設定も可
- **複数環境への配置**：インスタンスごとに異なる環境名・履歴保存先
- **再構築・移行時の履歴継続**：環境名とstateの引き継ぎ

## 開発

```sh
go test ./... -short   # 高速な単体テスト（Dockerやネットワークは不要）
go test ./...          # Trivyを利用する結合テストも実行（Trivyとネットワークが必要）
go build ./...
```

ドキュメントをローカルでビルドしてプレビューするには、次のコマンドを実行します。

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-docs.txt
mkdocs serve
```

日本語ドキュメントは別のプロセスでプレビューします。

```sh
mkdocs serve --config-file mkdocs.ja.yml
```

ビルド時に、英語・日本語の全ページで1200 × 630のOG画像とX向けのカード情報を自動生成します。
画像にはページタイトルを、メタタグにはタイトルと説明文を使用します。
サービス名の下のラベルは、日英共通で`development/`では「DEVELOPMENT LOG」、`articles/`では「TECHNICAL ARTICLES」、その他では「DOCUMENTATION」を表示します。
レイアウトは[`overrides/social/kestrelynx.yml`](overrides/social/kestrelynx.yml)にあります。
初回ビルドではGoogle FontsからNoto Sans JPを`.cache/`にダウンロードします。
画像生成にはCairoも必要です。Debian/Ubuntuではビルド前に`sudo apt-get install libcairo2`で導入してください。

`main` へプッシュされたドキュメントの変更は、[`docs.yml`](.github/workflows/docs.yml)によってビルドおよびデプロイされます。初回デプロイ前に、**Settings → Pages → Build and deployment → Source** で **GitHub Actions** を選択してください。

## ライセンス

[GNU AGPL-3.0](LICENSE)。Copyright (c) 2026 Kitsune Trail.

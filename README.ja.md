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

### スキャンと通知

稼働中のコンテナが使うイメージを特定し、次の方法で脆弱性を検出します。

- digestなどでスキャン対象を固定して稼働中のイメージと実体が一致することを確かめ、同一と確認できたイメージのスキャン結果を共有する
- [Trivy](https://github.com/aquasecurity/trivy)のイメージスキャンで識別できるOSパッケージと言語パッケージの脆弱性を検出する（既定ではHIGH／CRITICAL）
- Trivyが報告しない公式`node`・`python`・`eclipse-temurin`イメージのランタイム本体を、Node.js・Python・Java（Temurin）の各プロジェクトのセキュリティ情報と照合して所見に加える

検出した所見には優先度を付け、パッケージごとにまとめて通知します。

- 深刻度・CISA KEV・EPSSに基づき、今すぐ対応／要監視／低優先度の3区分に分類する
- DockerまたはKubernetesに任意で追加できる[Sensor（稼働時の使用状況・実験的）](docs-ja/documentation/runtime-usage.md)で、使用中のパッケージの所見に印を付け、優先度を変えずに同じ区分内で先に表示する
- パッケージごとに修正版の有無・バージョン・アップグレード時の注意度を表示し、修正版がない脆弱性も通知する
- 次の2種類をCVEの優先度とは別に通知の最上部で強調する
    - サポートが終了したベースOS（EOL base）
    - ベンダーがこのリリースではサポート対象外と報告したCVEを持つパッケージ（EOL package）

前回のスキャンからの変化と、対象の環境やコンテナを通知で確認できます。

- 新規検出・CVE追加・修正版公開・優先度昇格・解消を差分として通知する
- Slackの見出しに任意の環境名を表示する
- 汎用Webhookにコンテナ名・Composeプロジェクト／サービス・Kubernetes Workloadの情報を付加する

### 修正

稼働中のイメージで検出した所見に対して、次の機能を利用できます。

- **更新候補の比較**
    - 配布イメージとDockerfileのベースイメージは現在と更新先のイメージを、言語パッケージは更新前後の依存ファイルを同じ条件で再スキャンする
    - 解消する所見・残る所見・新たに入る所見を比較する
- **イメージタグと依存ファイルの更新PR**
    - 対応付けたGitHubリポジトリで、版指定を新しい設定ファイルや別の管理方法へ移さずに、既存のファイルを更新する修正PRを作成する
    - npm・pnpm・uvでは、対応する条件の下で依存元のパッケージも更新して依存関係を再解決する
- [**再ビルドの起動**](docs-ja/documentation/remediation-setup-rebuild.md)
    - 現在のベースイメージの再取得やDockerfileのOSパッケージの全件更新により、ソースを変更せずに所見が消える見込みがある場合に、対応付けで指定したGitHub Actionsのworkflow全体を起動する
    - 次の周期以降に、実行の結果と稼働中のイメージでの所見の解消を確認する
- **マージ・デプロイ後の解消確認**
    - 次のスキャンで更新前からの履歴を引き継ぎ、稼働中のイメージで検出されなくなった所見と現在の未解決の所見を通知する
- [**パッケージの削除PR**](docs-ja/documentation/remediation-removal.md#removal-overview)
    - 脆弱性のあるapkパッケージのうち、Sensorが観測期間中に使用を確認しなかったものをイメージから削除する命令をDockerfileに追加するPRを作成する

イメージタグと依存ファイルの更新PRでは、次の部分を更新できます。

- Composeファイルの配布イメージのタグ
- Kubernetesのプレーンなマニフェストのイメージタグ、[Kustomizeの`images[].newTag`](docs-ja/documentation/remediation-setup-kubernetes-tags.md#kustomize-pull-requests)、[Helmのvaluesのイメージタグ](docs-ja/documentation/remediation-setup-kubernetes-tags.md#helm-values-pull-requests)
- Dockerfileのベースイメージのタグ
- npm・pnpm・pip・uv・Go・Maven（`pom.xml`）・Gradle（`gradle.lockfile`）・Rust（`Cargo.lock`）・Ruby（`Gemfile.lock`）・PHP（`composer.lock`）の依存ファイル

## 修正計画と修正PR

GitHub Appを登録すると、`config.yml`の編集もKestreLynxの再起動もなしに、次のスキャンから修正計画と修正PRが有効になります。
`remediation.pull_requests.enabled: false`を設定すると、修正PRを作らず修正計画だけになり、GitHubには書き込みません。

再ビルドの起動は既定では無効です。
`remediation.rebuild.enabled: true`を設定して再ビルドの起動を有効にすると、修正PRが無効でも指定したGitHub Actionsのworkflowを起動します。

候補やPRがあることは、稼働イメージが修正済みであることを意味しません。
マージ前に変更内容とスキャンで比較した範囲を確認し、CIを実行してください。

KestreLynx自身はビルドもデプロイも行いません。
ビルド・配布・デプロイのどこまでをworkflowで行うかを決め、マージや再ビルド、デプロイのうち残る作業は利用者が行ってください。

ソースホストと言語パッケージの取得元には次の制約があります。

- ソースホストはGitHubのみ
- 言語パッケージの取得元は公開npm・公開PyPI・公開Go module proxy・Maven Central・crates.io・RubyGems・Packagistに限り、非公開の言語パッケージのレジストリは対象外

Kubernetesでnpm・pnpm・pip・uv・Go・Gradle・Rust・Ruby・PHPを更新するには、[作業用Podの設定](docs-ja/documentation/remediation-setup-work-pods.md#kubernetes-language-updates)が必要です。

以下は古いイメージと依存を意図的に固定した[デモ用リポジトリ](https://github.com/kitsunetrail/kestrelynx-demo)での実際の出力（英語UI）で、[作成されたPR](https://github.com/kitsunetrail/kestrelynx-demo/pulls)も公開しています。

Slackの修正計画には作成された3件のPRと、新たな所見が入るため「Needs a decision」となったDockerfileのベースイメージの更新候補が表示されています。

![Compose・pip・npmの更新PRと、判断が必要なDockerfileのベースイメージの更新候補を示すSlackの修正計画](docs/assets/screenshots/slack-fix-plan.png)

[PR #1](https://github.com/kitsunetrail/kestrelynx-demo/pull/1)はnginx 1.27.0から1.27.5への更新を提案し、候補のスキャン比較結果として、更新対象の所見のうち17件が解消、86件が残ることを記載しています。

![What・Change・Verificationを記載したGitHubのPR本文で、対象外の所見は94件残り、新たな所見は0件](docs/assets/screenshots/pr-compose-body.png)

PR #1をマージして稼働中の`proxy`コンテナをnginx 1.27.5に入れ替えた後、次のスキャンでは履歴を引き継ぎ、4パッケージの所見の解消が通知されています。

![nginxのイメージ更新と、libabsl20220623・libavif15・libfreetype6・liblzma5の所見の解消を示すSlackのスキャン通知](docs/assets/screenshots/slack-resolved.png)

修正計画と修正PRの設定や処理の詳細は、[ページの案内](docs-ja/documentation/remediation.md#contents)を参照してください。

## 対応環境

KestreLynxの配置単位とスキャン範囲は環境ごとに次のとおりです。

| 対象 | 動作と範囲 |
| --- | --- |
| Docker | ホストごとに1インスタンス、全Composeプロジェクト・単独コンテナの稼働イメージ |
| Kubernetes | クラスタ内配置、スキャンは読み取り専用、全namespaceまたは指定namespace、言語パッケージ更新時は作業用namespaceに限定した追加権限 |

スキャン対象は、コンテナの一覧を取得した時点で稼働中のコンテナです。
Kubernetesのnative sidecarも対象に含み、通常のinit containerとephemeral containerは対象外です。

### Kubernetes

クラスタ内でのスキャンには、次の構成と接続環境が必要です。

- **スキャン対象の自動判別**
    - Pod内でKestreLynxを起動した時点で`/var/run/docker.sock`がなければ、設定不要で自動的にクラスタをスキャンする
    - スキャンにはDockerソケットもノードごとのエージェントも不要
    - コンテナの管理元としてDeployment・StatefulSet・DaemonSet・Job・CronJobを識別し、管理元が不明な場合は`unknown`とする
- **レジストリへの接続**
    - Trivyがイメージを取得するため、スキャナPodから対象レジストリへのアクセスが必要
    - [非公開レジストリの認証情報](docs-ja/documentation/getting-started-kubernetes.md#kubernetes-private-registry)は`config.yml`の`registries`に設定する
    - アプリケーション側の`imagePullSecrets`から認証情報を自動で引き継がない
    - ノード上にしか存在しないイメージ・削除済みdigest・K3sの`registries.yaml`によるミラー／書き換え・エアギャップ環境は対応範囲外
- **履歴の保存**
    - 履歴はPVCに保存し、複数のインスタンスから同じstateファイルに同時に書き込むことはできない
    - 同梱のDeploymentは1レプリカ・`Recreate`方式

Kubernetesでの検証状況は次のとおりです。

- Ubuntu／linux/amd64の単一ノードK3s 1.36＋containerd 2.3で動作を確認済み
- 単一ノードK3sと`ghcr.io`の非公開イメージでスキャンを確認済み
- 複数ノード・混在アーキテクチャ・arm64・EKS／GKE／AKS・CRI-Oは未検証

詳細は[検証記録と制約](docs-ja/development/kubernetes-support.md)を参照してください。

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

`diff`モードでは、スキャン結果と前回からの変化に応じて通知内容が変わります。

- 変更がある場合は、KEV追加などによる優先度昇格も含め、変化した項目と未解決件数を通知する
- 未解決の項目があり、変更がない場合は短い概要を通知する
- 問題も変更もない場合は既定では通知しない（`notify.notify_on_clean`で変更可能）
- 週次レポートでは全体の結果を通知する（既定は月曜日で、曜日の変更・無効化も可能）

参考情報として、アドバイザリやKEVのベンダーガイダンスへのリンクも掲載します。

### 通知先の選択

通知先ごとの通知内容と必要な設定は次のとおりです。

| 通知先 | 内容 | 必要な設定 |
| --- | --- | --- |
| Slack Incoming Webhook | チャンネルに概要を投稿 | `notify.slack_webhook_url` |
| Slack Bot | 概要に加え、diffモードではスレッドに未解決項目の詳細を投稿 | `notify.slack_bot_token`と`notify.slack_channel` |
| 汎用Webhook | 現在のスキャン結果と、diffモードでの差分を構造化JSONとしてPOST | `notify.generic_webhook_url` |
| メール | TLS必須のSMTPでプレーンテキストの概要を送信 | `notify.email`（`host`・`port`・`tls`・`from`・`to`） |

Slack Botを使う場合は、次の設定と詳細レポートの更新条件を確認してください。

- `chat:write`スコープを付与し、通知先チャンネルにBotを招待する
- 詳細レポートには今すぐ対応／要監視の根拠・参照情報・未解決期間と、低優先度の件数を掲載する
- 未解決の所見があり、前回からの変更がある場合、週次レポートの日、または前回の詳細レポートへの有効なリンクがない場合に詳細レポートを更新する
- 詳細レポートを更新しない回は、前回の詳細レポートへの有効なリンクがあれば通知に付ける

メールのTLS設定は`starttls`または`tls`のみで、暗号化なしのSMTPは拒否します。

Slack Incoming WebhookとSlack Botはどちらか一方を選んでください。
選択したSlackの通知先と、汎用Webhook・メールの一方または両方を併用できます。

## クイックスタート

KestreLynxを動かす環境を選び、[必要なもの](docs-ja/documentation/getting-started.md#requirements)を確認してください（配布イメージにはTrivyを同梱しています）。
GitHub Appの登録には、リポジトリの所有者（組織の場合はその組織のオーナー）のアカウントでGitHubにサインインしたブラウザを使ってください。

### Docker

次の手順でDockerが動作するホストでKestreLynxを起動し、GitHub Appを登録して修正計画と修正PRを有効にします。

1. 作業用のディレクトリを作成して移動する

    ```sh
    mkdir -p kestrelynx
    cd kestrelynx
    ```

2. 作業用のディレクトリに`config.yml`を作成し、通知先を設定する

    Slackに通知する場合は、次の例のURLを通知先のWebhook URLに置き換えてください。

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    通知先を設定しない場合は、空の`config.yml`を作成してください。

3. 監視対象に非公開イメージがある場合は、次の例のホスト名と認証情報を実際の値に置き換えて、`config.yml`のトップレベルに`registries`を追加する

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "example-read-token"
    ```

    Docker Hubと`ghcr.io`での指定は、[非公開イメージの認証を設定する](docs-ja/documentation/getting-started-docker.md#docker-registry-auth)を参照してください。

4. KestreLynxを起動する

    ```sh
    docker run -d --name kestrelynx \
      --restart unless-stopped \
      -v /var/run/docker.sock:/var/run/docker.sock:ro \
      -v "$PWD/config.yml:/etc/kestrelynx/config.yml:ro" \
      -v kestrelynx-state:/var/lib/kestrelynx \
      ghcr.io/kitsunetrail/kestrelynx:latest
    ```

5. 次のコマンドの`<所有者>`を、稼働中のコンテナのソースがあるリポジトリを所有するユーザー名または組織名に置き換えて実行する

    ```sh
    docker exec -it kestrelynx kestrelynx github register <所有者>
    ```

6. コマンドが表示したURLをブラウザで開き、GitHubの画面で「Create GitHub App」を押してGitHub Appを作成する
7. 続けて表示されるページの1行の文字列をコピーし、コマンドに貼り付けてEnterキーで送信する
8. コマンドが表示したインストール用のリンクを開き、KestreLynxに扱わせるリポジトリ（イメージをビルドするリポジトリと、Composeを使う場合はComposeファイルを置いているリポジトリ）を選んでインストールする

GitHub Appの登録が済むと、`config.yml`の編集もKestreLynxの再起動もなしに、次のスキャンから修正計画と修正PRが有効になります。スキャンは起動時に1回、以後は前回のスキャン終了から24時間後に実行します。

再ビルド・Sensor・パッケージの削除PRの設定は、[Dockerでのセットアップ](docs-ja/documentation/getting-started-docker.md)で順に案内しています。

### Docker Compose

次の手順でDocker Composeを使ってKestreLynxを起動し、GitHub Appを登録して修正計画と修正PRを有効にします。

1. 作業用のディレクトリを作成して移動し、[docker-compose.yml](docker-compose.yml)を取得する

    ```sh
    mkdir -p kestrelynx
    cd kestrelynx
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/docker-compose.yml
    ```

2. 作業用のディレクトリに`config.yml`を作成し、通知先を設定する

    Slackに通知する場合は、次の例のURLを通知先のWebhook URLに置き換えてください。

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    通知先を設定しない場合は、空の`config.yml`を作成してください。

3. 監視対象に非公開イメージがある場合は、次の例のホスト名と認証情報を実際の値に置き換えて、`config.yml`のトップレベルに`registries`を追加する

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "example-read-token"
    ```

    Docker Hubと`ghcr.io`での指定は、[非公開イメージの認証を設定する](docs-ja/documentation/getting-started-compose.md#compose-registry-auth)を参照してください。

4. KestreLynxを起動する

    ```sh
    docker compose up -d
    ```

5. `docker-compose.yml`のあるディレクトリで、次のコマンドの`<所有者>`を、稼働中のコンテナのソースがあるリポジトリを所有するユーザー名または組織名に置き換えて実行する

    ```sh
    docker compose exec kestrelynx kestrelynx github register <所有者>
    ```

6. コマンドが表示したURLをブラウザで開き、GitHubの画面で「Create GitHub App」を押してGitHub Appを作成する
7. 続けて表示されるページの1行の文字列をコピーし、コマンドに貼り付けてEnterキーで送信する
8. コマンドが表示したインストール用のリンクを開き、KestreLynxに扱わせるリポジトリ（イメージをビルドするリポジトリと、Composeファイルを置いているリポジトリ）を選んでインストールする

GitHub Appの登録が済むと、`config.yml`の編集もKestreLynxの再起動もなしに、次のスキャンから修正計画と修正PRが有効になります。スキャンは起動時に1回、以後は前回のスキャン終了から24時間後に実行します。

再ビルド・Sensor・パッケージの削除PRの設定は、[Docker Composeでのセットアップ](docs-ja/documentation/getting-started-compose.md)で順に案内しています。

### Kubernetes

次の手順でKubernetesクラスタ内にKestreLynxを起動し、GitHub Appを登録して修正計画と修正PRを有効にします。

1. 作業用のディレクトリを作成して移動する

    ```sh
    mkdir -p kestrelynx
    cd kestrelynx
    ```

2. 作業用のディレクトリに`config.yml`を作成し、通知先を設定する

    Slackに通知する場合は、次の例のURLを通知先のWebhook URLに置き換えてください。

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    通知先を設定しない場合は、空の`config.yml`を作成してください。

    必要に応じて、[クラスタ内での設定手順](docs-ja/documentation/getting-started-kubernetes.md#kubernetes-steps)に従い、`kubernetes.namespaces`にスキャン対象の名前空間を、`environment.name`に環境名を指定してください。

3. 監視対象に非公開イメージがある場合は、次の例のホスト名と認証情報を実際の値に置き換えて、`config.yml`のトップレベルに`registries`を追加する

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "example-read-token"
    ```

    Docker Hubと`ghcr.io`での指定は、[クラスタ内での非公開レジストリの認証](docs-ja/documentation/getting-started-kubernetes.md#kubernetes-private-registry)を参照してください。

4. KestreLynxを起動する

    クラスタに既定のStorageClassがない場合や容量を変える場合は、[クラスタ内での起動手順](docs-ja/documentation/getting-started-kubernetes.md#kubernetes-steps)に従って[deploy/kubernetes.yaml](deploy/kubernetes.yaml)のPVCを編集し、次の`kubectl apply`のURLの代わりに編集したファイルを指定する

    ```sh
    kubectl create namespace kestrelynx
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --save-config
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes.yaml
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

5. 次のコマンドの`<所有者>`を、稼働中のコンテナのソースがあるリポジトリを所有するユーザー名または組織名に置き換えて実行する

    ```sh
    kubectl exec -it -n kestrelynx deployment/kestrelynx -- kestrelynx github register <所有者>
    ```

6. コマンドが表示したURLをブラウザで開き、GitHubの画面で「Create GitHub App」を押してGitHub Appを作成する
7. 続けて表示されるページの1行の文字列をコピーし、コマンドに貼り付けてEnterキーで送信する
8. コマンドが表示したインストール用のリンクを開き、KestreLynxに扱わせるリポジトリ（イメージをビルドするリポジトリと、マニフェストを置いているリポジトリ）を選んでインストールする

GitHub Appの登録が済むと、`config.yml`の編集もKestreLynxの再起動もなしに、次のスキャンから修正計画と修正PRが有効になります。スキャンは起動時に1回、以後は前回のスキャン終了から24時間後に実行します。

再ビルド・Sensor・パッケージの削除PRの設定は、[Kubernetesでのセットアップ](docs-ja/documentation/getting-started-kubernetes.md)で順に案内しています。
[クラスタの外から接続する方法](docs-ja/documentation/getting-started-kubernetes.md#kubernetes-outside)もあります。

全設定の例は[config.example.yml](config.example.yml)、各項目の既定値と制約は[設定リファレンス](docs-ja/documentation/configuration.md)を参照してください。

動作報告は[Discussions](https://github.com/kitsunetrail/kestrelynx/discussions/categories/trying-kestrelynx)で受け付けています。

## Dockerソケットへのアクセス

DockerとDocker Composeで実行する場合、KestreLynxとTrivyは次の操作にDocker APIを使います。

- **スキャン**
    - KestreLynxが`GET /containers/json`で稼働中のコンテナの一覧を取得する
    - TrivyがDocker APIを使ってイメージを読み取る
- **稼働時の使用状況**
    - `runtime.enabled: true`の場合、KestreLynx本体が`GET /containers/{id}/json`を使う
    - 本体がSensorのコンテナを作成・起動・削除し、そのコンテナから証拠ファイルを取得する
- **修正PR**
    - 修正PRを有効にすると、KestreLynxが自身の所有する言語パッケージ更新用の作業用コンテナを作成・起動・削除する
    - 監視対象のアプリケーションコンテナは変更しない

言語パッケージの更新に使う作業用コンテナには、次の制限があります。

- 非rootで実行し、すべてのcapabilityを削除して`no-new-privileges`を設定し、資源と実行時間に上限を設ける
- 配布する作業用イメージでは、書き込み先を容量制限付きのtmpfsに限定する
- 作業用イメージを上書きする場合も同じ所有者・権限の制約が必要で、イメージ内の全ファイルの権限は実行時には検査しない
- GitHub token・KestreLynx本体の設定・Dockerソケットを作業用コンテナに渡さず、出力はKestreLynxが検査する

Dockerソケットを`:ro`でマウントしても、Docker APIの操作権限は制限されません。
修正PRを作るためにマウントを`:rw`へ変更する必要もありません。

Dockerソケットは信頼できるイメージにのみマウントしてください。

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

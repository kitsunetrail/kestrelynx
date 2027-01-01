---
description: "KestreLynxのセットアップに必要なものと、Docker、Docker Compose、Kubernetesの各環境向けの手順を案内します。起動をログで確認する方法や、スキャンの実行時刻とタイムゾーンの設定方法も説明します。"
---

# セットアップ手順

KestreLynxはDockerホストごとに1つのコンテナとして、またはKubernetesクラスタ内でレプリカ数1のDeploymentとして動作します。
クラスタの外のDockerコンテナからKubernetes APIサーバに接続して、クラスタをスキャンすることもできます。

実行中のコンテナが使用しているイメージを特定してスキャンし、その結果をSlack、メール、またはWebhookへ送信します。

## 必要なもの {#requirements}

実行方法と利用する機能に応じて、次のものを用意してください。

- 実行方法に応じた次の環境
    - Dockerホストをスキャンする場合は、Docker ComposeまたはDocker CLIを利用できるDockerホスト
    - Kubernetesクラスタ内で実行する場合は、`kubectl`でアクセスでき、永続ストレージを利用できるクラスタ
    - Kubernetesクラスタの外から接続する場合は、`kubectl`でアクセスできるクラスタと、APIサーバに接続でき、Docker CLIを利用できるDockerホスト
- 通知する場合は、次のうち1つ以上の通知先
    - Slack Incoming Webhook
    - Slack Bot Tokenとチャンネル
    - Webhook URL
    - TLS必須のSMTPメール
- 修正PRの作成または再ビルドの起動を使う場合は、対象のGitHubリポジトリと、所有者ごとの[GitHub Appの登録またはtokenの設定](remediation-setup.md#prepare-github-access)

## 環境ごとの手順 {#environments}

KestreLynxを動かす環境に合わせて、次の表から手順を選んでください。

| KestreLynxを動かす環境 | ページ |
| --- | --- |
| Docker | [Dockerでのセットアップ](getting-started-docker.md) |
| Docker Compose | [Docker Composeでのセットアップ](getting-started-compose.md) |
| Kubernetes（クラスタ内に配置する場合とクラスタの外から接続する場合） | [Kubernetesでのセットアップ](getting-started-kubernetes.md) |

各ページでは、スキャン結果の通知、修正計画、修正PR、再ビルド、Sensorによる稼働時の使用状況の観測、パッケージの削除PRを順に設定できます。

## 起動の確認 {#verify-start}

ログで起動から通知の送信までを確認できます。通知が届かない場合は、通知を見送った行や`level=ERROR`の行を確認してください。

| ログに出る文字 | 意味 |
| --- | --- |
| `msg="kestrelynx started"` | 設定を読み込んで起動した |
| `msg="running workload"` | 稼働中のワークロードごとに1行表示され、`workload=`の値を修正計画の対応付けに使う |
| `msg="scanned image"` | イメージを1つスキャンした |
| `msg="notification sent"` | 通知を送信した |
| `msg="no issues and no changes; skipping notification"` | 所見も前回からの変化もなかったため、通知を見送った（正常） |
| `msg="next scan scheduled"` | 1回のスキャンが終わり、次の実行を待っている |
| `level=ERROR`の`msg="load config"` | `config.yml`がないか書き方に誤りがあるため、設定を読み込めず、起動せずに終了した |
| `level=ERROR`の`msg="initial scan cycle failed"`または`msg="scan cycle failed"` | スキャンまたは通知の送信に失敗し、`err=`に理由が表示される（送信失敗の場合は`send notification`で始まる） |

## 実行時刻とタイムゾーン {#schedule}

`schedule.daily_at`を指定しない場合は、起動時に1回スキャンし、その後は前のスキャンが終わってから24時間後に次のスキャンを実行します。

毎日決まった時刻にスキャンするには、`config.yml`に`schedule.daily_at`と`schedule.timezone`を設定します。日本時間の毎日9時に実行する場合は、次のように指定します。

```yaml
schedule:
  daily_at: "09:00"
  timezone: Asia/Tokyo
```

`schedule.timezone`を省略した場合は、`schedule.daily_at`の時刻を[コンテナのタイムゾーン](configuration.md#schedule)で解釈し、[環境ごとの手順](#environments)に従って起動した場合はUTCを使います。

## 参考ページ

設定や通知の条件を変更する場合は、次のページを参照してください。

- [設定](configuration.md) — 設定項目と既定値
- [スキャン通知の送信条件](notification-conditions.md#notification-conditions) — 通知モードごとの送信条件

---
description: "KestreLynxでSlack、汎用Webhook、メールへの通知を設定する方法を説明します。通知先を設定しない場合のログ出力や、通知モードのdiff（差分）とfull（全項目）の違いも解説します。"
---

# 通知の設定

`notify`で通知先と通知モードを設定します。

## 通知先 {#notify-destinations}

通知先は省略できます。通知先を1つも設定しない場合は、通知を送らず、スキャンのたびに結果をログに出力します。

Slack Incoming WebhookとBot Tokenの組み合わせを同時には設定できません。汎用Webhookとメールは、どちらのSlack通知方式とも併用できます。

スレッドの位置とフッターの読み方は[スレッドのレポート](slack-display.md#thread-display)、翻訳する内容は[通知の言語](slack-display.md#notification-language)を参照してください。

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `notify.slack_webhook_url` | いいえ | 空 | Slack Incoming WebhookのURLです。チャンネルへの通知に対応します。 |
| `notify.slack_bot_token` | `notify.slack_channel`を設定する場合 | 空 | `chat:write`権限を持つSlack Bot Tokenです。Bot通知ではスレッド投稿と前回レポートへのリンクを利用できます。 |
| `notify.slack_channel` | `notify.slack_bot_token`を設定する場合 | 空 | Botで通知するSlackチャンネルIDです。 |
| `notify.generic_webhook_url` | いいえ | 空 | 構造化JSONを受け取るエンドポイントです。 |
| `notify.email.host` | `notify.email`のいずれかの項目を設定する場合 | 空 | スキームとポートを含まないSMTPホスト名またはIPです。 |
| `notify.email.port` | `notify.email`のいずれかの項目を設定する場合 | なし | SMTPポート（`1`〜`65535`）です。 |
| `notify.email.tls` | `notify.email`のいずれかの項目を設定する場合 | なし | `starttls`（接続後にアップグレード）または`tls`（暗黙的TLS）です。暗号化なしのSMTPは拒否されます。 |
| `notify.email.username` | `notify.email.password`を設定する場合 | 空 | SMTPユーザー名です。SMTP認証を使わない場合は`password`とともに省略します。 |
| `notify.email.password` | `notify.email.username`を設定する場合 | 空 | SMTPパスワードです。SMTP認証を使わない場合は`username`とともに省略します。 |
| `notify.email.from` | `notify.email`のいずれかの項目を設定する場合 | 空 | 送信元アドレスです。 |
| `notify.email.to` | `notify.email`のいずれかの項目を設定する場合 | 空 | 1件以上の宛先アドレスです。 |
| `notify.language` | いいえ | `en` | Slackおよびメール通知とPR本文の言語です。`en`か`ja`を指定し、それ以外は設定エラーです。汎用WebhookのJSONは英語のままです。 |

## 通知先を設定しない場合 {#no-notify-destination}

通知先を設定しなくても、スキャン、修正PRの作成、再ビルドの起動とその後の確認は通常どおり動作します。
KestreLynxは起動時とスキャンのたびに警告を出し、通知の代わりに各スキャンの結果を次の行でログに出力します。

| ログの行 | 内容 |
| --- | --- |
| `scan results` | スキャンしたイメージ数、検出のあるイメージ数、深刻度別の検出件数、OSのサポートが切れたイメージ数、スキャンエラー数の合計と、`diff`モードでの前回からの新規検出・解消件数 |
| `image results` | 検出のあるイメージごとに1行で、イメージ名、検出のあるパッケージ数、そのうち修正版があるパッケージ数、深刻度別の検出件数 |
| `fix plan item` | 稼働中のイメージごとに1行で、`image`・`category`（判定結果）、値があれば`reason`・`candidate`（更新先のイメージ）・`detail` |
| `fix plan dockerfile item` | Dockerfileの`FROM`ごとに1行で、`repo`・`path`・`category`、値があれば`base`（現在のベースイメージ）・`reason`・`candidate`（更新先のベースイメージ）・`detail` |
| `fix plan dependency item` | 依存ファイルのディレクトリごとに1行で、`repo`・`directory`・`category`、値があれば`manager`・`reason`・`detail` |
| `fix plan removal item` | パッケージの削除PRが有効な場合、Dockerfileのビルドステージごとに1行で、`repo`・`path`・`category`、値があれば`stage`・`reason`・`detail` |
| `pull request unit` | 修正PRが有効な場合、更新単位ごとの状態、リポジトリ、パス、PRがあれば番号とURL、理由があればその内容 |
| `pull request problem` | 修正PRが有効な場合、PRの作成を妨げている問題を示す警告 |
| `rebuild request` | リポジトリ・workflow・ブランチ、起動の結果、実行へのリンクや実行の結果、稼働中のイメージでの確認結果、理由があればその内容 |
| `rebuild problem` | 再ビルドの起動を止めている問題と理由を示す警告 |

`rebuild request`では、起動の結果を`status`、実行の結果を`run_state`で確認できます。
稼働中のイメージでの確認が終わると、`images`に確認結果、`gone`に消えた所見の件数、`remaining`に残る所見の件数が出ます。

ログに出した再ビルドの結果は通知済みとして記録します。

以下は`scan results`と`image results`の出力例です。

```text
level=INFO msg="scan results" images=2 affected=1 new=19 resolved=0 critical=5 high=91 eosl=0 scan_errors=0
level=INFO msg="image results" image=docker.io/rancher/k3s:v1.31.5-k3s1 packages=24 fixable=23 critical=5 high=91
```

`config.yml`を作成せずに起動すると、Dockerが同名の空のディレクトリを作り、KestreLynxは設定ファイルがないと判断して警告（`no config file was found: ...`）を出し、すべての項目を既定値で起動します。
あとから設定するには、そのディレクトリを削除して`config.yml`を作成し、コンテナを作り直してください。

## 通知モード {#notify-mode}

差分として扱う変化は[パッケージの変化](diff-logic.md#package-changes)、送信する条件は[スキャン通知の送信条件](notification-conditions.md#notification-conditions)を参照してください。

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `notify.mode` | `diff` | `diff`は変化を通知し、`full`はスキャンごとに現在の全項目を通知します。 |
| `notify.full_report_day` | `monday` | diffモードで完全なレポートを送る曜日です。`monday`〜`sunday`の曜日名を指定し、`never`で無効化します。 |
| `notify.notify_on_clean` | `false` | 脆弱性がない場合にも通知します。 |

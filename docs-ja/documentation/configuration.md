---
description: "KestreLynxのYAML設定ファイルで、スキャン対象、イメージレジストリの認証情報、スケジュール、スキャン、優先順位付け、新しいリリースの確認、状態と環境名、稼働時の使用状況を設定する方法を説明します。"
---

# 設定

YAML設定ファイルについて説明します。コンテナイメージでは既定で`/etc/kestrelynx/config.yml`を使用します。未知のYAMLフィールドはエラーになります。

コメント付きの完全な例は[`config.example.yml`](https://github.com/kitsunetrail/kestrelynx/blob/main/config.example.yml)にあります。

[通知の設定](configuration-notifications.md)と[修正計画と修正PRの設定](configuration-remediation.md)は、それぞれ別のページで説明します。

## スキャン対象 {#scan-target}

Dockerホストをスキャンする場合、この節の設定は不要です。

`kubernetes.enabled`を省略した場合の値は、KestreLynxを動かしている場所で決まります。

| KestreLynxを動かしている場所 | 省略時の値 | スキャン対象 |
| --- | --- | --- |
| Docker・Docker Compose | `false` | Dockerホスト |
| KubernetesのPod（起動時に`/var/run/docker.sock`がない） | `true` | Kubernetesクラスタ |
| KubernetesのPod（起動時に`/var/run/docker.sock`がある） | `false` | Dockerホスト |

クラスタ内のPodから接続する場合は、`kubernetes.api_server`・`kubernetes.token_file`・`kubernetes.ca_file`・`kubernetes.tls_server_name`を空のままにします。

Kubernetesモードで`schedule.run_on_start`が有効な場合、最初のスキャンの前に、KestreLynx自身のPodの全コンテナがAPI上で`Running`になるまで最長30秒待ちます。

- 自身のPodは、ServiceAccountのnamespaceと`HOSTNAME`で特定します。
- クラスタ外での実行、別クラスタのAPIサーバの指定、`HOSTNAME`がPod名でない場合など、自身のPodを読み取れない場合は待ちません。
- 30秒以内に全コンテナが`Running`にならなければ、警告を出してスキャンを始めます。

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `kubernetes.enabled` | 自動 | `true`を指定するとKubernetesクラスタを、`false`を指定するとDockerホストをスキャンします。 |
| `kubernetes.namespaces` | `[]` | スキャン対象のnamespaceです。空または省略した場合は、すべてのnamespaceを対象にします。各値は小文字英数字とハイフンの1〜63バイトで、先頭と末尾は英数字にします。 |

#### クラスタの外から接続する場合 {#scan-target-outside}

別のホストのDockerコンテナなど、クラスタの外からAPIサーバに接続する場合は、`kubernetes.enabled: true`を指定し、以下の接続設定を行います。

クラスタの外から接続する構成では、作業用Podによる言語パッケージ更新の動作は未確認です。

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `kubernetes.api_server` | はい | 空 | KestreLynxから到達できるAPIサーバの`https://`のURLです。 |
| `kubernetes.token_file` | はい | 空 | 配布のClusterRole（`deploy/kubernetes/clusterrole.yaml`）の権限を持つServiceAccountのトークンを置いたファイルです。スキャンのたびに読み直すため、ファイルを置き換えると再起動せずに次のスキャンから使われます。`kubectl create token`で作ったトークンには期限があり、期限切れでスキャンが失敗します。期限のないトークンは、種類を`kubernetes.io/service-account-token`、注釈`kubernetes.io/service-account.name`をServiceAccount名にしたSecretで作れます。 |
| `kubernetes.ca_file` | はい | 空 | PEM形式のクラスタCA証明書のファイルです。スキャンのたびに読み直します。実行時に読み取り可能で、有効なPEM証明書を含む必要があります。安全でない接続へのフォールバックはありません。 |
| `kubernetes.tls_server_name` | `api_server`のホスト名やアドレスがAPIサーバの証明書に含まれない場合 | 空 | TLS証明書の検証に使用する、証明書に含まれる名前（例: `kubernetes`）を指定します。ロードバランサーやDNS名を経由する場合などに使います。空の場合はサーバ名を上書きしません。 |

## イメージレジストリの認証 {#registries}

非公開レジストリの認証情報は、トップレベルの`registries`に設定します。
これらの認証情報は、Trivyがそのホストのレジストリからイメージを取得してスキャンするときに使います。また、修正計画で更新先の候補となるタグやイメージの情報を同じレジストリから読むときにも使います。

接続はHTTPSだけで、証明書はKestreLynxから信頼できるものが必要です。

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `registries` | いいえ | `[]` | ホストごとのイメージレジストリの認証設定です。 |

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `host` | はい | なし | イメージ名に書くホスト名またはIPv4アドレスと任意のポートで、scheme・パス・ユーザー情報は含めません。ポートは`1`〜`65535`です。ホスト名は大文字・小文字を区別せず、`docker.io`・`index.docker.io`・`registry-1.docker.io`は同じホストとして扱います。正規化後に同じ`host`となる認証設定は重複して指定できません。 |
| `username` | はい | なし | 空白・制御文字・`:`を含まない、空でない文字列です。 |
| `password` | はい | なし | 空白・制御文字を含まない、空でないパスワードまたはアクセストークンです。 |
| `token_hosts` | いいえ | `[]` | 認証情報を送ってよい追加のtoken serviceのホスト一覧で、各値の形式は`host`と同じです。Docker Hubの認証には`host: docker.io`と`token_hosts: [auth.docker.io]`を指定します。 |

GitHub Container Registry（`ghcr.io`）からイメージを取得するには、`password`に`read:packages`スコープのpersonal access token (classic)を指定してください。
fine-grained personal access tokenは使えません。

Trivyが使う環境変数と`token_hosts`の制限の例外、および送付先とリダイレクトの制限は[認証情報の送付範囲](outbound-communication.md#credential-destinations)、設定手順は[非公開イメージの認証](remediation-setup.md#configure-registry-auth)を参照してください。

## スケジュール {#schedule}

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `schedule.daily_at` | 空 | 毎日のスキャン時刻を`HH:MM`形式で指定し、空の場合は前のスキャンが終わってから24時間後に次のスキャンを実行します。 |
| `schedule.timezone` | 空 | `schedule.daily_at`の時刻、`notify.full_report_day`の曜日、ログの時刻に使うIANAのタイムゾーン名（例：`Asia/Tokyo`、`UTC`）です。 |
| `schedule.run_on_start` | `true` | KestreLynxの起動直後に1回スキャンします。 |

- `schedule.timezone`を指定すると、環境変数`TZ`より優先される
- `schedule.timezone`を省略した場合は環境変数`TZ`のタイムゾーンを使い、`TZ`が未設定ならコンテナの`/etc/localtime`のタイムゾーンを、どちらもなければUTCを使う
- `Tokyo`、`+09:00`、`Local`など、タイムゾーン名として使えない値を指定すると、起動時に設定エラーになる

## スキャン {#scan}

スキャンの判定規則と制約、データの取得先は、次のページを参照してください。

- Node.js：[Node.js本体の所見](scan-logic.md#node-runtime)、[Node.jsのセキュリティ情報の取得](outbound-communication.md#node-runtime-download)
- Python：[Python本体の所見](scan-logic.md#python-runtime)、[Pythonのセキュリティ情報の取得](outbound-communication.md#python-runtime-download)
- Java：[Java本体の所見](scan-logic.md#java-runtime)、[Javaのセキュリティ情報の取得](outbound-communication.md#java-runtime-download)
- 深刻度のないCVE：[深刻度](scan-logic.md#severity)、[CVEレコードの取得](outbound-communication.md#cve-record-download)

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `scan.severity` | `[HIGH, CRITICAL]` | Node.js・Python・Java本体の所見を含め、分析と通知の対象にする深刻度です。`UNKNOWN`・`LOW`・`MEDIUM`・`HIGH`・`CRITICAL`を指定できます。 |
| `scan.node_runtime.enabled` | `true` | セキュリティ情報を取得し、`NODE_VERSION`に記録されたNode.jsの版と照合します。`false`では取得と照合の両方を停止します。 |
| `scan.python_runtime.enabled` | `true` | セキュリティ情報を取得し、`PYTHON_VERSION`に記録されたCPythonの版と照合します。`false`では取得と照合の両方を停止します。 |
| `scan.java_runtime.enabled` | `true` | Java本体の照合を有効にし、`false`ではセキュリティ情報の取得、JDKの`release`ファイルの読み取り、版の照合を停止します。 |
| `scan.java_runtime.read_images` | `true` | `false`では`release`ファイルの読み取りだけを停止し、Temurin形式の環境変数`JAVA_VERSION`による照合を続けます。 |
| `scan.java_runtime.read_limits.registry_bytes_per_cycle` | `2GiB` | 1回のスキャンでレジストリから読む圧縮後のデータ量の上限を、正の整数のバイト数、または正の整数に`B`・`KiB`・`MiB`・`GiB`を付けて指定します。 |
| `scan.java_runtime.read_limits.docker_bytes_per_cycle` | `8GiB` | 1回のスキャンでDocker Engineから読むデータ量の上限を、正の整数のバイト数、または正の整数に`B`・`KiB`・`MiB`・`GiB`を付けて指定します。 |
| `scan.cve_record_severity.enabled` | `true` | Trivyが`UNKNOWN`と報告したCVEのレコードを取得して採点を深刻度に使い、`false`では取得も深刻度の差し替えも行いません。 |

## 優先順位付け {#triage}

通信先と送信内容は[外向きの通信](outbound-communication.md#outbound-communication)を参照してください。

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `triage.enabled` | `true` | CISA KEVとEPSSによる優先順位付けを有効にします。 |
| `triage.act_now_epss` | `0.10` | CVEをact nowに分類するEPSS確率の下限です。`triage.watch_epss`以上、`1`以下にします。 |
| `triage.watch_epss` | `0.01` | CVEを少なくともwatchに分類するEPSS確率の下限です。`0`より大きく、`triage.act_now_epss`以下にします。 |
| `triage.kev_url` | 空 | CISA KEVフィードのURLを、ローカルミラーなどへ変更します。 |
| `triage.epss_url` | 空 | EPSSフィードのURLを、ローカルミラーなどへ変更します。 |

## 新しいリリースの確認 {#release-check}

KestreLynxは、スキャンの開始時に使用中の版より新しいリリースがあるかを確認します。
取得から20時間未満のリリース情報を保存先から読み取れれば、通信せずにその情報を使います。それ以外の場合はリリース情報を取得します。
確認に使う設定を次に示します。通信先と取得する情報は[外向きの通信](outbound-communication.md#release-check-download)を参照してください。

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `release_check.enabled` | `true` | `false`にすると、リリース情報の取得と通知での案内を無効にします。 |

## 状態と環境名 {#state}

`state.path`を含むディレクトリの永続化は[セットアップ手順](getting-started.md)、履歴の扱いは[履歴の継続](diff-logic.md#state-lifecycle)を参照してください。

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `state.path` | `/var/lib/kestrelynx/state.json` | スキャン履歴と差分計算に使用するファイルです。 |
| `environment.name` | 空 | このインスタンスのスキャン履歴に付ける名前です。空の場合は名前のない既定の環境になります。指定する場合は小文字英数字とハイフンの1〜63バイトで、先頭と末尾は英数字にします。値は正規化しません。Slackのヘッダーでは`[name]`、汎用Webhookでは`environment.name`として表示します。名前の追加・変更・削除による履歴のリセット、初回検出日の変更、既存の検出項目の再通知はありません。 |

## 稼働時の使用状況 {#runtime}

[稼働時の使用状況](runtime-usage.md)は実験的な機能です。観測の判定方法、通知オフの条件と通知の再開、権限はリンク先を参照してください。
Sensorの導入手順は、[Docker](getting-started-docker.md#docker-runtime)・[Docker Compose](getting-started-compose.md#compose-runtime)・[Kubernetes](getting-started-kubernetes.md#kubernetes-runtime)のセットアップを参照してください。

`io.kestrelynx.runtime.exclude=true`のラベルを持つコンテナは使用状況の判定から外します。値は小文字の`true`だけが該当します。

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `runtime.enabled` | `false` | Sensorの証拠を読み、使用状況を通知に反映します。Dockerでは本体がSensorコンテナを起動します。 |
| `runtime.mute_unfixable_not_in_use` | `false` | 修正版がなく7日以上使用が確認されない所見のうち、条件を満たすものをSlackで通知オフにします。`runtime.enabled: true`のときだけ有効です。優先度は変えず、汎用Webhookには全件残します。 |
| `runtime.evidence_dir` | `/var/lib/kestrelynx-runtime` | Dockerで手動で起動したSensorの証拠ボリュームを本体にマウントした絶対パスです。 |

Kubernetesで本体が各ノードの観測結果を取得・保存するための設定は次のとおりです。

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `runtime.kubernetes.namespace` | `kestrelynx-runtime` | Sensorと中継のDaemonSetを配置したnamespaceの名前を指定します。 |
| `runtime.kubernetes.sensor_daemonset` | `kestrelynx-sensor` | SensorのDaemonSet名を指定します。 |
| `runtime.kubernetes.relay_daemonset` | `kestrelynx-relay` | 中継のDaemonSet名をSensorとは異なる名前で指定します。 |
| `runtime.kubernetes.relay_port` | `8443` | 中継が待ち受けるTCPポートを`1`〜`65535`で指定します。 |
| `runtime.kubernetes.tls_server_name` | `kestrelynx-relay` | 中継のTLS証明書を検証するときに使うDNS名を指定します。 |
| `runtime.kubernetes.ca_file` | `/etc/kestrelynx-relay/ca.crt` | 中継の証明書を検証するためのCA証明書の絶対パスを指定します。 |
| `runtime.kubernetes.token_file` | `/etc/kestrelynx-relay/token` | 中継への接続に使うトークンファイルの絶対パスを指定します。 |
| `runtime.kubernetes.store_dir` | `state.path`と同じディレクトリの`node-evidence` | 各ノードから取得した観測結果を本体で保存するディレクトリの絶対パスを指定します。 |
| `runtime.kubernetes.exclude_nodes` | `[]` | 観測結果を取得せずSensorの障害にも数えないノードの名前を、重複なく指定します。 |

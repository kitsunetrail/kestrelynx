---
description: "KestreLynxが削除を提案するapkパッケージの条件と削除PRの前提を説明します。Sensorの観測日数と残すパッケージの設定、マージ前の確認事項、PR作成後の再確認と通知の変化を示します。"
---

# パッケージの削除PR

!!! warning "実験的な機能"

    パッケージの削除PRは実験的な機能です。設定・通知・PRの形式は今後変わることがあります。

KestreLynxは、脆弱性のあるapkパッケージのうち、Sensorが観測期間に使用を確認しなかったもの（`not_observed`）について、イメージからそのパッケージを削除する命令をDockerfileに足すPRを作成します。
パッケージの削除PRは既定では無効です。

## 提案の内容 {#removal-overview}

PRの変更は、Dockerfileのビルド対象のステージの末尾に命令を足すことだけです。既存の行は書き換えません。

次の架空の例では、データだけを持つ`ca-certificates-bundle`を残すために先に`apk add`を実行し、`apk-tools`の削除後にユーザーを`node`に戻します。

```dockerfile
USER 0
RUN /sbin/apk add --no-network ca-certificates-bundle && /sbin/apk del --no-network apk-tools
USER node
```

削除を提案するとき、KestreLynxは次のように所見とDockerfileを扱います。

- 修正版の有無にかかわらず、脆弱性のあるパッケージを候補として調べる
- 削除の提案によって、脆弱性の優先度や通知オフの判定を変えない
- 変更後のDockerfileでイメージをビルドしたり、そのイメージを起動したりしない

## 対象と前提 {#removal-requirements}

パッケージの削除PRを有効にする前に、イメージと実行環境の条件を確認してください。

| 条件 | 内容 |
| --- | --- |
| イメージのOS | apkを使い、Trivyが`alpine`・`wolfi`・`chainguard`と報告するイメージが対象です（Debian・Ubuntu・RHEL系などは対象外）。 |
| Sensor | [Docker](getting-started-docker.md#docker-runtime)・[Docker Compose](getting-started-compose.md#compose-runtime)・[Kubernetes](getting-started-kubernetes.md#kubernetes-runtime)のいずれかの手順でSensorを導入し、`runtime.enabled: true`を設定します。 |
| 修正PR | 修正PRが有効であること（GitHub Appを登録して`remediation.pull_requests.enabled`を省略するか、`true`を指定）と、ワークロードのDockerfileが[自動](remediation-setup.md#automatic-targets)または[手書きの対応付け](remediation-setup.md#map-source)で決まっていることが必要です。 |
| Kubernetes | 言語パッケージの更新と同じ[作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates)を済ませます。 |

## 有効化 {#enable-removal}

パッケージの削除PRを有効にするには、[Docker](getting-started-docker.md#docker-removal)・[Docker Compose](getting-started-compose.md#compose-removal)・[Kubernetes](getting-started-kubernetes.md#kubernetes-removal)のセットアップの「パッケージの削除PRを有効にする」に従ってください。

### `kubernetes-work-offline.yaml`に書く値 {#work-offline-values}

[マニフェストの値を変える場合](remediation-setup-work-pods.md#work-pod-manifests)に従って`kubernetes-work.yaml`の値を変えた場合は、`kubernetes-work.yaml`を適用してから次の手順で試算用Podのマニフェストを適用します。

1. 次のコマンドで`kubernetes-work-offline.yaml`を取得する

    ```bash
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-work-offline.yaml
    ```

2. 下の表に従って`kubernetes-work-offline.yaml`を編集する

3. 次のコマンドで編集したマニフェストを適用する

    ```bash
    kubectl apply -f kubernetes-work-offline.yaml
    ```

`kubernetes-work-offline.yaml`の対応するリソースの同じキーに、次の値を指定してください。

| `kubernetes-work.yaml`で変えた値 | `kubernetes-work-offline.yaml`に書く値 |
| --- | --- |
| 作業用namespaceの名前 | 変更後の名前に`-offline`を足した名前（全体で63文字以内） |
| 作業用ServiceAccountの名前・PriorityClassの名前 | `kubernetes-work.yaml`と同じ名前 |
| RoleBinding `kestrelynx-work`に指定したKestreLynx本体のServiceAccount名とnamespace、ConfigMap `kestrelynx-work-policy`の`data.receiverRepository`と`data.arch` | `kubernetes-work.yaml`と同じ値 |
| ConfigMap `kestrelynx-work-policy`の`data.workRepositories`（`remediation.worker.registry`でミラーを使う場合） | `remediation.worker.registry`の値に`/library/alpine`を足したリポジトリ名 |

ValidatingAdmissionPolicyBindingの`metadata.name`は`kestrelynx-work-offline`のままにしてください。
`kubernetes-work-offline.yaml`のNetworkPolicy `kestrelynx-work-offline`の`spec.egress`は空のリスト`[]`のままにしてください。

試算用Podは、`kubernetes-work.yaml`で作成したPriorityClass（配布時は`kestrelynx-work`）とValidatingAdmissionPolicy `kestrelynx-work`を共用します。

## 設定 {#removal-settings}

削除PRを作るかどうか、観測する日数、残すパッケージを`remediation.package_removal`で設定します。

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `enabled` | `false` | パッケージの削除PRを有効にします。 |
| `observation_days` | `7` | 各コンテナの起動時から必要な観測日数を1〜90日の整数で指定します。 |
| `keep` | `[]` | 削除から除くapkパッケージの名前を、重複なしで256個まで指定します。 |

たとえば、運用で使う`curl`を残すには、次のように指定します。

```yaml
remediation:
  package_removal:
    enabled: true
    keep:
      - curl
```

## PRをマージする前の確認 {#removal-before-merge}

KestreLynxはSensorの観測記録を確認し、対象イメージを起動せず、そのイメージのパッケージの記録だけを使ってapkで削除を試算します。

マージ前に、PRに記載された変更を使って次の2点を確認してください。

- イメージをビルドし、本番と同じ方法で起動する
- 削除されるパッケージのコマンドを、運用の手順で使っていないことを確かめる

マージを判断するときは、KestreLynxが確認していない次の点も考慮してください。

- データファイルの読み取りや、シェルが読み込むスクリプトの使用
- 月次ジョブや障害対応の手作業など、観測期間の外でだけ動く処理
- `docker exec`などで人がコンテナ内で使うコマンド
- ビルド時にベースイメージが変わっている場合の削除結果
- パッケージの削除時に動くスクリプトがユーザーやファイルに加える変更

PRに記載される確認内容は[パッケージの削除PRの内容](remediation-pr-results.md#removal-pull-requests)を参照してください。

## PRを作った後の動き {#removal-after-pr}

KestreLynxは、PRの状態と、対象のワークロードで動いているイメージに応じて次のように動きます。

| 状況 | KestreLynxの動き |
| --- | --- |
| PRが開いている | スキャンのたびに確かめ直し、削除対象の使用を観測した場合などは、PRを自動で閉じたり書き換えたりせずにコメントを付けます。 |
| マージせずに閉じた | 同じ内容のPRは出し直さないため、以後の別の提案からも外したいパッケージは`keep`に名前を書いてください。 |
| マージした | 元のイメージが動いている間は、通知の「再ビルド」にそのPRが表示されます。 |
| 作り直したイメージが動いた | 対象の全イメージでパッケージが予定どおりに削除・保持され、削除対象の所見が解消したことを確かめると、そのPRの項目が通知から消えます。 |

詳しくは[通知の読み方](remediation-results.md)、[削除候補とPRの決め方](remediation-removal-logic.md#removal-candidate-conditions)、[理由コード](remediation-removal-reason-codes.md#removal-reason-codes)、[Webhookの項目](webhook-remediation-removal-reference.md#removal-items)を参照してください。

---
description: "KestreLynxで、Sensorが観測期間に使用を確認しなかったapkパッケージの削除PRをDockerとKubernetesで有効にする手順、残すパッケージの設定、マージ前の確認とマージ後の通知を説明します。"
---

# パッケージの削除PR

!!! warning "実験的な機能"

    修正計画と修正PRは実験的な機能です。設定・通知・PRの形式は今後変わることがあります。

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
| Sensor | [Docker](runtime-usage.md)または[Kubernetes](runtime-usage-kubernetes.md)にSensorを導入し、`runtime.enabled: true`を設定します。 |
| 修正PR | `remediation.enabled`と`remediation.pull_requests.enabled`を有効にし、[ワークロードをDockerfileに対応付けます](remediation-setup.md#map-source)。 |
| Kubernetes | 言語パッケージの更新と同じ[作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates)を済ませます。 |

## 有効化 {#enable-removal}

Dockerでは、KestreLynxを実行しているホストで次の手順を行います。

1. 作業用のディレクトリの`config.yml`で、既存の`remediation`に`package_removal`を足す

    ```yaml
    remediation:
      package_removal:
        enabled: true
    ```

2. [設定の変更](getting-started.md#update-config)に従い、起動方法に合わせてKestreLynxを再起動する

    `docker run`で起動した場合は、次のコマンドを実行します。

    ```sh
    docker restart kestrelynx
    ```

    Composeで起動した場合は、`docker-compose.yml`のあるディレクトリで次のコマンドを実行します。

    ```sh
    docker compose restart
    ```

Kubernetesでは、apkの試算に使う作業用Podのnamespaceを準備してから、設定を反映します。

1. KestreLynxのリポジトリを取得し、ルートディレクトリに移動する

    ```sh
    git clone https://github.com/kitsunetrail/kestrelynx.git
    cd kestrelynx
    ```

2. `deploy/kubernetes/work-offline/`のマニフェストを適用する

    [作業用Podのマニフェストの準備](remediation-setup-work-pods.md#work-pod-manifests)で`deploy/kubernetes/work/`の値を変えていない場合は、`work-offline/`のマニフェストを編集せずに適用してください。

    値を変えた場合は、`work/`で書き換えたキーを`work-offline/`の同じ名前のファイルでも書き換え、次の表の値を指定してください。

    | `work/`で変えた値 | `work-offline/`に書く値 |
    | --- | --- |
    | 作業用namespaceの名前 | 変更後の名前に`-offline`を足した名前（全体で63文字以内） |
    | 作業用ServiceAccountの名前・PriorityClassの名前 | `work/`と同じ名前 |
    | KestreLynx本体のServiceAccount名とnamespace・`data.receiverRepository`・`data.arch` | `work/`と同じ値 |
    | `data.workRepositories`（`remediation.worker.registry`でミラーを使う場合） | `remediation.worker.registry`の値に`/library/alpine`を足したリポジトリ名 |

    `51-validatingadmissionpolicybinding.yaml`の`metadata.name`は`kestrelynx-work-offline`のままにしてください。
    試算用Podは`work/`の`20-priorityclass.yaml`と`50-validatingadmissionpolicy.yaml`で作成したリソースを共用し、`work-offline/40-networkpolicy.yaml`の`spec.egress`は空のリスト`[]`のままにします。

    リポジトリのルートで、namespace、制限、ポリシーのパラメータ、binding、操作権限の順に適用します。

    ```sh
    kubectl apply -f deploy/kubernetes/work-offline/00-namespace.yaml
    kubectl apply -f deploy/kubernetes/work-offline/30-resourcequota.yaml
    kubectl apply -f deploy/kubernetes/work-offline/40-networkpolicy.yaml
    kubectl apply -f deploy/kubernetes/work-offline/52-policy-params.yaml
    kubectl apply -f deploy/kubernetes/work-offline/51-validatingadmissionpolicybinding.yaml
    kubectl apply -f deploy/kubernetes/work-offline/10-rbac.yaml
    ```

3. KestreLynxの設定を置いた作業用のディレクトリに戻り、Dockerの手順と同じように`config.yml`の`remediation.package_removal.enabled`を`true`にする

4. `config.yml`からSecretを更新し、KestreLynx本体を再起動して完了を確認する

    ```sh
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

Sensorは各コンテナを起動時から観測する必要があるため、導入前から動いているコンテナはSensorの稼働中に作り直してください。
対象のすべてのコンテナで起動時から`observation_days`日（既定7日）の観測が続くと、それ以降のスキャンで初めて候補が出ます。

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

---
description: "KubernetesでKestreLynxのSensorと中継をノードごとに導入し、通知で使用状況を確認する手順を説明します。Sensorの状態、Podの権限、証明書とトークンの自動更新、観測の限界を示します。"
---

# KubernetesでのSensorの導入

!!! warning "実験的な機能"

    Sensor（稼働時の使用状況）は実験的な機能です。
    設定・表示・証拠の形式は今後変わることがあり、凍結する可能性があります。

Kubernetesでは、Sensorと中継のPodを別々のDaemonSetでノードごとに置き、KestreLynx本体が各ノードの中継から観測結果を取得します。
使用状況の意味、通知オフの条件、観測の限界は[稼働時の使用状況](runtime-usage.md)と共通です。

## 構成

図は、本体が各ノードから観測結果を取得する経路を1ノード分示しています。

```mermaid
flowchart LR
    subgraph node["各ノード"]
        S["Sensor"] -->|観測する| C["対象のコンテナ"]
        S -->|書く| D["/var/lib/kestrelynx-runtime"]
        R["中継"] -->|読む| D
    end
    M["KestreLynx本体のPod"] -->|TLS・TCP 8443・トークン| R
```

各Podと中継のSecretを用意するJobの置き場所と役割を次に示します。

| 部品 | 置き場所 | 役割 |
| --- | --- | --- |
| Sensor | 各ノード | `--platform kubernetes`でコンテナを観測し、結果をノードに書き込みます。 |
| 中継 | 各ノード | 同じノードの観測結果を読み、本体に返します。 |
| 本体 | `kestrelynx` namespace | 各ノードの観測結果を使ってパッケージの使用状況を通知します。 |
| Secretを作るJobとCronJob | `kestrelynx` namespace | Jobが中継の証明書とトークンのSecretを作成し、CronJobが毎日確認します。 |

## 動作要件

Sensorを導入するクラスタとノードには、次の条件が必要です。

- `hostPID`と`hostPath`を使うDaemonSetをノードに配置できる
- ノードがcgroup v2を使う
- コンテナランタイムにcontainerdを使う

次の表に環境ごとの確認状況を示します。

| 環境 | 確認状況 |
| --- | --- |
| K3s v1.36.5（1ノード） | Ubuntu 26.04、Linux 7.0、AppArmor有効、containerd 2.3.4、cgroup v2のsystemdドライバ、x86_64で確認済みです。 |
| K3s v1.31.5（k3d、2ノード） | WSL2、Linux 6.18、containerd 1.7.23、cgroup v2のcgroupfsドライバ、x86_64で確認済みです。 |
| arm64 | 未確認です。 |
| IPv6クラスタ | 未確認です。 |

## 導入手順

v0.10.0以前のマニフェストで本体を導入した場合は、先に本体のマニフェストを適用し直し、`kestrelynx-relay-client`のSecretを本体にマウントします。

```sh
kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes.yaml
```

導入時に`kubernetes.yaml`を編集した場合は、URLの代わりに、同じ編集を加えたファイルを指定します。

本体が稼働中のクラスタに、次の順でSensorと中継を追加します。

1. 次のコマンドでSensorと中継を導入する

    ```sh
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-sensor.yaml
    ```

    本体のイメージのタグを固定している場合は、上のコマンドの代わりに、次のコマンドでマニフェストを取得します。

    ```sh
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-sensor.yaml
    ```

    `kubernetes-sensor.yaml`のすべての`image`のタグを本体に合わせ、編集したファイルを適用します。

    ```sh
    kubectl apply -f kubernetes-sensor.yaml
    ```

2. ノードの一覧とPodの`NODE`列を照合し、各ノードでSensorと中継のPodが1つずつ`Running`になったことを確認する

    ```sh
    kubectl get nodes
    kubectl get pods -n kestrelynx-runtime -o wide
    ```

3. 作業用のディレクトリの`config.yml`に次の設定を追加する

    ```yaml
    runtime:
      enabled: true
    ```

    [Kubernetesクラスタ内で実行している場合](getting-started.md#kubernetes-update-config)の手順に従い、同じディレクトリで次のコマンドを実行してSecretを更新し、Podを再起動します。

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    ```

`config.yml`で指定した通知先で、次のスキャンの通知に[Slackの使用状況のラベル](slack-runtime-display.md#usage-labels)または[Webhookの使用状況](webhook-runtime-reference.md#finding-runtime)が出ることを確認します。

## 以前の手順で導入した環境

v0.11.0の手順でSensorを導入済みの場合は、既存の証明書とトークンを引き継いで移行できます。

導入手順の手順1のコマンドを実行します。

```sh
kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-sensor.yaml
```

以前の手順で各ノードの`/var/lib/kubelet/seccomp/kestrelynx`に置いたseccompプロファイルは、移行後は使われなくなるため削除できます。

## 設定

配布のマニフェストの名前を変えていなければ、追加する設定は`runtime.enabled: true`だけです。設定項目は[稼働時の使用状況](configuration.md#runtime)を参照してください。

Sensorを置かないノードは`runtime.kubernetes.exclude_nodes`にノード名を書きます。そのノードのコンテナは使用状況を判定できない状態になり、Sensorの障害には数えません。

```yaml
runtime:
  enabled: true
  kubernetes:
    exclude_nodes:
      - worker-2
```

## Sensorの状態

状態の値は[Sensorの状態](runtime-usage.md#sensor-status)と同じ意味です。複数のノードがある場合、通知には除外していないノードのうち最も状態が悪いノードの状態が出ます。

取得や検証に失敗しても、保存済みの結果で確認できる使用中（`in_use`）は残ります。
次の表は、使用状況を判定できないとき（`unavailable`）の理由をノードの状況ごとに示します。

| ノードの状況 | そのノードのコンテナの扱い |
| --- | --- |
| 観測結果を取得できない | 保存済みの結果がなければ「Sensorの報告なし」（`sensor_not_reporting`）、あれば「Sensorの報告が古い」（`sensor_stale`）になります。 |
| 取得した結果が検証を通らない | 理由は「証拠が無効」（`evidence_invalid`）です。 |
| `exclude_nodes`に書いたノード | 観測結果は取得せず、理由は「Sensorの報告なし」（`sensor_not_reporting`）です。 |

## 権限 {#permissions}

配布のマニフェストは、観測するSensorと結果を返す中継に次の権限を設定します。

| 設定 | Sensor | 中継 |
| --- | --- | --- |
| UID / GID（非root） | `65532:65532` | `65533:65532` |
| `hostPID` | `true` | `false` |
| capability | `ALL`を外し、`SYS_PTRACE`・`DAC_READ_SEARCH`・`BPF`・`PERFMON`を追加 | なし |
| `allowPrivilegeEscalation` | `true` | `false` |
| seccomp | `RuntimeDefault` | `RuntimeDefault` |
| AppArmor | `Unconfined` | 指定なし |
| ルートファイルシステム | 読み取り専用 | 読み取り専用 |
| ノードのディレクトリ | 観測結果は読み書き、`/sys/fs/cgroup`は読み取り専用 | 観測結果を読み取り専用でマウント |
| ServiceAccountのトークン | マウントなし | マウントなし |

Sensorの起動時の制限、証拠ディレクトリの準備、中継のSecretへのアクセスは次のとおりです。

- Sensorは起動時に`RuntimeDefault`に加えて、自身にseccompフィルタを適用します
- kubeletが作成する`/var/lib/kestrelynx-runtime`の所有者を`65532:65532`、モードを`0750`に設定するため、SensorのPodのinitコンテナは`CHOWN`と`FOWNER`だけを持つrootとして動きます
- JobのServiceAccountに許可されるのは、2つのnamespaceでのSecretの作成と、中継の4つのSecretの取得・更新だけです

NetworkPolicyを実施するクラスタでは、中継へのPodからの接続は本体のPodからのTCP 8443だけを許可し、SensorへのPodからの接続と、Sensor・中継からの外向きの接続を拒否します。
本体のnamespaceで外向きの通信を制限している場合は、本体から中継へのTCP 8443を許可してください。

`kestrelynx-runtime` namespaceのPod Securityは`privileged`で、Sensorと中継のコンテナは`privileged: false`です。

## 証明書とトークンの更新 {#certificate-renewal}

Job `kestrelynx-relay-secrets`が中継のCA、サーバー証明書、トークンを作成して4つのSecretに保存します。
CronJob `kestrelynx-relay-secrets-renew`が毎日確認し、必要に応じて自動で更新します。

各namespaceに保存されるSecretは次のとおりです。

| namespace | Secret |
| --- | --- |
| `kestrelynx-runtime` | `kestrelynx-relay-tls`、`kestrelynx-relay-token` |
| `kestrelynx` | `kestrelynx-relay-client`、`kestrelynx-relay-ca` |

証明書とトークンの更新条件は次のとおりです。

- サーバー証明書の有効期間は825日で、残り30日以内になると同じCAで再発行します
- CAの有効期間は10年で、期限が近づくと新しいCAの証明書を先に本体へ配ってから、中継のサーバー証明書を新しいCAに切り替えます
- トークンは、トークンを保存するSecretが欠けている場合や内容が無効な場合だけ作り直します

## 観測の限界

[観測の限界](runtime-usage.md#observation-limits)に加えて、Kubernetesには次の制約があります。

- kubeletの`--cgroup-root`を既定から変えた構成とkindのクラスタでは、Sensorがコンテナを特定できない
- k3dなどノード自体がコンテナとして動く環境では、Sensorの起動より前からあるほかのノードのコンテナのイベントは、コンテナを特定できないイベントとして数えられる

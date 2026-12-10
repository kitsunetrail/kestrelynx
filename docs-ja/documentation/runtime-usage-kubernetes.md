---
description: "KubernetesでKestreLynxのSensorと中継をノードごとに導入する手順を説明します。ノードの準備、本体の設定、通知に出るSensorの状態、Podの権限、証明書とトークンの更新、観測の限界を示します。"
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

図にある各Podの置き場所と役割を次に示します。

| 部品 | 置き場所 | 役割 |
| --- | --- | --- |
| Sensor | 各ノード | `--platform kubernetes`でコンテナを観測し、結果をノードに書き込みます。 |
| 中継 | 各ノード | 同じノードの観測結果を読み、本体に返します。 |
| 本体 | `kestrelynx` namespace | 各ノードの観測結果を使ってパッケージの使用状況を通知します。 |

## 動作要件

Sensorを導入するクラスタとノードには、次の条件が必要です。

- `hostPID`と`hostPath`を使うDaemonSetをノードに配置できる
- ノードがcgroup v2を使う
- コンテナランタイムにcontainerdを使う
- 各ノードでrootとしてディレクトリを作成し、seccompプロファイルを配置できる

次の表に環境ごとの確認状況を示します。

| 環境 | 確認状況 |
| --- | --- |
| K3s v1.36.5（1ノード） | Ubuntu 26.04、Linux 7.0、AppArmor有効、containerd 2.3.4、cgroup v2のsystemdドライバ、x86_64で確認済みです。 |
| K3s v1.31.5（k3d、2ノード） | WSL2、Linux 6.18、containerd 1.7.23、cgroup v2のcgroupfsドライバ、x86_64で確認済みです。 |
| arm64 | 未確認です。 |
| IPv6クラスタ | 未確認です。 |

## 導入手順

本体が稼働中のクラスタに、次の順でSensorと中継を追加します。

1. `deploy/kubernetes/sensor/`があるKestreLynxのリポジトリのルートへ移動する

    手元にない場合は、次のコマンドで取得して移動します。

    ```sh
    git clone https://github.com/kitsunetrail/kestrelynx.git
    cd kestrelynx
    ```

2. `deploy/docker/sensor-seccomp.json`を各ノードにコピーし、コピー先のディレクトリでrootとして次のコマンドを実行する

    kubeletのルートを変更したノードでは、2行目の`/var/lib/kubelet`をそのパスに置き換えます。

    ```sh
    install -d -o 65532 -g 65532 -m 0750 /var/lib/kestrelynx-runtime
    install -D -m 0644 sensor-seccomp.json /var/lib/kubelet/seccomp/kestrelynx/sensor-seccomp-v1.json
    ```

3. 手元のリポジトリのルートでSensorと中継のnamespaceを作成する

    ```sh
    kubectl apply -f deploy/kubernetes/sensor/00-namespace.yaml
    ```

4. `openssl`と`kubectl`が使える環境で本体のnamespaceがあることを確かめ、証明書とトークン用の3つのSecretを作成する

    ```sh
    kubectl get namespace kestrelynx
    deploy/kubernetes/sensor/make-relay-secrets.sh
    ```

5. Sensorと中継のDaemonSet、NetworkPolicyを適用する

    本体のイメージのタグを固定している場合は、適用前に`10-sensor.yaml`と`20-relay.yaml`の`image`のタグを本体に合わせます。

    ```sh
    kubectl apply -f deploy/kubernetes/sensor/10-sensor.yaml
    kubectl apply -f deploy/kubernetes/sensor/20-relay.yaml
    kubectl apply -f deploy/kubernetes/sensor/30-networkpolicy.yaml
    ```

6. ノードの一覧とPodの`NODE`列を照合し、各ノードでSensorと中継のPodが1つずつ`Running`になったことを確認する

    ```sh
    kubectl get nodes
    kubectl get pods -n kestrelynx-runtime -o wide
    ```

7. リポジトリのルートで次のコマンドを実行し、本体のDeploymentを更新して`kestrelynx-relay-client`のSecretをマウントする

    導入時に`kubernetes.yaml`を編集してイメージのタグやストレージの指定を変えた場合は、同じ編集を`deploy/kubernetes.yaml`に加えてから適用します。

    ```sh
    kubectl apply -f deploy/kubernetes.yaml
    ```

8. 作業用のディレクトリの`config.yml`に次の設定を追加する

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

9. `config.yml`で指定した通知先で、次のスキャンの通知に[Slackの使用状況のラベル](slack-runtime-display.md#usage-labels)または[Webhookの使用状況](webhook-runtime-reference.md#finding-runtime)が出ることを確認する

!!! warning "ノードの準備より先にDaemonSetを適用した場合"

    手順2より先に手順5を行うと、Podが`ContainerCreating`のまま止まり、準備後も自動では起動しないことがあります。手順2を終えてから次のコマンドで起動待ちのPodを削除すると、DaemonSetが作り直します。

    ```sh
    kubectl delete pods -n kestrelynx-runtime -l app.kubernetes.io/part-of=kestrelynx --field-selector=status.phase=Pending
    ```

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

## 権限

配布のマニフェストは、観測するSensorと結果を返す中継に次の権限を設定します。

| 設定 | Sensor | 中継 |
| --- | --- | --- |
| UID / GID（非root） | `65532:65532` | `65533:65532` |
| `hostPID` | `true` | `false` |
| capability | `ALL`を外し、`SYS_PTRACE`・`DAC_READ_SEARCH`・`BPF`・`PERFMON`を追加 | なし |
| `allowPrivilegeEscalation` | `true` | `false` |
| seccomp | `Localhost`（`kestrelynx/sensor-seccomp-v1.json`） | `RuntimeDefault` |
| AppArmor | `Unconfined` | 指定なし |
| ルートファイルシステム | 読み取り専用 | 読み取り専用 |
| ノードのディレクトリ | 観測結果は読み書き、`/sys/fs/cgroup`は読み取り専用 | 観測結果を読み取り専用でマウント |
| ServiceAccountのトークン | マウントなし | マウントなし |

NetworkPolicyを実施するクラスタでは、中継へのPodからの接続は本体のPodからのTCP 8443だけを許可し、SensorへのPodからの接続と、Sensor・中継からの外向きの接続を拒否します。
本体のnamespaceで外向きの通信を制限している場合は、本体から中継へのTCP 8443を許可してください。

`kestrelynx-runtime` namespaceのPod Securityは`privileged`で、Sensorと中継のコンテナは`privileged: false`です。

## 証明書とトークンの更新

手順4の`make-relay-secrets.sh`を再実行すると、`kestrelynx-relay-tls`、`kestrelynx-relay-token`、`kestrelynx-relay-client`の3つのSecretをまとめて置き換えます。
証明書の有効期間は既定で825日で、実行時に環境変数`DAYS`で日数を変更できます。

## 観測の限界

[観測の限界](runtime-usage.md#observation-limits)に加えて、Kubernetesには次の制約があります。

- kubeletの`--cgroup-root`を既定から変えた構成とkindのクラスタでは、Sensorがコンテナを特定できない
- k3dなどノード自体がコンテナとして動く環境では、Sensorの起動より前からあるほかのノードのコンテナのイベントは、コンテナを特定できないイベントとして数えられる

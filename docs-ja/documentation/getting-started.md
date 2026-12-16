---
description: "Docker、Docker Compose、KubernetesでKestreLynxを起動し、ログで起動を確認する手順を説明します。稼働中のコンテナが使うイメージのスキャン結果をSlack、メール、Webhookで受け取る設定を扱います。"
---

# セットアップ手順

KestreLynxはDockerホストごとに1つのコンテナとして、またはKubernetesクラスタ内でレプリカ数1のDeploymentとして動作します。
クラスタの外のDockerコンテナからKubernetes APIサーバに接続して、クラスタをスキャンすることもできます。

実行中のコンテナが使用しているイメージを特定してスキャンし、その結果をSlack、メール、またはWebhookへ送信します。

## 必要なもの

- 実行方法に応じた次の環境
    - Dockerホストをスキャンする場合は、Docker ComposeまたはDocker CLIを利用できるDockerホスト
    - Kubernetesクラスタ内で実行する場合は、`kubectl`でアクセスでき、永続ストレージを利用できるクラスタ
    - Kubernetesクラスタの外から接続する場合は、`kubectl`でアクセスできるクラスタと、APIサーバに接続でき、Docker CLIを利用できるDockerホスト
- 通知する場合は、次のうち1つ以上の通知先
    - Slack Incoming Webhook
    - Slack Bot Tokenとチャンネル
    - Webhook URL
    - TLS必須のSMTPメール

## Dockerで実行

作業用のディレクトリに通知先を設定し、DockerでKestreLynxを起動します。

1. 作業用のディレクトリを作成して移動する

    ```bash
    mkdir kestrelynx
    cd kestrelynx
    ```

2. 作業用のディレクトリに`config.yml`を作成し、`slack_webhook_url`に通知先のWebhook URLを設定する

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    - Slack以外の通知先を使う場合は、[通知先の設定](configuration.md#notify-destinations)を参照する
    - [通知先を設定しない場合](configuration.md#no-notify-destination)は、空の`config.yml`を作成する

3. 次のコマンドでKestreLynxを起動し、ログを表示する

    ```bash
    docker run -d --name kestrelynx \
      --restart unless-stopped \
      -v /var/run/docker.sock:/var/run/docker.sock:ro \
      -v "$PWD/config.yml:/etc/kestrelynx/config.yml:ro" \
      -v kestrelynx-state:/var/lib/kestrelynx \
      ghcr.io/kitsunetrail/kestrelynx:latest
    docker logs -f kestrelynx
    ```

    - `kestrelynx-state`ボリュームがスキャン履歴と脅威情報フィードのキャッシュを保持するため、このボリュームを削除しない

4. [起動の確認](#verify-start)に従ってログを確認する

## Docker Composeで実行

作業用のディレクトリに`docker-compose.yml`と`config.yml`を用意し、Docker ComposeでKestreLynxを起動します。

1. 作業用のディレクトリを作成して移動する

    ```bash
    mkdir kestrelynx
    cd kestrelynx
    ```

2. 次のコマンドで`docker-compose.yml`を取得する

    ```bash
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/docker-compose.yml
    ```

    - 取得するファイルの内容は[GitHub上のdocker-compose.yml](https://github.com/kitsunetrail/kestrelynx/blob/main/docker-compose.yml)で確認できる

3. 同じディレクトリに`config.yml`を作成し、`slack_webhook_url`に通知先のWebhook URLを設定する

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    - Slack以外の通知先を使う場合は、[通知先の設定](configuration.md#notify-destinations)を参照する
    - [通知先を設定しない場合](configuration.md#no-notify-destination)は、空の`config.yml`を作成する

4. 次のコマンドでKestreLynxを起動し、ログを表示する

    ```bash
    docker compose up -d
    docker compose logs -f
    ```

    - `kestrelynx-state`ボリュームがスキャン履歴と脅威情報フィードのキャッシュを保持するため、このボリュームを削除しない

5. [起動の確認](#verify-start)に従ってログを確認する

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

## Kubernetesで実行

[クラスタ内に配置する方法](#kubernetes-steps)と、[クラスタの外から接続する方法](#kubernetes-outside)があります。
環境に合う手順を選んでください。

- 1つのインスタンスが1つのクラスタを対象とする
- Trivyがレジストリからイメージを取得するため、KestreLynxが動く場所からレジストリへアクセスできる必要がある

### クラスタ内で実行 {#kubernetes-steps}

`config.yml`をSecretとしてクラスタに登録し、配布用マニフェストを適用してKestreLynxを起動します。

1. 作業用のディレクトリを作成して移動する

    ```bash
    mkdir kestrelynx
    cd kestrelynx
    ```

2. 作業用のディレクトリに`config.yml`を作成し、`slack_webhook_url`に通知先のWebhook URLを設定する

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    - Slack以外の通知先を使う場合は、[通知先の設定](configuration.md#notify-destinations)を参照する
    - [通知先を設定しない場合](configuration.md#no-notify-destination)は、空の`config.yml`を作成する
    - 特定の名前空間だけをスキャンする場合は`kubernetes.namespaces`に列挙する（既定はすべての名前空間）
    - 複数のインスタンスから1つのSlackチャンネルへ投稿する場合は、`environment.name`にインスタンスを区別する名前を設定する
    - 他の設定は[設定項目](configuration.md)を参照する

3. 次のコマンドで名前空間を作成する

    ```bash
    kubectl create namespace kestrelynx
    ```

4. `config.yml`からSecretを作成する

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --save-config
    ```

5. クラスタに既定のStorageClassがない場合、または容量を変える場合だけ、次のコマンドでマニフェストを取得し、`kubernetes.yaml`のPersistentVolumeClaimを編集する

    ```bash
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes.yaml
    ```

    - 既定はアクセスモード`ReadWriteOnce`で1 GiB
    - 編集した場合は、次の手順の1行目の代わりに次のコマンドを実行する

        ```bash
        kubectl apply -f kubernetes.yaml
        ```

6. 次のコマンドでマニフェストを適用し、起動を待ってからログを確認する

    ```bash
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes.yaml
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    kubectl logs -n kestrelynx deployment/kestrelynx -f
    ```

    - ServiceAccount、読み取り専用のClusterRoleとClusterRoleBinding、PVC、Deploymentが作成される
    - 適用するファイルの内容は[GitHub上のdeploy/kubernetes.yaml](https://github.com/kitsunetrail/kestrelynx/blob/main/deploy/kubernetes.yaml)で確認できる
    - 言語パッケージの更新を使う場合だけ、[作業用Podの設定](remediation-setup-work-pods.md#kubernetes-language-updates)に従って別のマニフェストを適用する

7. [起動の確認](#verify-start)に従ってログを確認する

!!! warning "同時に動かさない"

    Deploymentのレプリカ数1と`Recreate`戦略は変更せず、2つのインスタンスで1つの状態データ用ボリュームを共有しないでください。
    2つのPodが同時に状態データへ書き込むと、スキャン履歴が壊れるためです。

### クラスタ内での非公開レジストリの認証 {#kubernetes-private-registry}

KestreLynxはPodの中を読まず、Podが使っているイメージをレジストリから取得してスキャンするため、非公開レジストリのイメージにはログイン情報が必要です。
Podの`imagePullSecrets`は再利用しません。

1. `config.yml`に`registries`を追加し、スキャンするイメージのレジストリとログイン情報を設定する

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "example-read-token"
    ```

    - `token_hosts`など各キーの説明は[イメージレジストリの認証](configuration.md#registries)を参照する
    - Docker Hubの場合は`host: docker.io`と`token_hosts: [auth.docker.io]`を指定する

2. [Kubernetesクラスタ内で実行している場合](#kubernetes-update-config)の手順で`config.yml`の変更を反映する

ログイン情報が無いか違う場合、そのイメージはスキャン失敗として通知に出ます。

### クラスタの外から実行 {#kubernetes-outside}

クラスタの外のDockerホストでKestreLynxを動かし、APIサーバに接続してクラスタをスキャンします。
この構成では、作業用Podによる言語パッケージ更新の動作は未確認です。詳細は設定ページの[クラスタの外から接続する場合](configuration.md#scan-target-outside)を参照してください。

1. 作業用のディレクトリを作成して移動する

    ```bash
    mkdir kestrelynx
    cd kestrelynx
    ```

2. 次のコマンドで名前空間と、読み取り専用の権限を持つServiceAccountを作成する

    ```bash
    kubectl create namespace kestrelynx
    kubectl apply \
      -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes/serviceaccount.yaml \
      -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes/clusterrole.yaml \
      -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes/clusterrolebinding.yaml
    ```

3. 次のコマンドでServiceAccountの期限のないtokenをSecretとして作成し、tokenの作成を待つ

    ```bash
    kubectl apply -f - <<'EOF'
    apiVersion: v1
    kind: Secret
    metadata:
      name: kestrelynx-token
      namespace: kestrelynx
      annotations:
        kubernetes.io/service-account.name: kestrelynx
    type: kubernetes.io/service-account-token
    EOF
    kubectl wait -n kestrelynx secret/kestrelynx-token --for=jsonpath='{.data.token}'
    ```

4. 作業用のディレクトリで次のコマンドを実行し、tokenとクラスタのCA証明書をファイルに保存する

    ```bash
    kubectl get secret -n kestrelynx kestrelynx-token -o jsonpath='{.data.token}' | base64 -d > token
    kubectl get secret -n kestrelynx kestrelynx-token -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
    chmod 600 token
    ```

    - `token`はクラスタを読み取れる認証情報なので、ほかの人が読める場所に置かない

5. 作業用のディレクトリに次の内容で`config.yml`を作成し、通知先のWebhook URLとAPIサーバのURLを設定する

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    kubernetes:
      enabled: true
      api_server: "https://kubernetes.example.com:6443"
      token_file: /etc/kestrelynx/token
      ca_file: /etc/kestrelynx/ca.crt
    ```

    - `api_server`にはKestreLynxのコンテナから届くAPIサーバのURLを設定し、`kubectl`が使っているURLは次のコマンドで確認する（コンテナ内の`127.0.0.1`はDockerホストを指さない点に注意する）

        ```bash
        kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
        ```

    - URLのホスト名やアドレスがAPIサーバの証明書に含まれない場合は、[クラスタの外から接続する場合](configuration.md#scan-target-outside)に従って`tls_server_name`を設定する
    - [通知先を設定しない場合](configuration.md#no-notify-destination)は、上の例から`notify`の2行を除いて`config.yml`を保存する
    - 非公開レジストリのイメージをスキャンする場合は、[イメージレジストリの認証](configuration.md#registries)に従って同じ`config.yml`に`registries`を追加する

6. 次のコマンドでKestreLynxを起動し、ログを確認する

    ```bash
    docker run -d --name kestrelynx \
      --restart unless-stopped \
      -v "$PWD/config.yml:/etc/kestrelynx/config.yml:ro" \
      -v "$PWD/token:/etc/kestrelynx/token:ro" \
      -v "$PWD/ca.crt:/etc/kestrelynx/ca.crt:ro" \
      -v kestrelynx-state:/var/lib/kestrelynx \
      ghcr.io/kitsunetrail/kestrelynx:latest
    docker logs -f kestrelynx
    ```

    - `kestrelynx-state`ボリュームがスキャン履歴と脅威情報フィードのキャッシュを保持するため、このボリュームを削除しない

7. [起動の確認](#verify-start)に従ってログを確認する

## 設定の変更 {#update-config}

`config.yml`を編集した後、KestreLynxの実行方法に応じて次の手順で変更を反映します。

### Dockerで実行している場合 {#docker-update-config}

1. 作業用のディレクトリの`config.yml`を編集する

2. Kubernetesクラスタの外から実行している場合も含め、次のコマンドでコンテナを再起動する

    ```bash
    docker restart kestrelynx
    ```

### Docker Composeで実行している場合 {#compose-update-config}

1. 作業用のディレクトリの`config.yml`を編集する

2. `docker-compose.yml`のあるディレクトリで次のコマンドを実行する

    ```bash
    docker compose restart
    ```

### Kubernetesクラスタ内で実行している場合 {#kubernetes-update-config}

1. 作業用のディレクトリの`config.yml`を編集する

2. 同じディレクトリで次のコマンドを実行し、Secretを更新してPodを再起動する

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    ```

## 修正計画と修正PR {#remediation}

Docker・Kubernetes向けの機能の概要は[修正計画の案内](remediation.md#overview)を参照してください。

| 操作 | 手順 |
| --- | --- |
| 更新候補の計画を有効にする | [修正計画の有効化](remediation-setup.md#enable-fix-plans) |
| GitHubへのPR作成を有効にする | [修正PRの有効化](remediation-setup.md#enable-pull-requests) |
| GitHub Actionsで再ビルドを起動する | [再ビルドの起動の有効化](remediation-setup-rebuild.md) |

## 実行時刻とタイムゾーン {#schedule}

`schedule.daily_at`を指定しない場合は、起動時に1回スキャンし、その後は前のスキャンが終わってから24時間後に次のスキャンを実行します。

毎日決まった時刻にスキャンするには、`config.yml`に`schedule.daily_at`と`schedule.timezone`を設定します。日本時間の毎日9時に実行する場合は、次のように指定します。

```yaml
schedule:
  daily_at: "09:00"
  timezone: Asia/Tokyo
```

`schedule.timezone`を省略した場合は、`schedule.daily_at`の時刻を[コンテナのタイムゾーン](configuration.md#schedule)で解釈し、このページの手順で起動した場合はUTCを使います。
[設定の変更](#update-config)の手順で変更を反映してください。

## 参考ページ

- [設定](configuration.md) — 設定項目と既定値
- [スキャン通知の送信条件](notification-conditions.md#notification-conditions) — 通知モードごとの送信条件

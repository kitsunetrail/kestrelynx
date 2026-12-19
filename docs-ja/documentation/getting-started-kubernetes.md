---
description: "Kubernetesクラスタの内外からKestreLynxでスキャンし、通知を受け取る手順を説明します。修正計画と修正PRの有効化、再ビルドの設定、クラスタ内でのSensorの導入、パッケージの削除PRの有効化も扱います。"
---

# Kubernetesでのセットアップ

Kubernetesクラスタをスキャンするために、通知、修正計画、修正PR、再ビルド、Sensor、パッケージの削除PRを設定します。
先に[必要なもの](getting-started.md#requirements)を確認してください。

[クラスタ内に配置する方法](#kubernetes-steps)と、[クラスタの外から接続する方法](#kubernetes-outside)があります。
環境に合う手順を選び、どちらの場合も次の2点を確認してください。

- 1つのインスタンスが1つのクラスタを対象とする
- Trivyがレジストリからイメージを取得するため、KestreLynxが動く場所からレジストリへアクセスできる必要がある

## クラスタ内で起動して通知を受け取る {#kubernetes-steps}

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

    通知先やスキャン対象に合わせて、同じ`config.yml`を編集してください。

    - Slack以外の通知先を使う場合は、[通知先の設定](configuration-notifications.md#notify-destinations)を参照する
    - [通知先を設定しない場合](configuration-notifications.md#no-notify-destination)は、空の`config.yml`を作成する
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

    PersistentVolumeClaimの既定値と、編集したマニフェストの適用方法は次のとおりです。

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

    配布用マニフェストで作成されるリソースと、ファイルの確認先は次のとおりです。

    - ServiceAccount、読み取り専用のClusterRoleとClusterRoleBinding、PVC、Deploymentが作成される
    - 適用するファイルの内容は[GitHub上のdeploy/kubernetes.yaml](https://github.com/kitsunetrail/kestrelynx/blob/main/deploy/kubernetes.yaml)で確認できる

7. [起動の確認](getting-started.md#verify-start)に従ってログを確認する

!!! warning "同時に動かさない"

    Deploymentのレプリカ数1と`Recreate`戦略は変更せず、2つのインスタンスで1つの状態データ用ボリュームを共有しないでください。
    2つのPodが同時に状態データへ書き込むと、スキャン履歴が壊れるためです。

## クラスタ内での非公開レジストリの認証 {#kubernetes-private-registry}

KestreLynxはPodの中を読まず、Podが使っているイメージをレジストリから取得してスキャンするため、非公開レジストリのイメージにはログイン情報が必要です。
Podの`imagePullSecrets`は再利用しません。

1. `config.yml`に`registries`を追加し、スキャンするイメージのレジストリとログイン情報を設定する

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "example-read-token"
    ```

    利用するレジストリに合わせて、次の項目を確認してください。

    - `token_hosts`など各キーの説明は[イメージレジストリの認証](configuration.md#registries)を参照する
    - Docker Hubの場合は`host: docker.io`と`token_hosts: [auth.docker.io]`を指定する

2. 作業用のディレクトリで次のコマンドを実行し、Secretを更新してPodを再起動する

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

ログイン情報が無いか違う場合、そのイメージはスキャン失敗として通知に出ます。

## クラスタの外から起動して通知を受け取る {#kubernetes-outside}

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

    `token`はクラスタを読み取れる認証情報なので、ほかの人が読める場所に置かないでください。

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

    接続先と通知先に合わせて、同じ`config.yml`を編集してください。

    - `api_server`にはKestreLynxのコンテナから届くAPIサーバのURLを設定し、`kubectl`が使っているURLは次のコマンドで確認する

        コンテナ内の`127.0.0.1`はコンテナ自身を指します。

        ```bash
        kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
        ```

    - URLのホスト名やアドレスがAPIサーバの証明書に含まれない場合は、[クラスタの外から接続する場合](configuration.md#scan-target-outside)に従って`tls_server_name`を設定する
    - [通知先を設定しない場合](configuration-notifications.md#no-notify-destination)は、上の例から`notify`の2行を除いて`config.yml`を保存する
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

    `kestrelynx-state`ボリュームがスキャン履歴と脅威情報フィードのキャッシュを保持するため、このボリュームを削除しないでください。

7. [起動の確認](getting-started.md#verify-start)に従ってログを確認する

## 修正計画を有効にする {#kubernetes-fix-plans}

配布イメージの更新候補だけを調べる場合は、`config.yml`に次の設定を加え、手順3に進んでください。

```yaml
remediation:
  enabled: true
```

マニフェストのイメージタグ、Dockerfileのベースイメージ、言語パッケージを更新する場合は、対象のコンテナをGitHub上のファイルに対応付けます。

1. 起動ログの`running workload`の行で、対象コンテナの`workload=`の値（`<kind>/<namespace>/<name>/<container>`）を確認する

    たとえば`deployment/example/web/app`は、種類が`deployment`、名前空間が`example`、ワークロード名が`web`、コンテナ名が`app`であることを表します。

    クラスタ内で実行している場合は、次のコマンドで確認します。

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "running workload"
    ```

    クラスタの外から実行している場合は、Dockerホストで次のコマンドを実行します。

    ```bash
    docker logs kestrelynx 2>&1 | grep "running workload"
    ```

2. `config.yml`に[ソースの対応付け](remediation-setup.md#map-source)を加え、リポジトリ、ブランチ、ファイルの場所を実際の値に置き換える

    ```yaml
    remediation:
      enabled: true
      # github:  # 非公開リポジトリの場合だけ
      #   token: example-token  # Contents: Read
      mappings:
        - workload: deployment/example/web/app  # 手順1で確認した値
          repository: example/application
          base_branch: main
          manifest:  # マニフェストのイメージタグ
            path: apps/web.yaml
          dockerfile:  # ベースイメージ
            path: docker/Dockerfile
          dependencies:  # 言語パッケージ
            directory: .
    ```

    非公開リポジトリの場合は、`github`と`token`の行頭の`# `を外し、`example-token`を[GitHubアクセスの準備](remediation-setup.md#prepare-github-access)で用意したtokenに置き換えてください。

    イメージタグの管理方法に合わせて、`manifest`・[`kustomize`](remediation-setup-kubernetes-tags.md#kustomize-pull-requests)・[`helm_values`](remediation-setup-kubernetes-tags.md#helm-values-pull-requests)のうち1つを使います。
    更新しない対象のキーは省いてください。

3. 非公開イメージを使う場合は、`config.yml`のトップレベルに[レジストリの認証情報](remediation-setup.md#configure-registry-auth)を追加する（[クラスタ内での非公開レジストリの認証](#kubernetes-private-registry)で対象ホストをすべて設定済みなら手順4へ）

    ```yaml
    registries:  # 設定済みなら既存の一覧に足りないホストの項目だけを追加
      - host: registry.example.com
        username: example-puller
        password: "REPLACE_WITH_REGISTRY_READ_TOKEN"
    ```

    ホスト名と認証情報を実際の値に置き換えてください。

4. 起動方法に合わせて次のコマンドで変更を反映する

    クラスタ内では、作業用のディレクトリで次のコマンドを実行します。

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

    クラスタの外では、Dockerホストで次のコマンドを実行します。

    ```bash
    docker restart kestrelynx
    ```

5. ログの`fix plan enabled`に`pull_requests=false`が出て`mappings`が設定した対応付けの件数と一致することと、スキャン後に`fix plan built`が出ることを確認する

    クラスタ内では`kubectl logs -n kestrelynx deployment/kestrelynx -f`、クラスタの外では`docker logs -f kestrelynx`を実行してください。
    `fix plan built`の候補数（`update_candidate`・`dependency_update_candidates`・`dockerfile_update_candidates`）がすべて0でも、修正計画が無効という意味ではありません。

    対象のイメージと更新候補は[通知](remediation-results.md#slack-fields)で、通知先を設定していない場合は[`plan.json`](remediation-pr-logic.md#stored-records)で確認してください。
    対応付けを設定した場合は、`config.yml`でワークロードと更新先のファイルも確認してください。

## 修正PRを有効にする {#kubernetes-pull-requests}

npm・pnpm・pip・uv・Go・Gradle・Rust・Ruby・PHPを更新する場合は、先に[作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates)をしてください。
クラスタの外から実行する場合は、作業用Podによる言語パッケージ更新は未確認です。

修正計画で更新対象を確認してから、修正PRを有効にします。
複数のクラスタを対象とする場合は、同じファイルの[PR作成](remediation-setup.md#enable-pr-creation)を1つのインスタンスに任せてください。

1. `config.yml`で修正計画の対応付けを残し、次のように修正PRを有効にする

    ```yaml
    remediation:
      enabled: true
      github:  # 未設定なら追加、設定済みならtokenの権限を変更
        token: example-token  # Contents と Pull requests: Read and write
      worker:  # 言語パッケージの更新や削除PRに作業用Podを使う場合だけ
        kubernetes:
          namespace: kestrelynx-work  # 作業用Podの準備で指定した値
      mappings:
        - workload: deployment/example/web/app
          repository: example/application
          base_branch: main
          manifest:
            path: apps/web.yaml
          dockerfile:
            path: docker/Dockerfile
          dependencies:
            directory: .
      pull_requests:  # 追加
        enabled: true  # 追加
    ```

    `example-token`を[GitHubアクセスの準備](remediation-setup.md#prepare-github-access)で用意したtokenに置き換えてください。
    再ビルドも使う場合は、Contents・Pull requests・ActionsのすべてにRead and writeの権限が必要です。

2. 起動方法に合わせて次のコマンドで変更を反映する

    クラスタ内では、作業用のディレクトリで次のコマンドを実行します。

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

    クラスタの外では、Dockerホストで次のコマンドを実行します。

    ```bash
    docker restart kestrelynx
    ```

3. ログの`fix plan enabled`に`pull_requests=true`が出ることを確認する

    クラスタ内では`kubectl logs -n kestrelynx deployment/kestrelynx -f`、クラスタの外では`docker logs -f kestrelynx`を実行してください。

    ログの`pull request stage finished`では、`created`でPRの作成数、`problems`で書き込みの停止や記録の保存の失敗など、PR処理全体で書き込みを止めた問題の件数を確認できます。
    個々のPRの作成の失敗は`problems`に含まれません。

    個々のPRの状態は、次の通知の[「Pull Request」の行](remediation-results.md#slack-fields)で確認してください。

## 再ビルドを設定する {#kubernetes-rebuilds}

再ビルドだけで所見が解消する見込みのイメージについて、GitHub Actionsのworkflowを起動できるようにします。

1. 対象リポジトリのビルド用workflowに手動で起動する方法を追加する

    ```yaml
    on:  # 既存の起動方法は残す
      workflow_dispatch:  # 追加
    ```

    [必須の入力](remediation-setup-rebuild.md#configure-workflow-dispatch)を確認し、ビルドキャッシュを使う場合は[`no_cache`の設定](remediation-setup-rebuild.md#configure-rebuild-no-cache)を追加してください。

2. 同じタグのベースイメージを取り直すように、`docker/build-push-action`のビルド手順を変更する

    ```yaml
    with:
      pull: true  # 追加
    ```

    `docker build`を使う場合は`--pull`を追加してください。

3. 編集したworkflowのファイルを対応付けの`base_branch`にコミットする

    `base_branch`がリポジトリの既定のブランチと異なる場合は、既定のブランチにも同じworkflowのファイルを置いてください。

4. `config.yml`で修正計画の対応付けに再ビルド用のworkflowを追加する

    ```yaml
    remediation:
      enabled: true
      github:  # 未設定なら追加、設定済みならtokenの権限を変更
        token: example-token  # Contents: Read、Actions: Read and write
      worker:  # 言語パッケージの更新や削除PRに作業用Podを使う場合だけ
        kubernetes:
          namespace: kestrelynx-work  # 作業用Podの準備で指定した値
      mappings:
        - workload: deployment/example/web/app
          repository: example/application
          base_branch: main
          manifest:
            path: apps/web.yaml
          dockerfile:
            path: docker/Dockerfile  # workflowが使うDockerfile
          rebuild_workflow: build.yml  # 追加（.github/workflows/直下のファイル名）
          dependencies:
            directory: .
    ```

    `example-token`を[GitHubアクセスの準備](remediation-setup.md#prepare-github-access)で用意したtokenに置き換えてください。
    修正PRも使う場合は、[修正PRの設定](#kubernetes-pull-requests)の`pull_requests`と両方の機能に必要なtokenの権限を残してください。

5. 起動方法に合わせて次のコマンドで変更を反映する

    クラスタ内では、作業用のディレクトリで次のコマンドを実行します。

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

    クラスタの外では、Dockerホストで次のコマンドを実行します。

    ```bash
    docker restart kestrelynx
    ```

6. 対象の所見があるスキャンの後に、Slackの通知の`再ビルド: CI の`で始まる行を確認する

    汎用Webhookでは[再ビルドのフィールド](webhook-remediation-rebuild-reference.md)を確認してください。
    [通知先を設定しない場合](configuration-notifications.md#no-notify-destination)は、クラスタ内では`kubectl logs -n kestrelynx deployment/kestrelynx -f`、クラスタの外では`docker logs -f kestrelynx`を実行し、`rebuild request`と`rebuild problem`の行を確認してください。

    結果の読み方は[workflowの起動と確認の結果](remediation-update-results.md#workflow-results)を参照してください。
    workflowが起動しない場合は[workflowが起動しない場合の確認](remediation-troubleshooting.md#check-missing-rebuild)を参照してください。

## 稼働時の使用状況を有効にする {#kubernetes-runtime}

[Sensor（稼働時の使用状況）](runtime-usage.md)は実験的な機能です。
稼働中のプログラムが使っているパッケージを観測し、SlackとWebhookの通知に使用状況を表示します。

ノードがcontainerdとcgroup v2を使い、`hostPID`と`hostPath`を使うDaemonSetを配置できるクラスタが必要です。
クラスタの外からKestreLynxを実行する構成でのSensorの動作は未確認です。

v0.10.0以前のマニフェストで本体を導入した場合や、本体のイメージのタグを固定している場合は、先に[KubernetesでのSensorの導入](runtime-usage-kubernetes.md)を参照してください。

クラスタ内でKestreLynxを実行している場合は、次の手順で各ノードにSensorと中継を追加します。

1. 次のコマンドでSensorと中継のマニフェストを適用する

    ```bash
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-sensor.yaml
    ```

2. ノードの一覧とPodの`NODE`列を照合し、各ノードでSensorと中継のPodが1つずつ`Running`になったことを確認する

    ```bash
    kubectl get nodes
    kubectl get pods -n kestrelynx-runtime -o wide
    ```

3. 作業用のディレクトリの`config.yml`に次の設定を追加する

    ```yaml
    runtime:  # 追加
      enabled: true  # 追加
    ```

    同じディレクトリで次のコマンドを実行してSecretを更新し、本体のPodを再起動します。

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

    Slackでスキャン通知を受け取ったら、[Sensorの警告](slack-warnings-display.md#sensor-warnings)が出ていないことを確認してください。
    Webhookで受け取ったら、[`runtime.sensor_status`](webhook-runtime-reference.md#sensor-fields)が`ok`であることを確認してください。

## パッケージの削除PRを有効にする {#kubernetes-removal}

ここでは、クラスタ内でKestreLynxを実行している場合の手順を説明します。

脆弱性のあるapkパッケージのうち、Sensorが使用を確認しなかったものをイメージから削除する命令をDockerfileに追加するPRを作成します。
対象は、apkを使い、Trivyが`alpine`・`wolfi`・`chainguard`と報告するイメージです。

先に[Sensor](#kubernetes-runtime)と[修正PR](#kubernetes-pull-requests)を有効にし、ワークロードをDockerfileに対応付けてください。
言語パッケージの更新と同じ[作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates)も必要です（詳細は[対象と前提](remediation-removal.md#removal-requirements)を参照）。

apkで削除を試算する作業用Podのnamespaceを準備してから、設定を反映します。

1. KestreLynxのリポジトリのルートディレクトリに移動する

    手元にない場合は、次のコマンドで取得して移動します。

    ```bash
    git clone https://github.com/kitsunetrail/kestrelynx.git
    cd kestrelynx
    ```

2. `deploy/kubernetes/work-offline/`のマニフェストを次の順で適用する

    `deploy/kubernetes/work/`の値を変えた場合は、適用前に[`work-offline/`のマニフェストに書く値](remediation-removal.md#work-offline-values)を確認し、マニフェストを編集してください。

    ```bash
    kubectl apply -f deploy/kubernetes/work-offline/00-namespace.yaml
    kubectl apply -f deploy/kubernetes/work-offline/30-resourcequota.yaml
    kubectl apply -f deploy/kubernetes/work-offline/40-networkpolicy.yaml
    kubectl apply -f deploy/kubernetes/work-offline/52-policy-params.yaml
    kubectl apply -f deploy/kubernetes/work-offline/51-validatingadmissionpolicybinding.yaml
    kubectl apply -f deploy/kubernetes/work-offline/10-rbac.yaml
    ```

3. 作業用のディレクトリに戻り、`config.yml`の既存の設定に、次の例で`# 追加`を付けた2行を加える

    ```yaml
    runtime:
      enabled: true
    remediation:
      enabled: true
      github:
        token: example-token  # Contents と Pull requests: Read and write（再ビルドも使う場合は Actions も Read and write）
      worker:
        kubernetes:
          namespace: kestrelynx-work  # 作業用Podの準備で指定した値
      mappings:
        - workload: deployment/example/web/app
          repository: example/application
          base_branch: main
          manifest:
            path: apps/web.yaml
          dockerfile:
            path: docker/Dockerfile
          rebuild_workflow: build.yml  # 再ビルドを使う場合だけ
          dependencies:
            directory: .
      pull_requests:
        enabled: true
      package_removal:  # 追加
        enabled: true  # 追加
    ```

    残すパッケージ（`keep`）や観測日数の指定は、[パッケージの削除PRの設定](remediation-removal.md#removal-settings)を参照してください。

4. 作業用のディレクトリで次のコマンドを実行して変更を反映する

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

5. SensorがeBPFでイベントを観測できていることを確認する

    Slackのスキャン通知に[Sensorの警告](slack-warnings-display.md#sensor-warnings)が出ていないこと、またはWebhookの[`runtime.events_status`](webhook-runtime-reference.md#sensor-fields)が`ok`であることを確認してください。

    SlackやWebhookでスキャン通知を受け取っていない場合は、次のコマンドで各ノードのSensorのPodのログを表示し、直近の起動時に`eBPF event collection unavailable`が出ていないことを確認してください。

    ```bash
    kubectl logs -n kestrelynx-runtime -l app.kubernetes.io/name=kestrelynx-sensor -c sensor --tail=-1 --prefix
    ```

6. Sensorの導入前から動いている対象のコンテナを、Sensorの稼働中に作り直す

対象のすべてのコンテナで起動時から`observation_days`日（既定7日）の観測が続くと、それ以降のスキャンで初めて削除候補が出ます。

PRが作成されたら、[PRをマージする前の確認](remediation-removal.md#removal-before-merge)に従ってください。

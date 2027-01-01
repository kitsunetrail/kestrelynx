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
    - `ghcr.io`の場合は`password`に`read:packages`スコープのpersonal access token (classic)を指定する（fine-grained tokenは使えない）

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

## GitHub App連携で修正を有効にする {#kubernetes-github-app}

この章では、GitHub Appを登録して修正計画と修正PRを有効にし、続けて再ビルドを設定します。
修正先が自動で決まらなかった場合や、GitHub Appを使わない場合は、次の章の[手動の設定で修正を有効にする](#kubernetes-manual)の手順を使ってください。

### 修正計画と修正PRを有効にする {#kubernetes-fix-plans}

GitHub Appを登録すると、`config.yml`の編集もKestreLynxの再起動もなしに、次のスキャンから修正計画と修正PRが有効になります。

リポジトリの所有者のアカウントでGitHubにサインインしたブラウザを用意してください。
所有者が組織の場合は、その組織のオーナーのアカウントでサインインしてください。

次の4つの操作でGitHub Appを登録します。

1. 起動方法に合うコマンドの`<所有者>`を、稼働中のコンテナのソースがあるリポジトリを所有するユーザー名または組織名に置き換えて実行する

    クラスタ内で実行している場合は、次のコマンドを実行します。

    ```bash
    kubectl exec -it -n kestrelynx deployment/kestrelynx -- kestrelynx github register <所有者>
    ```

    クラスタの外から`docker run`で起動した場合は、Dockerホストで次のコマンドを実行します。

    ```bash
    docker exec -it kestrelynx kestrelynx github register <所有者>
    ```

2. コマンドが表示したURLをブラウザで開き、GitHubの画面で「Create GitHub App」を押す
3. 続けて表示されるページの1行の文字列をコピーし、コマンドに貼り付けてEnterキーで送信する
4. コマンドが表示したインストール用のリンクを開き、KestreLynxに扱わせるリポジトリ（イメージをビルドするリポジトリと、マニフェストを置いているリポジトリ）を選んでインストールする

登録をやり直す場合、別のアカウントでサインインしていた場合、所有者が複数ある場合（所有者ごとにコマンドを実行）は、[GitHub Appを登録する](remediation-setup.md#register-github-app)を参照してください。

登録が成功すると、コマンドの出力の末尾付近に、次のスキャンから有効になる機能が表示されます。
既定の設定では、次のように表示されます。

```text
From the next cycle, KestreLynx makes fix plans and opens pull requests. No change of the configuration file and no restart is needed.
```

KestreLynxは、`remediation.mappings`に書かれていない稼働中のワークロードの修正先を、アプリをインストールしたリポジトリから自動で決めます。
登録後に始まる最初のスキャンで、修正先の判定を開始します。

次のスキャンを待たずに修正先を確認したい場合は、KestreLynxを再起動し、起動時のスキャンを実行します。

クラスタ内で実行している場合は、次のコマンドで再起動します。

```bash
kubectl rollout restart -n kestrelynx deployment/kestrelynx
```

クラスタの外から`docker run`で起動した場合は、Dockerホストで次のコマンドを実行します。

```bash
docker restart kestrelynx
```

スキャンが終わったら、ワークロードごとの修正先をログで確認します。

クラスタ内で実行している場合は、次のコマンドで確認します。

```bash
kubectl logs -n kestrelynx deployment/kestrelynx | grep "automatic fix target"
```

クラスタの外から実行している場合は、Dockerホストで次のコマンドを実行します。

```bash
docker logs kestrelynx 2>&1 | grep "automatic fix target"
```

次の出力例の1行目は修正先が決まったワークロード、2行目は決まらなかったワークロードのログです。

```text
time=2026-06-01T09:02:15.123Z level=INFO msg="automatic fix target" workload=deployment/example/web/app built_from="example-org/web@main Dockerfile docker/Dockerfile, dependencies in . (node)" deployed_from="example-org/infra@main manifest apps/web.yaml"
time=2026-06-01T09:02:15.123Z level=INFO msg="automatic fix target: not decided, write a mapping for the workload in remediation.mappings to set one" workload=deployment/example/worker/app no_build_source="no workflow of an installed repository pushes its image name with docker/build-push-action" no_deploying_file="no manifest of an installed repository defines the workload with its container"
```

ログの行の読み方は[修正先の決まり方](remediation-setup.md#automatic-targets)を参照してください。

PRの状態は、通知の[「Pull Request」の行](remediation-results.md#slack-fields)で確認してください。

次の場合だけ、追加の設定をします。

| 場合 | 行うこと |
| --- | --- |
| 修正先が決まらなかったワークロードがある | [修正先を手動で設定する](#kubernetes-manual-targets) |
| PRを作らず修正計画だけにする | `remediation.pull_requests.enabled: false`を設定して再起動する |
| 複数のホストで動かす | 同じリポジトリをインストール先に選ぶのは1つのホストだけにする |
| GitHub Appの代わりにtokenを使う | [GitHub Appの代わりにtokenを使う](#kubernetes-token) |
| Kustomizeの`images`やHelmのvaluesでイメージタグを管理している | `remediation.mappings`に対応付けを書いて再起動する |
| npm・pnpm・pip・uv・Go・Gradle・Rust・Ruby・PHPの更新PRを使う | 作業用Podを準備する |

複数のホストでの設定は[PR作成の前提と注意](remediation-setup.md#enable-pr-creation)を参照してください。

KustomizeとHelmの設定例は[Kubernetesのイメージタグ更新の準備](remediation-setup-kubernetes-tags.md)を参照してください。
言語パッケージの更新には[作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates)が必要です。

### `config.yml`を変えた場合の反映 {#kubernetes-apply-config}

クラスタ内では、作業用のディレクトリで次のコマンドを実行し、Secretを更新して本体のPodを再起動します。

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

### 再ビルドを設定する {#kubernetes-rebuilds}

再ビルドだけで所見が解消する見込みのイメージについて、GitHub Actionsのworkflowを起動できるようにします。

1. 対象リポジトリのビルド用workflowに、手動で起動する方法と`no_cache`の入力を追加する

    ```yaml
    on:  # 既存の起動方法は残す
      workflow_dispatch:  # 追加
        inputs:  # 追加
          no_cache:  # 追加
            type: boolean  # 追加
            required: false  # 追加
            default: false  # 追加
    ```

    [必須の入力](remediation-setup-rebuild.md#configure-workflow-dispatch)を確認してください。

2. ベースイメージを取り直し、`no_cache`が`true`のときにキャッシュを使わないように、`docker/build-push-action`のビルド手順に次の設定を追加する

    ```yaml
    with:
      pull: true  # 追加
      no-cache: ${{ inputs.no_cache == true }}  # 追加
    ```

    `docker build`を使うworkflowは自動では見つかりません。
    [手書きの対応付けでworkflowを指定](#kubernetes-rebuild-mapping)してください。

3. 編集したworkflowのファイルをリポジトリの既定のブランチにコミットする

4. 自動で決まった修正先で再ビルドを起動するために、`config.yml`に次の設定を追加する

    ```yaml
    remediation:
      rebuild:
        enabled: true  # 自動で見つけたビルド用のworkflowのうち、準備が済んだものを起動する
    ```

    `remediation.rebuild.enabled: true`をすでに設定している場合は、手順4と5は不要です。
    あとから準備したworkflowも次のスキャンから対象になります。

    起動するとworkflow全体が動き、デプロイまで行うworkflowではデプロイまで進みます。

    手書きの対応付けを使っているワークロードでは、[Dockerfileの対応付けに`rebuild_workflow`を追加](#kubernetes-rebuild-mapping)してください。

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

6. 次のスキャンの後に、次のコマンドでログの`automatic fix target`の行に`rebuilt by`が出ることを確認する

    クラスタ内で実行している場合は、次のコマンドで確認します。

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "automatic fix target"
    ```

    クラスタの外から実行している場合は、Dockerホストで次のコマンドを実行します。

    ```bash
    docker logs kestrelynx 2>&1 | grep "automatic fix target"
    ```

    `not rebuilt by`が出た場合は[workflowの準備の確認](remediation-setup-rebuild.md#check-rebuild-workflow)を参照してください。

7. 対象の所見があるスキャンの後に、Slackの通知の`再ビルド: CI の`で始まる行を確認する

    汎用Webhookでは[再ビルドのフィールド](webhook-remediation-rebuild-reference.md)を確認してください。
    [通知先を設定しない場合](configuration-notifications.md#no-notify-destination)は、クラスタ内では`kubectl logs -n kestrelynx deployment/kestrelynx -f`、クラスタの外では`docker logs -f kestrelynx`を実行し、`rebuild request`と`rebuild problem`の行を確認してください。

    結果の読み方は[workflowの起動と確認の結果](remediation-update-results.md#workflow-results)を参照してください。
    workflowが起動しない場合は[workflowが起動しない場合の確認](remediation-troubleshooting.md#check-missing-rebuild)を参照してください。

## 手動の設定で修正を有効にする {#kubernetes-manual}

この章では`config.yml`にGitHubのtoken、修正先の対応付け、再ビルドのworkflowを書く手順を説明します。

### GitHub Appの代わりにtokenを使う {#kubernetes-token}

GitHub Appを登録しない場合は、`config.yml`にGitHubのtokenを書いて修正PRを有効にします。

1. 対象リポジトリに限定したfine-grained tokenを用意する

    必要な権限は[tokenを使う](remediation-setup.md#use-github-token)の表を参照してください。

2. tokenを実際の値に変更し、`config.yml`に次の設定を追加して修正PRを有効にする

    ```yaml
    remediation:  # 修正計画と修正PRの設定
      github:  # GitHubの認証情報
        token: example-token  # 手順1で用意したtoken
      pull_requests:  # 修正PRの設定
        enabled: true  # 修正PRの有効化
    ```

    対象リポジトリの所有者が複数ある場合のtokenの書き方は[tokenを使う](remediation-setup.md#use-github-token)を参照してください。
    修正PRを作らず修正計画だけにする場合は、`pull_requests.enabled`の設定（2行）の代わりに、`remediation`直下に`enabled: true`（`remediation.enabled`）を指定してください。

    tokenを含む設定ファイルは所有者だけが読めるようにし、リポジトリへのコミット対象から外してください。

3. [修正先を手動で設定する](#kubernetes-manual-targets)の手順に従って、対象のワークロードすべての対応付けを追加し、変更を反映する

4. 起動ログの`fix plan enabled`の行に`pull_requests=true`が出ることを確認する

    クラスタ内で実行している場合は、次のコマンドで確認してください。

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "fix plan enabled"
    ```

    クラスタの外から実行している場合は、Dockerホストで次のコマンドを実行してください。

    ```bash
    docker logs kestrelynx 2>&1 | grep "fix plan enabled"
    ```

    手順2で修正PRを作らず修正計画だけにした場合は、同じ行に`pull_requests=false`が出ます。

### 修正先を手動で設定する {#kubernetes-manual-targets}

`remediation.mappings`に、ワークロードごとの修正先（リポジトリ、ブランチ、ファイルの場所）を書きます。
GitHub Appを登録した場合は修正先が自動で決まらなかったワークロードに、GitHub Appの代わりにtokenを使う場合は対象のワークロードすべてに対応付けを書きます。

手書きの対応付けがあるワークロードでは、対応付けに書いたファイルだけが修正先になります。

1. 起動ログの`running workload`の行で、対応付けを書くワークロードの`workload=`の値を確認する

    クラスタ内で実行している場合は、次のコマンドで確認してください。

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "running workload"
    ```

    クラスタの外から実行している場合は、Dockerホストで次のコマンドを実行してください。

    ```bash
    docker logs kestrelynx 2>&1 | grep "running workload"
    ```

    GitHub Appを登録している場合は、`automatic fix target: not decided`の行で修正先が決まらなかったワークロードを確認できます。

    クラスタ内で実行している場合は、次のコマンドで確認してください。

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "automatic fix target: not decided"
    ```

    クラスタの外から実行している場合は、Dockerホストで次のコマンドを実行してください。

    ```bash
    docker logs kestrelynx 2>&1 | grep "automatic fix target: not decided"
    ```

    修正先が決まらなかった理由の読み方は[修正先が自動で決まらない場合の確認](remediation-troubleshooting.md#check-automatic-target)を参照してください。

2. `config.yml`に対応付けを追加し、リポジトリ、ブランチ、ファイルの場所を実際の値に変更する

    ```yaml
    remediation:  # 修正計画と修正PRの設定
      mappings:  # ワークロードとファイルの対応付け
        - workload: deployment/example/web/app  # 手順1で確認したworkload=の値
          repository: example/application  # 対象ファイルのあるリポジトリ
          base_branch: main  # 修正PRの宛先のブランチ
          manifest:  # マニフェストのイメージタグの更新
            path: apps/web.yaml  # リポジトリのルートからのパス
          dockerfile:  # ベースイメージの更新
            path: docker/Dockerfile  # リポジトリのルートからのパス
          dependencies:  # 言語パッケージの更新
            directory: .  # 依存ファイルのあるディレクトリ
    ```

    更新したいファイルの指定だけを残してください。
    キーの一覧は[Kubernetesの対応付け](configuration-remediation.md#remediation-mappings-kubernetes)、依存ファイルのディレクトリの決め方は[ソースの対応付け](remediation-setup.md#map-source)を参照してください。

    Kustomizeの`images`やHelmのvaluesでイメージタグを管理している場合は、[Kubernetesのイメージタグ更新の準備](remediation-setup-kubernetes-tags.md)の例を使ってください。

3. [`config.yml`を変えた場合の反映](#kubernetes-apply-config)のコマンドで変更を反映する

4. 起動ログの`fix plan enabled`の行で、`mappings`の値が設定した対応付けの件数と一致することを確認する

    クラスタ内で実行している場合は、次のコマンドで確認してください。

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "fix plan enabled"
    ```

    クラスタの外から実行している場合は、Dockerホストで次のコマンドを実行してください。

    ```bash
    docker logs kestrelynx 2>&1 | grep "fix plan enabled"
    ```

### 再ビルドのworkflowを手動で指定する {#kubernetes-rebuild-mapping}

手書きの対応付けを使っている場合や、workflowで`docker build`を使っている場合は、再ビルドを起動するために、対象のワークロードの対応付けにworkflowのファイル名を書きます。
手書きの対応付けでは、`remediation.rebuild.enabled`の設定は不要です。

1. workflowのファイルを対応付けの`base_branch`に置き、手動で起動する方法（`workflow_dispatch`）を追加する

    `no_cache`の入力が必要なのはビルドキャッシュを使う場合だけです。
    `base_branch`がリポジトリの既定のブランチと異なる場合は、既定のブランチにも同じworkflowのファイルが必要です。

    詳細は[キャッシュを使わずにビルドできるようにする](remediation-setup-rebuild.md#configure-rebuild-no-cache)を参照してください。

2. `config.yml`の対応付けで、`dockerfile`と同じ項目に`rebuild_workflow`を追加する

    ```yaml
    remediation:  # 修正計画と修正PRの設定
      mappings:  # ワークロードとファイルの対応付け
        - workload: deployment/example/web/app  # ログのworkload=の値
          repository: example/application  # Dockerfileとworkflowのあるリポジトリ
          base_branch: main  # workflowを起動するブランチ
          manifest:  # マニフェストのイメージタグの更新
            path: apps/web.yaml  # リポジトリのルートからのパス
          dockerfile:  # ビルドに使うDockerfile
            path: docker/Dockerfile  # リポジトリのルートからのパス
          rebuild_workflow: build.yml  # 追加
          dependencies:  # 言語パッケージの更新
            directory: .  # 依存ファイルのあるディレクトリ
    ```

    ファイル名の制限は[再ビルドを起動するworkflow](configuration-remediation.md#remediation-rebuild-workflow)を参照してください。

3. [`config.yml`を変えた場合の反映](#kubernetes-apply-config)のコマンドで変更を反映する

4. 対象の所見があるスキャンの後に、Slackの通知の`再ビルド: CI の`で始まる行を確認する

    結果の読み方は[workflowの起動と確認の結果](remediation-update-results.md#workflow-results)を参照してください。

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

先に[Sensor](#kubernetes-runtime)を有効にし、[GitHub Appを登録](#kubernetes-fix-plans)してください。
詳しい条件は[対象と前提](remediation-removal.md#removal-requirements)を参照してください。

次の手順で作業用Podを準備し、パッケージの削除PRを有効にします。

1. 作業用Podの[導入条件](remediation-setup-work-pods.md#work-pod-requirements)を確認する

2. 次のコマンドで作業用Podのマニフェストを適用する

    ```bash
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-work.yaml
    ```

    言語パッケージの更新のために適用済みの場合は、この手順は不要です。

    名前・イメージのリポジトリ・アーキテクチャ（配布時は`amd64`）・アドレス範囲を配置先に合わせて変える場合は、[マニフェストの値を変える場合](remediation-setup-work-pods.md#work-pod-manifests)に従って編集してから適用してください。

3. 次のコマンドでapkで削除を試算するPodのマニフェストを適用する

    ```bash
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-work-offline.yaml
    ```

    手順2の`kubernetes-work.yaml`で配布時の値を変えた場合は、[`kubernetes-work-offline.yaml`に書く値](remediation-removal.md#work-offline-values)に従って編集してから適用してください。

4. 次の例で`# 追加`を付けた行のうち、作業用のディレクトリの`config.yml`にまだない行だけを加える

    ```yaml
    runtime:
      enabled: true
    remediation:  # 追加（すでにある場合は重ねて書かず、その下に足りない行だけを追加）
      worker:  # 追加（同上）
        kubernetes:  # 追加（同上）
          namespace: kestrelynx-work  # 追加（手順2で適用した作業用namespaceの名前）
      package_removal:  # 追加
        enabled: true  # 追加（falseの場合はtrueに変更）
    ```

    同じキーを2回書くと、KestreLynxは`config.yml`を読み込めず、起動しません。

    作業用ServiceAccount名やPriorityClass名を変えた場合は、[設定](remediation-setup-work-pods.md#work-pod-config)に従って`config.yml`の値もそろえてください。

    残すパッケージ（`keep`）や観測日数の指定は、[パッケージの削除PRの設定](remediation-removal.md#removal-settings)を参照してください。

5. 作業用のディレクトリで次のコマンドを実行して変更を反映する

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

6. SensorがeBPFでイベントを観測できていることを確認する

    Slackのスキャン通知に[Sensorの警告](slack-warnings-display.md#sensor-warnings)が出ていないこと、またはWebhookの[`runtime.events_status`](webhook-runtime-reference.md#sensor-fields)が`ok`であることを確認してください。

    SlackやWebhookでスキャン通知を受け取っていない場合は、次のコマンドで各ノードのSensorのPodのログを表示し、直近の起動時に`eBPF event collection unavailable`が出ていないことを確認してください。

    ```bash
    kubectl logs -n kestrelynx-runtime -l app.kubernetes.io/name=kestrelynx-sensor -c sensor --tail=-1 --prefix
    ```

7. Sensorの導入前から動いている対象のコンテナを、Sensorの稼働中に作り直す

対象のすべてのコンテナで起動時から`observation_days`日（既定7日）の観測が続くと、それ以降のスキャンで初めて削除候補が出ます。

PRが作成されたら、[PRをマージする前の確認](remediation-removal.md#removal-before-merge)に従ってください。

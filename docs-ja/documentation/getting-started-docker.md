---
description: "DockerでKestreLynxを起動し、スキャン結果の通知を受け取る手順を説明します。修正計画と修正PRの有効化、再ビルドの設定、Sensorの導入、パッケージの削除PRの有効化も扱います。"
---

# Dockerでのセットアップ

`docker run`でKestreLynxを起動し、通知、修正計画、修正PR、再ビルド、Sensor、パッケージの削除PRを設定します。
先に[必要なもの](getting-started.md#requirements)を確認してください。

## 起動して通知を受け取る {#docker-start}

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

    Slack Incoming Webhookを使わない場合は、通知先に応じて次のように設定します。

    - Slack以外の通知先を使う場合は、[通知先の設定](configuration-notifications.md#notify-destinations)を参照する
    - [通知先を設定しない場合](configuration-notifications.md#no-notify-destination)は、空の`config.yml`を作成する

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

    `kestrelynx-state`ボリュームがスキャン履歴と脅威情報フィードのキャッシュを保持するため、このボリュームを削除しないでください。

4. [起動の確認](getting-started.md#verify-start)に従ってログを確認する

## 修正計画を有効にする {#docker-fix-plans}

配布イメージの更新候補だけを調べる場合は、`config.yml`に次の設定を加え、手順3に進んでください。

```yaml
remediation:
  enabled: true
```

Dockerfileのベースイメージや言語パッケージも調べる場合は、対象のコンテナをGitHub上のファイルに対応付けます。

1. 起動ログの`running workload`の行で、対象コンテナの`workload=`の値を確認する

    ```bash
    docker logs kestrelynx 2>&1 | grep "running workload"
    ```

    監視対象がComposeのサービスなら`compose/<project>/<service>`、`docker run`で起動したコンテナなら`container/<名前>`を使います。

2. `config.yml`に[ソースの対応付け](remediation-setup.md#map-source)を加え、リポジトリ、ブランチ、ファイルの場所を実際の値に置き換える

    ```yaml
    remediation:
      enabled: true
      # github:  # 非公開リポジトリの場合だけ
      #   token: example-token  # Contents: Read
      mappings:
        - workload: container/example-api  # 手順1で確認した値
          repository: example/application
          base_branch: main
          dockerfile:  # ベースイメージ
            path: Dockerfile
          dependencies:  # 言語パッケージ
            directory: .
    ```

    非公開リポジトリの場合は、`github`と`token`の行頭の`# `を外し、`example-token`を[GitHubアクセスの準備](remediation-setup.md#prepare-github-access)で用意したtokenに置き換えてください。

    `docker run`で起動した配布イメージについては、起動時のイメージタグを変更するPRは作りません。

3. 非公開イメージを使う場合は、`config.yml`のトップレベルに[レジストリの認証情報](remediation-setup.md#configure-registry-auth)を追加する

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "REPLACE_WITH_REGISTRY_READ_TOKEN"
    ```

    ホスト名と認証情報を実際の値に置き換えてください。

4. 次のコマンドで変更を反映する

    ```bash
    docker restart kestrelynx
    ```

5. `docker logs -f kestrelynx`を実行し、`fix plan enabled`に`pull_requests=false`が出て`mappings`が設定した対応付けの件数と一致することと、スキャン後に`fix plan built`が出ることを確認する

    `fix plan built`の候補数（`update_candidate`・`dependency_update_candidates`・`dockerfile_update_candidates`）がすべて0でも、修正計画が無効という意味ではありません。

    対象のイメージと更新候補は[通知](remediation-results.md#slack-fields)で、通知先を設定していない場合は[`plan.json`](remediation-pr-logic.md#stored-records)で確認してください。
    対応付けを設定した場合は、`config.yml`でワークロードと更新先のファイルも確認してください。

## 修正PRを有効にする {#docker-pull-requests}

同じアプリケーションのコンテナを作り直すときは、`docker run --name`で同じ名前を指定してください。
名前を別のアプリケーションに使い回すと、そのアプリケーションの所見に基づくPRが、設定に残ったリポジトリに作られることがあります。

複数ホストで動かす場合は、[PR作成の前提と注意](remediation-setup.md#enable-pr-creation)に従い、同じファイルを更新するPRの作成を1つのインスタンスに任せてください。

修正計画で更新対象を確認してから、対応付けたリポジトリへのPR作成を有効にします。

1. `config.yml`で修正計画の対応付けを残し、次のように修正PRを有効にする

    ```yaml
    remediation:
      enabled: true
      github:  # 未設定なら追加、設定済みならtokenの権限を変更
        token: example-token  # Contents と Pull requests: Read and write
      mappings:
        - workload: container/example-api
          repository: example/application
          base_branch: main
          dockerfile:
            path: Dockerfile
          dependencies:
            directory: .
      pull_requests:  # 追加
        enabled: true  # 追加
    ```

    `example-token`を[GitHubアクセスの準備](remediation-setup.md#prepare-github-access)で用意したtokenに置き換えてください。
    再ビルドも使う場合は、Contents・Pull requests・ActionsのすべてにRead and writeの権限が必要です。

2. 次のコマンドで変更を反映する

    ```bash
    docker restart kestrelynx
    ```

3. `docker logs -f kestrelynx`を実行し、`fix plan enabled`に`pull_requests=true`が出ることを確認する

    次の通知の[「Pull Request」の行](remediation-results.md#slack-fields)でPRの状態を確認してください。

## 再ビルドを設定する {#docker-rebuilds}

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
      mappings:
        - workload: container/example-api
          repository: example/application
          base_branch: main
          dockerfile:
            path: Dockerfile  # workflowが使うDockerfile
          rebuild_workflow: build.yml  # 追加（.github/workflows/直下のファイル名）
          dependencies:
            directory: .
    ```

    `example-token`を[GitHubアクセスの準備](remediation-setup.md#prepare-github-access)で用意したtokenに置き換えてください。
    修正PRも使う場合は、[修正PRの設定](#docker-pull-requests)の`pull_requests`と両方の機能に必要なtokenの権限を残してください。

5. 次のコマンドで変更を反映する

    ```bash
    docker restart kestrelynx
    ```

6. 対象の所見があるスキャンの後に、Slackの通知の`再ビルド: CI の`で始まる行を確認する

    汎用Webhookでは[再ビルドのフィールド](webhook-remediation-rebuild-reference.md)を確認してください。
    [通知先を設定しない場合](configuration-notifications.md#no-notify-destination)は、`docker logs -f kestrelynx`で`rebuild request`と`rebuild problem`の行を確認してください。

    結果の読み方は[workflowの起動と確認の結果](remediation-update-results.md#workflow-results)を参照してください。
    workflowが起動しない場合は[workflowが起動しない場合の確認](remediation-troubleshooting.md#check-missing-rebuild)を参照してください。

## 稼働時の使用状況を有効にする {#docker-runtime}

[Sensor（稼働時の使用状況）](runtime-usage.md)は実験的な機能です。
稼働中のプログラムが使っているパッケージを観測し、SlackとWebhookの通知に使用状況を表示します。

cgroup v2を使うDockerホストが必要です（詳細は[稼働時の使用状況](runtime-usage.md)を参照）。

本体を再起動すると、本体がSensorのコンテナを作成して起動します。

1. `config.yml`に次の設定を追加する

    ```yaml
    runtime:  # 追加
      enabled: true  # 追加
    ```

2. 次のコマンドで変更を反映する

    ```bash
    docker restart kestrelynx
    ```

3. `docker ps`を実行し、`kestrelynx-sensor`の`STATUS`が`Up`で始まることを確認する

    Slackでスキャン通知を受け取ったら、[Sensorの警告](slack-warnings-display.md#sensor-warnings)が出ていないことを確認してください。
    Webhookで受け取ったら、[`runtime.sensor_status`](webhook-runtime-reference.md#sensor-fields)が`ok`であることを確認してください。

## パッケージの削除PRを有効にする {#docker-removal}

脆弱性のあるapkパッケージのうち、Sensorが使用を確認しなかったものをイメージから削除する命令をDockerfileに追加するPRを作成します。
対象は、apkを使い、Trivyが`alpine`・`wolfi`・`chainguard`と報告するイメージです。

先に[Sensor](#docker-runtime)と[修正PR](#docker-pull-requests)を有効にし、ワークロードをDockerfileに対応付けてください。
詳細は[対象と前提](remediation-removal.md#removal-requirements)を参照してください。

1. `config.yml`の既存の設定に、次の例で`# 追加`を付けた2行を加える

    ```yaml
    runtime:
      enabled: true
    remediation:
      enabled: true
      github:
        token: example-token  # Contents と Pull requests: Read and write（再ビルドも使う場合は Actions も Read and write）
      mappings:
        - workload: container/example-api
          repository: example/application
          base_branch: main
          dockerfile:
            path: Dockerfile
          rebuild_workflow: build.yml  # 再ビルドを使う場合だけ
          dependencies:
            directory: .
      pull_requests:
        enabled: true
      package_removal:  # 追加
        enabled: true  # 追加
    ```

    残すパッケージ（`keep`）や観測日数の指定は、[パッケージの削除PRの設定](remediation-removal.md#removal-settings)を参照してください。

2. 次のコマンドで変更を反映する

    ```bash
    docker restart kestrelynx
    ```

3. SensorがeBPFでイベントを観測できていることを確認する

    Slackのスキャン通知に[Sensorの警告](slack-warnings-display.md#sensor-warnings)が出ていないこと、またはWebhookの[`runtime.events_status`](webhook-runtime-reference.md#sensor-fields)が`ok`であることを確認してください。

    SlackやWebhookでスキャン通知を受け取っていない場合は、次のコマンドでSensorのログを表示し、直近の起動時に`eBPF event collection unavailable`が出ていないことを確認してください。

    ```bash
    docker logs kestrelynx-sensor
    ```

4. Sensorの導入前から動いている対象のコンテナを、Sensorの稼働中に作り直す

対象のすべてのコンテナで起動時から`observation_days`日（既定7日）の観測が続くと、それ以降のスキャンで初めて削除候補が出ます。

PRが作成されたら、[PRをマージする前の確認](remediation-removal.md#removal-before-merge)に従ってください。

---
description: "Docker ComposeでKestreLynxを起動し、スキャン結果の通知を受け取る手順を説明します。修正計画と修正PRの有効化、再ビルドの設定、Sensorの導入、パッケージの削除PRの有効化も扱います。"
---

# Docker Composeでのセットアップ

Docker ComposeでKestreLynxを起動し、通知、修正計画、修正PR、再ビルド、Sensor、パッケージの削除PRを設定します。
先に[必要なもの](getting-started.md#requirements)を確認してください。

## 起動して通知を受け取る {#compose-start}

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

    取得するファイルの内容は[GitHub上のdocker-compose.yml](https://github.com/kitsunetrail/kestrelynx/blob/main/docker-compose.yml)で確認できます。

3. 同じディレクトリに`config.yml`を作成し、`slack_webhook_url`に通知先のWebhook URLを設定する

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    Slack Incoming Webhookを使わない場合は、通知先に応じて次のように設定します。

    - Slack以外の通知先を使う場合は、[通知先の設定](configuration-notifications.md#notify-destinations)を参照する
    - [通知先を設定しない場合](configuration-notifications.md#no-notify-destination)は、空の`config.yml`を作成する

4. 次のコマンドでKestreLynxを起動し、ログを表示する

    ```bash
    docker compose up -d
    docker compose logs -f
    ```

    `kestrelynx-state`ボリュームがスキャン履歴と脅威情報フィードのキャッシュを保持するため、このボリュームを削除しないでください。

5. [起動の確認](getting-started.md#verify-start)に従ってログを確認する

## 非公開イメージの認証を設定する {#compose-registry-auth}

監視対象に非公開イメージがある場合は、修正計画でそのイメージを読み取るための認証情報を`config.yml`のトップレベルの`registries`に設定します。

1. 次の例のホスト名と認証情報を実際の値に置き換え、`config.yml`のトップレベルに`registries`を追加する

    ```yaml
    registries:  # イメージレジストリの認証情報
      - host: registry.example.com  # レジストリのホスト名
        username: example-puller  # ユーザー名
        password: "example-read-token"  # パスワードまたはtoken
    ```

    Docker Hubでは、`host: docker.io`と`token_hosts: [auth.docker.io]`を指定してください。
    `ghcr.io`ではfine-grained tokenは使えないため、`password`に`read:packages`スコープのpersonal access token (classic)を指定してください。

    各キーの説明は[イメージレジストリの認証](configuration.md#registries)を参照してください。

2. `docker-compose.yml`のあるディレクトリで次のコマンドを実行して変更を反映する

    ```bash
    docker compose restart
    ```

## GitHub App連携で修正を有効にする {#compose-github-app}

この章では、GitHub Appを登録して修正計画と修正PRを有効にし、続けて再ビルドを設定します。
修正先が自動で決まらなかった場合や、GitHub Appを使わない場合は、次の章の[手動の設定で修正を有効にする](#compose-manual)の手順を使ってください。

### 修正計画と修正PRを有効にする {#compose-fix-plans}

GitHub Appを登録すると、`config.yml`の編集もKestreLynxの再起動もなしに、次のスキャンから修正計画と修正PRが有効になります。

リポジトリの所有者のアカウントでGitHubにサインインしたブラウザを用意してください。
所有者が組織の場合は、その組織のオーナーのアカウントでサインインしてください。

次の4つの操作でGitHub Appを登録します。

1. `docker-compose.yml`のあるディレクトリで、次のコマンドの`<所有者>`を、稼働中のコンテナのソースがあるリポジトリを所有するユーザー名または組織名に置き換えて実行する

    ```bash
    docker compose exec kestrelynx kestrelynx github register <所有者>
    ```

2. コマンドが表示したURLをブラウザで開き、GitHubの画面で「Create GitHub App」を押す
3. 続けて表示されるページの1行の文字列をコピーし、コマンドに貼り付けてEnterキーで送信する
4. コマンドが表示したインストール用のリンクを開き、KestreLynxに扱わせるリポジトリ（イメージをビルドするリポジトリと、Composeファイルを置いているリポジトリ）を選んでインストールする

登録をやり直す場合、別のアカウントでサインインしていた場合、所有者が複数ある場合（所有者ごとにコマンドを実行）は、[GitHub Appを登録する](remediation-setup.md#register-github-app)を参照してください。

登録が成功すると、コマンドの出力の末尾付近に、次のスキャンから有効になる機能が表示されます。
既定の設定では、次のように表示されます。

```text
From the next cycle, KestreLynx makes fix plans and opens pull requests. No change of the configuration file and no restart is needed.
```

KestreLynxは、`remediation.mappings`に書かれていない稼働中のワークロードの修正先を、アプリをインストールしたリポジトリから自動で決めます。
登録後に始まる最初のスキャンで、修正先の判定を開始します。

次のスキャンを待たずに修正先を確認したい場合は、`docker-compose.yml`のあるディレクトリで次のコマンドを実行してKestreLynxを再起動し、起動時のスキャンを実行します。

```bash
docker compose restart
```

スキャンが終わったら、次のコマンドでワークロードごとの修正先をログで確認します。

```bash
docker compose logs kestrelynx 2>&1 | grep "automatic fix target"
```

次の出力例の1行目は修正先が決まったワークロード、2行目は決まらなかったワークロードのログです。

```text
time=2026-06-01T09:02:15.123Z level=INFO msg="automatic fix target" workload=compose/shop/web built_from="example-org/web@main Dockerfile Dockerfile, dependencies in . (node)" deployed_from="example-org/infra@main Compose file docker-compose.yml, service web"
time=2026-06-01T09:02:15.123Z level=INFO msg="automatic fix target: not decided, write a mapping for the workload in remediation.mappings to set one" workload=compose/shop/worker no_build_source="no workflow of an installed repository pushes its image name with docker/build-push-action" no_deploying_file="no Compose file of an installed repository is at the place its containers name and defines the service with its image"
```

ログの行の読み方は[修正先の決まり方](remediation-setup.md#automatic-targets)を参照してください。

PRの状態は、通知の[「Pull Request」の行](remediation-results.md#slack-fields)で確認してください。

次の場合だけ、追加の設定をします。

| 場合 | 行うこと |
| --- | --- |
| 修正先が決まらなかったワークロードがある | [修正先を手動で設定する](#compose-manual-targets) |
| PRを作らず修正計画だけにする | `remediation.pull_requests.enabled: false`を設定して再起動する |
| 複数のホストで動かす | 同じリポジトリをインストール先に選ぶのは1つのホストだけにする |
| GitHub Appの代わりにtokenを使う | [GitHub Appの代わりにtokenを使う](#compose-token) |

複数のホストでの設定は[PR作成の前提と注意](remediation-setup.md#enable-pr-creation)を参照してください。

`config.yml`を変えた場合は、`docker-compose.yml`のあるディレクトリで次のコマンドを実行して変更を反映します。

```bash
docker compose restart
```

### 再ビルドを設定する {#compose-rebuilds}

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
    [手書きの対応付けでworkflowを指定](#compose-rebuild-mapping)してください。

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

    手書きの対応付けを使っているワークロードでは、[Dockerfileの対応付けに`rebuild_workflow`を追加](#compose-rebuild-mapping)してください。

5. `docker-compose.yml`のあるディレクトリで次のコマンドを実行して変更を反映する

    ```bash
    docker compose restart
    ```

6. 次のスキャンの後に、次のコマンドでログの`automatic fix target`の行に`rebuilt by`が出ることを確認する

    ```bash
    docker compose logs kestrelynx 2>&1 | grep "automatic fix target"
    ```

    `not rebuilt by`が出た場合は[workflowの準備の確認](remediation-setup-rebuild.md#check-rebuild-workflow)を参照してください。

7. 対象の所見があるスキャンの後に、Slackの通知の`再ビルド: CI の`で始まる行を確認する

    汎用Webhookでは[再ビルドのフィールド](webhook-remediation-rebuild-reference.md)を確認してください。
    [通知先を設定しない場合](configuration-notifications.md#no-notify-destination)は、`docker compose logs -f kestrelynx`で`rebuild request`と`rebuild problem`の行を確認してください。

    結果の読み方は[workflowの起動と確認の結果](remediation-update-results.md#workflow-results)を参照してください。
    workflowが起動しない場合は[workflowが起動しない場合の確認](remediation-troubleshooting.md#check-missing-rebuild)を参照してください。

## 手動の設定で修正を有効にする {#compose-manual}

この章では`config.yml`にGitHubのtoken、修正先の対応付け、再ビルドのworkflowを書く手順を説明します。

### GitHub Appの代わりにtokenを使う {#compose-token}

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

3. [修正先を手動で設定する](#compose-manual-targets)の手順に従って、対象のワークロードすべての対応付けを追加し、変更を反映する

4. 起動ログの`fix plan enabled`の行に`pull_requests=true`が出ることを確認する

    ```bash
    docker compose logs kestrelynx 2>&1 | grep "fix plan enabled"
    ```

    手順2で修正PRを作らず修正計画だけにした場合は、同じ行に`pull_requests=false`が出ます。

### 修正先を手動で設定する {#compose-manual-targets}

`remediation.mappings`に、ワークロードごとの修正先（リポジトリ、ブランチ、ファイルの場所）を書きます。
GitHub Appを登録した場合は修正先が自動で決まらなかったワークロードに、GitHub Appの代わりにtokenを使う場合は対象のワークロードすべてに対応付けを書きます。

手書きの対応付けがあるワークロードでは、対応付けに書いたファイルだけが修正先になります。

1. 起動ログの`running workload`の行で、対応付けを書くワークロードの`workload=`の値を確認する

    ```bash
    docker compose logs kestrelynx 2>&1 | grep "running workload"
    ```

    GitHub Appを登録している場合は、`automatic fix target: not decided`の行で修正先が決まらなかったワークロードを確認できます。

    ```bash
    docker compose logs kestrelynx 2>&1 | grep "automatic fix target: not decided"
    ```

    修正先が決まらなかった理由の読み方は[修正先が自動で決まらない場合の確認](remediation-troubleshooting.md#check-automatic-target)を参照してください。

2. `config.yml`に対応付けを追加し、リポジトリ、ブランチ、ファイルの場所を実際の値に変更する

    ```yaml
    remediation:  # 修正計画と修正PRの設定
      mappings:  # ワークロードとファイルの対応付け
        - workload: compose/shop/web  # 手順1で確認したworkload=の値
          repository: example/shop  # 対象ファイルのあるリポジトリ
          base_branch: main  # 修正PRの宛先のブランチ
          compose:  # Composeファイルのイメージタグの更新
            path: compose.yml  # リポジトリのルートからのパス
          dockerfile:  # ベースイメージの更新
            path: Dockerfile  # リポジトリのルートからのパス
          dependencies:  # 言語パッケージの更新
            directory: .  # 依存ファイルのあるディレクトリ
    ```

    更新したいファイルの指定だけを残してください。
    キーの一覧は[Composeの対応付け](configuration-remediation.md#remediation-mappings-compose)、依存ファイルのディレクトリの決め方は[ソースの対応付け](remediation-setup.md#map-source)を参照してください。

3. `docker-compose.yml`のあるディレクトリで次のコマンドを実行して変更を反映する

    ```bash
    docker compose restart
    ```

4. 起動ログの`fix plan enabled`の行で、`mappings`の値が設定した対応付けの件数と一致することを確認する

    ```bash
    docker compose logs kestrelynx 2>&1 | grep "fix plan enabled"
    ```

### 再ビルドのworkflowを手動で指定する {#compose-rebuild-mapping}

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
        - workload: compose/shop/web  # ログのworkload=の値
          repository: example/shop  # Dockerfileとworkflowのあるリポジトリ
          base_branch: main  # workflowを起動するブランチ
          compose:  # Composeファイルのイメージタグの更新
            path: compose.yml  # リポジトリのルートからのパス
          dockerfile:  # ビルドに使うDockerfile
            path: Dockerfile  # リポジトリのルートからのパス
          rebuild_workflow: build.yml  # 追加
          dependencies:  # 言語パッケージの更新
            directory: .  # 依存ファイルのあるディレクトリ
    ```

    Composeの`build`からDockerfileを特定できる場合も、`rebuild_workflow`と同じ項目に`dockerfile`を明示してください。
    ファイル名の制限は[再ビルドを起動するworkflow](configuration-remediation.md#remediation-rebuild-workflow)を参照してください。

3. `docker-compose.yml`のあるディレクトリで次のコマンドを実行して変更を反映する

    ```bash
    docker compose restart
    ```

4. 対象の所見があるスキャンの後に、Slackの通知の`再ビルド: CI の`で始まる行を確認する

    結果の読み方は[workflowの起動と確認の結果](remediation-update-results.md#workflow-results)を参照してください。

## 稼働時の使用状況を有効にする {#compose-runtime}

[Sensor（稼働時の使用状況）](runtime-usage.md)は実験的な機能です。
稼働中のプログラムが使っているパッケージを観測し、SlackとWebhookの通知に使用状況を表示します。

cgroup v2を使うDockerホストが必要です（詳細は[稼働時の使用状況](runtime-usage.md)を参照）。

本体を再起動すると、本体がSensorのコンテナを作成して起動します。

1. `config.yml`に次の設定を追加する

    ```yaml
    runtime:  # 追加
      enabled: true  # 追加
    ```

2. `docker-compose.yml`のあるディレクトリで次のコマンドを実行して変更を反映する

    ```bash
    docker compose restart
    ```

3. `docker ps`を実行し、`kestrelynx-sensor`の`STATUS`が`Up`で始まることを確認する

    Slackでスキャン通知を受け取ったら、[Sensorの警告](slack-warnings-display.md#sensor-warnings)が出ていないことを確認してください。
    Webhookで受け取ったら、[`runtime.sensor_status`](webhook-runtime-reference.md#sensor-fields)が`ok`であることを確認してください。

## パッケージの削除PRを有効にする {#compose-removal}

脆弱性のあるapkパッケージのうち、Sensorが使用を確認しなかったものをイメージから削除する命令をDockerfileに追加するPRを作成します。
対象は、apkを使い、Trivyが`alpine`・`wolfi`・`chainguard`と報告するイメージです。

先に[Sensor](#compose-runtime)を有効にし、[GitHub Appを登録](#compose-fix-plans)してください。
詳細は[対象と前提](remediation-removal.md#removal-requirements)を参照してください。

1. `config.yml`の既存の設定に、次の例で`# 追加`を付けた2行を加える

    ```yaml
    runtime:
      enabled: true
    remediation:  # この行がなければ追加
      package_removal:  # 追加
        enabled: true  # 追加
    ```

    残すパッケージ（`keep`）や観測日数の指定は、[パッケージの削除PRの設定](remediation-removal.md#removal-settings)を参照してください。

2. `docker-compose.yml`のあるディレクトリで次のコマンドを実行して変更を反映する

    ```bash
    docker compose restart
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

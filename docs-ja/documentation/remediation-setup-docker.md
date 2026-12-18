---
title: Dockerでの修正計画と修正PRの有効化
description: "Composeのサービスとdocker runで起動したコンテナを、ホスト側のconfig.ymlでGitHub上の更新対象ファイルに対応付けます。KestreLynxの修正計画の起動を確認してから修正PRを有効にします。"
---

# Dockerでの修正計画と修正PRの有効化

Composeのサービスと、`docker run`で起動したコンテナを対象に、修正計画と修正PRを有効にします。
先に[修正計画の有効化](remediation-setup.md#enable-fix-plans)の共通の準備を済ませてください。

配布イメージの候補だけを調べ、対応付けを設定しない場合は、ホスト側の`config.yml`に次の最小設定を統合します。

```yaml
remediation:
  enabled: true
```

[修正計画の起動確認](#verify-fix-plans)へ進みます。

対応付けを設定する場合は、監視対象の起動方法に合う節で設定し、[修正計画の起動確認](#verify-fix-plans)、[修正PRの有効化](#docker-enable-pull-requests)の順に進みます。

編集するのは、KestreLynxの配置ディレクトリにある、ホスト側の`config.yml`です。
[セットアップ手順](getting-started.md)で作成した`config.yml`は、コンテナ内の`/etc/kestrelynx/config.yml`にマウントされます。

このページで使う用語は[用語](index.md#terms)を参照してください。

## Composeのサービスの対応付け {#compose-mappings}

Composeのサービスを、更新するGitHubリポジトリ内のファイルに対応付けます。

### ワークロードキーの確認 {#identify-workload}

KestreLynxの起動ログには、稼働中のワークロードごとに`running workload`が1行出ます。同じComposeサービスのコンテナが複数あっても1行です。

```sh
docker logs kestrelynx 2>&1 | grep "running workload"
```

Composeのサービスでは、`workload=`の値が`compose/<project>/<service>`の形式で表示されます。

```text
level=INFO msg="running workload" workload=compose/example/web image=nginx:1.27.0
```

対象サービスの`workload=`の値を、そのまま`remediation.mappings[].workload`に写してください。この例では`compose/example/web`です。

### 対応付けの設定 {#compose-mapping-example}

更新するファイルは、共通の[ソースの対応付け](remediation-setup.md#map-source)で選んだ設定キーで指定します。

1. 次の例のワークロードキー、GitHubリポジトリ、ブランチ、対象ファイルを実際の値に置き換える
2. ホスト側の`config.yml`の通知先を保ち、更新するファイルに合わせて`remediation`を設定する

    Slackに通知し、Composeファイルのイメージタグを更新する場合の`config.yml`全体の例です。

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    remediation:
      enabled: true
      mappings:
        - workload: compose/example/web
          repository: example/deployment
          base_branch: main
          compose:
            path: compose.yml
    ```

    Composeファイル内のサービス名が`workload`の末尾のサービス名と異なる場合だけ、`compose.service`にファイル内の名前を指定してください。

    Composeで動かす自作アプリケーションのDockerfileと依存ファイルを更新する場合の例です。
    イメージタグの例に代えて、ホスト側の`config.yml`の`remediation`に次の設定を統合します。

    ```yaml
    remediation:
      enabled: true
      mappings:
        - workload: compose/example/web
          repository: example/application
          base_branch: main
          dockerfile:
            path: Dockerfile
          dependencies:
            directory: .
    ```

    [Composeの設定](configuration-remediation.md#remediation-mappings-compose)で対応付けたサービスの`build`からDockerfileを特定できる場合は、`dockerfile`の対応付けを省略できます。

設定キーと複数の対応付けの制約は[Composeの設定](configuration-remediation.md#remediation-mappings-compose)、有効化キーは[基本設定](configuration-remediation.md#remediation-basics)を参照してください。

## docker runのコンテナの対応付け {#docker-run-mappings}

Composeを使わずに起動したコンテナは、Dockerモードで名前から対応付けます。
配布イメージについては、起動時のイメージタグを変更するPRは作りません。

GitHub上のDockerfileや依存ファイルを更新する場合は、次の手順で設定します。

1. `docker logs kestrelynx 2>&1 | grep "running workload"`を実行し、対象コンテナの`workload=`の値（`container/<名前>`）を`remediation.mappings[].workload`に写す
2. ホスト側の`config.yml`の`remediation`に、次の設定を実際の値に置き換えて統合する

    `example-api`のDockerfileと依存ディレクトリを1つの項目で対応付ける例です。

    ```yaml
    remediation:
      enabled: true
      mappings:
        - workload: container/example-api
          repository: example/application
          base_branch: main
          dockerfile:
            path: Dockerfile
          dependencies:
            directory: .
    ```

    リポジトリやブランチが異なる場合は、同じ`workload`を指定した別の項目に分けてください。
    依存ディレクトリの準備は共通の[ソースの対応付け](remediation-setup.md#map-source)、名前と設定の制約は[docker runの設定](configuration-remediation.md#remediation-mappings-docker-run)を参照してください。

同じアプリケーションのコンテナを作り直すときは、`docker run --name`で同じ名前を指定してください。
KestreLynxは指定したリポジトリからコンテナが作られたことを確かめないため、名前を別のアプリケーションに使い回さないでください。

名前を使い回すと、別のアプリケーションの所見に基づくPRが、設定に残ったリポジトリに作られることがあります。
対象となる時点とイメージストアの制限は、[docker runのコンテナ](remediation-reference.md#docker-run-containers)を参照してください。

## 修正計画の起動確認 {#verify-fix-plans}

設定を反映し、修正計画が有効になって対象を処理したことを確認します。
次のコマンドは[セットアップ手順](getting-started.md)の構成を使います。

1. KestreLynx自身の起動方法に合わせて、コンテナを再起動する

    - Composeで起動している場合は、`docker-compose.yml`のあるディレクトリで次のコマンドを実行する

        ```sh
        docker compose restart
        ```

    - `docker run`で起動している場合は、次のコマンドを実行する

        ```sh
        docker restart kestrelynx
        ```

2. Composeでは`docker compose logs -f kestrelynx`、`docker run`では`docker logs -f kestrelynx`を実行する
3. 起動時の`fix plan enabled`で、`mappings`が設定した対応付けの件数、`pull_requests=false`であることを確認する
4. 起動後または次の予定時刻のスキャンで、対象イメージの`scanned image`と、修正計画の`fix plan built`を確認する

    候補数の`update_candidate`・`dependency_update_candidates`・`dockerfile_update_candidates`が0でも、計画が無効という意味ではありません。

5. 通知が届いたら、対象のワークロード、ソース、更新対象が意図したものか、[表示項目](remediation-results.md#slack-fields)と照らして確認する

起動に失敗した場合は、ログのエラーの文と[修正計画と修正PRの設定](configuration-remediation.md)を確認してください。
計画が見つからない場合は、[計画が出ない場合の確認](remediation-troubleshooting.md#check-missing-plan)へ進んでください。

## 修正PRの有効化 {#docker-enable-pull-requests}

修正PRの作成は、[修正計画の起動確認](#verify-fix-plans)を終え、共通の[PR作成の前提と注意](remediation-setup.md#enable-pr-creation)を確認してから、次の手順で有効にします。

1. ホスト側の`config.yml`で、既存の対応付け・認証情報・保存先を保持したまま、`remediation`を次の設定にする

    ```yaml
    remediation:
      enabled: true
      pull_requests:
        enabled: true
    ```

2. [修正計画の起動確認](#verify-fix-plans)の手順1に従い、KestreLynx自身の起動方法に合ったコマンドでコンテナを再起動する

3. Composeでは`docker compose logs -f kestrelynx`、`docker run`では`docker logs -f kestrelynx`を実行し、`fix plan enabled`に`pull_requests=true`が出ることを確認する

4. 次のサイクルの通知で、「Pull Request」と「更新」の行を[表示項目](remediation-results.md#slack-fields)と照らし合わせ、PRの状態と更新内容を確認する

npm・pnpm・pip・uv・Go・Gradle・Rust・Ruby・PHPの更新では、KestreLynxがDocker APIで作業用コンテナを作成・起動・削除します。
Mavenの更新では作業用コンテナを使いません。

Docker socketの`:ro`はAPI操作を制限しないため、配布のCompose構成を`:rw`へ変更する必要はありません。

Docker APIのプロキシを使う場合は、作業用コンテナの作成・起動・削除を許可してください。
PRが作られない場合は、[PRを作れない場合の確認](remediation-troubleshooting.md#check-missing-pr)を参照してください。

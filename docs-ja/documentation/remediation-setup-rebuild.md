---
title: 再ビルドの起動の有効化
description: "再ビルドだけで所見が解消する見込みのイメージについて、KestreLynxからGitHub Actionsを起動する手順を説明します。GitHub token、workflowの入力、Dockerfileの対応付けを設定します。"
---

# 再ビルドの起動の有効化

Docker・Compose・Kubernetesで使うイメージについて、修正計画を確認してから再ビルドの起動を有効にします。
修正PRは無効のままでも利用できます。

先に[修正計画の有効化](remediation-setup.md#enable-fix-plans)に従い、[Docker](remediation-setup-docker.md#verify-fix-plans)または[Kubernetes](remediation-setup-kubernetes.md#kubernetes-verify-plans)で修正計画の起動を確認しておいてください。

## workflowに起動の入口を追加する {#configure-workflow-dispatch}

対象のGitHubリポジトリにあるworkflowのファイルを編集し、KestreLynxから起動できるようにします。

1. 対応付けたリポジトリの`.github/workflows/`から、`base_branch`で対象のDockerfileを使ってイメージを作るworkflowのファイルを開く
2. 既存の`on`に`workflow_dispatch`を追加し、ほかの起動方法を残す

    起動の入口だけを追加する場合の例です。

    ```yaml
    on:
      workflow_dispatch:
    ```

3. `on.workflow_dispatch.inputs`で、`required: true`の入力のうち、KestreLynxから起動するときに省略してよいものだけを`required: false`に変更する

    KestreLynxは`no_cache`以外の入力を渡しません。
    省略できない入力がある場合は、その入力を必須のまま残し、再ビルド用に別のworkflowを用意してください。

4. workflowのビルド手順を編集し、同じタグのベースイメージに新しい内容があれば取り直すようにする

    `docker build`を使う場合は`--pull`を追加します。
    `docker/build-push-action`を使う場合は、既存のビルド手順の`with`に`pull: true`を追加します。

5. 編集したworkflowのファイルを`base_branch`にコミットする

    `base_branch`がリポジトリの既定のブランチと異なる場合は、既定のブランチにも同じworkflowのファイルを置きます。

## キャッシュを使わずにビルドできるようにする {#configure-rebuild-no-cache}

ビルドキャッシュを使うworkflowでは、DockerfileのOSパッケージの全件更新をやり直せるようにします。
ビルドキャッシュを使わない場合は、[Dockerfileの対応付けにworkflowを指定する](#map-rebuild-workflow)へ進んでください。

1. `base_branch`のworkflowファイルを編集し、`on.workflow_dispatch.inputs`に省略可能な`no_cache`を追加する

    `boolean`で宣言し、通常の起動ではキャッシュを使う例です。

    ```yaml
    on:
      workflow_dispatch:
        inputs:
          no_cache:
            type: boolean
            required: false
            default: false
    ```

2. ビルド手順を編集し、`no_cache`が`true`の場合にキャッシュを使わずにビルドするようにする

    `docker/build-push-action`を使っている場合は、既存のビルド手順の`with`に次の設定を統合してください。

    ```yaml
    with:
      pull: true
      no-cache: ${{ inputs.no_cache == true }}
    ```

    `docker build`を使っている場合は、`no_cache`が`true`のときに`--pull`に加えて`--no-cache`を指定してください。

3. `no_cache`を`string`で宣言する場合は、入力が文字列の`"true"`と一致するときにキャッシュを使わないようにする
4. workflowファイルの変更を対象のブランチに反映する

## Dockerfileの対応付けにworkflowを指定する {#map-rebuild-workflow}

`config.yml`で、再ビルドの起動を許可する対応付けに`rebuild_workflow`を追加します。

1. [GitHubアクセスの準備](remediation-setup.md#prepare-github-access)に従い、対象リポジトリのtokenにContents: Read、Actions: Read and writeの権限を付ける
2. `config.yml`の`remediation.enabled`が`true`であることを確認する
3. `remediation.mappings`の対象の項目で、`workload`、`repository`、`base_branch`を確認する
4. 同じ項目の`dockerfile.path`にworkflowが使うDockerfileのパスを指定し、最後のステージ以外をビルドする場合は`dockerfile.target`にそのステージ名を指定する
5. `dockerfile`と同じ字下げで`rebuild_workflow`を追加し、`.github/workflows/`直下のファイル名だけを指定する

    Composeのサービス`compose/example/app`について、修正PRを無効にしたまま`example/application`の`build.yml`を`main`で起動する例です。

    ```yaml
    remediation:
      enabled: true
      pull_requests:
        enabled: false
      github:
        tokens:
          - owner: example
            token: example-token
      mappings:
        - workload: compose/example/app
          repository: example/application
          base_branch: main
          dockerfile:
            path: docker/Dockerfile
            target: runtime
          rebuild_workflow: build.yml
    ```

    既存の`config.yml`に設定を統合し、例の値を実際の値に置き換えてください。
    修正PRを利用している場合は、`pull_requests.enabled`を`true`のままにします。

6. Composeの`build`からDockerfileを特定できる場合も、`rebuild_workflow`と同じ項目に`dockerfile`があることを確認する

    `compose`を設定している場合は、その指定も残せます。
    ファイル名の制限は[再ビルドを起動するworkflow](configuration-remediation.md#remediation-rebuild-workflow)を参照してください。

## 設定を反映して起動を確認する {#verify-rebuilds}

`config.yml`の変更を反映し、対象の所見があるスキャンでworkflowが起動されることを確認します。

1. 起動方法に合わせて次のコマンドで変更を反映する

    - Dockerでは、次のコマンドを実行する

        ```bash
        docker restart kestrelynx
        ```

    - Docker Composeでは、`docker-compose.yml`のあるディレクトリで次のコマンドを実行する

        ```bash
        docker compose restart
        ```

    - Kubernetesクラスタ内では、作業用のディレクトリで次のコマンドを実行する

        ```bash
        kubectl create secret generic kestrelynx-config \
          --namespace kestrelynx \
          --from-file=config.yml=config.yml \
          --dry-run=client -o yaml | kubectl apply -f -
        kubectl rollout restart -n kestrelynx deployment/kestrelynx
        kubectl rollout status -n kestrelynx deployment/kestrelynx
        ```

    - Kubernetesクラスタの外では、Dockerホストで次のコマンドを実行する

        ```bash
        docker restart kestrelynx
        ```

2. [Docker](remediation-setup-docker.md#verify-fix-plans)または[Kubernetes](remediation-setup-kubernetes.md#kubernetes-verify-plans)のログ表示のコマンドを実行し、`fix plan enabled`と`fix plan built`を確認する
3. [再ビルドの起動の対象](remediation-rebuild-logic.md)になる所見があるスキャンの後に、修正計画の通知で`再ビルド: CI の`で始まる行を確認する

    通知先を設定していない場合は、ログの[`rebuild request`と`rebuild problem`](configuration-notifications.md#no-notify-destination)を確認してください。
    汎用Webhookでは[再ビルドのフィールド](webhook-remediation-rebuild-reference.md)を確認してください。

表示の読み方と起動の後に行うことは[workflowの起動と確認の結果](remediation-update-results.md#workflow-results)を参照してください。
workflowが起動しない場合は[workflowが起動しない場合の確認](remediation-troubleshooting.md#check-missing-rebuild)を参照してください。

---
title: 再ビルド用のworkflowの準備とDockerfileの対応付け
description: "KestreLynxの再ビルドに使うGitHub Actionsのworkflowの準備とDockerfileの対応付けについて補足します。必須の入力の扱いと、キャッシュを使わずにビルドする設定例を示します。"
---

# 再ビルド用のworkflowの準備とDockerfileの対応付け

再ビルドを設定するには、[Docker](getting-started-docker.md#docker-rebuilds)・[Docker Compose](getting-started-compose.md#compose-rebuilds)・[Kubernetes](getting-started-kubernetes.md#kubernetes-rebuilds)のセットアップの「再ビルドを設定する」に従ってください。
このページでは、GitHub Actionsのworkflow側の準備と、Dockerfileの対応付けについて補足します。

## workflowの必須の入力と既定のブランチ {#configure-workflow-dispatch}

KestreLynxは`no_cache`以外の入力を渡しません。
`on.workflow_dispatch.inputs`で、`required: true`の入力のうち、KestreLynxから起動するときに省略してよいものだけを`required: false`に変更してください。

省略できない入力がある場合は、その入力を必須のまま残し、再ビルド用に別のworkflowを用意してください。

`base_branch`がリポジトリの既定のブランチと異なる場合は、既定のブランチにも同じworkflowのファイルが必要です。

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

## Dockerfileの対応付けにworkflowを指定する {#map-rebuild-workflow}

workflowがDockerfileの最後のステージ以外をビルドする場合は、`dockerfile.target`にそのステージ名を指定してください。
Composeの`build`からDockerfileを特定できる場合も、`rebuild_workflow`と同じ項目に`dockerfile`が必要です。

Composeのサービス`compose/example/app`について、修正PRを無効にしたまま`example/application`の`build.yml`を`main`で起動する例です。
ビルドするステージは`runtime`です。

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

修正PRを利用している場合は、`pull_requests.enabled`を`true`のままにします。
`compose`を設定している場合は、その指定も残せます。

ファイル名の制限は[再ビルドを起動するworkflow](configuration-remediation.md#remediation-rebuild-workflow)を参照してください。

表示の読み方と起動の後に行うことは[workflowの起動と確認の結果](remediation-update-results.md#workflow-results)を参照してください。
workflowが起動しない場合は[workflowが起動しない場合の確認](remediation-troubleshooting.md#check-missing-rebuild)を参照してください。

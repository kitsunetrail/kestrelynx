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

自動で決まった修正先では、リポジトリの既定のブランチを使います。
手書きの対応付けの`base_branch`がリポジトリの既定のブランチと異なる場合は、既定のブランチにも同じworkflowのファイルが必要です。

## キャッシュを使わずにビルドできるようにする {#configure-rebuild-no-cache}

自動で決まった修正先では、ビルドキャッシュを使うかどうかにかかわらず、`workflow_dispatch`に`no_cache`の入力が、ビルド手順に`pull: true`が必要です。

手書きの対応付けでは、`workflow_dispatch`が必要で、`no_cache`の入力が必要なのはビルドキャッシュを使う場合だけです。
手書きの対応付けでビルドキャッシュを使わない場合は、[Dockerfileの対応付けにworkflowを指定する](#map-rebuild-workflow)へ進んでください。

キャッシュを使わずにビルドできるようにする手順は次のとおりです。

1. 自動で決まった修正先では既定のブランチ、手書きの対応付けでは`base_branch`のworkflowファイルを編集し、`on.workflow_dispatch.inputs`に省略可能な`no_cache`を追加する

    `no_cache`の`type`は省略するか、`boolean`または`string`を指定します。
    `boolean`で宣言し、通常の起動ではキャッシュを使う例です。

    ```yaml
    on:  # 既存の起動方法は残す
      workflow_dispatch:  # 手動で起動できるようにする
        inputs:
          no_cache:  # キャッシュを使わずにビルドするための入力
            type: boolean
            required: false  # 入力を省略できるようにする
            default: false  # 通常の起動ではキャッシュを使う
    ```

2. ビルド手順を編集し、`no_cache`が`true`の場合にキャッシュを使わずにビルドするようにする

    `docker/build-push-action`を使っている場合は、既存のビルド手順の`with`に次の設定を統合してください。

    ```yaml
    with:
      pull: true  # ベースイメージを取り直す
      no-cache: ${{ inputs.no_cache == true }}  # no_cacheがtrueのときにキャッシュを使わない
    ```

    `docker build`を使っている場合は、`no_cache`が`true`のときに`--pull`に加えて`--no-cache`を指定してください。

3. `no_cache`を`string`で宣言する場合は、入力が文字列の`"true"`と一致するときにキャッシュを使わないようにする

## Dockerfileの対応付けにworkflowを指定する {#map-rebuild-workflow}

手書きの対応付けでは、再ビルドに使うworkflowを`dockerfile`と同じ項目の`rebuild_workflow`に指定します。
手書きの対応付けでworkflowを指定する手順は、[Docker](getting-started-docker.md#docker-rebuild-mapping)・[Docker Compose](getting-started-compose.md#compose-rebuild-mapping)・[Kubernetes](getting-started-kubernetes.md#kubernetes-rebuild-mapping)のセットアップを参照してください。

手書きの対応付けでは、`remediation.rebuild.enabled`の設定は不要です。
起動するとworkflow全体が動き、デプロイまで行うworkflowではデプロイまで進みます。

Composeのサービス`compose/example/app`について、`example/application`の`build.yml`を`main`で起動する例です。

```yaml
remediation:
  mappings:
    - workload: compose/example/app  # 稼働中のサービス
      repository: example/application  # Dockerfileとworkflowのあるリポジトリ
      base_branch: main  # workflowを起動するブランチ
      dockerfile:
        path: docker/Dockerfile  # ビルドに使うDockerfile
        target: runtime  # ビルドするステージ
      rebuild_workflow: build.yml  # 追加
```

上の例をもとに、場合ごとの対応付けの書き方を示します。

| 場合 | 書き方 |
| --- | --- |
| Composeの`build`からDockerfileを特定できる | この場合も`rebuild_workflow`と同じ項目に`dockerfile`を書く |
| workflowがDockerfileの最後のステージ以外をビルドする | `dockerfile.target`にそのステージ名を指定する |
| `compose`を設定している | その指定も残せる |

GitHub Appを登録済みなら、修正計画と修正PRの有効化の設定は不要です。
修正PRを作らずに再ビルドを起動する場合は、同じ`remediation`に次の設定を追加してください。

```yaml
remediation:
  pull_requests:
    enabled: false  # 再ビルドの起動は有効なまま修正PRを無効にする
```

ファイル名の制限は[再ビルドを起動するworkflow](configuration-remediation.md#remediation-rebuild-workflow)を参照してください。

表示の読み方と起動の後に行うことは[workflowの起動と確認の結果](remediation-update-results.md#workflow-results)を参照してください。
workflowが起動しない場合は[workflowが起動しない場合の確認](remediation-troubleshooting.md#check-missing-rebuild)を参照してください。

## workflowの準備の確認 {#check-rebuild-workflow}

自動で決まった修正先では、次のスキャンの後に、ログの`automatic fix target`の行を確認してください。
`remediation.rebuild.enabled`が`true`のときだけ、`built_from`の末尾に次の表示が出ます。

| `built_from`の末尾 | 意味 |
| --- | --- |
| `, rebuilt by <workflowのファイル名>` | 再ビルドの準備が済んでいる |
| `, not rebuilt by <workflowのファイル名>: …` | ファイル名の後ろに、足りないものがすべてカンマ区切りで表示される |

`not rebuilt by`の後ろに表示される文と直し方は次のとおりです。

| ログの文 | 直し方 |
| --- | --- |
| `it has no workflow_dispatch trigger` | workflowの`on`に`workflow_dispatch`を追加する |
| `its workflow_dispatch declares no no_cache input` | `on.workflow_dispatch.inputs`に`no_cache`を宣言し、`type`を省略するか`boolean`または`string`にする |
| `its build step has no pull: true` | 対象のイメージをビルドするすべての`docker/build-push-action`の手順の`with`に`pull: true`を追加する |

編集したworkflowのファイルを既定のブランチにコミットし、次のスキャンの後にもう一度ログを確認してください。

再ビルドで解消する見込みの所見がある場合は、Slackの通知の`再ビルド: CI の`で始まる行で、起動を見送った理由を確認できます。
汎用Webhookでは`rebuilds[].reason`に理由コードが入ります。

足りないものが複数ある場合、通知とWebhookには次の順で最初に該当する理由だけが出ます。

1. `rebuild_no_dispatch_trigger`
2. `rebuild_no_cache_input`
3. `rebuild_no_base_pull`

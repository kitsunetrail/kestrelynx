---
title: Kubernetesのイメージタグ更新の準備
description: "Kubernetesでイメージタグを更新するマニフェスト、Kustomizeの設定ファイル、Helmのvaluesファイルと、ベースイメージを更新するDockerfileの指定方法を説明します。"
---

# Kubernetesのイメージタグ更新の準備

このページでは、Kubernetesのコンテナのイメージタグを書き換えるファイルと、ベースイメージを書き換えるDockerfileを、`config.yml`の`remediation.mappings`に指定する方法を説明します。
GitHub Appを登録すると、次のスキャンから修正計画と修正PRが有効になります。
登録と修正先の確認は、Kubernetesでのセットアップの[修正計画と修正PRを有効にする](getting-started-kubernetes.md#kubernetes-fix-plans)を参照してください。

1つのコンテナのイメージタグには、`manifest`・`kustomize`・`helm_values`のうち1種類だけを指定してください。

## マニフェストとDockerfileのPR設定 {#kubernetes-pull-requests}

イメージタグを更新する場合はマニフェストのパスを、ベースイメージを更新する場合はDockerfileのパスを指定します。

`config.yml`の`remediation.mappings`を編集してください。
`web/app`のタグを`apps/web.yaml`で、`api/app`のベースイメージを`docker/Dockerfile`で更新する例です。

```yaml
remediation:
  mappings:
    - workload: deployment/example/web/app
      repository: example/deployment
      base_branch: main
      manifest:
        path: apps/web.yaml
    - workload: deployment/example/api/app
      repository: example/application
      base_branch: main
      dockerfile:
        path: docker/Dockerfile
        target: runtime
```

`target: runtime`の`runtime`は、`docker/Dockerfile`の`FROM ... AS runtime`で付けたステージ名です。
対象イメージをビルドするステージ名に置き換え、最後のステージを使う場合は`target`を省略できます。

編集できる書式は[マニフェストの書式](remediation-source-formats.md#manifest-formats)、PRの作成条件は[KubernetesのマニフェストPR](remediation-kubernetes-logic.md#kubernetes-manifest-prs)を参照してください。

## KustomizeのPR設定 {#kustomize-pull-requests}

`kustomize.path`には編集する`kustomization.yaml`のパスを、`kustomize.image`にはタグを書き換える`images`の項目の`name`を指定します。
その項目のタグを変えると、同じ項目を使うすべてのコンテナ（通常のinit containerも含む）のタグが変わるため、そのうち任意の1つを`workload`に、残りをすべて`kustomize.affects`に書いてください。

既存の`manifest`または`helm_values`の指定は`kustomize`に置き換えてください。

1. 対象リポジトリの`apps/kustomization.yaml`で、更新する`images`の項目を確認する

    `nginx`のタグを管理するファイルの例です。

    ```yaml
    apiVersion: kustomize.config.k8s.io/v1beta1
    kind: Kustomization
    resources:
      - web.yaml
      - worker.yaml
    images:
      - name: nginx
        newTag: "1.27.2" # 使用するタグ
    ```

2. `config.yml`の`remediation.mappings`を編集する

    `web`と`worker`の`app`、および`web`の通常のinit containerである`prepare`が、同じ`images`の項目を使う例です。

    ```yaml
    remediation:
      mappings:
        - workload: deployment/example/web/app
          repository: example/deployment
          base_branch: main
          kustomize:
            path: apps/kustomization.yaml
            image: nginx
            affects:
              - deployment/example/worker/app
              - deployment/example/web/prepare
    ```

    通常のinit containerを対応付けに含める場合は、同じPodで同じイメージを使って稼働しているコンテナも、その対応付けの`workload`か`affects`に書いてください。

    KestreLynxは、init containerと稼働中のコンテナについて、[同じ方法で決めたイメージ名](remediation-kubernetes-logic.md#kubernetes-running-image-name)とイメージの中身がそれぞれ一致することを確認します。
    修正計画には、その稼働中のコンテナのスキャン結果が必要です。

    条件を確認できない場合の詳しい確認方法は、[PRを作れない場合の確認](remediation-troubleshooting.md#check-missing-pr)を参照してください。

    この例では、`web/app`を`workload`に選び、残りの2つを次のように`kustomize.affects`に書きます。

    | コンテナ | どこに書くか |
    | --- | --- |
    | `deployment/example/web/app` | `workload` |
    | `deployment/example/worker/app` | `kustomize.affects` |
    | `deployment/example/web/prepare`（通常のinit container） | `kustomize.affects` |

3. その`images`の項目でタグが決まるコンテナを、通常のinit containerも含め、`workload`と`affects`にすべて書いたことを確認する

    KestreLynxはKustomizeを展開しないため、利用者が確認してください。
    `affects`を省略できるのは、その`images`の項目でタグが決まるコンテナが`workload`の1つだけだと確認した場合です。

設定の制約は[Kubernetesの対応付け](configuration-remediation.md#remediation-mappings-kubernetes)、書式は[Kustomizeの書式](remediation-source-formats.md#kustomize-formats)、PRの作成条件は[KustomizeのPR](remediation-kubernetes-logic.md#kustomize-prs)を参照してください。

## HelmのvaluesのPR設定 {#helm-values-pull-requests}

タグを書き換えるには、`helm_values.path`にHelmのvaluesファイルのパスを、`helm_values.key`にイメージを指定するキーへの経路を設定します。
そのキーで指定したタグを変えると、同じキーを使うすべてのコンテナ（通常のinit containerも含む）のタグが変わるため、そのうち任意の1つを`workload`に、残りをすべて`helm_values.affects`に書いてください。

既存の`manifest`または`kustomize`の指定は`helm_values`に置き換えてください。

1. 対象リポジトリの`apps/values.yaml`で、イメージを指定しているYAMLのキーを確認する

    `image`キーでイメージを指定するファイルの例です。

    ```yaml
    image:
      registry: docker.io
      repository: library/nginx
      tag: "1.27.2" # 使用するタグ
    ```

    `helm_values.key`には、`tag`自体ではなく、`repository`と`tag`を持つキーへの経路を指定します。
    `registry`は省略でき、`image: "nginx:1.27.2"`のような文字列にも`key: image`を使えます。

    `apps/values.yaml`が`app: {image: "nginx:1.27.2"}`という入れ子の記述なら、`helm_values.key`には`app.image`を指定します。

2. `config.yml`の`remediation.mappings`を編集する

    `web`と`worker`の`app`、および`web`の通常のinit containerである`prepare`が、最初の例の`image`キーを使う設定です。

    ```yaml
    remediation:
      mappings:
        - workload: deployment/example/web/app
          repository: example/deployment
          base_branch: main
          helm_values:
            path: apps/values.yaml
            key: image
            affects:
              - deployment/example/worker/app
              - deployment/example/web/prepare
    ```

    通常のinit containerを対応付けに含める場合は、同じPodで同じイメージを使って稼働しているコンテナも、その対応付けの`workload`か`affects`に書いてください。

    KestreLynxは、init containerと稼働中のコンテナについて、[同じ方法で決めたイメージ名](remediation-kubernetes-logic.md#kubernetes-running-image-name)とイメージの中身がそれぞれ一致することを確認します。
    修正計画には、その稼働中のコンテナのスキャン結果が必要です。

    条件を確認できない場合の詳しい確認方法は、[PRを作れない場合の確認](remediation-troubleshooting.md#check-missing-pr)を参照してください。

    この例では、`web/app`を`workload`に選び、残りの2つを次のように`helm_values.affects`に書きます。

    | コンテナ | どこに書くか |
    | --- | --- |
    | `deployment/example/web/app` | `workload` |
    | `deployment/example/worker/app` | `helm_values.affects` |
    | `deployment/example/web/prepare`（通常のinit container） | `helm_values.affects` |

3. そのキーでタグが決まるコンテナを、通常のinit containerも含め、`workload`と`affects`にすべて書いたことを確認する

    `affects`を省略できるのは、そのキーでタグが決まるコンテナが`workload`の1つだけだと確認した場合です。

4. 指定したキーの値が最終的なイメージの値であり、ほかの設定で上書きされないことを確認する

    KestreLynxはHelmを描画しないため、利用者が次の上書き元を確認してください。

    - Flux HelmReleaseの`spec.values`・`spec.valuesFrom`
    - Argo CDの`parameters`・`valuesObject`・`values`・`valueFiles`
    - CIの`--set`やほかのvaluesファイル

設定の制約は[Kubernetesの対応付け](configuration-remediation.md#remediation-mappings-kubernetes)、書式は[Helmのvaluesの書式](remediation-source-formats.md#helm-values-formats)、PRの作成条件は[HelmのvaluesのPR](remediation-kubernetes-logic.md#helm-values-prs)を参照してください。

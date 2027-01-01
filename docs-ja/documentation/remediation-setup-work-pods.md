---
title: Kubernetesの言語パッケージ更新の準備
description: "KubernetesでKestreLynxが言語パッケージの更新に使う、使い捨ての作業用Podを準備します。ノードのログ保存設定とNetworkPolicyの導入条件を確認し、作業用namespaceを設定します。"
---

# Kubernetesの言語パッケージ更新の準備

## 作業用Podの準備 {#kubernetes-language-updates}

npm・pnpm・pip・uv・Go・Gradle・Rust・Ruby・PHPの更新は、利用者が用意した作業用namespaceにKestreLynxが作る使い捨ての作業用Podで実行します。

Mavenの更新はKestreLynxによる`pom.xml`の編集とTrivyの検査で行うため、作業用Podの準備は不要です。

先に[GitHubアクセスの準備](remediation-setup.md#prepare-github-access)に従い、所有者ごとにGitHub Appを登録するか、修正PRに必要な権限を持つtokenを設定してください。
言語パッケージを更新する場合だけ、[ソースの対応付け](remediation-setup.md#map-source)に従い、更新対象の`remediation.mappings`に`dependencies.directory`を設定してください。

作業用Podの準備は、次の順に進めます。

1. [導入条件](#work-pod-requirements)を確認する
2. [マニフェストを適用する](#work-pod-apply)

    配布時の値を変える場合だけ、[マニフェストの値を変える場合](#work-pod-manifests)に従って適用前に編集します。

3. [設定](#work-pod-config)に従って作業用namespaceを設定し、目的に応じてKubernetesのセットアップの次の手順に戻る

    - 言語パッケージの更新を準備する場合は、[修正計画と修正PRを有効にする](getting-started-kubernetes.md#kubernetes-fix-plans)に戻る
    - パッケージの削除PRを準備する場合は、[パッケージの削除PRを有効にする](getting-started-kubernetes.md#kubernetes-removal)に戻る

このページで使う用語は[用語](index.md#terms)を参照してください。

### 導入条件 {#work-pod-requirements}

作業用Podを実行するクラスタとノードについて、次の条件を満たすことを確認します。

| 条件 | 必要な値や状態 |
| --- | --- |
| Kubernetesの版 | `1.30`以上 |
| KestreLynxのスキャン対象 | Kubernetesクラスタ |
| ノードのログ保存設定 | 作業用Podを実行する全ノードで、kubeletの`containerLogMaxSize`が`144Mi`以上 |
| ノードのプロセス数制限 | 作業用Podを実行する全ノードで、Podごとのプロセス数を制限するPID上限が設定済み |
| ネットワーク機能 | NetworkPolicyを実施するCNI |

`144Mi`以上が必要なのは、最大の結果ログがAPI経由では約94.56 MiB、ノード上の保存時には約143.69 MiBになるためです。
ログの切り詰めやローテーションで結果が欠けると、KestreLynxはその結果を採用しません。

### マニフェストの適用 {#work-pod-apply}

用意したマニフェストを適用し、作業用namespaceと制限、KestreLynxに追加する操作権限を作成します。

値を変える場合は、[マニフェストの値を変える場合](#work-pod-manifests)に従って編集してから適用してください。

配布時の値を使う場合は、次のコマンドで`kubernetes-work.yaml`をそのまま適用します。
namespace、制限、ポリシーのパラメータ、ポリシーとbinding、操作権限の順に適用されます。

```sh
kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-work.yaml
```

作業用namespaceにはPod Securityの`restricted`を適用し、作業用ServiceAccountには権限やトークンを持たせません。
配布するResourceQuotaはPod数を8に制限し、CPU・メモリ・一時ストレージにも上限を設けます。

RoleとRoleBindingを適用した場合だけ、作業用namespaceに限ってKestreLynxへ次の権限を追加します。

| 対象 | 追加する操作 |
| --- | --- |
| `pods` | `create`・`get`・`list`・`delete` |
| `pods/attach` | 入力ファイルを受信用コンテナの標準入力へ送る接続の`create`・`get` |
| `pods/log` | 暗号化した結果を回収するための`get` |

スキャン用ClusterRoleは読み取り専用で、Secretを含むほかのリソースの操作権限は追加しません。
Podの安全策と実行条件は[作業用Podの実行](remediation-worker-logic.md#kubernetes-work-pods)を参照してください。

### マニフェストの値を変える場合 {#work-pod-manifests}

作業用namespace・作業用ServiceAccount・PriorityClassの名前、KestreLynxのServiceAccount名とnamespace、イメージのリポジトリ、アーキテクチャ、NetworkPolicyのDNSの選択条件とアドレス範囲のいずれかが配布時の値と異なる場合は、次の手順でマニフェストを編集して適用します。

1. 次のコマンドで`kubernetes-work.yaml`を取得する

    ```sh
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-work.yaml
    ```

2. 下の表に従って`kubernetes-work.yaml`を編集する

3. 次のコマンドで編集したマニフェストを適用する

    ```sh
    kubectl apply -f kubernetes-work.yaml
    ```

配布マニフェストでは、作業用namespace・作業用ServiceAccount・PriorityClassの名前はいずれも`kestrelynx-work`です。

`kestrelynx-work`のまま使う名前については、該当する表のキーを編集する必要はありません。
名前を変える場合は、変更する名前の表にあるキーをすべて同じ新しい名前に書き換えます。

作業用namespaceの名前を変える場合に書き換えるキーは、次のとおりです。

| リソース | キー |
| --- | --- |
| NamespaceとServiceAccount | Namespaceの`metadata.name`、ServiceAccountの`metadata.namespace` |
| RoleとRoleBinding | `metadata.namespace` |
| ResourceQuota | `metadata.namespace` |
| NetworkPolicy `kestrelynx-work` | `metadata.namespace` |
| ValidatingAdmissionPolicyBinding | `spec.paramRef.namespace`、`spec.matchResources.namespaceSelector.matchLabels["kubernetes.io/metadata.name"]` |
| ConfigMap `kestrelynx-work-policy` | `metadata.namespace` |

作業用ServiceAccountの名前を変える場合に書き換えるキーは、次のとおりです。

| リソース | キー |
| --- | --- |
| ServiceAccount | `metadata.name` |
| ConfigMap `kestrelynx-work-policy` | `data.serviceAccount` |

PriorityClassの名前を変える場合に書き換えるキーは、次のとおりです。

| リソース | キー |
| --- | --- |
| PriorityClass | `metadata.name` |
| ConfigMap `kestrelynx-work-policy` | `data.priorityClass` |

名前を変える場合も、ValidatingAdmissionPolicyとValidatingAdmissionPolicyBindingの`metadata.name`は`kestrelynx-work`から変えないでください。

KestreLynxは作業用Podを作る前に、`kestrelynx-work`という名前のPod作成規則が有効かを確かめます。
`metadata.name`を変えると、Pod作成規則が有効かを確かめられず、作業用Podを使う言語パッケージの更新が手動対応になります（`work_admission_unverified`）。

PriorityClassの`preemptionPolicy: Never`も変えないでください。
`preemptionPolicy`を変えると、作業用Podを使う言語パッケージの更新が手動対応になります（`work_priority_class_missing`）。

「配布時の値」の列がある3つの表では、配布時の値が配置先と異なる項目だけ、記載されたキーを書き換えます。

RoleBinding `kestrelynx-work`では、KestreLynxのServiceAccount名とnamespaceを配置先に合わせます。

| 合わせる値 | キー | 配布時の値 |
| --- | --- | --- |
| KestreLynxのServiceAccount名とnamespace | RoleBindingの`subjects[0].name`と`subjects[0].namespace` | 名前・namespaceともに`kestrelynx` |

ConfigMap `kestrelynx-work-policy`では、イメージのリポジトリとアーキテクチャを配置先に合わせます。

| 合わせる値 | キー | 配布時の値 |
| --- | --- | --- |
| 入力ファイル受信用のKestreLynxイメージのリポジトリ | `data.receiverRepository` | `ghcr.io/kitsunetrail/kestrelynx` |
| 作業用イメージのリポジトリ | `data.workRepositories` | `docker.io/library/`の`node`・`python`・`golang`・`gradle`・`rust`・`ruby`・`composer` |
| KestreLynxのPodと実行ノードのアーキテクチャ | `data.arch` | `amd64` |

`workRepositories`には、作業用Podに使ってよいイメージのリポジトリ名の一覧を、空白を入れずカンマで区切った1つの文字列として指定します。
リポジトリ名にはレジストリのホスト名を含め、タグとdigestは含めません。

更新しない言語のリポジトリは、`workRepositories`から外せます。
更新する言語パッケージと必要なリポジトリの配布時の名前は、次のとおりです。

| 更新する言語パッケージ | 必要なリポジトリ |
| --- | --- |
| npm・pnpm | `docker.io/library/node` |
| pip・uv | `docker.io/library/python` |
| Go | `docker.io/library/golang` |
| Gradle | `docker.io/library/gradle` |
| Rust | `docker.io/library/rust` |
| Ruby | `docker.io/library/ruby` |
| PHP | `docker.io/library/composer` |

`remediation.worker.registry`でミラーを設定している場合は、`workRepositories`に書くリポジトリをすべてミラーの取得先に合わせます。

更新に使うイメージのリポジトリが`workRepositories`にない場合は、その更新が失敗します（`update_job_failed`）。
失敗の詳細には、追加する必要があるリポジトリ名が表示されます。

`workRepositories`のどのリポジトリもKestreLynxの作業用イメージと一致しない場合は、作業用Podを使う言語パッケージの更新がすべて手動対応になります（`work_admission_unverified`）。

NetworkPolicy `kestrelynx-work`では、DNSの選択条件とTCP443の送信先のアドレス範囲を配置先に合わせます。

| 合わせる値 | キー | 配布時の値 |
| --- | --- | --- |
| NetworkPolicyのDNSの選択条件 | `spec.egress[0].to[0].namespaceSelector.matchLabels`と`spec.egress[0].to[0].podSelector.matchLabels` | `kubernetes.io/metadata.name: kube-system`、`k8s-app: kube-dns` |
| TCP443の送信を許可するアドレス範囲 | `spec.egress[1].to[0].ipBlock.cidr` | `0.0.0.0/0` |
| TCP443の送信先から除外するアドレス範囲 | `spec.egress[1].to[0].ipBlock.except` | `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`100.64.0.0/10` |

配布例は、`cidr: 0.0.0.0/0`から`except`の範囲を除いた宛先にTCP443の送信を許可します。
クラスタのPod・Service・ノードのアドレス範囲を、除外する`except`に反映してください。

イメージの取得先の設定は[作業用コンテナ](configuration-remediation.md#remediation-worker)、通信制限の範囲は[作業用コンテナのネットワーク](outbound-communication.md#worker-network)を参照してください。

### 設定 {#work-pod-config}

作業用Podの設定を追加してから、Kubernetesのセットアップに戻ります。

1. [クラスタ内で実行](getting-started-kubernetes.md#kubernetes-steps)で作成した作業用のディレクトリにある`config.yml`の`remediation.worker.kubernetes.namespace`に、適用した作業用namespace名を指定する

    既存のGitHub tokenと`remediation.mappings`は残してください。
    `remediation.mappings`の更新対象に`dependencies.directory`が必要なのは、言語パッケージを更新する場合だけです。

    作業用namespace名が`kestrelynx-work`の場合は、次の設定を統合してください。

    ```yaml
    remediation:
      worker:
        kubernetes:
          namespace: kestrelynx-work
    ```

    作業用ServiceAccount名やPriorityClass名を変えた場合は、同じ`config.yml`の`remediation.worker.kubernetes.service_account`と`remediation.worker.kubernetes.priority_class`もそろえます。
    設定キーの既定値と制約は[作業用コンテナのKubernetes設定](configuration-remediation.md#remediation-worker-kubernetes)を参照してください。

2. 目的に応じてKubernetesのセットアップの次の手順に戻る

    - 言語パッケージの更新を準備する場合は、[修正計画と修正PRを有効にする](getting-started-kubernetes.md#kubernetes-fix-plans)に戻り、作業用namespaceの設定を反映して、GitHub Appの登録後のスキャンで修正先とPRの状態を確認する
    - パッケージの削除PRを準備する場合は、[パッケージの削除PRを有効にする](getting-started-kubernetes.md#kubernetes-removal)に戻る

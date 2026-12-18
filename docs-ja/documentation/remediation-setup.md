---
title: 修正計画と修正PRの有効化の手順
description: "KestreLynxの修正計画の対象に合わせて、GitHubアクセス、ソースの対応付け、非公開イメージの認証を準備する手順を説明します。修正計画を有効にして通知を確認してから、修正PRを有効にします。"
---

# 修正計画と修正PRの有効化の手順

まず修正計画だけを有効にして通知を確認し、その後で修正PRを有効にします。
このページで環境に共通する準備を行い、設定の反映と起動確認は環境ごとのページで進めてください。

機能については[機能の概要](remediation.md#overview)、対象となる環境と入力は[対応範囲](remediation-reference.md#scope-and-requirements)で確認できます。
必要な通信先は[通信先一覧](outbound-communication.md#outbound-communication)を参照してください。

このページで使う用語は[用語](index.md#terms)を参照してください。

## 修正計画の有効化 {#enable-fix-plans}

`config.yml`のうち修正計画・修正PR・再ビルドの起動に関わるキーの入れ子と、設定を進める節・ページを次に示します。

```yaml
registries:              # 非公開イメージの認証（このページ）
remediation:
  enabled:               # 修正計画の有効化（環境ごとのページ）
  github:
    token:               # GitHubアクセスの準備（このページ）
    tokens:              # GitHubアクセスの準備（このページ）
  mappings:
    - workload:          # ソースの対応付け（キーの選び方はこのページ、記述は環境ごとのページ）
      repository:
      base_branch:
      dockerfile:
        path:
        target:
      rebuild_workflow:  # 再ビルドの起動の有効化（共通の手順）
  pull_requests:
    enabled:             # 修正PRの有効化（環境ごとのページ）
```

編集するファイル／設定の場所と反映方法は、「KestreLynxの起動方法」の表で確認してください。

配布イメージの候補だけを調べる場合は、GitHubリポジトリ・token・対応付けの準備を省き、手順3から進んでください。
ベースイメージや言語パッケージも調べる場合は、手順1から進んでください。

次の順で作業してください。

1. [GitHubアクセスの準備](#prepare-github-access)で、対象リポジトリと必要なtoken（`remediation.github.token`または`remediation.github.tokens`）を用意する
2. [ソースの対応付け](#map-source)で、`remediation.mappings`で使う、更新対象に合う設定キーと対象ファイルの場所を決める
3. 非公開イメージを使う場合は、[非公開イメージの認証](#configure-registry-auth)をトップレベルの`registries`に設定する
4. 監視対象の環境に合うページへ進み、`config.yml`の`remediation.enabled`と必要な対応付けを設定・反映して、修正計画の起動と通知を確認する
5. 再ビルドを起動する場合は、[再ビルドの起動の有効化](remediation-setup-rebuild.md)に従ってworkflowと`rebuild_workflow`を設定する
6. 修正PRを作る場合は、[修正PRの有効化](#enable-pull-requests)に進む

監視対象の環境に合わせて、次のページへ進んでください。

| 監視対象の環境 | 進むページ |
| --- | --- |
| Compose・docker run | [Dockerでの修正計画と修正PRの有効化](remediation-setup-docker.md) |
| Kubernetes | [修正計画の設定](remediation-setup-kubernetes.md#kubernetes-plans) |

KestreLynxの起動方法に合わせて、編集するファイルと変更の反映方法を確認してください。

| KestreLynxの起動方法 | 編集するファイル／設定の場所 | 反映方法 |
| --- | --- | --- |
| Compose | `docker-compose.yml`と同じディレクトリの`config.yml` | 同じディレクトリで`docker compose restart` |
| docker run | `/etc/kestrelynx/config.yml`へマウントしているホスト上の`config.yml` | `docker restart kestrelynx` |
| Kubernetesクラスタ内 | [クラスタ内で実行](getting-started-kubernetes.md#kubernetes-steps)で作成した作業用のディレクトリにある`config.yml` | Secretの更新とPodの再起動 |
| Kubernetesクラスタの外 | Dockerホスト上の`config.yml` | Dockerホストで`docker restart kestrelynx` |

Kubernetesクラスタ内で実行している場合は、作業用のディレクトリで次のコマンドを実行してください。

```bash
kubectl create secret generic kestrelynx-config \
  --namespace kestrelynx \
  --from-file=config.yml=config.yml \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl rollout restart -n kestrelynx deployment/kestrelynx
kubectl rollout status -n kestrelynx deployment/kestrelynx
```

以下の設定例は、編集対象の既存の`config.yml`へ統合してください。
同じファイルに`remediation`セクションを重複して追加しないでください。

配布のCompose構成では、計画やPR処理の記録、再ビルドの起動の記録は状態保存用のボリュームに保存されます。
`remediation.storage_dir`を変更する場合は、コンテナを作り直しても残る場所を指定してください（[基本設定](configuration-remediation.md#remediation-basics)）。

### GitHubアクセスの準備 {#prepare-github-access}

`remediation.github.token`または`remediation.github.tokens`の設定に向けて、ソースの取得元・PRの宛先・workflowの起動先と、必要なtokenを決めます。
用途に合わせて、tokenの要否と権限を確認してください。

| やりたいこと | token |
| --- | --- |
| 公開リポジトリのソースを読んで修正計画だけを作る | 不要 |
| 非公開リポジトリのソースを読んで修正計画だけを作る | Contents: Read |
| 公開・非公開リポジトリで修正PRを作成・管理する | ContentsとPull requests: Read and write |
| 公開・非公開リポジトリで再ビルドを起動する | Contents: Read、Actions: Read and write |
| 同じリポジトリで修正PRを作成・管理し、再ビルドも起動する | ContentsとPull requestsとActions: Read and write |

対象リポジトリとtokenを、次の順で準備してください。

1. 対象のGitHubリポジトリと、ソースの取得元・PRの宛先・workflowの起動先にするブランチを決める
2. tokenが必要な場合は、対象リポジトリに限定したfine-grained tokenを用意する
3. tokenが必要な場合は、対象リポジトリの所有者数に応じて`config.yml`にtokenを設定する
4. tokenを含む設定ファイルは所有者だけが読めるようにし、リポジトリへのコミット対象から外す

対象リポジトリの所有者（ユーザーまたは組織）が1つなら、`config.yml`の`remediation.github.token`にtokenを1つ設定します。
例の`example-token`を、対象リポジトリに権限を持つtokenへ置き換えてください。

```yaml
remediation:
  github:
    token: example-token
```

対象リポジトリの所有者が複数ある場合だけ、`remediation.github.tokens`に所有者ごとのtokenを設定します。
fine-grained tokenが権限を持てるのは、1つの所有者のリポジトリだけです。

`example-org/application`と`example-user/deployment`を使う場合は、`config.yml`の`remediation.github.tokens`へ次の設定を統合します。
例のtokenを、各所有者の対象リポジトリに権限を持つtokenへ置き換えてください。

```yaml
remediation:
  github:
    tokens:
      - owner: example-org
        token: example-token-for-org
      - owner: example-user
        token: example-token-for-user
```

`tokens`にない所有者には、既定の`remediation.github.token`を使います。
すべての所有者を`tokens`に設定する場合は、既定のtokenを省略できます。

PR作成が無効で、所有者ごとのtokenも既定のtokenもない場合は、公開リポジトリを匿名で読み取ります。
設定の細目は[GitHubアクセス](configuration-remediation.md#remediation-github)を参照してください。

### ソースの対応付け {#map-source}

`remediation.mappings`を環境ごとのページで記述するために、更新したいものと監視対象の環境に合わせて、使うキーと対象ファイルの場所を決めます。

| 更新したいもの | 設定するキー | 使える環境 |
| --- | --- | --- |
| Composeファイルのイメージタグ | `compose` | Compose |
| Kubernetesマニフェストのイメージタグ | `manifest` | Kubernetes |
| Kustomizeの`images`のタグ | `kustomize` | Kubernetes |
| Helmのvaluesのイメージタグ | `helm_values` | Kubernetes |
| Dockerfileのベースイメージ | `dockerfile` | Compose・docker run・Kubernetes |
| 再ビルドで所見が消える見込みのイメージ | `dockerfile`と`rebuild_workflow` | Compose・docker run・Kubernetes |
| 言語パッケージ | `dependencies` | Compose・docker run・Kubernetes |

再ビルドを起動する場合は、workflowが使うDockerfileの場所を確認し、`dockerfile`を明示してください。
Composeの`build`からDockerfileを特定できる場合も、`rebuild_workflow`と同じ項目に`dockerfile`が必要です。

`path`と`directory`は、GitHubリポジトリのルートからのパスです。
たとえば`path: compose.yml`は、リポジトリのルートにある`compose.yml`を指します。

Maven・Gradle・Rust・Ruby・PHPを使う場合は、次のディレクトリを`dependencies.directory`に指定してください。

| パッケージマネージャー | `dependencies.directory`に指定するディレクトリ |
| --- | --- |
| Maven | `pom.xml`のあるディレクトリ |
| Gradle | `gradle.lockfile`・ビルドスクリプト・settingsのあるディレクトリ |
| Rust | [ルートの`Cargo.toml`と`Cargo.lock`があるディレクトリ](remediation-dependency-formats.md#cargo-inputs) |
| Ruby | [`Gemfile`と`Gemfile.lock`があるディレクトリ](remediation-dependency-formats.md#bundler-inputs) |
| PHP | [`composer.json`と`composer.lock`があるディレクトリ](remediation-dependency-formats.md#composer-inputs) |

Mavenのマルチモジュールでは、`modules`で各モジュールをたどれるルートの`pom.xml`のディレクトリを指定してください。
`pom.xml`がリポジトリのルートにある場合は、`.`を指定します。

Gradleのlockの設定や必要なファイルは、[Gradleの依存ファイル](remediation-dependency-formats.md#gradle-inputs)で確認してください。
複数の対応付けを使う場合の制約は[ソースの対応付け](configuration-remediation.md#remediation-mappings)、有効化キーは[基本設定](configuration-remediation.md#remediation-basics)を参照してください。

### 非公開イメージの認証 {#configure-registry-auth}

トップレベルの`registries`に、修正計画と通常のスキャンで非公開イメージを読み取るための認証情報を設定します。
公開イメージだけを扱う場合、この設定は不要です。

認証が必要な場合は、次の順で`config.yml`を編集してください。

1. 対象イメージを読み取れる認証情報を用意する
2. `config.yml`のトップレベルに、対象ホストの`registries`を追加する

    `registry.example.com`を使う場合は、次の設定を統合し、認証情報を実際の値へ置き換えてください。

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "REPLACE_WITH_REGISTRY_READ_TOKEN"
    ```

3. 一時的なtokenを発行するサーバー（token service）が別ホストにある場合は、認証情報の送付先を確認して`token_hosts`に追加する

    Docker Hubを使う場合は、同じ`config.yml`の`registries`に次の設定を統合し、認証情報を実際の値へ置き換えてください。

    ```yaml
    registries:
      - host: docker.io
        username: example-puller
        password: "REPLACE_WITH_REGISTRY_READ_TOKEN"
        token_hosts: [auth.docker.io]
    ```

各キーの設定条件は[イメージレジストリの認証](configuration.md#registries)、送付先の制限は[認証情報の送付範囲](outbound-communication.md#credential-destinations)を参照してください。
Kubernetesクラスタ内での設定と反映は、[クラスタ内での非公開レジストリの認証](getting-started-kubernetes.md#kubernetes-private-registry)に従ってください。

## 修正PRの有効化 {#enable-pull-requests}

`remediation.pull_requests.enabled`の設定・反映と修正PRの確認は、環境ごとのページで行います。
環境ごとの手順で修正計画の起動を確認し、通知のワークロード・ソース・更新対象が意図したものか確認してから進んでください。

先に[PR作成の前提と注意](#enable-pr-creation)を確認し、監視対象の環境に合う節へ進んでください。

| 監視対象の環境 | 進む節 |
| --- | --- |
| Compose・docker run | [修正PRの有効化](remediation-setup-docker.md#docker-enable-pull-requests) |
| Kubernetes | [修正PRの設定](remediation-setup-kubernetes.md#kubernetes-enable-pull-requests) |

### PR作成の前提と注意 {#enable-pr-creation}

PR作成を有効にする前に、tokenの権限と複数ホストでの担当を確認します。
[GitHubアクセスの準備](#prepare-github-access)に従い、対応付けたすべてのリポジトリにPR作成の権限を持つtokenがあることを確認してください。

複数ホストで動かす場合、同じリポジトリの同じファイルを更新するPRの作成は1つのインスタンスに任せてください。
対象はComposeファイル・Kubernetesマニフェスト・Kustomize・Helmのvalues・Dockerfile・依存ファイルです。

PRの重複を防ぐ仕組みはホストごとです。

他のホストでは、対象の対応付けを省くか、修正計画だけを有効にしてください。
修正計画だけを有効にする場合は、`remediation.pull_requests.enabled: false`を設定し、対応付けに`rebuild_workflow`を書かないでください。

PRを作ると、対象リポジトリの`pull_request`を契機とするワークフローが起動することがあります。
PR本文を編集する場合は、記録の照合と復旧に使うHTMLコメントの識別マーカーを残してください。

---
title: 修正計画と修正PRの準備
description: "KestreLynxの修正計画と修正PRに使うGitHub Appの登録手順とtokenの設定を説明します。修正先の決まり方、自動で決まらない場合のソースの対応付け、非公開イメージの認証、PR作成時の注意点も示します。"
---

# 修正計画と修正PRの準備

修正計画と修正PRを有効にするには、セットアップの[環境ごとの手順](getting-started.md#environments)に従ってください。
このページでは、GitHubアクセスの準備、修正先の決まり方、ソースの対応付け、非公開イメージの認証、PR作成の前提と注意を詳しく説明します。

機能については[機能の概要](remediation.md#overview)、対象となる環境と入力は[対応範囲](remediation-reference.md#scope-and-requirements)で確認できます。
必要な通信先は[通信先一覧](outbound-communication.md#outbound-communication)を参照してください。

このページで使う用語は[用語](index.md#terms)を参照してください。

## GitHubアクセスの準備 {#prepare-github-access}

GitHub Appを登録すると、`config.yml`の編集もKestreLynxの再起動もなしに、次のスキャンから修正計画と修正PRが有効になります。
リポジトリの所有者（ユーザーまたは組織）ごとに、利用者自身の非公開のGitHub Appを登録します。

用途ごとの登録の要否は次のとおりです。

| やりたいこと | GitHub Appの登録 |
| --- | --- |
| 公開リポジトリのソースを読んで修正計画だけを作る | 不要 |
| 非公開リポジトリのソースを読んで修正計画を作る | 必要 |
| 公開・非公開リポジトリで修正PRを作成・管理する | 必要 |
| 公開・非公開リポジトリで再ビルドを起動する | 必要 |

GitHub Appの代わりに[tokenを使う](#use-github-token)こともできます。

### GitHub Appを登録する {#register-github-app}

リポジトリの所有者のアカウントでGitHubにサインインしたブラウザを用意してください。
所有者が組織の場合は、その組織のオーナーのアカウントでサインインしてください。

ブラウザは手元のPCのものを使えます。
`<所有者>`は、稼働中のコンテナのソースがあるリポジトリを所有するユーザー名または組織名です。

動いているKestreLynxのコンテナまたはPodの中で登録を行うコマンドは、環境ごとに次のとおりです。

| 環境 | コマンド |
| --- | --- |
| Docker（`docker run --name kestrelynx`で起動） | `docker exec -it kestrelynx kestrelynx github register <所有者>` |
| Docker Compose | `docker compose exec kestrelynx kestrelynx github register <所有者>` |
| Kubernetes（クラスタ内） | `kubectl exec -it -n kestrelynx deployment/kestrelynx -- kestrelynx github register <所有者>` |
| Kubernetes（クラスタの外から`docker run --name kestrelynx`で起動） | `docker exec -it kestrelynx kestrelynx github register <所有者>` |

所有者ごとに、次の順で登録してください。

1. 表のコマンドの`<所有者>`を実際のユーザー名または組織名に置き換えて実行する

    Docker Composeの場合は、`docker-compose.yml`のあるディレクトリで実行してください。

    コマンドは開始用のURL（`https://kestrelynx.dev/github-app/start/#...`）を表示して入力を待ちます。

2. 用意したブラウザで開始用のURLを開き、GitHubのGitHub Appの登録画面を確認する

    別のアカウントでサインインしていると、そのアカウントにアプリが作られ、コマンドは登録を受け付けません。

3. GitHubの画面で「Create GitHub App」を押してアプリを作成する

    アプリ名には`kestrelynx-<所有者>`（34文字まで）が入力されています。
    名前がすでに使われている場合は、画面で名前を変更してから「Create GitHub App」を押してください。

    アプリのインストールは、コマンドがインストール用のリンクを表示してから行ってください。

4. 続けて表示されるページの1行の文字列をコピーし、コマンドに貼り付けてEnterキーで送信する

    登録の開始から1時間以内に行ってください。

    貼り間違えた場合は、初回を含めて3回まで入力できます。
    貼り付けた文字は画面に表示されません。

    コマンドがアプリを受け取れなかった場合や、作られたアプリが指定と違う場合は、アプリをインストールせず、GitHubで削除してから登録をやり直してください。

    削除する場所はコマンドが表示します。
    個人の場合は、Settings → Developer settings → GitHub Apps → 対象のアプリ → Advanced → Delete GitHub Appです。

5. コマンドが表示したインストール用のリンクをブラウザで開き、イメージをビルドするリポジトリと、Composeファイルまたはマニフェストを置いているリポジトリを選んでインストールする

    インストール用のリンクは`https://github.com/apps/<アプリ名>/installations/new`です。

6. コマンドの表示で登録の完了と次のスキャンから有効になる機能を確認する

    コマンドは5秒ごとに最大15分間、インストールを確認します。

    修正PRや再ビルドに必要な所有者の登録が足りない場合は、表示されたコマンドで残りの所有者を登録してください。
    必要な登録がそろうと、再起動なしで次のスキャンからその機能を使えます。

手順5〜6の途中でコマンドを止めた場合や15分を過ぎた場合は、同じ`register`のコマンドをもう一度実行してください。
アプリを作り直さずに、インストールの確認から続けられます。

最初からやり直す場合は、[登録を取り消す](#unregister-github-app)手順で`unregister`を実行してから、`register`を実行してください。

### 登録されるアプリの権限 {#github-app-permissions}

登録されるGitHub Appは非公開で、その所有者だけがインストールできます。
webhookは使いません。

アプリに与えるリポジトリの権限は次のとおりです。

| 権限 | 強さ | 用途 |
| --- | --- | --- |
| Contents | Read and write | ソースの取得、コミットとブランチの作成 |
| Pull requests | Read and write | PRの作成・照合・クローズ、コメントの投稿 |
| Actions | Read and write | 再ビルド用のworkflowの起動と結果の確認 |
| Metadata | Read-only | リポジトリの情報の取得 |

アプリが使えるのは、インストールのときに選んだリポジトリだけです。
修正PRとコメントの作成者は、アプリのbot（`<アプリ名>[bot]`）になります。

### 秘密鍵の保存場所 {#github-app-key-storage}

アプリのIDと秘密鍵は、状態保存用のボリューム`kestrelynx-state`（コンテナ内の`/var/lib/kestrelynx`）の`remediation/github-apps/`の下に保存されます。
`remediation.storage_dir`を変更している場合は、変更先の`github-apps/`の下に保存されます。

`config.yml`に書き足すものはありません。
状態保存用のボリュームとそのバックアップには秘密鍵が含まれます。

### 登録を取り消す {#unregister-github-app}

所有者ごとに、次の順で登録を取り消してください。

1. [登録のコマンドの表](#register-github-app)で、使っている環境のコマンドの`register`を`unregister`に替え、`<所有者>`を実際のユーザー名または組織名に置き換えて実行する

    KestreLynxのホストから登録情報と秘密鍵が削除されます。
    GitHubにはアプリとインストールが残ります。

    再起動なしで次のスキャンから、その所有者のリポジトリの読み取りには、所有者ごとのtoken、既定のtokenの順で使います。
    tokenがなければ、公開リポジトリの読み取りだけを認証なしで行います。

2. GitHubに残ったアプリが不要な場合は、コマンドが表示したURLをブラウザで開いてアプリを削除する

    対象のアプリのAdvanced → Delete GitHub Appを選んでください。

ほかに登録済みのアプリがなく、`remediation.enabled`も修正計画を必要とする[設定](configuration-remediation.md#remediation-basics)も書いていなければ、次のスキャンから修正計画が無効になります。

### tokenを使う {#use-github-token}

tokenを使う手順は、[Docker](getting-started-docker.md#docker-token)・[Docker Compose](getting-started-compose.md#compose-token)・[Kubernetes](getting-started-kubernetes.md#kubernetes-token)のセットアップを参照してください。

GitHub Appの代わりにtokenを使う場合は、`remediation.mappings`に[ソースの対応付け](#map-source)を書きます。
修正先が自動で決まるのは、GitHub Appをインストールしたリポジトリだけです。

tokenで修正PRを作る場合は、`config.yml`に次の設定を追加してください。

```yaml
remediation:
  pull_requests:
    enabled: true  # GitHub Appまたはtokenで修正PRを作る
```

`remediation.pull_requests.enabled`を省略した場合、修正PRの作成にはGitHub Appだけを使います。
GitHub Appを登録せずに修正計画だけを使う場合は、[基本設定](configuration-remediation.md#remediation-basics)の`remediation.enabled`を`true`にしてください。

GitHub Appを登録済みの所有者には、そのアプリだけを使い、`config.yml`のtokenは使いません。
tokenで動いている環境から切り替える場合は、tokenの設定を残したまま[GitHub Appを登録](#register-github-app)してください。

再起動なしで次のスキャンから、その所有者の認証がアプリに切り替わります。
登録を取り消すと、次のスキャンから設定済みのtokenに戻ります。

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

GitHub Appを登録していない所有者のうち、`tokens`にない所有者には、既定の`remediation.github.token`を使います。
すべての所有者を`tokens`に設定する場合は、既定のtokenを省略できます。

GitHub Appの登録がなく、所有者ごとのtokenも既定のtokenもない場合は、公開リポジトリを匿名で読み取ります。
設定の細目は[GitHubのtoken](configuration-remediation.md#remediation-github)を参照してください。

## 修正先の決まり方 {#automatic-targets}

KestreLynxは、`remediation.mappings`に書かれていない稼働中のワークロードの修正先を、次の範囲から自動で決めます。

- 修正先は、GitHub Appをインストールしたリポジトリの既定ブランチにあるファイルに限る
- アーカイブ済みのリポジトリは修正先にならない

ビルド元と依存ファイルのディレクトリ、ワークロードを配置しているファイルは、次のように決めます。

| 決めるもの | 決め方 |
| --- | --- |
| ビルド元 | GitHub Actionsのworkflow（`docker/build-push-action`）がpushするイメージ名とタグを稼働中のイメージ名とタグに照らして、Dockerfileを決める |
| 依存ファイルのディレクトリ | Dockerfileが`COPY`などで取り込む依存ファイルから決め、ファイル名を指定している場合はそのファイルがあるディレクトリを選ぶ |
| Composeでサービスを配置しているファイル | 起動時のComposeファイルと同じファイル名で、同じサービスに稼働中のイメージ名を書いているファイルがGitHub Appをインストールしたリポジトリの中に1つだけあり、そのファイルのリポジトリ内のパスの末尾が起動時のプロジェクトのディレクトリからの相対パスと一致するときに、そのファイルを選ぶ |
| Composeがそのホストでビルドしたイメージのビルド元 | サービスを配置しているファイルとして選んだComposeファイルの`build`が指すDockerfileをビルド元とする |
| Kubernetesでワークロードを配置しているファイル | ワークロードの種類・名前・namespace・コンテナが一致する定義が1つだけあり、イメージ名も一致するときに、そのマニフェストを選ぶ |

ビルド元を決めるときに、稼働中のタグを次のように確かめます。

- workflowに固定のタグだけが書かれている場合は、稼働中のタグがその中にあるときだけビルド元が決まる
- タグに`${{ github.sha }}`などの式や`docker/metadata-action`を使う場合は、タグの違いでビルド元の候補から外れることはない
- Composeファイルの`build`が指定するDockerfile・ビルドコンテキスト・ステージがworkflowのビルドと一致すれば、タグが違ってもビルド元が決まる

Composeで起動したサービスの修正先は、次の使い方を前提に決めます。

- ホストでは、GitにあるComposeファイルを名前も内容も変えずに使っている
- ホストでイメージをビルドするときは、サービスを起動するときと同じ`-f`と`--project-directory`を指定している

この前提に合わない構成では、`remediation.mappings`に対応付けを書いてください。

依存ファイルの修正対象とログの表示は次のとおりです。

- 自動で決まる依存ファイルのディレクトリは、ワークロードごとに1つだけ
- 同じディレクトリに複数の言語の依存ファイルがあっても、自動の対応付けではDockerfileが取り込む種類の依存ファイルだけが修正の対象になる
- Dockerfileがファイル名を指定して別のディレクトリからほかの言語の依存ファイルも取り込むと、`built_from`に`others not decided`と理由が表示される

次の場合は自動では決まりません。

| 場合 | 行うこと |
| --- | --- |
| ビルド元または配置しているファイルの候補が2つ以上ある | `remediation.mappings`に対応付けを書く |
| Composeがホストでビルドしたイメージで、サービスの`build`を書いたComposeファイルを1つに決められず、`no_deploying_file`に理由が表示される | `remediation.mappings`に対応付けを書く |
| Docker Compose 2.12.0より古い版でサービスを起動している | Docker Composeを2.12.0以降に上げ、ホストでビルドしているイメージはビルドし直してからサービスを起動し直すか、`remediation.mappings`に対応付けを書く |
| workflowに書かれた固定のタグの中に稼働中のタグがない | workflowがpushする新しい版に入れ替えて自動で決めるか、今の版を使い続けるなら`remediation.mappings`に対応付けを書く |
| workflowの`actions/checkout`の`ref`に既定ブランチ以外のブランチやタグを直接書いている | `remediation.mappings`に対応付けを書く |
| ビルドするジョブの`actions/checkout`で、`repository`を指定しているか、`path`に`.`以外を指定している | `remediation.mappings`に対応付けを書く |
| `docker/build-push-action`に`context`を書いたジョブで、ビルドのステップより前に`if`や`continue-on-error`などを付けていない`actions/checkout`がない | `remediation.mappings`に対応付けを書く |
| `docker/build-push-action`に`context`を書いたジョブで、`actions/checkout`の`with`に`sparse-checkout`などを指定している | `remediation.mappings`に対応付けを書く |
| workflowの書き方からpushするイメージ名を読み取れないビルドがある（ほかのイメージの修正先も決まらないことがある） | `remediation.mappings`に対応付けを書く |
| 依存ファイルのディレクトリだけが決まらず、`built_from`に`dependencies not decided`と理由が表示される | 言語パッケージの修正PRを出すには、`remediation.mappings`にDockerfileのパス（`dockerfile.path`）と依存ファイルのディレクトリ（`dependencies.directory`）を書く |
| `remediation.mappings`に書いたワークロードと同じイメージを使っている | `remediation.mappings`に対応付けを書く |
| Kustomizeの`images`、Helmのチャート、テンプレートなどで配置までに定義を書き換える | `remediation.mappings`に対応付けを書く |
| `run:`の中の`docker build`や再利用するworkflowの呼び出しなど、`docker/build-push-action`のビルド手順を直接確認できない | `remediation.mappings`に対応付けを書く |

`dependencies not decided`に続く理由には、次のようなものがあります。

- 同じ種類の依存ファイルを複数のディレクトリから取り込み、取り込み元を1つに絞れない
- `COPY`のコピー元に変数を使ったり、`--exclude`を指定したりしているため、取り込むファイルを読み取れない
- ビルドコンテキストに依存ファイルがあるのに、Dockerfileがそれらを取り込んでいない

`docker run`で起動したコンテナはビルド元だけが決まり、イメージタグを変更するPRは作られません。

workflowやComposeファイルの書き方によっては、実際とは違うファイルが修正先に決まることがあります。
違うファイルに決まったワークロードの対応付けを`remediation.mappings`に書くと、そのワークロードには手書きの対応付けが使われます。

修正先は次の手順で確認してください。

1. 次のスキャンの後に、[Docker](getting-started-docker.md#docker-fix-plans)・[Docker Compose](getting-started-compose.md#compose-fix-plans)・[Kubernetes](getting-started-kubernetes.md#kubernetes-fix-plans)のセットアップにあるコマンドでログを確認する
2. 初回と結果が変わったときに出る、`automatic fix target`で始まるワークロードごとの行を探す

`workload`ごとに確認するキーは次のとおりです。

| キー | 意味 |
| --- | --- |
| `built_from` | ビルド元のリポジトリ、ブランチ、Dockerfileに加え、依存ファイルのディレクトリが決まった場合は`dependencies in . (node)`のようにディレクトリの後ろに対象の言語を括弧で囲んで表示する |
| `deployed_from` | ワークロードを配置しているリポジトリ、ブランチ、Composeファイルまたはマニフェスト |
| `no_build_source` | ビルド元が決まらなかった理由 |
| `no_deploying_file` | 配置しているファイルが決まらなかった理由 |
| `not_used` | 手書きの対応付けですでにリポジトリを指定している場合など、見つけた修正先を使わなかった理由 |

Composeがホストでビルドしたサービスでは、`built_from`にComposeファイルの`build`が指すDockerfileが表示され、`no_build_source`は表示されません。

修正先が決まらないときは、[修正先が自動で決まらない場合の確認](remediation-troubleshooting.md#check-automatic-target)を参照してください。

## ソースの対応付け {#map-source}

修正先が自動で決まらなかったワークロードと、GitHub Appの代わりにtokenを使うリポジトリには、`remediation.mappings`に対応付けを書きます。

対応付けを書く手順は、[Docker](getting-started-docker.md#docker-manual-targets)・[Docker Compose](getting-started-compose.md#compose-manual-targets)・[Kubernetes](getting-started-kubernetes.md#kubernetes-manual-targets)のセットアップを参照してください。

手書きの対応付けがあるワークロードには、更新したいファイルをすべて指定してください。
手書きの対応付けで指定したリポジトリでは、その対応付けに書いたファイルだけが修正先になります。

更新したいものと監視対象の環境に合わせて、次のキーを使います。

| 更新したいもの | 設定するキー | 使える環境 |
| --- | --- | --- |
| Composeファイルのイメージタグ | `compose` | Compose |
| Kubernetesマニフェストのイメージタグ | `manifest` | Kubernetes |
| Kustomizeの`images`のタグ | `kustomize` | Kubernetes |
| Helmのvaluesのイメージタグ | `helm_values` | Kubernetes |
| Dockerfileのベースイメージ | `dockerfile` | Compose・docker run・Kubernetes |
| 再ビルドで所見が消える見込みのイメージ | `dockerfile`と`rebuild_workflow` | Compose・docker run・Kubernetes |
| 言語パッケージ | `dependencies` | Compose・docker run・Kubernetes |

Kubernetesでの`manifest`・`kustomize`・`helm_values`・`dockerfile`の設定例は、[Kubernetesのイメージタグ更新の準備](remediation-setup-kubernetes-tags.md)を参照してください。

手書きの対応付けで再ビルドを起動する場合は、workflowが使うDockerfileの場所を確認し、`dockerfile`を明示してください。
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

## 非公開イメージの認証 {#configure-registry-auth}

トップレベルの`registries`に、修正計画と通常のスキャンで非公開イメージを読み取るための認証情報を設定します。
公開イメージだけを扱う場合、この設定は不要です。

一時的なtokenを発行するサーバー（token service）がレジストリと別のホストにある場合は、認証情報の送付先を確認し、そのホストを`token_hosts`に追加してください。

Docker Hubでは、次のように`token_hosts`に`auth.docker.io`を指定し、認証情報を実際の値へ置き換えてください。

```yaml
registries:
  - host: docker.io
    username: example-puller
    password: "REPLACE_WITH_REGISTRY_READ_TOKEN"
    token_hosts: [auth.docker.io]
```

GitHub Container Registry（`ghcr.io`）からイメージを取得するには、`password`に`read:packages`スコープのpersonal access token (classic)を指定してください。
fine-grained personal access tokenは使えません。

各キーの設定条件は[イメージレジストリの認証](configuration.md#registries)、送付先の制限は[認証情報の送付範囲](outbound-communication.md#credential-destinations)を参照してください。

DockerとDocker Composeでの設定と反映は、それぞれ[Dockerでの手順](getting-started-docker.md#docker-registry-auth)と[Docker Composeでの手順](getting-started-compose.md#compose-registry-auth)に従ってください。
Kubernetesクラスタ内での設定と反映は、[クラスタ内での非公開レジストリの認証](getting-started-kubernetes.md#kubernetes-private-registry)に従ってください。

## PR作成の前提と注意 {#enable-pr-creation}

複数のホストでKestreLynxを動かす場合、同じリポジトリをインストール先に選ぶのは1つのホストのアプリだけにしてください。
手書きの対応付けでは、同じファイルを更新する対応付けを1つのホストだけに書いてください。

PRの重複を防ぐ仕組みはホストごとです。

ほかのホストで修正計画だけを使う場合は、`rebuild_workflow`も`remediation.rebuild.enabled`も書かず、`config.yml`に次の設定を追加してください。

```yaml
remediation:
  pull_requests:
    enabled: false  # GitHub Appを登録していても修正PRを作らない
```

PRを作ると、対象リポジトリの`pull_request`を契機とするワークフローが起動することがあります。
PR本文を編集する場合は、記録の照合と復旧に使うHTMLコメントの識別マーカーを残してください。

配布のCompose構成では、計画やPR処理の記録、再ビルドの起動の記録は状態保存用のボリュームに保存されます。
`remediation.storage_dir`を変更する場合は、コンテナを作り直しても残る場所を指定してください（[基本設定](configuration-remediation.md#remediation-basics)）。

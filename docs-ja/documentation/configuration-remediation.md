---
description: "KestreLynxの修正計画と修正PRに使うGitHubのtoken、ソースの対応付け、再ビルドを起動するworkflow、処理の上限、パッケージの削除、作業用コンテナの設定を説明します。"
---

# 修正計画と修正PRの設定

機能の入口は[修正計画の案内](remediation.md#contents)、有効化の方法はセットアップの[環境ごとの手順](getting-started.md#environments)を参照してください。

## 基本設定 {#remediation-basics}

修正計画の有効化、修正PRの有効化、自動で決まった修正先での再ビルドの有効化、記録の保存先を設定します。
手書きの対応付けで再ビルドを起動する場合は、[`rebuild_workflow`](#remediation-rebuild-workflow)を使います。

各設定で行う処理は[計画とPRの実行範囲](remediation-logic.md#plan-and-pr-execution)、保存する内容は[保存ファイル](remediation-pr-logic.md#stored-records)を参照してください。

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `remediation.enabled` | いいえ | GitHub Appの登録に従う | Docker・Kubernetesで、`true`なら修正計画を有効にし、`false`ならGitHub Appを登録していても無効にします。 |
| `remediation.pull_requests.enabled` | いいえ | GitHub Appの登録に従う | `true`ならGitHub Appまたはtokenで修正PRを作り、`false`ならGitHub Appを登録していても修正PRを作りません。 |
| `remediation.rebuild.enabled` | いいえ | `false` | `true`なら、自動で決まった修正先で、KestreLynxが見つけたビルド用のworkflowのうち準備が済んだものを起動します。 |
| `remediation.storage_dir` | いいえ | `/var/lib/kestrelynx/remediation` | 計画、配信記録、PR記録、再ビルドの起動の記録、ツールキャッシュ、取得した実行環境の一覧、取得した作業用イメージの記録を保存する絶対パスのディレクトリです。 |

有効化の設定を省略すると、スキャンのたびにGitHub Appの登録を確認し、次の表のとおりに動作します。

| 省略した設定 | 動作 |
| --- | --- |
| `remediation.enabled` | GitHub Appが1つでも登録済みなら修正計画が有効になります。 |
| `remediation.pull_requests.enabled` | GitHub Appが1つでも登録済みなら修正PRが有効になり、書き込みにはGitHub Appだけを使い、`config.yml`のtokenは使いません。 |

`remediation.enabled`を省略しても、次のいずれかを設定すると、GitHub Appの登録にかかわらず修正計画が有効になります。

- `remediation.pull_requests.enabled: true`
- `remediation.rebuild.enabled: true`
- `remediation.package_removal.enabled: true`
- `rebuild_workflow`

`remediation.rebuild.enabled: true`と`remediation.enabled: false`を一緒に指定すると設定エラーになります。

`remediation.rebuild.enabled: true`を設定して再ビルドを起動すると、workflow全体が動き、デプロイまで行うworkflowではデプロイまで進みます。
設定の手順は、[Docker](getting-started-docker.md#docker-rebuilds)・[Docker Compose](getting-started-compose.md#compose-rebuilds)・[Kubernetes](getting-started-kubernetes.md#kubernetes-rebuilds)のセットアップの「再ビルドを設定する」を参照してください。

`state.path`を変えても、`remediation.storage_dir`の保存先は変わりません。

## GitHubのtoken {#remediation-github}

GitHub Appを登録しない所有者のリポジトリに使うGitHubのtokenを設定します。
GitHub Appを登録した所有者のリポジトリには、この節で設定したtokenを使いません。

設定の手順は、[Docker](getting-started-docker.md#docker-token)・[Docker Compose](getting-started-compose.md#compose-token)・[Kubernetes](getting-started-kubernetes.md#kubernetes-token)のセットアップの「GitHub Appの代わりにtokenを使う」を参照してください。
所有者ごとに選ばれる認証手段と、認証情報が足りない場合の動作は[認証情報の確認](remediation-logic.md#credential-check)を参照してください。

GitHubのtokenの設定項目を次の表に示します。

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `remediation.github.token` | いいえ | 空 | `tokens`にない所有者のリポジトリに使う既定のGitHub tokenです。空白・制御文字は含められません。 |
| `remediation.github.tokens` | いいえ | `[]` | 所有者ごとのGitHub tokenの一覧です。対象リポジトリの所有者に一致する項目があれば、既定のtokenの代わりに使います。 |
| `remediation.github.tokens[].owner` | はい | なし | GitHubのユーザー名または組織名です。大文字・小文字を区別せずに比較し、同じ所有者の重複指定はエラーになります。 |
| `remediation.github.tokens[].token` | はい | なし | その所有者のリポジトリに使う、空でないGitHub tokenです。空白・制御文字は含められません。 |

### tokenに必要な権限

GitHub tokenに必要な権限を次の表に示します。
tokenは、対象リポジトリに限定したfine-grained tokenを使います。

| やりたいこと | tokenに必要な権限 |
| --- | --- |
| 公開リポジトリのソースを読んで修正計画を作る | 不要 |
| 非公開リポジトリのソースを読んで修正計画を作る | Contents: Read |
| 修正PRを作成・管理する | ContentsとPull requests: Read and write |
| 再ビルドを起動し、実行の結果を確認する | Contents: Read、Actions: Read and write |
| 同じリポジトリで修正PRを作成・管理し、再ビルドも起動する | ContentsとPull requestsとActions: Read and write |

ActionsのRead and writeを持つtokenでは、実行の取り消しややり直しもできます。
KestreLynxが再ビルドのために行う書き込みは、指定したworkflowの起動だけです。

tokenの送付先は[認証情報の送付範囲](outbound-communication.md#credential-destinations)を参照してください。

## ソースの対応付け {#remediation-mappings}

`remediation.mappings`に書かれていない稼働中のワークロードの修正先は、GitHub Appをインストールしたリポジトリから[自動で決まります](remediation-setup.md#automatic-targets)。
修正先が決まらなかった場合や、GitHub Appの代わりにtokenを使う場合は、ワークロードとGitHub上のファイルの対応付けを書いてください。

手書きの対応付けがあるワークロードとリポジトリでは、対応付けに書いたソースだけを使います。
1つの項目に書いたソースは、同じ`repository`と`base_branch`を使います。

リポジトリやブランチが異なるソースは、同じ`workload`を指定した別の項目に分けてください。
対応するファイル形式は[対応する入力形式](remediation-reference.md#supported-inputs)を参照してください。

手書きの対応付けで再ビルドを起動する場合は、`dockerfile`と同じ項目に[`rebuild_workflow`](#remediation-rebuild-workflow)を指定します。

対応付けの一覧は次の項目で設定します。

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `remediation.mappings` | いいえ | `[]` | 稼働中のコンテナと、修正計画や修正PR、再ビルドの起動に使うGitHub上のファイルとの対応を列挙します。 |

### docker run {#remediation-mappings-docker-run}

`docker run`で動かしているコンテナには、`workload`に`container/<名前>`を指定します。

Dockerfileのベースイメージを更新するには`dockerfile`、言語パッケージを更新するには`dependencies`を指定します。
どちらか一方、または両方を設定してください。

```yaml
remediation:
  mappings:
    - workload: container/example-api
      repository: example/application
      base_branch: main
      dockerfile:
        path: Dockerfile
      dependencies:
        directory: .
```

`docker run`のコンテナの対応付けに使う設定項目を示します。

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `remediation.mappings[].workload` | はい | なし | 起動ログの`running workload`の行にある`workload=`の値（`container/<名前>`）を、大文字・小文字を変えずに指定します。 |
| `remediation.mappings[].repository` | はい | なし | 対象ファイルを保存しているGitHubリポジトリを`owner/name`形式で指定します。 |
| `remediation.mappings[].base_branch` | はい | なし | 対象ファイルの読み取り、修正PRの宛先、workflowの起動に使うGitブランチ名を指定します。 |
| `remediation.mappings[].dockerfile.path` | `dockerfile`を設定する場合 | なし | 対象イメージのビルドに使うDockerfileを、リポジトリのルートからのパスで指定します。 |
| `remediation.mappings[].dockerfile.target` | いいえ | Dockerfileの最後のステージ | 対象イメージのビルドに使うステージ名を指定します。そのステージが継承するベースイメージが更新対象になります。 |
| `remediation.mappings[].rebuild_workflow` | いいえ | なし | `dockerfile`と同じ項目に、[再ビルドを起動するworkflow](#remediation-rebuild-workflow)のファイル名を指定します。 |
| `remediation.mappings[].dependencies.directory` | `dependencies`を設定する場合 | なし | 更新対象の言語パッケージを管理する依存ファイルのあるディレクトリを、リポジトリのルートからのパスで指定します。ルートにある場合は`.`を指定します。 |

### Compose {#remediation-mappings-compose}

Composeで動かしているサービスには、`workload`に`compose/<project>/<service>`を指定します。

更新対象に合わせて、Composeファイルのイメージタグには`compose`、Dockerfileのベースイメージには`dockerfile`、言語パッケージには`dependencies`を指定します。
この3種類から1種類以上を選びます。

```yaml
remediation:
  mappings:
    - workload: compose/shop/web
      repository: example/shop
      base_branch: main
      compose:
        path: compose.yml
      dependencies:
        directory: .
```

Composeのサービスの対応付けに使う設定項目を示します。

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `remediation.mappings[].workload` | はい | なし | 起動ログの`running workload`の行にある対象サービスの`workload=`の値（`compose/<project>/<service>`）を指定します。 |
| `remediation.mappings[].repository` | はい | なし | 対象ファイルを保存しているGitHubリポジトリを`owner/name`形式で指定します。 |
| `remediation.mappings[].base_branch` | はい | なし | 対象ファイルの読み取り、修正PRの宛先、workflowの起動に使うGitブランチ名を指定します。 |
| `remediation.mappings[].compose.path` | `compose`を設定する場合 | なし | 対象のComposeファイルを、リポジトリのルートからのパスで指定します。 |
| `remediation.mappings[].compose.service` | いいえ | `workload`のサービス名 | Composeファイル内のサービス名が稼働中のサービス名と異なる場合だけ、ファイル内の名前を指定します。 |
| `remediation.mappings[].dockerfile.path` | `dockerfile`を設定する場合 | なし | 対象イメージのビルドに使うDockerfileを、リポジトリのルートからのパスで指定します。 |
| `remediation.mappings[].dockerfile.target` | いいえ | Dockerfileの最後のステージ | 対象イメージのビルドに使うステージ名を指定します。そのステージが継承するベースイメージが更新対象になります。 |
| `remediation.mappings[].rebuild_workflow` | いいえ | なし | `dockerfile`と同じ項目に、[再ビルドを起動するworkflow](#remediation-rebuild-workflow)のファイル名を指定します。 |
| `remediation.mappings[].dependencies.directory` | `dependencies`を設定する場合 | なし | 更新対象の言語パッケージを管理する依存ファイルのあるディレクトリを、リポジトリのルートからのパスで指定します。ルートにある場合は`.`を指定します。 |

Composeの`build`からDockerfileとビルド対象ステージを特定できる場合は、`dockerfile`の指定を省略できます。
特定できる条件と、明示した`dockerfile`との照合は[ベースイメージの特定](remediation-base-image-logic.md#base-image-selection)を参照してください。

再ビルドを起動する場合は、`dockerfile`を明示してください。
同じ項目に`compose`も指定できます。

### Kubernetes {#remediation-mappings-kubernetes}

Kubernetesのコンテナには、`workload`に`<kind>/<namespace>/<name>/<container>`を指定します。
`kind`は`deployment`・`statefulset`・`daemonset`・`job`・`cronjob`・`pod`のいずれかで、続く3つの値は名前空間、ワークロード名、コンテナ名です。

イメージタグの更新には、通常のマニフェストなら`manifest`、Kustomizeなら`kustomize`、Helmのvaluesファイルなら`helm_values`を選びます。
1つのコンテナには、イメージタグを管理している方法を1種類だけ指定してください。

Dockerfileのベースイメージには`dockerfile`、言語パッケージには`dependencies`を指定します。
各項目には1種類以上のソースが必要です。

修正計画が有効なとき、`kubernetes.namespaces`の対象外の名前空間への対応付けは起動時に警告され、計画には使われません。

```yaml
remediation:
  mappings:
    - workload: deployment/example/web/app
      repository: example/application
      base_branch: main
      manifest:
        path: apps/web.yaml
      dockerfile:
        path: docker/Dockerfile
      dependencies:
        directory: .
```

Kubernetesのコンテナの対応付けに使う設定項目を示します。

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `remediation.mappings[].workload` | はい | なし | 起動ログの`running workload`の行にある対象コンテナの`workload=`の値を指定します。 |
| `remediation.mappings[].repository` | はい | なし | 対象ファイルを保存しているGitHubリポジトリを`owner/name`形式で指定します。 |
| `remediation.mappings[].base_branch` | はい | なし | 対象ファイルの読み取り、修正PRの宛先、workflowの起動に使うGitブランチ名を指定します。 |
| `remediation.mappings[].manifest.path` | `manifest`を設定する場合 | なし | 対象コンテナのイメージタグを記述したマニフェストを、リポジトリのルートからのパスで指定します。 |
| `remediation.mappings[].manifest.object.kind` | いいえ | `workload`の種類に対応するマニフェストの`kind` | ファイル内の対象オブジェクトの種類を指定します。`workload`の種類に対応する`Deployment`・`StatefulSet`・`DaemonSet`・`Job`・`CronJob`・`Pod`を使います。 |
| `remediation.mappings[].manifest.object.name` | いいえ | `workload`の`name` | ファイル内の対象オブジェクトの名前を指定します。稼働中のワークロード名とファイル内の名前が異なる場合に設定します。 |
| `remediation.mappings[].kustomize.path` | `kustomize`を設定する場合 | なし | 対象のKustomizeファイルを、リポジトリのルートからのパスで指定します。ファイル名は`kustomization.yaml`・`kustomization.yml`・`Kustomization`のいずれかです。 |
| `remediation.mappings[].kustomize.image` | `kustomize`を設定する場合 | なし | `newTag`を更新する`images`の項目を、その項目の`name`の値で指定します。タグやdigestを含めずに書いてください。 |
| `remediation.mappings[].kustomize.affects` | いいえ | `[]` | 指定した`images`の項目でタグが決まるコンテナのうち、`workload`以外を`<kind>/<namespace>/<name>/<container>`形式ですべて列挙します。通常のinit containerも含めます。省略する前に、その項目を使うのが`workload`のコンテナだけであることを確認してください。 |
| `remediation.mappings[].helm_values.path` | `helm_values`を設定する場合 | なし | 対象のvaluesファイルを、リポジトリのルートからのパスで指定します。拡張子は`.yaml`または`.yml`です。 |
| `remediation.mappings[].helm_values.key` | `helm_values`を設定する場合 | なし | イメージを指定しているキーを`image`や`app.image`のように書きます。`repository`と`tag`を持つ項目、または`nginx:1.27.2`のような文字列の項目を指し、`tag`自体は指しません。ドットは階層の区切りに使い、各キー名には英数字・`_`・`-`を使います。 |
| `remediation.mappings[].helm_values.affects` | いいえ | `[]` | 指定したvaluesのキーでタグが決まるコンテナのうち、`workload`以外を`<kind>/<namespace>/<name>/<container>`形式ですべて列挙します。通常のinit containerも含めます。省略する前に、そのキーを使うのが`workload`のコンテナだけであることを確認してください。 |
| `remediation.mappings[].dockerfile.path` | `dockerfile`を設定する場合 | なし | 対象イメージのビルドに使うDockerfileを、リポジトリのルートからのパスで指定します。 |
| `remediation.mappings[].dockerfile.target` | いいえ | Dockerfileの最後のステージ | 対象イメージのビルドに使うステージ名を指定します。そのステージが継承するベースイメージが更新対象になります。 |
| `remediation.mappings[].rebuild_workflow` | いいえ | なし | `dockerfile`と同じ項目に、[再ビルドを起動するworkflow](#remediation-rebuild-workflow)のファイル名を指定します。 |
| `remediation.mappings[].dependencies.directory` | `dependencies`を設定する場合 | なし | 更新対象の言語パッケージを管理する依存ファイルのあるディレクトリを、リポジトリのルートからのパスで指定します。ルートにある場合は`.`を指定します。 |

設定例と、コンテナを`workload`と`affects`に分けて指定する方法は、[KustomizeのPR設定](remediation-setup-kubernetes-tags.md#kustomize-pull-requests)と[HelmのvaluesのPR設定](remediation-setup-kubernetes-tags.md#helm-values-pull-requests)を参照してください。

## 再ビルドを起動するworkflow {#remediation-rebuild-workflow}

手書きの対応付けで再ビルドに使うGitHub Actionsのworkflowを、`dockerfile`と同じ項目の`rebuild_workflow`に指定します。
設定例は[Dockerfileの対応付けにworkflowを指定する](remediation-setup-rebuild.md#map-rebuild-workflow)を参照してください。

workflowの指定に使うキーは次のとおりです。

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `remediation.mappings[].rebuild_workflow` | いいえ | なし | 再ビルドに使うworkflowのファイル名を、`.github/workflows/`直下のファイルから指定します。 |

ファイル名は`build.yml`のように、次の形式で指定してください。

- 拡張子は`.yml`または`.yaml`で、拡張子を含めて255バイト以内
- 使える文字はASCIIの英数字・`.`・`_`・`-`で、先頭の`.`と`-`は不可
- ディレクトリ名を含むパス、空文字列、`null`は不可

`rebuild_workflow`を指定すると、`remediation.rebuild.enabled`を設定していなくても再ビルドを起動します。
`remediation.enabled`を省略していても修正計画が有効になり、`remediation.enabled: false`と一緒に指定すると設定エラーになります。

手書きの対応付けで`rebuild_workflow`を指定したリポジトリの所有者ごとに、[GitHub Appの登録](remediation-setup.md#register-github-app)または[tokenの設定](#remediation-github)が必要です。
認証情報が足りない場合の動作は[認証情報の確認](remediation-logic.md#credential-check)を参照してください。

`remediation.pull_requests.enabled`が`false`でも、`repository`にあるworkflow全体を`base_branch`で起動します。
個別のjobは選べません。

`workflow_dispatch`の必須の入力と既定のブランチの要件は[workflowの必須の入力と既定のブランチ](remediation-setup-rebuild.md#configure-workflow-dispatch)、起動対象は[再ビルドの起動と稼働中のイメージの確認](remediation-rebuild-logic.md)を参照してください。

## 処理の上限 {#remediation-limits}

修正計画の作成、更新候補の比較、修正PRの作成などに使う処理の上限を設定します。

上限による結果は[理由コード](remediation-reason-codes.md#reason-codes)、PRの扱いは[PRの管理](remediation-pr-logic.md#pr-management)、実行期限と後処理は[作業用コンテナの実行](remediation-worker-logic.md#worker-execution)を参照してください。

[新しい系列の確認](remediation-image-logic.md#newer-series-check)も、候補スキャン・比較元の再スキャン・タグ一覧の取得・レジストリ要求の上限を通常の処理と共有します。

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `remediation.limits.candidate_scans_per_cycle` | `10` | 1サイクルの候補イメージのスキャン数で、正の整数です。 |
| `remediation.limits.baseline_rescans_per_cycle` | `10` | 比較条件をそろえるための1サイクルの比較元の再スキャン数で、正の整数です。 |
| `remediation.limits.registry_requests_per_cycle` | `200` | token交換を含む1サイクルのイメージレジストリへのHTTP要求数で、正の整数です。稼働イメージのスキャン前にログインの要否を確かめる要求は集計対象外ですが、候補イメージのスキャン前の同様の要求は集計対象です。 |
| `remediation.limits.tag_pages_per_repository` | `20` | イメージリポジトリごとのタグ一覧取得の要求数で、対象系列を探索する要求も含む正の整数です。 |
| `remediation.limits.cycle_timeout` | `30m` | 計画、依存更新、PR処理の期限で、正の期間です。通常の稼働イメージのスキャンは含みません。 |
| `remediation.limits.new_prs_per_cycle` | `3` | PR有効時の1サイクルの新規PR数で、正の整数です。 |
| `remediation.limits.open_prs` | `10` | PR有効時の設定したリポジトリ全体で開いているKestreLynxのPR数で、正の整数です。 |
| `remediation.limits.dependency_jobs_per_cycle` | `3` | 1サイクルで試みる依存更新の単位数で、正の整数です。パッケージ数やコンテナ数ではありません。 |
| `remediation.limits.job_timeout` | `6m` | 各作業用コンテナの作成・実行・結果回収の期限で、`1m`〜`60m30s`です。 |

再ビルドの起動の要求は1周期に5件までです。
PR数の上限とは別に適用され、設定で変更できません。

## パッケージの削除 {#remediation-package-removal}

Sensorの観測を使うパッケージの削除PRは、次の項目で設定します。

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `remediation.package_removal.enabled` | `false` | `true`で削除PRを有効にするには、`runtime.enabled: true`に加え、`remediation.pull_requests.enabled`を省略してGitHub Appを登録するか、`remediation.pull_requests.enabled: true`を指定します。 |
| `remediation.package_removal.observation_days` | `7` | 各コンテナの起動時から必要な観測日数を1〜90日の整数で指定します。 |
| `remediation.package_removal.keep` | `[]` | 削除から除くapkパッケージの名前を、重複なしで256個まで指定します。 |

パッケージの削除PRを有効にする手順は、[Docker](getting-started-docker.md#docker-removal)・[Docker Compose](getting-started-compose.md#compose-removal)・[Kubernetes](getting-started-kubernetes.md#kubernetes-removal)のセットアップを参照してください。

## 作業用コンテナ {#remediation-worker}

作業用コンテナは、修正PRで言語パッケージを更新する際に、npm・pnpm・pip・uv・Go・Gradle・Rust・Ruby・PHPによる依存の更新（lockfileの更新など）をKestreLynx本体とは別に実行するための使い捨てのコンテナです。
実行環境の一覧は、言語パッケージの更新に使うNode.js・Python・Go・Gradle・Rust・Ruby・Composerの系列ごとに、実行版、digestで固定した公式イメージ、サポート終了日をまとめたものです。

作業用イメージの固定と取得不能時の扱いは[公式イメージの固定](remediation-worker-logic.md#worker-images)、系列は[対応する実行環境](remediation-reference.md#supported-runtimes)、通信先は[作業用イメージの取得](outbound-communication.md#worker-image-downloads)を参照してください。

ツールの扱いは[ツール公開後の待機](remediation-node-python-logic.md#tool-release-age)、[ツールの取得と照合](remediation-node-python-logic.md#tool-verification)、[ツールキャッシュの再利用](remediation-node-python-logic.md#tool-cache)を参照してください。

作業プログラムをコンテナに渡す際の検査は[コンテナへの入力](remediation-worker-logic.md#worker-inputs)を参照してください。

| 設定項目 | 既定値 | 説明 |
| --- | --- | --- |
| `remediation.worker.registry` | 空 | Docker Hubミラーの`host[:port][/path]`を小文字で指定します。空の場合はDocker Hubを使います。scheme・タグ・digest・`//`・`..`を含めず、パスには小文字英数字と区切りの`.`・`_`・`-`を使います。ミラーには指定したホストとパスの下に、公式イメージと同じ内容の`library/node`・`library/python`・`library/golang`・`library/gradle`・`library/rust`・`library/ruby`・`library/composer`を配置します。 |
| `remediation.worker.runtime_table.update` | `true` | [実行環境の一覧の更新](remediation-worker-logic.md#runtime-table-updates)を有効にし、`false`の場合は取得せず保存した一覧も使わずに同梱の一覧を使います。 |
| `remediation.worker.runtime_table.repository` | `ghcr.io/kitsunetrail/kestrelynx-runtimes` | [実行環境の一覧の取得元](remediation-worker-logic.md#runtime-table-updates)をミラーへ変更するためのリポジトリを指定します。 |
| `remediation.worker.tool_versions.min_release_age` | `72h` | npm・pnpm・uv・Bundlerの公開から使用までの最小待機時間で、`72h`や`30m`のような正の期間です。`0`や負の値は指定できません。 |
| `remediation.worker.tool_versions.cache_max_size` | `1GiB` | npm・pnpm・uv・Bundlerのキャッシュ容量の上限です。整数のバイト数、または整数に`B`・`KiB`・`MiB`・`GiB`を付け、最低`128MiB`を指定します。 |
| `remediation.worker.program_dir` | 空 | 空または絶対パスで、開発用の作業プログラムを置くディレクトリです。通常の配布版では指定不要です。 |

`remediation.worker.runtime_table.repository`は、scheme・タグ・digest・`//`・`..`を含めず、小文字の`host[:port]/path`で指定します。
読むタグは`1`で固定され、指定できません。

既定の取得元には、`registries`に`ghcr.io`の認証情報があっても送りません。
別のリポジトリを指定した場合は、そのホストの`registries`の認証情報を使います。

### Kubernetes {#remediation-worker-kubernetes}

Kubernetesモードの言語パッケージ更新に使います。[導入手順](remediation-setup-work-pods.md#kubernetes-language-updates)に従い、利用者が作業用namespaceと必要なリソースを適用します。

これらの設定は、KestreLynxがKubernetesクラスタをスキャンする場合だけ使えます。名前・イメージ名・数値の形式が不正な場合は、起動時にエラーになります。

| 設定項目 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `remediation.worker.kubernetes.namespace` | `remediation.worker.kubernetes`のほかの項目を設定する場合 | 空 | 作業用Podを作るnamespace名です。未設定の場合はMaven以外の言語パッケージ更新が`work_namespace_not_configured`で手動対応になります。 |
| `remediation.worker.kubernetes.service_account` | いいえ | `kestrelynx-work` | 作業用PodのServiceAccount名で、権限とトークンを持たないものを指定します。 |
| `remediation.worker.kubernetes.priority_class` | いいえ | `kestrelynx-work` | 作業用PodのPriorityClass名で、`preemptionPolicy: Never`のものを指定します。 |
| `remediation.worker.kubernetes.receiver_image` | クラスタの外から言語パッケージを更新する場合 | 空 | 入力ファイルを受け取るコンテナのKestreLynxイメージを`repository@sha256:...`で指定します。空の場合はKestreLynx自身のPodの状態からdigestを含むイメージ名を取得します。クラスタの外では自身のPodから取得できないため、空のままだと言語パッケージ更新は`work_image_unavailable`で行われません。 |
| `remediation.worker.kubernetes.max_concurrent_pods` | いいえ | `1` | 同じインスタンスが同時に保持する作業用Pod数の上限で、`1`〜`16`を指定し、未削除の終了済みPodは数え、削除中のPodは数えません。削除中のPodを含む総数は作業用namespaceのResourceQuotaで制限します。 |
| `remediation.worker.kubernetes.runtime_class` | いいえ | 空 | 未対応のため空にし、指定した場合は`work_runtime_class_unsupported`で手動対応になります。 |

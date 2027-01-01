---
description: "修正計画や更新候補、PRが出ないときに、Slackの通知やWebhookの理由コードを同じサイクルのKestreLynxのログと照合します。計画を記録するplan.jsonとPR処理を記録するprs.jsonの確認方法も示します。"
---

# 候補やPRが出ない場合

通知の表示や理由コードから、候補やPRが出ない原因を確認するページです。
状況に合う節を選び、通知やログの表示に合う行の対処を行ってください。

表にない理由コードの意味は[理由コード](remediation-reason-codes.md#reason-codes)で確認してください。

Slackの言語パッケージの「更新候補」は、次のいずれの場合にも表示されます。

- 依存更新をまだ実行していない（Webhookの`category`は`dependency_update_candidate`）
- 依存更新の検査を通ったが、PRがまだない（Webhookの`category`は`pr_candidate`）

「更新候補」の表示だけでは、依存更新とPR作成のどちらの段階の問題かを区別できません。
区別できない場合は、先に[更新を実行できない場合の確認](#check-update-failure)を確認してください。

このページで使う用語は[用語](index.md#terms)を参照してください。

状況に応じて、次の節へ進んでください。

| 状況 | 見る節 |
| --- | --- |
| 修正先が自動で決まらない | [修正先が自動で決まらない場合の確認](#check-automatic-target) |
| 修正計画の通知が届かない・計画に目当ての項目がない | [計画が出ない場合の確認](#check-missing-plan) |
| 言語パッケージの`category`が`dependency_update_candidate`・更新の失敗理由がある | [更新を実行できない場合の確認](#check-update-failure) |
| 認証情報が足りない場合の警告が出る・所有者ごとの認証手段を確認したい | [GitHubの認証手段の確認](#check-github-credentials) |
| イメージの更新候補がある・言語パッケージの`category`が`pr_candidate`なのにPRがない | [PRを作れない場合の確認](#check-missing-pr) |
| パッケージの削除候補が出ない | [削除の候補が出ない場合の確認](#check-missing-removal) |
| 「Pull Requestの作成を停止中」と出る・記録のエラーが出る | [記録を照合できない場合の確認](#check-record-failure) |

## 診断情報の取得 {#collect-diagnostics}

診断には、調べるワークロードとイメージについて、1回のサイクルで出た計画・通知・ログをそろえて使います。
次の順に確認してください。

1. 調べるワークロード、イメージ、通知の日時を控える
2. Slackの対象行の文、またはWebhookの対象項目の`category`・`reason`・`detail`から、分類・理由・詳細を確認する
3. PR処理の問題では、通知されたPRの状態・操作結果と、その通知と同じサイクルのKestreLynxのログを確認する
4. 再ビルドの起動の問題では、起動の記録と同じサイクルのKestreLynxのログを確認し、GitHub Actionsの実行履歴と照合する

通知がない場合に読む`plan.json`、PR処理の記録である`prs.json`、再ビルドの起動の記録である`rebuilds.json`の場所は[保存ファイル](remediation-pr-logic.md#stored-records)を参照してください。
理由の定義は[理由コード](remediation-reason-codes.md#reason-codes)、通知で省略された情報の確認先は[詳細な結果の確認先](remediation-results.md#detailed-results)を参照してください。

再ビルドの起動・確認の結果は`plan.json`には含まれません。
Webhookでは`remediation.rebuilds`と`remediation.rebuild_problems`、通知先を設定していない場合はログの`rebuild request`と`rebuild problem`を確認してください。

配布構成のコンテナ名と既定の保存先を使うDockerの取得例です。
コンテナ名や`remediation.storage_dir`を変更している場合は、実際の値に置き換えてください。

```sh
docker cp kestrelynx:/var/lib/kestrelynx/remediation/plan.json ./plan.json
docker cp kestrelynx:/var/lib/kestrelynx/remediation/prs.json ./prs.json
docker cp kestrelynx:/var/lib/kestrelynx/remediation/rebuilds.json ./rebuilds.json
docker logs kestrelynx > kestrelynx.log 2>&1
```

配布構成のnamespace・Deployment名と既定の保存先を使うKubernetesの取得例です。
名前や保存先を変更している場合は、実際の値に置き換えてください。

```sh
kubectl -n kestrelynx exec deployment/kestrelynx -c kestrelynx -- cat /var/lib/kestrelynx/remediation/plan.json > plan.json
kubectl -n kestrelynx exec deployment/kestrelynx -c kestrelynx -- cat /var/lib/kestrelynx/remediation/prs.json > prs.json
kubectl -n kestrelynx exec deployment/kestrelynx -c kestrelynx -- cat /var/lib/kestrelynx/remediation/rebuilds.json > rebuilds.json
kubectl -n kestrelynx logs deployment/kestrelynx -c kestrelynx > kestrelynx.log 2>&1
```

## 修正先が自動で決まらない場合の確認 {#check-automatic-target}

KestreLynxのログで、`automatic fix target`で始まる行を確認してください。
確認コマンドとワークロードごとのキーの意味は[修正先の決まり方](remediation-setup.md#automatic-targets)を参照してください。

`automatic fix targets: the repositories of the GitHub Apps are read`の行には、所有者の数が`owners`、リポジトリの数が`repositories`に出ます。
`automatic fix targets`の行には、調べたワークロードの数が`workloads`、自動で決まった対応付けの数が`mappings`に出ます。

修正先が決まらない場合は、ログの表示に合わせて次の対処を行ってください。

| 表示 | 意味 | 行うこと |
| --- | --- | --- |
| `automatic fix targets: the repositories of the GitHub Apps are being read, the next cycle goes on; nothing is decided until then` | アプリのインストール先のうち、`still_to_read`に示された数のリポジトリがまだ読み取れていない | 次のスキャンを待つ |
| `automatic fix targets: nothing is decided while a repository of the GitHub Apps cannot be read; take it out of the installation, or map the workloads in remediation.mappings` | `problems`には、リポジトリを読み取れなかった場合はリポジトリ名が、リポジトリの一覧を取得できなかった場合は所有者名が出る | `problems`に表示された名前に応じて表の下の対処を行う |
| `automatic fix targets: the repositories of the GitHub Apps hold more files to look at than are kept, so nothing is decided; install the apps on fewer repositories, or write the mappings in remediation.mappings` | 修正先を決めるために確認するファイルが多すぎる | インストール先のリポジトリを減らすか、`remediation.mappings`に対応付けを書く |
| `automatic fix targets: not every file of the repositories could be read in this cycle, the next cycle goes on; nothing is decided until then` | 今回のスキャンでは必要なファイルをすべて読み取れなかった | 次のスキャンを待つ |
| `automatic fix target: not decided, write a mapping for the workload in remediation.mappings to set one` | `workload`に示されたワークロードの修正先が決まらなかった | `no_build_source`・`no_deploying_file`・`not_used`に表示された理由を読み、[対応付けを書く](remediation-setup.md#map-source) |

`problems`に表示された名前ごとの対処は次のとおりです。

- リポジトリ名が出た場合は、読み取れないリポジトリをインストール先から外すか、`remediation.mappings`に対応付けを書く
- 所有者名だけが出た場合は、所有者名に続く理由を確認して一覧を取得できない原因を解消するか、`remediation.mappings`に対応付けを書く

`no_build_source`に表示されるビルド元が決まらなかった理由と、理由ごとの対処は次のとおりです。
表の下3行の`<ファイル>`には、`<ファイルのパス> of <リポジトリ>`が入ります。

| 表示 | 意味 | 行うこと |
| --- | --- | --- |
| `the workflow <ファイル> of <リポジトリ> pushes its image name, but not under the tag that runs` | workflowがpushするイメージ名は稼働中のイメージ名と同じだが、固定のタグの中に稼働中のタグがない | workflowがpushする新しい版に入れ替えて自動で決めるか、今の版を使い続けるなら`remediation.mappings`に対応付けを書く |
| `the job of the build step in <ファイル> checks out something else than the default branch` | ビルドするジョブの`actions/checkout`の`ref`に既定ブランチ以外のブランチやタグを指定している | `remediation.mappings`に対応付けを書く |
| `a build step in <ファイル> may push its image name: the name it pushes under cannot be read as written` | workflowの書き方から、ビルドしたイメージをどの名前でpushするか読み取れない | `remediation.mappings`に対応付けを書く |
| `a build step in <ファイル> may push its image name: a step before it may change the name it pushes under` | ビルドの前にイメージ名が変わる可能性があり、どの名前でpushするか分からない | `remediation.mappings`に対応付けを書く |

`fix plan enabled`が一度も出ていない場合は、GitHub Appの登録が完了しているか、ログに`the GitHub App registrations cannot be read, so they switch nothing on`がないか、`remediation.enabled: false`を書いていないかを確認してください。
登録がなくなって修正計画が無効に戻ると、`fix plan off: remediation.enabled is not set and no registered GitHub App was read`と表示されます。

## 計画が出ない場合の確認 {#check-missing-plan}

計画は、稼働イメージの所見を基に更新対象を選びます。
`scan.severity`で指定した深刻度で、状態が`fixed`かつ修正版情報がある所見が対象です。

状態はTrivyのスキャン結果の`Results[].Vulnerabilities[].Status`で確認でき、`fixed`は脆弱性情報が修正済みの版の存在を報告していることを示します。
修正版情報は同じ所見の`FixedVersion`で確認できます。

通知が届かない場合や、計画に項目・イメージ候補がない場合は、次の表を確認してください。

| 表示または症状 | 対処 | 参照先 |
| --- | --- | --- |
| `container/<名前>`の項目がない | 対応付けの`workload`を、`container/`に`docker ps`の`NAMES`の値を続けた値に直す | [docker runのコンテナ](remediation-reference.md#docker-run-containers) |
| ログに`use the Compose key instead`を含む警告が出る（警告の原因となる状態が続く間は1回だけ表示） | 対応付けの`workload`を警告の`use`に示された`compose/<project>/<service>`に変える | [Docker Composeで修正計画と修正PRを有効にする](getting-started-compose.md#compose-fix-plans) |
| 同じタグでビルドし直した後、古いコンテナの項目がない | コンテナを新しいイメージで作り直す | [docker runのコンテナ](remediation-reference.md#docker-run-containers) |
| `plan.json`に計画があるが通知がない | KestreLynxのログの配信失敗と、通知の送信条件を確認する | [スキャン通知の送信条件](notification-conditions.md#notification-conditions)・[修正計画の再送](notification-conditions.md#remediation-redelivery) |
| `source_not_found`：「取得元のリポジトリまたはブランチが見つからない」 | 対応付けの`repository`・`base_branch`・`dependencies.directory`を実在する値に直す | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| `source_access_denied`：「取得元のリポジトリにアクセスできない」 | GitHub tokenを対象リポジトリのContentsを読めるものにする | [GitHubのtoken](configuration-remediation.md#remediation-github) |
| `source_error`で、詳細に`names no repository owner to choose a token for`がある | 対応付けの`repository`を現在の`owner/name`に直す | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| `dockerfile_file_not_found`：「設定したパスに Dockerfile がない」（対応付けに`dockerfile`を指定している場合） | 対応付けの`dockerfile.path`を実際のDockerfileのパスに直す | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| `dockerfile_file_not_found`で、対応付けの`dockerfile`を省略し、Composeの`build`からDockerfileを決めている場合 | 対応付けの`compose.path`と指定したComposeファイルの`build`を実際のビルドに合わせて直す | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| `compose_file_not_found`：「設定したパスに Compose ファイルがない」 | 対応付けの`compose.path`を実際のComposeファイルのパスに直す | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| `manifest_file_not_found`：「設定したパスにマニフェストがない」 | 対応付けの`manifest.path`・`kustomize.path`・`helm_values.path`のうち設定したパスを直す | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| `dependency_files_not_found`：「依存関係ファイルが見つからない」 | `dependencies.directory`を直すか、詳細に示された足りない依存ファイルを対象ブランチに足す | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| Rustバイナリだけのイメージで依存の所見がない | cargo-auditableでビルドしてイメージを配置し直す | [Rustの候補選定](remediation-cargo-logic.md#cargo-package-selection) |
| gemを更新してもイメージに同じ名前の所見が残る | gemspecの場所を確認し、Ruby本体に同梱のgemならRubyの更新か重複するgemの削除を検討する | [Rubyの候補選定](remediation-bundler-logic.md#bundler-package-selection) |
| PHPのパッケージが修正計画に出ない | 稼働イメージの依存の配置先にある`composer/installed.json`（既定は`vendor/composer/installed.json`）からTrivyが`composer-vendor`の所見を報告したかを確認する | [PHPの候補選定](remediation-composer-logic.md#composer-package-selection) |
| `ambiguous_dependency_files`：「依存関係ファイルの候補が複数ある」 | 対象ブランチの`dependencies.directory`で指定したディレクトリから使っていないlockfileを取り除く | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| `auth_required`：「レジストリへのログインが必要である」 | 最上位の`registries`の`host`・`username`・`password`・`token_hosts`を取得先に合わせて直す | [イメージレジストリの認証](configuration.md#registries) |
| Webhookの`reason`が`locally_built`で、イメージの更新候補が出ない（Slackには表示されない） | 対応付けに`dockerfile.path`や`dependencies.directory`を設定する | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| `base_update_not_deployed`：「PR &lt;PR&gt;（ベースイメージ &lt;イメージ&gt; &lt;旧タグ&gt; → &lt;新タグ&gt;）はマージ済みだが、稼働中のイメージはまだ &lt;旧タグ&gt; から作られている」 | マージ後のDockerfileで作り直したイメージを配置する | [ベースレイヤーの照合](remediation-base-image-logic.md#base-layer-matching) |
| `base_layers_mismatch`：「稼働中のイメージが FROM の &lt;ベースイメージ&gt; から作られていない（Dockerfile を変えた後にイメージを作り直していないか、タグの中身が作成後に差し替わった）」 | 対応付けの`dockerfile.path`・`dockerfile.target`を実際のビルドに合わせ、設定が合っている場合は作り直したイメージを配置する | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |

上限で止まった分は後のサイクルへ回るため、毎回上限に達する場合は[処理の上限](configuration-remediation.md#remediation-limits)に従って次の設定値を上げてください。

| 表示 | 上げる設定 |
| --- | --- |
| `candidate_scan_limit`：「1回の実行でスキャンできる候補数の上限に達した」 | `remediation.limits.candidate_scans_per_cycle` |
| `baseline_rescan_limit`：「稼働中のイメージを再スキャンできる数の上限に達した」 | `remediation.limits.baseline_rescans_per_cycle` |
| `registry_budget_exhausted`：「レジストリへのリクエスト数の上限に達した」 | `remediation.limits.registry_requests_per_cycle` |
| `tag_page_limit`：「タグ一覧の取得回数の上限に達した」 | `remediation.limits.tag_pages_per_repository` |
| `cycle_deadline`：「実行時間の上限に達した」 | `remediation.limits.cycle_timeout` |

## 更新を実行できない場合の確認 {#check-update-failure}

言語パッケージの更新は、候補を実際に更新し、変更後の依存ファイルを検査する処理です。

候補が更新されない場合は、次の表で通知の理由に合う行の対処を行ってください。

| 表示または症状 | 対処 | 参照先 |
| --- | --- | --- |
| 言語パッケージが「更新候補」のままで、Webhookの`category`が`dependency_update_candidate` | GitHub Appを登録して`remediation.pull_requests.enabled`を省略するか、tokenを使う場合は`true`にする | [基本設定](configuration-remediation.md#remediation-basics) |
| `tool_too_new`で、詳細に`it can be used from`がある | 詳細の`it can be used from`に続く時刻まで待つ | [作業用コンテナ](configuration-remediation.md#remediation-worker) |
| `tool_fetch_failed`で、詳細に`downloading`または`reading the registry's document`があり、`answered`がない | `registry.npmjs.org`・`pypi.org`・`files.pythonhosted.org`へHTTPSで接続できるようにする | [ツールの取得](outbound-communication.md#tool-downloads) |
| `tool_fetch_failed`で、詳細に`the tool cache could not be written`がある | `remediation.storage_dir`の書き込み権限と空き容量を確保する | [基本設定](configuration-remediation.md#remediation-basics) |
| `tool_hash_mismatch`で、詳細に`declared hash`がある | 対象ブランチの`package.json`の`packageManager`に書いたハッシュを直す | [ツールの版宣言](remediation-dependency-formats.md#tool-declarations) |
| `tool_cache_full`：「パッケージマネージャーのキャッシュが満杯である」 | `remediation.worker.tool_versions.cache_max_size`を上げる | [作業用コンテナ](configuration-remediation.md#remediation-worker) |
| `work_image_unavailable`で、詳細に`the work image could not be made ready`または`work image unavailable`がある | Docker Hubまたは`remediation.worker.registry`に指定したミラーから作業用イメージを取得できるようにする | [作業用イメージの取得](outbound-communication.md#worker-image-downloads) |
| `work_image_unavailable`で、詳細に`the work program is missing or is not the one this build was released with`がある | `remediation.worker.program_dir`の更新を実行するプログラムを、実行中のKestreLynxと同じビルドのものにする | [作業用コンテナ](configuration-remediation.md#remediation-worker) |
| `work_image_unavailable`で、詳細に`the instance id of the work containers could not be read or created`がある | `remediation.storage_dir`を書き込みできる場所にする | [基本設定](configuration-remediation.md#remediation-basics) |
| `work_image_not_configured`：「更新用の作業用イメージが設定されていない」 | 更新を実行するプログラムを含まない独自ビルドでは、プログラムを置いたディレクトリを`remediation.worker.program_dir`に指定する | [作業用コンテナ](configuration-remediation.md#remediation-worker) |
| `work_program_mismatch`：「作業用コンテナ内のプログラムがこのビルドのものと異なる」 | `remediation.worker.program_dir`の更新を実行するプログラムを差し替えた後は、KestreLynxを再起動する | [作業用コンテナ](configuration-remediation.md#remediation-worker) |
| `update_job_limit`：「1回の実行で行える更新の数の上限に達した」 | `remediation.limits.dependency_jobs_per_cycle`を上げる | [処理の上限](configuration-remediation.md#remediation-limits) |
| `update_job_timed_out`：「更新の実行がタイムアウトした」 | `remediation.limits.job_timeout`を上げる | [処理の上限](configuration-remediation.md#remediation-limits) |

Kubernetesで言語パッケージ更新が手動対応または保留になった場合は、理由ごとに次の項目を確認してください。

| 表示または症状 | 対処 | 参照先 |
| --- | --- | --- |
| `work_namespace_not_configured`：「Kubernetes での更新には作業用 Pod が要るが、作業用 namespace が設定されていない」 | `remediation.worker.kubernetes.namespace`に作業用namespaceを設定する | [作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates) |
| `work_cluster_too_old`：「クラスターが作業用 Pod のポリシーに必要な最低バージョンより古い」 | Kubernetesを1.30以上に更新する | [作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates) |
| `work_runtime_class_unsupported`：「作業用 Pod に RuntimeClass が設定されているが、まだ対応していない」 | `remediation.worker.kubernetes.runtime_class`を空にする | [Kubernetesの作業用コンテナ設定](configuration-remediation.md#remediation-worker-kubernetes) |
| `work_admission_unverified`で、詳細に`the policy allows none of the work images`がある | ConfigMap `kestrelynx-work-policy`の`data.receiverRepository`と`data.workRepositories`を実際のリポジトリに合わせる | [作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates) |
| `work_admission_unverified`で、詳細に`the policy is not in force`がある | ValidatingAdmissionPolicy `kestrelynx-work`とValidatingAdmissionPolicyBinding `kestrelynx-work`を適用し直す | [作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates) |
| `work_priority_class_missing`で、詳細に`does not exist`がある | `remediation.worker.kubernetes.priority_class`に設定した名前のPriorityClassを作る | [Kubernetesの作業用コンテナ設定](configuration-remediation.md#remediation-worker-kubernetes) |
| `work_priority_class_missing`で、詳細に`is not one that never preempts, or is not the one the policy expects`がある | PriorityClassの`preemptionPolicy`を`Never`にし、ConfigMap `kestrelynx-work-policy`の`data.priorityClass`を設定した名前に合わせる | [Kubernetesの作業用コンテナ設定](configuration-remediation.md#remediation-worker-kubernetes) |
| `work_pod_limit`：「作業用 namespace の Pod 数またはクォータが上限で、更新は次回に持ち越した」 | 作業用namespaceのPod数とクォータに空きを作る | [Kubernetesの作業用コンテナ設定](configuration-remediation.md#remediation-worker-kubernetes) |
| `work_pod_not_started`：「作業用 Pod が時間内に起動しなかった」 | Podのイベントに示された起動を妨げる原因を解消する | [作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates) |
| `update_result_invalid`で、詳細に結果ログの欠落がある | 実行ノードの`containerLogMaxSize`を`144Mi`以上にする | [作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates) |
| `update_job_failed`で、詳細に`workRepositories of its parameters must list`がある | ConfigMap `kestrelynx-work-policy`の`data.workRepositories`に詳細のリポジトリを足す | [作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates) |

表のリソースは`kubernetes-work.yaml`に含まれています。
ConfigMap `kestrelynx-work-policy`を修正した後は、[作業用Podの準備](remediation-setup-work-pods.md#kubernetes-language-updates)に従って編集した`kubernetes-work.yaml`を適用し直してください。

作業用Podは処理が終わると削除されるため、`work_pod_not_started`の原因は更新の実行中に次の手順で確認してください。

1. 作業用namespaceで`io.kestrelynx.work=v1`ラベルの付いたPodを一覧し、作成時刻が失敗した更新の時刻に合うPodを選ぶ

    ```sh
    kubectl -n WORK_NAMESPACE get pods -l io.kestrelynx.work=v1 -o custom-columns=NAME:.metadata.name,CREATED:.metadata.creationTimestamp
    ```

2. 選んだPodのイベントを表示する

    ```sh
    kubectl -n WORK_NAMESPACE get events --field-selector involvedObject.name=POD_NAME
    ```

コマンドの`WORK_NAMESPACE`は`remediation.worker.kubernetes.namespace`の値、`POD_NAME`は選んだPod名に置き換えてください。

## GitHubの認証手段の確認 {#check-github-credentials}

所有者ごとにどの認証手段が使われているかをログで確認します。
認証情報の不足で修正PRや再ビルドの起動が無効になっているかどうかも確認できます。

### 所有者ごとの認証手段のログ {#github-credentials-log}

スキャンのたびに、対応付けた所有者ごとに`github credentials`の行が1行ずつ出ます。
以下はGitHub Appと所有者ごとのtokenを使う場合の出力例です。

```text
level=INFO msg="github credentials" owner=example-org auth=app app=kestrelynx-example-org
level=INFO msg="github credentials" owner=example-user auth="owner token" app=""
```

`owner`に所有者、`auth`に認証手段が入ります。
`app`には`auth`が`app`のときだけアプリ名が入り、ほかの場合は空です。

`auth`の値と認証手段は次のとおりです。

| `auth`の値 | 認証手段 |
| --- | --- |
| `app` | 登録済みのGitHub Appを使う |
| `owner token` | `remediation.github.tokens`のその所有者のtokenを使う |
| `default token` | 既定の`remediation.github.token`を使う |
| `anonymous` | 認証なしで公開リポジトリの読み取りだけを行う |
| `error` | その所有者のGitHub Appの登録を読み取れなかった |

### 認証手段が変わったときの警告 {#github-credentials-changed}

前のスキャンから所有者の認証手段かアプリ名が変わると、`github credentials changed`の警告が出ます。
以下は所有者ごとのtokenからGitHub Appに変わった場合の例です。

```text
level=WARN msg="github credentials changed" owner=example-user from="owner token" from_app="" to=app to_app=kestrelynx-example-user
```

`from`と`from_app`には、`owner`に表示された所有者の前のスキャンでの認証手段とアプリ名が入ります。
`to`と`to_app`には、今回のスキャンでの認証手段とアプリ名が入ります。

### 認証情報が足りないときの警告 {#github-credentials-missing}

修正PRや再ビルドの起動に必要な認証情報が足りない所有者がいると、警告が出ます。
同じ状態が続く間、同じ警告は1回だけ出ます。

警告の始まりごとに、その周期に無効になる機能と警告が出る場合を次の表で確認してください。

| 警告の始まり | 無効になる機能 | 出る場合 |
| --- | --- | --- |
| `pull requests are left off for this cycle` | 修正PR | `remediation.pull_requests.enabled`を省略していて、GitHub Appを登録していない所有者がいる |
| `pull requests are turned off for this cycle` | 修正PR | GitHub Appの登録もtokenもない所有者がいる |
| `the rebuild workflows are turned off for this cycle` | 再ビルドの起動 | `rebuild_workflow`を指定したリポジトリの所有者の中に、GitHub Appの登録もtokenもない所有者がいる |

パッケージの削除PRも有効な場合、修正PRの2つの警告の始まりは`pull requests and package removal are …`になります。

以下は`remediation.pull_requests.enabled`を省略していて、GitHub Appを登録していない所有者がいる場合の警告の例です。

```text
level=WARN msg="pull requests are left off for this cycle: remediation.pull_requests.enabled is not set, and some mapped owners have no GitHub App registered" owners=example-user settings="remediation.mappings[0].repository (example-user/shop)" action="run kestrelynx github register example-user, or set remediation.pull_requests.enabled to true to open pull requests with the tokens of the configuration"
```

3種類の警告に共通する項目とその内容は次のとおりです。

| 項目 | 内容 |
| --- | --- |
| `owners` | 認証情報が足りない所有者（複数の場合はカンマ区切り） |
| `settings` | その所有者のリポジトリを書いている設定の場所（`remediation.mappings[0].repository (example-user/shop)`の形） |
| `action` | 行うこと（GitHub Appを登録するコマンドが入る） |

警告ごとの対処は、[PRを作れない場合の確認](#check-missing-pr)と[workflowが起動しない場合の確認](#check-missing-rebuild)の表を参照してください。

## PRを作れない場合の確認 {#check-missing-pr}

PR処理は、採用できる更新とソースの編集条件を確認し、既存PRとの重複を判定します。

修正版があるのにPRが無い理由は、脆弱性の通知のカードの[`対応:`行](slack-package-display.md#base-image-wait)で確認できます。

更新候補があるのにPRがない場合は、次の表を確認してください。

| 表示または症状 | 対処 | 参照先 |
| --- | --- | --- |
| 修正計画のイメージの「更新候補」にPRも理由もなく、修正PRが無効になっている | GitHub Appを登録して`remediation.pull_requests.enabled`を省略するか、tokenを使う場合は`true`にする | [基本設定](configuration-remediation.md#remediation-basics) |
| 修正計画のイメージの「更新候補」にPRも理由もなく、Composeのサービスの対応付けに`compose`がない | 対応付けに`compose`を設定する | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| 修正計画のイメージの「更新候補」にPRも理由もなく、Kubernetesのワークロードの対応付けに`manifest`・`kustomize`・`helm_values`のいずれもない | 対応付けに`manifest`・`kustomize`・`helm_values`のいずれかを設定する | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| 修正計画のイメージの「更新候補」にPRも理由もなく、対象が`docker run`で起動したコンテナ（`container/<名前>`） | KestreLynxは`docker run`で起動したコンテナにはイメージタグを変更するPRを作らない | [docker runのコンテナ](remediation-reference.md#docker-run-containers) |
| `undeclared_affected_workload`：「列挙されていないコンテナが images の項目の値を宣言しており、編集の影響を受けうる」（詳細に示されたコンテナもタグの変更の対象にする場合） | 対応付けの`affects`に詳細に示されたコンテナを足す | [KustomizeのPR設定](remediation-setup-kubernetes-tags.md#kustomize-pull-requests)・[HelmのvaluesのPR設定](remediation-setup-kubernetes-tags.md#helm-values-pull-requests) |
| `undeclared_affected_workload`で、詳細に示されたコンテナをタグの変更の対象にしない場合 | 詳細に示されたコンテナが、対応付けた項目の値と同じイメージ参照を宣言しないようにマニフェストを変えて配置する | [KustomizeとHelmのvaluesのPR](remediation-kubernetes-logic.md#kustomize-and-helm-prs) |
| `init_container_unverified`：「列挙した init container が、稼働コンテナと同じイメージを動かしたことを確認できない」（詳細に`no running container of the set runs in the same Pod`がある） | init containerと同じPodで対象イメージを使う稼働コンテナを、対応付けの`affects`に追加する | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| `init_container_unverified`で、詳細に`it ran the same image entity as`がある | init containerのマニフェストのイメージ参照を、詳細に示された稼働コンテナの参照に合わせてPodを作り直す | [KustomizeとHelmのvaluesのPR](remediation-kubernetes-logic.md#kustomize-and-helm-prs) |
| `kustomize_image_missing`：「kustomization に対応付けた名前の images の項目がない」 | 対応付けの`kustomize.path`と`kustomize.image`を更新する`images`の項目に合わせる | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| `helm_key_missing`：「values ファイルに対応付けたキーの値がない」 | 対応付けの`helm_values.path`と`helm_values.key`をイメージを指定しているキーに合わせる | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| ログに`pull requests are left off for this cycle: remediation.pull_requests.enabled is not set, and some mapped owners have no GitHub App registered`がある（削除PRも有効なら文頭は`pull requests and package removal are left off for this cycle`） | `owners`に表示されたすべての所有者に`action`のコマンドでGitHub Appを登録する（再起動は不要） | [GitHub Appを登録する](remediation-setup.md#register-github-app) |
| ログに`pull requests are turned off for this cycle: some mapped owners have no GitHub App registered and no token is set for them`がある（削除PRも有効なら文頭は`pull requests and package removal are turned off for this cycle`） | `owners`に表示されたすべての所有者に`action`のコマンドでGitHub Appを登録する（再起動は不要） | [GitHub Appを登録する](remediation-setup.md#register-github-app) |
| ログに`the GitHub App registration of an owner cannot be read`がある | 該当する所有者の登録を`unregister`で取り消し、`register`で登録し直す | [登録を取り消す](remediation-setup.md#unregister-github-app) |
| ログに`github app lacks a permission`がある | 所有者のSettings → Developer settings → GitHub Apps → 対象のアプリ → Permissions & eventsで、`action`に表示された権限と強さを設定する | [登録されるアプリの権限](remediation-setup.md#github-app-permissions) |
| ログに`github app permission is not yet approved on the installation`がある | `action`に表示されたインストール先で権限の変更を承認する | [登録されるアプリの権限](remediation-setup.md#github-app-permissions) |
| ログに`github app permissions could not be checked`がある | `reason`で権限を確認できなかった原因を確認する | [登録されるアプリの権限](remediation-setup.md#github-app-permissions) |
| エラーに`check that the app's installation includes this repository`がある | アプリのインストール先に対象のリポジトリを追加する | [GitHub Appを登録する](remediation-setup.md#register-github-app) |
| `github_refused`：「GitHub が書き込みを拒否した」 | 認証に使うGitHub AppまたはtokenにContentsとPull requestsのRead and writeを与える | [GitHubのtoken](configuration-remediation.md#remediation-github) |
| `github_refused`で、詳細がブランチ保護またはrulesetによる拒否を示す | リポジトリの規則を直す | [PR処理の理由](remediation-update-reason-codes.md#pr-reasons) |
| `pr_limit`：「1回の実行で作れる Pull Request の数の上限に達した」 | `remediation.limits.new_prs_per_cycle`を上げる | [処理の上限](configuration-remediation.md#remediation-limits) |
| `open_pr_limit`：「開いている KestreLynx の Pull Request の数が上限に達した」 | 開いているKestreLynxのPRをマージするか閉じる、または`remediation.limits.open_prs`を上げる | [処理の上限](configuration-remediation.md#remediation-limits) |
| Slackに「未マージでクローズ」と表示され、閉じたPRの更新が再提案されない（Webhookの`status`は`pr_suppressed`） | 更新をもう一度提案させるには、閉じたPRをGitHubで再オープンする | [閉じたPRの扱い](remediation-pr-logic.md#closed-prs) |
| `write_outcome_unknown`：「GitHub への書き込みの結果が分からない」 | 次のサイクルを待つ | [書き込みの停止](remediation-pr-logic.md#write-stops)・[PR操作イベントのフィールド](webhook-remediation-pr-reference.md#remediation-operation-fields) |

GitHub Appの権限が足りない場合は、スキャンのたびに警告をログに出します。
権限の不足を検出しても、機能を無効にはしません。

`undeclared_affected_workload`で`affects`を直す対応付けの範囲は、次のとおりです。

- 同じリポジトリ・ブランチ・ファイルの、同じKustomizeの項目またはHelmのキーを指す対応付けすべてが対象
- 各対応付けで、`workload`のコンテナと`affects`のコンテナを合わせた一覧をそろえる
- `workload`の値は対応付けごとに違ってよい

## 削除の候補が出ない場合の確認 {#check-missing-removal}

次の順に確認してください。

1. `remediation.package_removal.enabled`と`runtime.enabled`が`true`で、`remediation.pull_requests.enabled`を省略してGitHub Appを登録しているか、`remediation.pull_requests.enabled`を`true`にしていることを確認する
2. 稼働イメージのスキャン結果で、OSがAlpine、Wolfi、またはChainguardと判定されていることを確認する
3. 修正計画の[パッケージの削除の行](remediation-results.md#removal-lines)を確認し、削除の行がないビルドステージについてはWebhookの[`removal_items`](webhook-remediation-removal-reference.md#removal-items)で該当する項目の`reason`を読む
4. [DockerのSensorの状態](runtime-usage.md#sensor-status)または[KubernetesでのSensorの導入](runtime-usage-kubernetes.md)を参照し、対象のコンテナを観測するSensorの状態を確認する

観測に関する理由が出たときは、次の表で対処を確認してください。

| 理由コード | 意味 | すること |
| --- | --- | --- |
| `removal_observation_short` | コンテナの観測期間がまだ足りない | 各コンテナの観測期間が`remediation.package_removal.observation_days`に達するのを待つ |
| `removal_startup_not_observed` | 起動時から観測できていないコンテナがある | Sensorが動いている状態で該当するコンテナを作り直す |
| `removal_usage_unavailable` | コンテナの使用状況を判定できない | Sensorの状態と直近の報告を確認する |

ほかの理由は[パッケージの削除の理由コード](remediation-removal-reason-codes.md#removal-reason-codes)、候補の条件は[パッケージの削除の候補とPRの決め方](remediation-removal-logic.md#removal-candidate-conditions)を参照してください。

## workflowが起動しない場合の確認 {#check-missing-rebuild}

まず、修正先の決まり方に合わせて、次の表で設定を確認してください。

| 修正先の決まり方 | 確認すること | 参照先 |
| --- | --- | --- |
| 自動で決まった修正先 | `remediation.rebuild.enabled`が`true`で、変更後にKestreLynxを再起動している | [基本設定](configuration-remediation.md#remediation-basics) |
| 自動で決まった修正先 | ログの`automatic fix target`の行の`built_from`に`not rebuilt by`がない（ある場合は足りないものをすべて追加する） | [workflowの準備の確認](remediation-setup-rebuild.md#check-rebuild-workflow) |
| 手書きの対応付け | 同じ項目に`dockerfile`と`rebuild_workflow`がある | [Dockerfileの対応付けにworkflowを指定する](remediation-setup-rebuild.md#map-rebuild-workflow)の設定例 |

次に、修正計画の通知の`再ビルド: CI の`で始まる行と「CI の起動」を見てください。
[workflowの起動と確認の結果](remediation-update-results.md#workflow-results)を参照し、通知の表示に合わせて次の表を確認してください。

| 通知の表示 | 確認すること | 参照先 |
| --- | --- | --- |
| 起動できなかった理由や見送った理由が出ている | 表示された理由 | [workflowの起動と確認の結果](remediation-update-results.md#workflow-results) |
| 起動の結果がどこにも出ていない | 所見が起動の対象か | [起動する項目](remediation-rebuild-logic.md#rebuild-eligibility)・[起動しないイメージ](remediation-rebuild-logic.md#rebuild-excluded-images) |
| 以前の起動の結果が表示されていて新しい実行がない | 同じ内容で既に起動していないか | [同じ内容で繰り返し起動しない決まり](remediation-rebuild-logic.md#rebuild-deduplication) |

ログに`the rebuild workflows are turned off for this cycle`で始まる警告がある場合、その周期は自動で決まった修正先の再ビルドも止まります。

ログに警告がある場合や設定に関する理由が出た場合は、次の表で対処を確認してください。

| 理由コード | 意味 | すること |
| --- | --- | --- |
| `the rebuild workflows are turned off for this cycle: some mapped owners have no GitHub App registered and no token is set for them` | 手書きの対応付けで`rebuild_workflow`を指定したリポジトリの所有者に、登録済みのGitHub Appもtokenもない所有者がいる | `owners`に表示されたすべての所有者に`action`のコマンドで[GitHub Appを登録](remediation-setup.md#register-github-app)する（再起動は不要） |
| `rebuild_no_dispatch_trigger` | workflowに`workflow_dispatch`が設定されていない | 対象のworkflowの`on`に`workflow_dispatch`を追加する |
| `rebuild_no_cache_input` | workflow の `workflow_dispatch` に `no_cache` の入力が宣言されていない | `on.workflow_dispatch.inputs`に`no_cache`を宣言し、`type`を省略するか`boolean`または`string`にする |
| `rebuild_no_base_pull` | workflow のビルド手順に `pull: true` がない | `docker/build-push-action`のビルド手順の`with`に`pull: true`を追加する |
| `rebuild_workflow_not_found` | 既定のブランチにworkflowがないか、tokenでリポジトリにアクセスできない | 既定のブランチの`.github/workflows/`にあるファイル名と`rebuild_workflow`の指定、tokenのアクセス先を確認する |
| `rebuild_forbidden` | tokenのActionsの権限が足りない | 起動先のリポジトリに対するtokenのActionsの権限をRead and writeにする |
| `rebuild_required_input` | KestreLynxが渡していない必須の入力がある | 省略してよい入力だけを`required: false`に変更し、省略できない入力があれば再ビルド用に別のworkflowを用意する |

ほかの理由は[再ビルドの起動と確認の理由](remediation-update-reason-codes.md#rebuild-reasons)を参照してください。

## 記録を照合できない場合の確認 {#check-record-failure}

記録の照合は、`prs.json`とGitHub上のPR・操作結果を確認し、GitHubへの書き込みを進められるか判定する処理です。
「Pull Requestの作成を停止中」や記録のエラーが出た場合は、次の表を確認してください。

| 表示または症状 | 対処 | 参照先 |
| --- | --- | --- |
| `storage_failed`：「Pull Request の記録を保存できなかった」、またはSlackの「修正計画を保存できませんでした。」 | `remediation.storage_dir`を、書き込みできて空き容量のある永続ボリュームに置く | [基本設定](configuration-remediation.md#remediation-basics) |
| `store_locked`：「Pull Request の記録が別のプロセスにロックされている」 | 同じ保存先を使う別のKestreLynxを停止する | [保存処理の理由](remediation-update-reason-codes.md#storage-reasons) |
| `records_unverified`：「既存の Pull Request の記録を確認できない」で、詳細に`kestrelynx marker`・`the marker is malformed`・`the marker's keys do not recompute`のいずれかがある | 対象PRの本文を編集した場合は、`<!-- kestrelynx:`で始まるHTMLコメントを編集前の内容に戻す | [記録の復旧](remediation-pr-logic.md#record-recovery) |
| `records_unverified`で、詳細に`github: authentication required`・`github: access forbidden`のいずれかがある | tokenを、対象リポジトリのContentsとPull requestsにRead and writeでアクセスできる有効なものにする | [GitHubのtoken](configuration-remediation.md#remediation-github) |
| `records_unverified`で、詳細に`github: not found`がある | 対応付けの`repository`を実在する`owner/name`に直し、実在する場合はtokenに対象リポジトリへのアクセスを与える | [GitHubのtoken](configuration-remediation.md#remediation-github) |
| `records_unverified`で、詳細に`github: rate limited`がある | GitHubの制限が解除された後のサイクルを待つ | [保存処理の理由](remediation-update-reason-codes.md#storage-reasons) |
| `records_unverified`で、詳細に`GitHub names the repository`がある | 対応付けの`repository`を詳細に示された名前に直す | [ソースの対応付け](configuration-remediation.md#remediation-mappings) |
| ログに`parse plan`・`parse pull request records`・`operation events are out of sequence`のいずれかが出る | `plan.json`または`prs.json`を手で編集した場合は、編集を取り消す | [書き込みの停止](remediation-pr-logic.md#write-stops) |
| `unsupported plan version`・`unsupported pull request record version`が出るか、詳細に`the marker has version`がある | KestreLynxを、ファイルやPRを作成した版へ戻す | [書き込みの停止](remediation-pr-logic.md#write-stops) |
| `storage_full`：「Pull Request の記録が満杯である」 | 次のサイクルを待つ | [書き込みの停止](remediation-pr-logic.md#write-stops)・[保存処理の理由](remediation-update-reason-codes.md#storage-reasons) |
| `storage_full`が続き、ログに`send notification`のエラーがある | 配信に失敗した通知先の`notify`設定のURL・認証情報や接続を直し、次のサイクルを待つ | [通知先](configuration-notifications.md#notify-destinations) |
| `storage_full`が続き、通知は届いている | `storage_full`が表示された通知にある、PRの作成や置き換えを止めているほかの理由の対処を行う | [PR処理の理由](remediation-update-reason-codes.md#pr-reasons) |

!!! warning "記録を保持する"

    再試行を強制するためにPR処理の記録を削除しないでください。
    閉じた更新の再作成を抑止し、過去の操作を照合するために必要です。

---
title: Webhookの再ビルドのフィールド
description: "KestreLynxのWebhookに含まれるrebuildsとrebuild_problemsのフィールドを説明します。GitHub Actionsの起動と実行の結果、稼働中のイメージの入れ替え、所見の確認結果を読み取れます。"
---

# Webhookの再ビルドのフィールド

このページでは、汎用Webhookの`remediation`に含まれる再ビルドの起動の結果、実行の結果、稼働中のイメージでの確認を説明します。
修正計画全体の構造は[修正計画の全体像](webhook-remediation-reference.md#remediation-overview)を参照してください。

表の読み方は[レポートのフィールド](webhook-reference.md#report-fields)を参照してください。
時刻はRFC 3339形式です。

## 再ビルドのフィールド {#remediation-rebuild-fields}

再ビルドの起動とその後の確認結果は、`remediation`の直下にある次のフィールドで確認できます。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `rebuilds` | objectの配列 | 起動先ごとの結果と、その後の確認結果 | 空なら省略 |
| `rebuild_problems` | objectの配列 | [起動を止めている問題](#rebuild-problem-fields) | 空なら省略 |

省略されることがあるフィールドも含めて、主な構造を次に示します。

```text
remediation
├── dockerfile_items[]            Dockerfileの項目
├── rebuilds[]
│   ├── key                       起動先を識別するキー
│   ├── repository
│   ├── workflow
│   ├── base_branch
│   ├── items[]                   今回の計画の項目
│   ├── status                    起動の結果
│   ├── reason
│   ├── detail
│   ├── record_id                 起動の要求を識別するID
│   ├── requested_at
│   ├── request                   起動の要求の状態
│   ├── plan_commit
│   ├── pairs[]                   ベースのdigestまたはOSパッケージと修正版
│   ├── no_cache
│   ├── covered
│   ├── record_only
│   ├── workloads[]               起動の対象
│   │   ├── entities[]
│   │   └── findings[]
│   ├── run_id
│   ├── run_url
│   ├── run                       GitHub Actionsの実行
│   ├── follow_up                 稼働中のイメージでの確認
│   │   ├── workloads[]
│   │   │   ├── images
│   │   │   ├── entities[]
│   │   │   ├── gone[]
│   │   │   ├── remaining[]
│   │   │   └── unverified[]
│   │   ├── closed
│   │   └── closed_at
│   └── progress                  確認の終了結果と件数
└── rebuild_problems[]
    ├── reason
    └── detail
```

`rebuilds[].status`が`triggered`でも、実行の成功や所見の解消はまだ分かりません。
実行の結果は`run.state`、稼働中のイメージでの確認は`follow_up`と`progress`で読み取ります。

## 起動先と起動の結果 {#rebuild-target-fields}

`rebuilds[]`の1要素は、1つのリポジトリの1つのworkflowについて、指定したブランチでの起動の結果を表します。

`rebuilds[]`の1要素のうち、起動先と起動の結果を示すフィールドは次のとおりです。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `key` | string | リポジトリ・workflow・ブランチから起動先を識別するキー | — |
| `repository` | string | 起動先のGitHubリポジトリの`所有者/リポジトリ名` | — |
| `workflow` | string | 手書きの対応付けの`rebuild_workflow`に指定したファイル名、またはKestreLynxが自動で見つけたビルド用のworkflowのファイル名 | — |
| `base_branch` | string | workflowを起動するブランチ名 | — |
| `items` | stringの配列 | 今回の計画で、この結果に対応する`dockerfile_items[].key`の一覧 | 空なら省略 |
| `status` | string | 起動の結果を表す[状態値](remediation-reason-codes.md#rebuild-trigger-status) | — |
| `reason` | string | 起動できなかった理由などを表す[理由コード](remediation-update-reason-codes.md#rebuild-reasons) | 省略 |
| `detail` | string | 起動の結果や理由の補足説明 | 省略 |

`key`は、リポジトリ名を小文字にした`所有者/リポジトリ名:workflowのファイル名@ブランチ名`の形式です。
同じ起動先への別の要求を区別する場合は、`record_id`を使ってください。

`status`の値は次のとおりです。

| 値 | 意味 |
| --- | --- |
| `triggered` | 今回または以前の周期にGitHubが起動を受け付けた |
| `unknown` | 起動できたか分からない |
| `refused` | GitHubが起動を拒否した |
| `skipped` | 起動を見送り、次の周期にあらためて判断する |
| `deferred` | 起動の要求を送れず、次の周期に持ち越した |
| `blocked` | 起動の記録を利用できず、起動しなかった |

KestreLynxが見つけたビルド用のworkflowに[再ビルドの準備](remediation-setup-rebuild.md#check-rebuild-workflow)が足りない場合、`status`は`skipped`、`reason`は`rebuild_no_dispatch_trigger`・`rebuild_no_cache_input`・`rebuild_no_base_pull`のいずれかです。
`remediation.mappings`の`rebuild_workflow`に書いたworkflowには、この確認をしません。

`deferred`の結果は、Slackやメールに該当するworkflowの行が出ない場合もWebhookには含めます。
通知の送信条件は[通知先ごとの送信条件](notification-conditions.md#remediation-destination-conditions)を参照してください。

## 起動の要求と対象 {#rebuild-request-fields}

起動の要求には、要求した時刻と、再ビルドで所見が消える見込みのベースやOSパッケージを記録します。

`rebuilds[]`の1要素のうち、起動の要求と対象を示すフィールドは次のとおりです。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `record_id` | string | 起動の要求を識別するID | 対応する要求がなければ省略 |
| `requested_at` | string | 起動の要求を送る直前に記録した時刻 | 対応する要求がなければ省略 |
| `request` | string | 起動の要求について記録した[状態](remediation-reason-codes.md#rebuild-trigger-status) | 対応する要求がなければ省略 |
| `plan_commit` | string | 修正計画でDockerfileを読み取ったコミットのSHA | 1つに決められなければ省略 |
| `pairs` | objectの配列 | Dockerfileの項目ごとのベースのdigest、またはOSパッケージと修正版 | 空なら省略 |
| `no_cache` | boolean | workflowの入力`no_cache`に文字列の`"true"`を渡した場合は`true` | `false`なら省略 |
| `covered` | boolean | 起動先と修正計画に使ったコミットが同じで、記録した対象についてworkflowを重ねて起動しない場合は`true` | `false`なら省略 |
| `record_only` | boolean | 今回の計画の項目に出ていない以前の要求について、記録から結果を知らせる場合は`true` | `false`なら省略 |

`request`の値は次のとおりです。

| 値 | 意味 |
| --- | --- |
| `accepted` | GitHubが要求を受け付けた |
| `unknown` | GitHubが要求を受け付けたか分からない |
| `refused` | GitHubが要求を拒否した |

`request`が`unknown`の場合も、`covered`は`true`です。
実行が失敗した場合や、稼働中のイメージに所見が残った場合も、同じ内容で自動では起動し直しません。

`pairs[]`の1要素のフィールドは次のとおりです。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `item` | string | 対象となったDockerfileの項目のキー | — |
| `base_digest` | string | 現在のベースイメージの対象プラットフォームのマニフェストdigest | OSパッケージの更新なら省略 |
| `package` | string | Dockerfileの全件更新で修正版が入る見込みのOSパッケージ名 | ベースの更新なら省略 |
| `fixed` | string | 対象のOSパッケージの修正版 | ベースの更新なら省略 |

`pairs[]`には、所見が消える見込みに応じて次のフィールドが入ります。

| 消える見込み | 出力するフィールド |
| --- | --- |
| 現在のベースの版を引き継ぐ | `item`・`base_digest` |
| DockerfileでOSパッケージをすべて更新する | `item`・`package`・`fixed` |

1回の起動の要求に、ベースの更新とOSパッケージの更新が含まれる場合は、`pairs[]`にそれぞれの要素が入ります。

`no_cache`は、キャッシュを使わないようworkflowに要求したことを示します。
実際にビルドキャッシュを使わなかったかは、GitHub Actionsの実行のログで確認してください。

`items`・`pairs`・`workloads`が示す対象は、次のように読み分けます。

| 起動の結果 | `items` | `pairs`・`workloads` |
| --- | --- | --- |
| 今回の要求 | 今回の計画の対象項目 | 今回の要求の対象 |
| 起動の見送り・持ち越し・停止 | 今回の計画の対象項目 | 今回の起動候補の対象 |
| 以前の要求で起動済み、または起動の成否が不明 | 今回の対象項目のうち、その要求に含まれていた項目 | その要求を出したときの対象 |
| `record_only`が`true` | 省略 | 以前の要求を出したときの対象 |

同じ起動先に対する以前の要求が複数ある場合も、`rebuilds[]`の1要素が示す要求は1件です。
ほかの要求の結果は`rebuilds.json`で確認してください。

起動の対象と同じ内容で繰り返し起動しない決まりは、[再ビルドの起動と稼働中のイメージの確認](remediation-rebuild-logic.md)を参照してください。

## ワークロードと対象の所見 {#rebuild-workload-fields}

`rebuilds[].workloads`は、再ビルドの対象になったワークロードと、各ワークロードで消える見込みの所見を示します。

`workloads[]`の1要素のフィールドは次のとおりです。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `workload` | string | 対象の[ワークロードキー](webhook-diff-reference.md#reference-change-fields) | — |
| `entities` | stringの配列 | 起動を要求した周期に稼働していたイメージの内容を識別する文字列の一覧 | 空なら省略 |
| `entities_unknown` | boolean | その周期に稼働していたイメージの内容をすべては特定できなかった場合は`true` | `false`なら省略 |
| `findings` | objectの配列 | そのワークロードで再ビルドによる解消を見込む所見 | 空なら省略 |

`entities[]`には、[イメージ情報](webhook-remediation-reference.md#remediation-image-state)の`content`と同じ形式の識別文字列が入ります。
起動を見送った場合や次の周期に持ち越した場合は、今回の計画で確認したイメージを示します。

`entities_unknown`が`true`の場合や、`entities`が空の場合は、そのワークロードのイメージが入れ替わったかを判定できません。

`findings[]`の1要素のフィールドは次のとおりです。
[稼働中のイメージの確認](#rebuild-follow-up-fields)にある`gone[]`・`remaining[]`・`unverified[]`の各要素も同じフィールドを持ちます。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `vuln_id` | string | 脆弱性のID | — |
| `name` | string | パッケージ名またはランタイム本体の名前 | — |
| `version` | string | 起動の対象になったときに入っていた版 | `""` |
| `class` | string | `os`（OSパッケージ）または`lang`（言語パッケージ） | 省略 |
| `type` | string | スキャン結果での検出元の種類（例：`alpine`、`node-pkg`） | 省略 |
| `path` | string | パッケージが見つかった場所 | 省略 |
| `runtime` | boolean | ランタイム本体の所見の場合は`true` | `false`なら省略 |

ランタイム本体の所見では、`name`に`Node.js`・`Python runtime`・`Java runtime`のいずれかが入り、`class`・`type`・`path`は省略します。

`remaining[]`にある`version`も、起動の対象になったときの版です。
入れ替え後のイメージに入っている版は、最新の[パッケージのフィールド](webhook-reference.md#package-fields)で確認してください。

## GitHub Actionsの実行 {#rebuild-run-fields}

`rebuilds[].run`は、起動の要求に対してGitHubが返した実行の番号を使って、最後に確認した実行の情報を示します。

`rebuilds[]`の1要素のうち、実行を示すフィールドは次のとおりです。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `run_id` | integer | 起動を受け付けたときにGitHubが返した実行の番号 | 取得できなければ省略 |
| `run_url` | string | GitHub Actionsの実行を開くURL | 実行の番号がなければ省略 |
| `run` | object | 最後に確認した実行の状態と情報 | 確認結果がなければ省略 |

`run_id`がある場合は、次の周期から確認を終えるまで、同じ番号の実行を確認します。
起動を受け付けても`run_id`がない場合や、起動できたか分からない場合は、稼働中のイメージだけを確認します。

`run`のフィールドは次のとおりです。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `state` | string | 最後に確認した[実行の状態](remediation-reason-codes.md#rebuild-run-status) | — |
| `conclusion` | string | GitHubが返した実行の終了理由、または`not_found` | 省略 |
| `head_branch` | string | 実行に使われたブランチ名 | 省略 |
| `head_sha` | string | 実行に使われたコミットのSHA | 省略 |
| `path` | string | 実行したworkflowのファイルのパス | 省略 |
| `actor` | string | 実行を開始したGitHubアカウントのログイン名 | 省略 |
| `attempt` | integer | やり直しを含めて同じ実行の番号で何回目の実行かを示す値 | `0`なら省略 |
| `checked_at` | string | 実行の状態を確認した応答を受け取った時刻 | — |

`run.state`と`run.conclusion`の関係は次のとおりです。

| `state` | `conclusion` | 意味 |
| --- | --- | --- |
| `running` | 省略 | 実行待ちまたは実行中 |
| `success` | `success` | 成功 |
| `failure` | `failure`・`timed_out`・`startup_failure` | 失敗・時間切れ・実行開始時の失敗 |
| `cancelled` | `cancelled` | 取り消し |
| `unknown` | `not_found` | 終了結果を取得する前に該当する実行が見つからなくなった |
| `unknown` | 上記以外の終了理由、または省略 | 実行は終了したが、成功・失敗・取り消しのいずれかを確認できなかった |

`plan_commit`は修正計画で使ったコミット、`run.head_sha`は実際の実行で使われたコミットです。

実行の情報を取得できなかった周期には、前回の確認結果が残る場合があります。
いつ確認した状態かは`run.checked_at`で確認してください。

## 稼働中のイメージの確認 {#rebuild-follow-up-fields}

`rebuilds[].follow_up`は、起動の要求を出した周期と比べてイメージが入れ替わったか、入れ替え後に対象の所見が消えたかを示します。

`follow_up`のフィールドは次のとおりです。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `checked_at` | string | 最後に確認した周期に、稼働中のコンテナの一覧を取得し始めた時刻 | — |
| `workloads` | objectの配列 | ワークロードごとのイメージの入れ替えと所見の確認結果 | 空なら省略 |
| `closed` | string | [確認を終えた理由](#rebuild-progress-fields) | 確認中なら省略 |
| `closed_at` | string | 確認を終えた周期に、以前の起動の要求の確認を開始した時刻 | 確認中なら省略 |

`follow_up`は、起動の要求を出した後、最初の確認結果が得られるまで省略します。
確認を続けている間は、最後に確認した周期の結果が入ります。

`follow_up.workloads[]`の1要素のフィールドは次のとおりです。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `workload` | string | 起動の対象になったワークロードのキー | — |
| `images` | string | 起動を要求した周期と比べたイメージの入れ替え状況 | — |
| `entities` | stringの配列 | 最後に確認した周期に、そのワークロードで稼働していたイメージの識別文字列 | すべてを確認できなければ省略 |
| `gone` | objectの配列 | 入れ替え後のイメージで消えたことを確認した所見 | 空なら省略 |
| `remaining` | objectの配列 | 入れ替え後のイメージのいずれかに残っていた所見 | 空なら省略 |
| `unverified` | objectの配列 | 入れ替え後のイメージで消えたかを確認できなかった所見 | 空なら省略 |

`workloads[].entities`は起動を要求した周期、`follow_up.workloads[].entities`は最後に確認した周期のイメージを示します。
同じ`workload`の値を使って読み比べてください。

`follow_up.workloads[].images`の値は次のとおりです。

| 値 | 意味 |
| --- | --- |
| `same` | そのワークロードでは、起動を要求した周期にも動いていたイメージだけが稼働している |
| `replacing` | 新旧のイメージが混在するか、以前のイメージが別のワークロードなどで稼働している |
| `replaced` | そのワークロードのイメージが入れ替わり、以前のイメージがほかでも稼働していないことを確認した |
| `absent` | そのワークロードで稼働しているイメージを確認できなかった |
| `unscanned` | 稼働中のイメージの一部をスキャンできなかったか、スキャンした内容を特定できなかった |
| `untracked` | 起動を要求した周期に稼働していたイメージをすべては特定できず、比較できない |

`gone`・`remaining`・`unverified`は、`images`が`replaced`の場合に、対象の所見を調べた結果です。
各要素のフィールドは[ワークロードと対象の所見](#rebuild-workload-fields)を参照してください。

以前のイメージが別のワークロードで稼働している場合は、`follow_up.workloads[].entities`に以前のイメージがなくても、`images`が`replacing`になることがあります。

Kubernetesで所属を確かめられないPodがある場合や、対象のパッケージやランタイム本体を十分に調べられなかった場合は、`replaced`でも`unverified`に所見が残ることがあります。
確認方法は[再ビルドの起動と稼働中のイメージの確認](remediation-rebuild-logic.md)を参照してください。

## 確認の終了と通知する件数 {#rebuild-progress-fields}

`follow_up.closed`は確認を終えた理由、`progress`は修正計画の通知で知らせる終了結果と件数を示します。

`follow_up.closed`の値と`progress.phase`の関係は次のとおりです。

| `follow_up.closed` | `progress.phase` | 意味 |
| --- | --- | --- |
| 省略 | `progress`を省略 | 確認を続けている |
| `resolved` | `resolved` | 確認対象の所見がすべて消えた |
| `remaining` | `remaining` | 確認対象の所見をすべて調べ、1件以上残っていた |
| `superseded` | `progress`を省略 | 同じ起動先に対して、後の要求が受け付けられたか、後の要求の成否が分からない |
| `expired` | `expired` | 起動の要求から14日たって確認を終えた |
| `untracked` | `progress`を省略 | 比較できるイメージがなく、終了を待つ実行もない |

`rebuilds[].progress`のフィールドは次のとおりです。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `phase` | string | 通知で知らせる確認の終了結果 | — |
| `gone` | integer | 起動の要求全体で消えた対象の所見の件数 | 0件または`expired`なら省略 |
| `remaining` | integer | 起動の要求全体で残った対象の所見の件数 | 0件または`expired`なら省略 |
| `at` | string | 確認を終えた周期の`follow_up.checked_at` | — |

`follow_up.workloads[].gone`と`remaining`は所見の配列で、`progress.gone`と`remaining`は要求全体の件数です。
ワークロードごとの配列の長さを足すと、同じ所見を重複して数える場合があります。

要求全体の件数は、次のように読み取ります。

- 起動を要求した周期のイメージを特定できず、比較できないワークロードは集計から外す
- 同じ所見を複数のワークロードで確認した場合も、要求全体では1件と数える
- その所見を調べたワークロードのいずれかに残っていれば、残った件数に1件として数える
- 確認の途中は、一部の所見を判定できていても`progress`を出力しない

同じ所見かどうかは、脆弱性のID、パッケージ名、記録した版、分類、検出元の種類、場所、ランタイム本体の所見かどうかで区別します。

時刻のフィールドは次のように読み分けます。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `requested_at` | string | 起動の要求を送る直前に記録した時刻 | 対応する要求がなければ省略 |
| `run.checked_at` | string | GitHub Actionsの実行の状態を確認した時刻 | `run`がなければ省略 |
| `follow_up.checked_at` | string | 稼働中のコンテナの一覧を取得し始めた時刻 | `follow_up`がなければ省略 |
| `follow_up.closed_at` | string | 確認を終えた周期に、以前の起動の要求の確認を開始した時刻 | 確認中なら省略 |
| `progress.at` | string | 確認を終えた周期に、稼働中のコンテナの一覧を取得し始めた時刻 | `progress`がなければ省略 |

確認を終えた後は、同じ要求について実行やイメージを調べ直さず、終了時の結果と時刻を表示します。

所見の解消を確認できても、稼働中のイメージがその実行で作られたことまでは分かりません。
Dockerfileの項目の[`final_image_verified`](webhook-remediation-dockerfile-reference.md#dockerfile-rebuild-check)は`false`のままです。

## 起動を止めている問題 {#rebuild-problem-fields}

`remediation.rebuild_problems`は、修正計画の保存や起動の記録などに問題があり、再ビルドの起動を進められないことを示します。

`rebuild_problems[]`の1要素のフィールドは次のとおりです。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `reason` | string | 起動を止めている問題を表す[理由コード](remediation-update-reason-codes.md#rebuild-reasons) | — |
| `detail` | string | 問題の補足説明 | 省略 |

問題の範囲によって、確認するフィールドが異なります。

| 確認するフィールド | 問題の範囲 |
| --- | --- |
| `rebuilds[].reason` | 個々のworkflowの起動を拒否された理由や見送った理由など |
| `rebuild_problems[].reason` | 修正計画の保存失敗や起動の記録の読み取り・保存失敗など |
| `problems[].reason` | [PRへの書き込みを止めた問題](webhook-remediation-pr-reference.md#remediation-problem-fields) |

`rebuild_problems`があっても、その周期にすでに送った要求がある場合があります。
個々の起動の結果は`rebuilds`で確認してください。

## 再ビルドの通知データの例 {#rebuild-json-example}

次の2つの例は、再ビルドの起動後にWebhookで受け取る`remediation`の抜粋です。
リポジトリ名、イメージの識別文字列、所見、時刻などの値は架空です。

### 現在のベースで消える見込みの所見と実行成功後の確認待ち {#rebuild-json-pending}

この例では、現在のベースで消える見込みの所見について起動した`build.yml`の実行が成功しています。
`follow_up.workloads[].images`は`same`で、稼働中のイメージはまだ入れ替わっていません。

```json
{
  "remediation": {
    "rebuilds": [
      {
        "key": "example/app:build.yml@main",
        "repository": "example/app",
        "workflow": "build.yml",
        "base_branch": "main",
        "items": [
          "dockerfile:example/app@main:Dockerfile#stages[0]"
        ],
        "workloads": [
          {
            "workload": "compose/shop/web",
            "entities": [
              "config:sha256:1111111111111111111111111111111111111111111111111111111111111111"
            ],
            "findings": [
              {
                "vuln_id": "CVE-2031-0001",
                "name": "Node.js",
                "version": "24.1.0",
                "runtime": true
              }
            ]
          }
        ],
        "status": "triggered",
        "record_id": "rb-12",
        "requested_at": "2031-12-13T09:03:00+09:00",
        "request": "accepted",
        "run_id": 123456789,
        "run_url": "https://github.com/example/app/actions/runs/123456789",
        "run": {
          "state": "success",
          "conclusion": "success",
          "head_branch": "main",
          "path": ".github/workflows/build.yml",
          "actor": "example-builder",
          "attempt": 1,
          "checked_at": "2031-12-14T09:02:05+09:00"
        },
        "follow_up": {
          "checked_at": "2031-12-14T09:00:00+09:00",
          "workloads": [
            {
              "workload": "compose/shop/web",
              "images": "same",
              "entities": [
                "config:sha256:1111111111111111111111111111111111111111111111111111111111111111"
              ]
            }
          ]
        },
        "pairs": [
          {
            "item": "dockerfile:example/app@main:Dockerfile#stages[0]",
            "base_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          }
        ],
        "covered": true
      }
    ]
  }
}
```

`follow_up.closed`と`progress`は省略されています。
実行は成功していますが、対象の所見が消えたかはまだ確認できていません。

### OSパッケージの全件更新と入れ替え後に残った所見 {#rebuild-json-remaining}

この例では、DockerfileのOSパッケージの全件更新で消える見込みの所見2件について、`no_cache`を渡して起動しています。
イメージの入れ替え後に、対象の所見が1件消え、1件残りました。

```json
{
  "remediation": {
    "rebuilds": [
      {
        "key": "example/api:build.yml@main",
        "repository": "example/api",
        "workflow": "build.yml",
        "base_branch": "main",
        "workloads": [
          {
            "workload": "compose/shop/api",
            "entities": [
              "config:sha256:3333333333333333333333333333333333333333333333333333333333333333"
            ],
            "findings": [
              {
                "vuln_id": "CVE-2031-0002",
                "name": "libcrypto3",
                "version": "3.5.1-r0",
                "class": "os",
                "type": "alpine"
              },
              {
                "vuln_id": "CVE-2031-0003",
                "name": "libssl3",
                "version": "3.5.1-r0",
                "class": "os",
                "type": "alpine"
              }
            ]
          }
        ],
        "status": "triggered",
        "record_id": "rb-13",
        "requested_at": "2031-12-12T09:03:00+09:00",
        "request": "accepted",
        "no_cache": true,
        "run_id": 123456790,
        "run_url": "https://github.com/example/api/actions/runs/123456790",
        "run": {
          "state": "success",
          "conclusion": "success",
          "head_branch": "main",
          "path": ".github/workflows/build.yml",
          "actor": "example-builder",
          "attempt": 1,
          "checked_at": "2031-12-14T09:02:05+09:00"
        },
        "follow_up": {
          "checked_at": "2031-12-14T09:00:00+09:00",
          "workloads": [
            {
              "workload": "compose/shop/api",
              "images": "replaced",
              "entities": [
                "config:sha256:4444444444444444444444444444444444444444444444444444444444444444"
              ],
              "gone": [
                {
                  "vuln_id": "CVE-2031-0002",
                  "name": "libcrypto3",
                  "version": "3.5.1-r0",
                  "class": "os",
                  "type": "alpine"
                }
              ],
              "remaining": [
                {
                  "vuln_id": "CVE-2031-0003",
                  "name": "libssl3",
                  "version": "3.5.1-r0",
                  "class": "os",
                  "type": "alpine"
                }
              ]
            }
          ],
          "closed": "remaining",
          "closed_at": "2031-12-14T09:02:00+09:00"
        },
        "progress": {
          "phase": "remaining",
          "gone": 1,
          "remaining": 1,
          "at": "2031-12-14T09:00:00+09:00"
        },
        "pairs": [
          {
            "item": "dockerfile:example/api@main:Dockerfile#stages[0]",
            "package": "libcrypto3",
            "fixed": "3.5.2-r0"
          },
          {
            "item": "dockerfile:example/api@main:Dockerfile#stages[0]",
            "package": "libssl3",
            "fixed": "3.5.2-r0"
          }
        ],
        "covered": true,
        "record_only": true
      }
    ]
  }
}
```

`record_only`が`true`なので、今回の計画の項目を示す`items`は省略されています。
起動の要求を出したときのDockerfileの項目は`pairs[].item`で確認できます。

`progress.remaining`は`1`で、該当する所見は`follow_up.workloads[].remaining`にある`libssl3`の`CVE-2031-0003`です。
`covered`が`true`なので、所見が残っていても同じ内容で自動では起動し直しません。

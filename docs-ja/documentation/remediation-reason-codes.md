---
title: 修正計画の結果の値と理由コード
description: "KestreLynxの修正計画を含むWebhookのcategory、status、action、reasonの値を調べられます。計画項目全体の判定、個々のパッケージの扱い、PRの状態、処理を止めた理由を説明します。"
---

# 修正計画の結果の値と理由コード

修正計画の値と理由コードから、候補の判定結果や処理を進められなかった理由を調べるページです。
Webhookでは`category`・`status`・`action`・`reason`などに値が入り、日本語のSlack通知では理由を日本語の文で表示します。

Webhookのフィールド経路は、以下では`remediation`の直下から記します。

調べたい値に応じて、次の節を参照してください。

| 調べるもの | 参照先 |
| --- | --- |
| 計画項目全体の判定 | [計画の分類値](#category-values) |
| 新しい系列の候補の確認結果 | [新しい系列の状態値](#newer-series-status-values) |
| 個々のパッケージの扱い | [パッケージの処理値](#action-values) |
| PR処理の結果とPR自体の状態 | [PRの状態値](#pr-status-values) |
| 候補の選定理由や処理を止めた理由 | [理由コード](#reason-codes) |

このページで使う用語は[用語](index.md#terms)を参照してください。

## 結果の値 {#result-values}

結果の値は、計画項目、候補、パッケージ、PR処理のそれぞれの状態を表します。

### 計画の分類値 {#category-values}

`category`は、イメージや依存ディレクトリなど、計画項目全体の判定を表します。

Webhookでは、次のフィールドに分類値が入ります。

| 対象 | フィールド |
| --- | --- |
| 配布イメージ | `items[].category` |
| ベースイメージの項目全体 | `dockerfile_items[].category` |
| ベースイメージを確認した稼働イメージごとの結果 | `dockerfile_items[].entities[].category` |
| 言語パッケージの依存ディレクトリ | `language_items[].category` |
| パッケージの削除を確かめたビルド対象のステージ | `removal_items[].category` |

分類値の意味は次のとおりです。

| 値 | 意味 |
| --- | --- |
| `pr_candidate` | 検査を通り、PRでの変更を提案できる候補である |
| `dependency_update_candidate` | ソースと修正版情報から選んだ依存更新候補で、更新結果は未検証である |
| `pull_again` | 同じタグの内容を再取得することで改善が見込める、比較済みの候補である |
| `rebuild_expected` | 現在の依存範囲から、再ビルドで修正版が入る見込みがある |
| `manual` | 自動では更新せず、利用者の判断に任せる手動対応である |
| `not_comparable` | 情報や条件が不足し、更新前後のスキャン結果を比較できない |
| `deferred` | 上限、待機、取得の問題などにより、処理を後のサイクルへ保留する |
| `no_candidate` | 新しい候補がない、内容が同じ、または候補で対象の所見が解消しない |
| `excluded` | 自動で候補を探す対象ではない |
| `failed` | 処理に失敗した |

具体的な原因は、同じ項目の`reason`で確認してください。

Slackの表示欄には、分類値と異なる名前を使う場合があります。

| Slackの表示欄 | 表示する内容 |
| --- | --- |
| 「再ビルド」 | `rebuild_expected`の項目、浮動タグのベースイメージを取り直す案内、マージ後の作り直しの案内、workflowの起動とその後の確認結果 |
| 「CI の起動」 | 今回の計画の項目に出ていない以前の起動の結果や、起動を止めている問題 |
| 「要判断」 | 手動対応の内容を表示する |

`rebuild_expected`だけでは、workflowを起動したかは分かりません。
起動の結果は`rebuilds[].status`で確認してください（[再ビルドの状態値](#rebuild-status-values)）。

通知全体の読み方は[Slackの修正計画](remediation-results.md#reading-results-in-slack-and-webhooks)を参照してください。

### 新しい系列の状態値 {#newer-series-status-values}

新しい系列の状態値は、現在と異なる版のまとまりで、対象の所見が解消するかを表します。
`1.24.1`に対する`1.27.3`は新しいminor系列、`2.0.1`は新しいmajor系列です。

Webhookでは、`items[].newer_series`、`dockerfile_items[].newer_series`、`dockerfile_items[].entities[].newer_series`に結果が入ります。
各オブジェクトの`candidates[].status`は候補ごとの結果で、`status`は候補の結果をまとめた判定です。

解消する候補を表示する場合、各`newer_series`の`shown`には、全体の判定に使う候補のタグが入ります。
全体の`status`は、同じ`newer_series`の`candidates[]`で`tag`が`shown`と一致する候補の状態になります。

新しい系列の結果によって、計画項目全体の`category`は変更しません。

配布イメージで`2.0.1`を表示する場合のフィールドの対応例を示します。

| Webhookのフィールド | 値の例 |
| --- | --- |
| `items[].newer_series.shown` | `2.0.1` |
| `items[].newer_series.status` | `resolves` |
| `items[].newer_series.candidates[].tag` | `2.0.1` |
| `items[].newer_series.candidates[].status` | `resolves` |

KEVは、悪用が確認された脆弱性を収録するCISAのKnown Exploited Vulnerabilities一覧です。
状態値の意味は次のとおりです。

| 値 | 意味 |
| --- | --- |
| `resolves` | 対象の所見がすべて解消し、新しい所見の増加がない |
| `resolves_partially` | 対象の所見の一部が解消し、残りがあり、新しい所見の増加がない |
| `resolves_with_new` | 対象の所見が1件以上解消し、新しい所見またはKEV掲載の所見が増える |
| `not_resolving` | 解消した対象の所見が0件である |
| `not_checked` | 確認を完了できなかった |
| `no_newer_series` | 条件に合う新しい系列のタグがない |

`no_newer_series`は全体の`status`にだけ使います。
`not_checked`の原因は、全体または候補の`reason`で確認してください。

確認できない原因には、取得・スキャンの失敗、候補数などの上限、実行期限、判定不能な対象、比較元で検出されない対象があります。
候補の選び方と比較範囲は[新しい系列の確認](remediation-image-logic.md#newer-series-check)を参照してください。

### パッケージの処理値 {#action-values}

`action`は個々のパッケージの扱いを表し、Webhookの`language_items[].packages[].action`に入ります。
計画項目全体の`category`とは別に確認してください。

処理値の意味は次のとおりです。

| 値 | 意味 |
| --- | --- |
| `update` | 依存ファイルを更新する対象である |
| `rebuild_expected` | 現在の依存範囲が修正版を許し、再ビルドによる解消を見込む対象である |
| `manual` | 手動対応が必要な対象である |

`update`だけでは、更新の実行や検証の完了を表しません。
実行と検査は、次のフィールドを併せて確認してください。

| フィールドと値 | 確認できること |
| --- | --- |
| `language_items[].update_executed: true` | 最新の修正計画の処理で、依存更新の操作を最後まで実行した |
| `language_items[].post_update_check_executed: true` | 最新の修正計画の処理で、更新結果を受け取って検査した |
| `language_items[].source_check.passed: true` | 更新前後の依存ファイルの検査に合格した |

検査を実行しても、不合格になる場合があります。
版の読み分けは[更新目標と採用版](remediation-update-results.md#target-and-adopted-version)を参照してください。

### PRの状態値 {#pr-status-values}

PRの状態値は、修正計画で行ったPR処理の結果と、対応するPR自体の状態を表します。
Webhookの`pull_requests[].status`には、次の処理結果が入ります。

| 値 | 意味 |
| --- | --- |
| `pr_created` | 最新の修正計画の処理でPRを作成した |
| `pr_open` | 同じ更新を提案するPRが開いている |
| `pr_merged` | 同じ更新のPRがマージ済みで、配置済みかは未確認である |
| `pr_suppressed` | 未マージで閉じた更新のため、再作成を抑止した |
| `manual` | 自動編集できず、手動対応が必要である |
| `deferred` | 上限や候補の変化などにより、後のサイクルへ処理を延期した |
| `failed` | GitHubへの書き込みなどに失敗した |
| `write_blocked` | PR処理の記録やGitHub上の状態などの問題により、書き込みを停止した |
| `write_disabled` | PR作成が無効であることを表す値で、通常のPR処理では生成しない |

Webhookの`pull_requests[].state`は、対応するPRについて`prs.json`に記録した状態です。
処理結果の`status`と区別して、次の値を読みます。

| 値 | 意味 |
| --- | --- |
| `open` | PRが開いている |
| `closed` | PRが未マージでクローズ済みである |
| `merged` | PRがマージ済みである |
| `replaced` | 新しいPRに置き換えるため、KestreLynxがPRをクローズ済みである |

### 再ビルドの状態値 {#rebuild-status-values}

再ビルドの状態値は、起動の結果、実行の結果、稼働中のイメージでの確認をそれぞれ表します。
以下のフィールドは、Webhookの`rebuilds[]`の1要素からの相対パスです。

#### 起動の結果 {#rebuild-trigger-status}

`status`は、指定したworkflowについて、今回または以前の起動の要求がどうなったかを表します。

| 値 | 意味 |
| --- | --- |
| `triggered` | GitHubが起動を受け付けた |
| `unknown` | 起動できたか分からず、同じ内容で自動では起動し直さない |
| `refused` | GitHubが起動を拒否し、次の周期にもう一度試す |
| `skipped` | ブランチやworkflowの確認などで起動を見送り、次の周期にあらためて判断する |
| `deferred` | 起動数の上限や送信できない事情があり、次の周期に持ち越した |
| `blocked` | これまでの起動の記録を利用できず、起動しなかった |

`triggered`は、実行が失敗した場合や取り消された場合も変わりません。
起動できなかった理由は`reason`で確認してください。

`request`は、`record_id`で示す起動の要求について記録した状態です。
要求を送らずに見送った場合などは省略します。

| 値 | 意味 |
| --- | --- |
| `accepted` | GitHubが要求を受け付けた |
| `unknown` | 要求を受け付けたか拒否したかを確認できなかった |
| `refused` | GitHubが要求を拒否した |

起動の記録に送信前の状態を表す`intent`だけが残っていた場合は、以前に通知した結果があればその結果を使い、確認できなければ`unknown`として扱います。

#### 実行の結果 {#rebuild-run-status}

`run.state`は、GitHub Actionsで最後に確認した実行の状態を表します。

| 値 | 意味 |
| --- | --- |
| `running` | 実行待ちまたは実行中で、まだ終了していない |
| `success` | 実行が成功した |
| `failure` | 実行が失敗したか、時間切れになったか、実行を開始できなかった |
| `cancelled` | 実行が取り消された |
| `unknown` | 実行がほかの結果で終了したか、該当する実行が見つからず結果を確認できなかった |

`run`がない場合は、実行の状態をまだ取得していないか、起動時に実行の番号を取得できていません。
実行の終了理由は`run.conclusion`で確認できます。

#### 稼働中のイメージでの確認 {#rebuild-follow-up-status}

`follow_up.closed`は、起動の要求について確認を終えた理由を表します。
確認を続けている間は省略します。

| 値 | 意味 |
| --- | --- |
| `resolved` | 入れ替え後の稼働中のイメージで、確認対象の所見がすべて消えた |
| `remaining` | 確認対象の所見をすべて調べた結果、1件以上残っていた |
| `superseded` | 同じリポジトリ・workflow・ブランチに対して、後の起動の要求がある |
| `expired` | 起動の要求から14日たって確認を終えた |
| `untracked` | 比較できる稼働中のイメージがなく、終了を待つ実行もない |

`progress.phase`には、確認を終えた結果のうち、次の値が入ります。

| 値 | 意味 |
| --- | --- |
| `resolved` | 対象の所見がすべて消え、`progress.gone`に消えた件数が入る |
| `remaining` | 対象の所見が残り、`progress.remaining`に残った件数が入る |
| `expired` | 14日で確認を終え、所見の件数は出力しない |

`progress`は、確認の途中や、`superseded`・`untracked`で確認を終えた場合は省略します。
ワークロードごとの入れ替え状況は[稼働中のイメージの確認](webhook-remediation-rebuild-reference.md#rebuild-follow-up-fields)を参照してください。

各フィールドの関係は[Webhookの再ビルドのフィールド](webhook-remediation-rebuild-reference.md)、起動の理由と対処は[再ビルドの起動と確認の理由](remediation-update-reason-codes.md#rebuild-reasons)を参照してください。

## 理由コード {#reason-codes}

理由コードは、候補を選んだ理由や処理を進められなかった理由を表す、結果の`reason`に入る値です。
Webhookでは計画項目、候補、`language_items[].packages[]`、更新結果、`pull_requests[]`などで確認します。

調べたい理由の分類から、コードを掲載したページと節へ進んでください。

| 理由の分類 | どんなときに見るか | ページと節 |
| --- | --- | --- |
| イメージ候補 | イメージの比較や候補の採用を確認するとき | [イメージ候補の理由](remediation-image-reason-codes.md#image-reasons) |
| ソース | ファイルの取得・解釈・編集や稼働イメージとの照合を確認するとき | [ソースの理由](remediation-image-reason-codes.md#source-reasons) |
| パッケージの削除 | 削除の候補、個々のパッケージを残す理由、削除PRの確かめ直しを確認するとき | [パッケージの削除の理由コード](remediation-removal-reason-codes.md#removal-reason-codes) |
| 実行環境 | 言語ランタイムや作業用コンテナを使えないとき | [実行環境の理由](remediation-update-reason-codes.md#runtime-reasons) |
| ツール取得 | パッケージマネージャーの取得・検証・待機を確認するとき | [ツール取得の理由](remediation-update-reason-codes.md#tool-reasons) |
| 更新結果 | 依存更新の候補選定・実行・検査の結果を確認するとき | [更新結果の理由](remediation-update-reason-codes.md#update-reasons) |
| PR処理 | PRの作成・照合・置換や書き込み停止を確認するとき | [PR処理の理由](remediation-update-reason-codes.md#pr-reasons) |
| 保存処理 | PR処理の記録を読めない、または保存できないとき | [保存処理の理由](remediation-update-reason-codes.md#storage-reasons) |
| 再ビルドの起動と確認 | `rebuilds[].reason`や`rebuild_problems[].reason`の理由と対処を調べるとき | [再ビルドの起動と確認の理由](remediation-update-reason-codes.md#rebuild-reasons) |

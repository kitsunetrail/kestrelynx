---
title: Webhookのパッケージの削除の項目
description: "KestreLynxのWebhookで、Dockerfileのビルド対象のステージごとに、apkパッケージの削除候補とSensorの観測期間を読み取ります。開いているPRとマージ済みのPRの確かめ直しの結果も確認できます。"
---

# Webhookのパッケージの削除の項目

KestreLynxのWebhookでは、`remediation.removal_items[]`の1項目に、Dockerfileのビルド対象のステージごとに、apkパッケージの削除候補と削除PRの確かめ直しの結果が入ります。
該当する項目がなければ、`removal_items`は配列ごと省略されます。

## 項目のフィールド {#removal-items}

次は、Sensorが観測期間に使用を確認しなかったパッケージの削除がPR候補になった項目の抜粋です。例の値は架空です。

```json
{
  "key": "removal:ex/app@main:Dockerfile#stages[0]:runtime",
  "workloads": ["compose/shop/web"],
  "category": "pr_candidate",
  "source": {"repository": "ex/app", "base_branch": "main", "path": "Dockerfile", "stage": 0, "stage_name": "runtime"},
  "target": "runtime",
  "observation_days": 7,
  "remove": ["example-tool"],
  "removed": [
    {"name": "example-lib", "version": "2.0-r0"},
    {"name": "example-tool", "version": "1.0-r0"}
  ],
  "targets": [{"name": "example-lib", "version": "2.0-r0"}],
  "findings": [{
    "vuln_id": "CVE-2031-12345",
    "package": {"ecosystem": "alpine", "class": "os", "name": "example-lib"},
    "version": "2.0-r0",
    "severity": "HIGH"
  }],
  "added": ["RUN /sbin/apk del --no-network example-tool"],
  "line": 8,
  "runtime": "apk3",
  "build_verified": false
}
```

`removal_items[]`の1要素には次のフィールドがあります。「値がないとき」の表記は[レポートのフィールド](webhook-reference.md#report-fields)と同じです。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `key` | string | 修正計画内でビルド対象のステージを識別するキー | — |
| `workloads` | stringの配列 | 対象のワークロードキー | `[]` |
| `category` | string | 削除候補についての[計画の分類値](remediation-reason-codes.md#category-values) | — |
| `reason` | string | 分類の根拠となる[削除の理由コード](remediation-removal-reason-codes.md#removal-reason-codes)または[共通の理由コード](remediation-reason-codes.md#reason-codes) | 省略 |
| `detail` | string | 分類や理由の補足説明 | 省略 |
| `source` | object | Dockerfileとビルド対象のステージを特定する情報 | — |
| `target` | string | ビルド対象として指定されたステージ名 | 省略 |
| `images` | objectの配列 | 判断の対象となった稼働イメージ | 省略 |
| `observation_days` | integer | 各コンテナに必要なSensorの観測期間の日数 | — |
| `remove` | stringの配列 | `apk del`に渡すパッケージ名 | 省略 |
| `keep` | stringの配列 | 削除に伴って消えないよう、先に`apk add`に渡すパッケージ名 | 省略 |
| `removed` | objectの配列 | 依存パッケージを含め、apkの試算で削除されるパッケージ | 省略 |
| `targets` | objectの配列 | `removed[]`のうち、対象の稼働イメージで脆弱性が報告されたパッケージ | 省略 |
| `findings` | objectの配列 | `removed[]`のパッケージについて稼働イメージのスキャンで報告された所見 | 省略 |
| `skipped` | objectの配列 | Sensorが観測期間に使用を確認しなかった脆弱性のあるパッケージのうち、削除を見送ったもの | 省略 |
| `skipped_more` | boolean | `skipped[]`に載せきれなかった項目があるときに`true` | `false`なら省略 |
| `added` | stringの配列 | ビルド対象のステージに追加するDockerfileの命令を1行ずつ並べたもの | 省略 |
| `line` | integer | `added[]`の先頭を挿入するDockerfileの行番号（1始まり） | `0`なら省略 |
| `apk_version` | string | 試算に使ったapkが返したバージョン情報 | 省略 |
| `runtime` | string | 試算に使った作業用イメージの識別子（`apk2`または`apk3`） | 省略 |
| `build_verified` | boolean | 変更後のイメージのビルドも起動も確かめないため、常に`false` | `false` |
| `checks` | objectの配列 | 同じステージの削除PRごとの[確かめ直しの結果](#removal-checks) | 省略 |

### ソース情報

`source`では、対象のDockerfileをリポジトリ・ブランチ・パスで特定し、その中のステージを`stage`で識別します。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `repository` | string | Dockerfileがあるリポジトリの`所有者/リポジトリ名` | — |
| `base_branch` | string | Dockerfileを読み取る基準ブランチ | — |
| `commit_sha` | string | 基準ブランチで確認したコミットSHA | 省略 |
| `path` | string | リポジトリのルートからDockerfileへの相対パス | — |
| `origin` | string | Dockerfileを特定した[情報の取得元](webhook-remediation-dockerfile-reference.md#dockerfile-source-fields) | 省略 |
| `automatic` | boolean | そのDockerfileに関わる[対応付けをすべてKestreLynxが自動で決めたかどうか](webhook-remediation-dockerfile-reference.md#dockerfile-source-fields) | `false`なら省略 |
| `compose_path` | string | Dockerfileの特定に使ったComposeファイルのリポジトリ内のパス | 省略 |
| `files` | objectの配列 | 読み取った[ソースファイル](webhook-remediation-dockerfile-reference.md#dockerfile-source-file-fields) | 省略 |
| `stage` | integer | ビルド対象のステージの番号（0始まり） | 特定できなければ省略 |
| `stage_name` | string | ビルド対象のステージの`AS`名 | 省略 |

### 稼働イメージとコンテナ

`images[]`の1要素には、稼働イメージの識別情報と、判断に使ったapkの記録が入ります。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `image` | object | 稼働イメージの参照名や実体を示す[イメージ情報](webhook-remediation-reference.md#remediation-image-state) | — |
| `containers` | objectの配列 | そのイメージで稼働する観測対象のコンテナ | 省略 |
| `installed_sha256` | string | apkのインストール済みパッケージの記録のSHA-256 | 省略 |
| `world_sha256` | string | apkで明示的に要求したパッケージを記録する`world`ファイルのSHA-256 | 省略 |

`images[].containers[]`の1要素には、Sensorがどのコンテナをいつから観測したかを示すフィールドがあります。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `id` | string | コンテナランタイムが返したコンテナID | 省略 |
| `name` | string | コンテナ名 | — |
| `observed_since` | string | 観測期間の起点となる、Sensorの記録開始とコンテナの起動のうち遅い方の時刻 | `0001-01-01T00:00:00Z` |
| `generation_since` | string | Sensorがそのコンテナの今回の実行を記録し始めた時刻 | `0001-01-01T00:00:00Z` |
| `started_at` | string | コンテナランタイムが返した起動時刻 | `0001-01-01T00:00:00Z` |
| `init_pid` | integer | コンテナの初期プロセスのホスト上のPID | `0`なら省略 |
| `init_starttime` | integer | ホスト起動後のクロックティック数で表した初期プロセスの開始時刻 | `0`なら省略 |
| `since_start` | boolean | Sensorがコンテナの起動時からプロセスを観測したかどうか | `false` |

### 削除されるパッケージと所見

`removed[]`と`targets[]`は、次のフィールドでパッケージとその版を示します。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `name` | string | パッケージ名 | — |
| `version` | string | 稼働イメージにインストールされた版 | — |

`findings[]`の1要素には、削除されるパッケージで報告された脆弱性と、同じ脆弱性が残るかどうかが入ります。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `vuln_id` | string | 脆弱性ID | — |
| `package` | object | 所見の対象パッケージ | — |
| `package.ecosystem` | string | スキャンで識別したパッケージのエコシステム | `""` |
| `package.class` | string | OSパッケージを示す`os` | — |
| `package.name` | string | 所見の対象パッケージ名 | — |
| `version` | string | 脆弱性が報告されたインストール済みの版 | — |
| `severity` | string | 報告された深刻度 | 省略 |
| `remains` | boolean | 同じ稼働イメージで、削除後に残るパッケージにも同じ脆弱性IDが報告されていれば`true` | `false`なら省略 |
| `entities` | stringの配列 | 所見を報告した各イメージの`image.ref`と`image.entity`を縦線でつないだ値 | 省略 |

### 削除を見送ったパッケージ

`skipped[]`の1要素には、削除を見送ったパッケージと理由が入ります。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `name` | string | 残すパッケージ名 | — |
| `version` | string | 稼働イメージにインストールされた版 | — |
| `reason` | string | 削除を見送った[理由コード](remediation-removal-reason-codes.md#removal-reason-codes) | — |
| `by` | stringの配列 | このパッケージを必要とする`world`の項目名、または一緒に削除されてしまう保持対象のパッケージ名 | 省略 |

## PRの確かめ直しの結果 {#removal-checks}

`checks[]`の1要素は、現在の稼働イメージを使って削除PRを1件確かめ直した結果です。`source.repository`と`number`でPRを特定できます。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `number` | integer | 削除PRの番号 | — |
| `url` | string | 削除PRのURL | 省略 |
| `state` | string | 確かめ直したPRの状態（`open`または`merged`） | — |
| `outcome` | string | 確かめ直しの結果 | — |
| `reason` | string | 結果に対応する[削除の理由コード](remediation-removal-reason-codes.md#removal-reason-codes)または[共通の理由コード](remediation-reason-codes.md#reason-codes) | 省略 |
| `detail` | string | 結果の補足説明 | 省略 |
| `in_use` | stringの配列 | PRで削除するパッケージのうち、Sensorがコンテナで使用を確認した名前 | 省略 |
| `now_added` | stringの配列 | PRとの差が見つかったときに、現在の試算で追加するDockerfileの命令 | 省略 |
| `now_purged` | stringの配列 | 現在の試算でPRの削除対象に加えて削除されるパッケージ名 | 省略 |
| `no_longer_purged` | stringの配列 | PRの削除対象のうち、現在の試算で残るパッケージ名 | 省略 |
| `left` | objectの配列 | 新しいイメージに残った削除対象のパッケージの`name`と`version` | 省略 |
| `left_findings` | stringの配列 | 新しいイメージでも報告されたPRの対象所見を`脆弱性ID (パッケージ名)`で表した値 | 省略 |
| `missing` | stringの配列 | 新しいイメージにないか、`world`に登録されていない保持対象のパッケージ名 | 省略 |
| `mismatches` | objectの配列 | 新しいイメージごとのPRとの不一致 | 省略 |
| `removed` | objectの配列 | PRで削除すると記録したパッケージの`name`と`version` | 省略 |
| `entities` | stringの配列 | PRの試算に使った稼働イメージの`image.entity`の値 | 省略 |
| `noted` | boolean | 今回または以前の確かめ直しについてKestreLynxがPRにコメントを残していれば`true` | `false`なら省略 |

`outcome`の値は、開いているPRでは現在も同じ削除を提案できるか、マージ済みのPRでは稼働イメージが提案どおりになったかを示します。

| 値 | 意味 |
| --- | --- |
| `in_use` | 開いているPRの削除対象について、Sensorがコンテナで使用を確認した |
| `premise_broken` | 設定・ソース・稼働イメージ・観測結果のいずれかで、開いているPRの削除を提案できない根拠が見つかった |
| `not_checked` | 開いているPRの削除が今も成立するか、今回の情報では確かめきれなかった |
| `differs` | 現在の試算で追加する命令または削除するパッケージ名が、開いているPRと異なる |
| `same` | 現在の試算で追加する命令と削除するパッケージ名が、開いているPRと一致する |
| `merged_not_checked` | マージ済みのPRが稼働イメージに反映されたか確かめきれなかった |
| `merged_awaiting_rebuild` | マージ済みのPRの試算に使ったイメージがまだ稼働している |
| `merged_mismatch` | 新しいイメージに削除対象のパッケージや所見が残るか、保持対象のパッケージまたはその`world`の登録が欠けている |
| `merged_applied` | すべての対象イメージが新しくなり、削除対象のパッケージと所見が消え、保持対象はインストールされ`world`にも登録されている |

### イメージごとの不一致

`checks[].mismatches[]`の1要素は、マージ済みのPRと一致しなかったイメージと、そのイメージで見つかった差を示します。

| フィールド名 | 型 | 意味 | 値がないとき |
| --- | --- | --- | --- |
| `entity` | string | 不一致が見つかった稼働イメージの`image.entity`の値 | — |
| `left` | objectの配列 | イメージに残った削除対象のパッケージの`name`と`version` | 省略 |
| `not_kept` | objectの配列 | インストールされているが`world`に登録されていない保持対象の`name`と`version` | 省略 |
| `findings` | objectの配列 | PRの対象所見が引き続き報告されたパッケージの`name`と`version` | 省略 |
| `missing` | stringの配列 | イメージにないか、`world`に登録されていない保持対象のパッケージ名 | 省略 |

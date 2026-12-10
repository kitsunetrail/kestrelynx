---
title: パッケージの削除の理由コード
description: "KestreLynxの通知やWebhookに出るパッケージの削除の理由コードを調べられます。コンテナの観測、イメージの記録、パッケージの選び方、Dockerfile、apkの試算、PRの確かめ直しで何を確認するかを示します。"
---

# パッケージの削除の理由コード

KestreLynxの通知やWebhookで、パッケージの削除に付いた理由と、利用者が確認できることを調べるページです。候補を決める順序は[パッケージの削除の候補とPRの決め方](remediation-removal-logic.md#removal-unit)を参照してください。

## 理由コード {#removal-reason-codes}

### 観測

コンテナの起動時からの観測と、観測したパッケージを削除の判断に使えるかを示します。

| コード | 意味 | すること |
| --- | --- | --- |
| `removal_container_excluded` | イメージを使うコンテナの一部をラベルで観測から除外している | 観測対象に含めるコンテナかを確認する |
| `removal_usage_unavailable` | コンテナ、パッケージ、またはその依存元の使用を判定できない | [DockerのSensor](runtime-usage.md)または[KubernetesのSensor](runtime-usage-kubernetes.md)の稼働状態と観測記録を確認する |
| `removal_startup_not_observed` | 起動時から観測できていないコンテナがある | Sensorが動いている状態で該当コンテナを作り直す |
| `removal_observation_short` | 全コンテナが必要な観測日数に達していない | 期間が足りないコンテナの観測を続ける |
| `removal_container_db_differs` | 使用を観測したパッケージの名前と版がイメージの記録にない | コンテナの起動後にパッケージを追加・変更していないか確認する |

### イメージとパッケージの記録

稼働イメージの実体やapkの記録から、インストール済みのパッケージと依存関係を読み取れたかを示します。

| コード | 意味 | すること |
| --- | --- | --- |
| `removal_not_applicable` | イメージをスキャン・特定できないか、対応するapkのOSではない | スキャン結果のOSと稼働イメージの実体を確認する |
| `removal_config_incomplete` | イメージの設定が読み取り上限を超えた | — |
| `removal_db_unreadable` | イメージからパッケージの記録を読み取れないか、内容を解析できない | イメージの取得結果と`installed`・`world`の内容を確認する |
| `removal_world_unsupported` | `world`にパッケージを除外する指定がある | `world`の除外指定を確認する |
| `removal_db_inconsistent` | `world`、インストール済みのパッケージ、依存関係の記録が整合しない | `world`の要求とインストール済みの内容を照合する |
| `removal_db_unsupported` | パッケージの記録に扱えない条件付きインストールの指定がある | — |
| `removal_images_differ` | 同じステージの稼働イメージで削除の結果やDockerfileの変更がそろわない | ワークロードが使うイメージの版とパッケージの記録を比較する |

### 削除するパッケージの選び方

削除の組み合わせを選べなかった理由と、所見のある個々のパッケージを残した理由を示します。

| コード | 意味 | すること |
| --- | --- | --- |
| `removal_startup_unresolved` | コンテナの起動の設定がどのファイルを使うか特定できない | 起動コマンド、環境変数、作業ディレクトリ、ヘルスチェックを確認する |
| `removal_provider_ambiguous` | 削除対象の依存を満たすパッケージが複数あり、どれが必要かを確定できない | — |
| `removal_nothing_removable` | 残すパッケージを巻き込まずに削除できる、所見のあるパッケージがない | — |
| `removal_too_many_packages` | 選ぶパッケージの組み合わせやコマンドに渡す名前の数が上限を超えた | — |
| `removal_selection_too_costly` | 依存関係から削除を求める計算が上限を超えた | — |
| `removal_needed_by_in_use` | 使用を観測したパッケージがこのパッケージを必要としている | — |
| `removal_needed_by_kept` | このパッケージ自体を残す条件があるか、残すパッケージが必要としている | — |
| `removal_data_only` | データだけを持つため、使用を観測できないパッケージを残した | — |
| `removal_would_remove_kept` | このパッケージを削除すると、残すパッケージも一緒に削除される | — |

### Dockerfile

ソースの対応付け、ステージ間の関係、削除命令を足す場所や実行条件についての理由を示します。

| コード | 意味 | すること |
| --- | --- | --- |
| `removal_mapping_unconfirmed` | 同じソースに対応付けたワークロードのビルド対象を確定できない | 対応付けとComposeのDockerfileのパス・`target`を照合する |
| `removal_image_shared` | 異なるビルド対象のワークロードが同じイメージの実体を使っている | イメージの実体と各ワークロードの対応付けを確認する |
| `removal_stage_shared` | ほかのステージが対象のステージを継承するか、ファイルの取得元として使う可能性がある | `FROM`とステージ間でファイルを取得する命令を確認する |
| `removal_dockerfile_shell` | ステージの`SHELL`命令やイメージのシェル設定が`RUN`の実行方法を変える | `RUN`に使うシェルの設定を確認する |
| `removal_dockerfile_onbuild` | 対象のステージか継承元のステージに`ONBUILD`がある | 該当ステージの`ONBUILD`を確認する |
| `removal_dockerfile_volume` | ボリュームが変更対象のパスを覆うか、ボリュームの場所を確定できない | Dockerfileとイメージのボリューム指定を確認する |
| `removal_dockerfile_unterminated` | Dockerfileが命令の途中で終わっている | ファイル末尾の命令と行継続を確認する |
| `removal_user_unresolved` | 削除後にステージの実行ユーザーを復元できない | 最後の`USER`と稼働イメージのユーザー設定を照合する |
| `removal_already_in_source` | ステージに同じパッケージを削除する命令がある | 既存の削除命令と稼働イメージに残っているパッケージを照合する |
| `removal_no_apk` | イメージ内で実行するapkのパスか、`RUN`に必要な`sh`を確認できない | イメージ内の`apk-tools`と`/bin/sh`を確認する |
| `removal_dockerfile_unsupported` | Dockerが命令をどう解釈するかを確定できない書き方がある | 詳細に示されたDockerfileの記述を確認する |

### apkの試算

作業用コンテナでapkを実行し、予測した削除を確認できたかを示します。

| コード | 意味 | すること |
| --- | --- | --- |
| `removal_apk_series_unsupported` | イメージのapkの系列に対応する作業用イメージを選べない | イメージの`apk-tools`の版を確認する |
| `removal_simulation_failed` | apkによる試算を実行できなかった | 作業用コンテナまたは作業用Podの実行結果を確認する |
| `removal_simulation_mismatch` | apkの出力で、予測した削除だけが行われることを確認できなかった | — |

### PRの確かめ直し

既存のPRを稼働イメージと照合した結果や、新しい削除PRの作成を止めた理由を示します。

| コード | 意味 | すること |
| --- | --- | --- |
| `removal_awaiting_rebuild` | マージ済みのベースイメージ更新が稼働イメージに反映されていない | ベースイメージ更新を含むイメージをビルドして配置する |
| `removal_kept_by_config` | PRで削除する名前が現在の`keep`にある | `remediation.package_removal.keep`とPRの削除対象を照合する |
| `removal_world_changed` | 現在のインストール内容や`world`の指定がPRの削除・保持の前提と合わない | PRでapkに渡す名前を現在の`installed`・`world`と照合する |
| `removal_selection_changed` | 今の所見や使用状況、依存関係では元の削除を選べない | PRのコメントで、現在はどのパッケージの扱いが変わったか確認する |
| `removal_stage_unknown` | PRの対象ステージを現在のDockerfileで特定できない | PRの対象と現在のステージの名前・位置を照合する |
| `removal_open_pr_differs` | 同じDockerfileに置き換えられない削除PRが開いている | [PRの管理](remediation-removal-logic.md#removal-pr-management)に沿って既存PRを確認する |
| `removal_set_too_large` | 削除内容がPRの説明に記録できる上限を超えた | — |

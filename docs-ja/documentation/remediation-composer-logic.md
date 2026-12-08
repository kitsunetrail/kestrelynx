---
title: PHPの更新
description: "PHPの依存パッケージについて、KestreLynxがinstalled.jsonの所見をcomposer.lockと照合し、Packagistの公開情報を確かめます。更新前後のスキャン結果を比較し、PRを提案する条件を説明します。"
---

# PHPの更新

KestreLynxは、稼働イメージで見つかったPHPの依存パッケージの脆弱性を修正するため、`composer.lock`だけを更新するPRを提案します。
稼働イメージへの反映には、利用者が更新後の`composer.lock`で依存をインストールし、イメージを再ビルドして配置する必要があります。

1. [稼働イメージの所見](#composer-package-selection)を`composer.lock`の名前と版に照合する
2. [解決に使うPHPの版](#composer-php-version)を決め、[候補の版ごとの検査](#composer-target-versions)で目標版を選ぶ
3. [公開後の待機](#composer-cooldown)を確かめ、[作業用のComposer](#composer-runtime-selection)で[対象をまとめて更新する](#composer-worker-settings)
4. [PRに入れる`composer.lock`の変更と更新前後の所見](#composer-update-validation)を検査し、条件を満たす変更をPRにする

このページで使う用語は[用語](index.md#terms)を参照してください。

## PHPの候補選定 {#composer-package-selection}

更新対象は、稼働イメージの依存の配置先（`config.vendor-dir`）にある`composer/installed.json`（既定は`vendor/composer/installed.json`）からTrivyが報告した`composer-vendor`の所見のうち、修正版情報がある`fixed`の所見です。
スキャンしたイメージを稼働イメージと特定できた場合に、その所見をリポジトリの`composer.lock`と照合します。

| 照合するもの | 扱い |
| --- | --- |
| `composer.lock`の`packages`・`packages-dev` | どちらも所見の名前と稼働版で照合し、一致するものがなければ`not_found_in_source`で手動対応にする |
| `composer.lock`の取得先・参照先（`source`・`dist`） | ブランチを指す版（`dev-main`など）、または取得先・参照先がPackagistの同名・同版の記録と異なる対象（fork、独自のミラー、移転前のURLなど）は、`composer_package_not_from_packagist`で手動対応として通知する |
| Packagistが示す`require`・`conflict`・`replace`・`provide` | 取得先と参照先が一致しても、これらの宣言が異なる場合は`composer_release_unverifiable`で手動対応にする |
| 同じイメージの異なる`installed.json`から報告された同じ名前と版の所見 | PRは作成できるが、どの写しが直るか分からないことを通知とPR本文に示す |

所見とlockを照合できても、プロジェクトの入力が次の条件に当たる場合は、対応する理由コードを付けて手動対応にします。

| 手動対応になる入力 | 理由コード |
| --- | --- |
| リポジトリの依存の配置先に`composer/installed.json`や対象パッケージのディレクトリがある | `composer_vendor_in_repository` |
| 対象の型が`library`・`metapackage`・`composer-plugin`・`project`以外か、対象が`extra.installer-paths`に当たる | `composer_install_location_unknown` |
| `extra.merge-plugin`の`require`に指定があるか、`include`の指定に一致するファイルがあるか、指定を読めないか、調べる量の上限の中で`include`に一致するファイルの有無を決められない | `composer_plugin_changes_dependencies` |
| Composerと同じ計算で求めた`content-hash`がlockの値と異なる | `composer_lock_out_of_date` |
| `content-hash`を再現できず、lockと`composer.json`の一致を判定できない | `composer_lock_unverifiable` |
| Composer 1のlock、空でない`aliases`、または`config.lock`が`false` | `unsupported_lockfile` |
| `config.platform`またはlockの`platform-overrides`にPHPの版以外の指定がある | `composer_platform_unsupported` |
| `repositories`でPackagistを無効にしている | `unsupported_source_settings` |
| `config.policy.abandoned.block`が`true`など、[作業用のComposerに引き継げない設定](#composer-cooldown)がある | `composer_policy_unsupported` |

`composer.json`の`require`・`require-dev`に名前があれば直接依存、それ以外は間接依存として扱います。
必要なファイルは[PHPの依存ファイル](remediation-dependency-formats.md#composer-inputs)を参照してください。

### パッケージの目標版 {#composer-target-versions}

パッケージの目標版は、稼働版と同じ系の修正版から選びます。
1.0以上では主版まで（`2.8.0`なら2 系）、0.xでは副版まで（`0.3.2`なら0.3 系）を合わせます。

1. Packagistで稼働版より新しい安定版を調べ、脆弱性の報告やマルウェアの印に当たる版を除く
2. 同じ系の候補を、`composer.json`の要求、更新対象外で版が変わらないパッケージの版と要求、解決に使うPHPの版で絞り、該当するSymfonyパッケージには`extra.symfony.require`も適用する
3. そのパッケージだけを載せたlockfileをTrivyで検査し、稼働版で対象の所見を再現でき、候補では所見が1つも出ない最も低い版を選ぶ
4. ある対象で選んだ版がほかの対象の新しい版の要求を満たさない場合、その要求を満たすより高い候補があればそれを選ぶ
5. 選んだ版どうしで`conflict`が当たる場合は、`conflict`を宣言した側の対象を手動対応にする

自動更新の条件から外れる修正版が見つかると、Webhookの`language_items[].packages[].detail`にその版と更新を妨げる具体的な条件が載ります。

| 目標版を選べない条件 | 理由コード |
| --- | --- |
| 修正版が`composer.json`の要求または`extra.symfony.require`の範囲外 | `composer_fix_outside_requirement` |
| 修正版がほかのパッケージの版や要求と両立しない | `composer_fix_conflicts_with_package` |
| プロジェクトのPHPの版が要求に合わないか、`php-64bit`など新しく要求されるPHPの機能があるかを確かめられない | `composer_fix_php_unsatisfied` |
| 同じ系に条件を満たす版がなく、新しい系に修正版がある | `composer_fix_in_other_series` |
| 調べた範囲で修正版が見つからない | `composer_fix_not_found` |
| 検査する版の数が上限に達した、またはスキャンで稼働版の対象の所見を再現できないなどの理由で目標版を決められない | `composer_fix_search_incomplete` |

## 解決に使うPHPの版 {#composer-php-version}

1. `composer.json`の`config.platform.php`を読む
2. 指定がなければ`composer.lock`の`platform-overrides.php`を読む
3. どちらにも指定がなければ、lockと照合できた所見がある稼働イメージの環境変数`PHP_VERSION`を使う

この順に調べてもPHPの版を特定できない場合や、指定や要求に合わない場合は、次の理由コードで手動対応にします。

| 版の判定 | 理由コード |
| --- | --- |
| `config.platform.php`で指定した版がlockに記録されていないか一致しない | `composer_lock_out_of_date` |
| 版を特定できないか、参照するイメージ間で版が異なる | `php_version_unknown` |
| 決めた版が`composer.json`またはlock内のパッケージのPHPの要求に合わない | `php_version_mismatch` |

## 作業用のComposer {#composer-runtime-selection}

作業には、使用中の[実行環境の一覧](remediation-reference.md#supported-runtimes)の`composer2`行に記録されたComposer 2の版と公式`composer`イメージを使います。
実行するプラットフォームで動作を確認したイメージを選べなければ、`composer_runtime_unavailable`で手動対応にします。

lockを書いたComposerの版には合わせないため、`plugin-api-version`が変わることがあります。作業用イメージのPHPの版はプロジェクトの依存の解決には使いません。

## PHPの実行設定 {#composer-worker-settings}

作業用コンテナには、リポジトリの`composer.lock`とKestreLynxが書いた`composer.json`を渡します。
作業用のComposerはPackagistから依存を解決し、プロジェクトやパッケージのスクリプトとプラグインを実行しません。

| 作業用の`composer.json`での扱い | 項目 |
| --- | --- |
| プロジェクトから写す | `name`・`version`・`require`・`require-dev`・`conflict`・`replace`・`provide`・`minimum-stability`・`prefer-stable` |
| KestreLynxが設定する | 解決用の`config.platform.php`と、正の期間がある場合の`config.policy.cooldown.period` |
| 写さない | `repositories`・`scripts`・`extra`・`config`のほかの項目など |

Packagistを無効にしておらず、`repositories`に取得元を1つ以上指定している場合、lockのエントリがPackagistの内容と一致するパッケージはPackagistから更新します。
この場合、更新でlockに新しい名前のパッケージが加わると手動対応になります。

対象ごとに名前と目標版を指定し、次のコマンドを1回実行します。`composer.json`の書き換えや[依存元からの再解決](remediation-reresolution-logic.md)は行いません。

```text
composer update <名前>:<目標版> ... --with-dependencies --minimal-changes --no-install --no-scripts --no-plugins --no-interaction --no-audit --no-progress --ignore-platform-req=ext-*
```

| 環境変数 | 値 |
| --- | --- |
| `PATH` | `/usr/local/bin:/usr/bin:/bin` |
| `COMPOSER_HOME` | 一時領域に用意した空の設定ディレクトリ |
| `COMPOSER_CACHE_DIR` | 一時領域に用意した空のキャッシュディレクトリ |
| `COMPOSER_ROOT_VERSION` | `dev-main` |
| `COMPOSER_NO_INTERACTION` | `1` |

DockerでもKubernetesでもルートファイルシステムは読み取り専用です。[共通の実行時の制限](remediation-worker-logic.md#worker-restrictions)と[作業用コンテナの通信先](outbound-communication.md#dependency-workers)を参照してください。

### 公開後の待機（cooldown） {#composer-cooldown}

公開後の待機には、リポジトリの`composer.json`にある`config.policy.cooldown.period`を使います。利用者の環境変数やグローバル設定は読みません。

| 設定・公開日時 | 扱い |
| --- | --- |
| `cooldown.block`が`false`、または`cooldown.ignore`に対象の名前がある | ブロックの解除や除外は写さず、指定された期間を守る |
| `config.policy.abandoned.block`が`true`、独自のpolicyなど | 再現できない設定は`composer_policy_unsupported`で手動対応にする |
| 目標版または更新で入る版がPackagistで公開されてから指定期間に満たない | `release_too_new`でlock全体を保留し、すべての版の期間が過ぎてから再試行する |

## PHPの更新結果の検査 {#composer-update-validation}

### PRに入れるlockの組み立て {#composer-lock-assembly}

PRに入れる`composer.lock`は、元のlockと作業用コンテナが返した結果から、項目ごとに次の内容を使って組み立てます。

| `composer.lock`の部分 | PRに入れる内容 |
| --- | --- |
| 版を変更・追加したパッケージ | 作業用コンテナが返した、その名前と版のPackagistの公開内容に一致するエントリ |
| 削除したパッケージ | 対象の依存から外れたエントリを除く |
| 版が同じパッケージ | 元のエントリ |
| `plugin-api-version` | 元の値か、実行したComposerが書く値 |
| `content-hash`・`platform-overrides`などパッケージ以外の残りの部分 | 元のlockの内容 |

### 採用条件 {#composer-checks}

組み立てたlockをPRに採用するには、次の検査を通る必要があります。

| 検査対象 | 採用条件 |
| --- | --- |
| ファイルと目標版 | 変わったファイルが`composer.lock`だけで、すべての対象が指定した目標版に移ったこと |
| 変更範囲 | 対象と更新前後にその依存をたどれる範囲だけが変わり、対象外の直接依存の変更や版の引き下げがないこと |
| Packagistとの照合 | 変更・削除する元の版がPackagistのもので、変更・追加したエントリ全体がその名前と版の公開内容に一致すること |
| パッケージ間の要求と`conflict` | 判定できた要求をすべて満たし、判定できた`conflict`に該当せず、判定できないものが更新で増えていないこと |
| 更新で入る版 | 安定版で、Packagistの脆弱性の報告とマルウェアの印に該当せず、指定されたcooldownを過ぎていること |
| PHPとComposer | プロジェクトのPHP、実行したComposerとそのプラグイン・ランタイムAPIの版が、入る版の要求に合うこと |
| 新しく入るComposerプラグイン | `config.allow-plugins`に名前を指定した許可か不許可があること（なければ`composer_plugin_added`） |

PHPの拡張（`ext-*`）とライブラリ（`lib-*`）の要求は検査しません。更新前には要求されていなかった名前をPR本文に載せます。

### 更新前後のスキャン {#composer-scans}

1. 元のlockとPRに入れるlockから、`packages`・`packages-dev`の名前と版だけを写し、ブランチなどの開発版を除いたlockfileを作る
2. 両方を同じ条件でTrivyに渡し、写したパッケージがそれぞれの検査結果にそろっていることを確かめる
3. 名前・版・脆弱性IDで所見を比べ、更新前に対象の所見があり、更新後に対象の脆弱性が消え、新しい所見がないことを確かめる

目標版を選べず手動対応になったパッケージも、ほかの対象の更新で削除されたり版が変わったりすることがあります。
対象の所見が更新前のlockfileですべて検出され、更新後のlockfileではいずれも検出されなくなった場合だけ、そのPRで修正したものとして扱います。

---
title: Rubyの更新
description: "Rubyのgemを対象に、KestreLynxがgemspecのパスでアプリ側のgemを特定し、名前と版をGemfile.lockと照合する方法を説明します。Bundlerで依存を解き直し、Trivyで所見を確認してPRを提案します。"
---

# Rubyの更新

KestreLynxは、稼働イメージで見つかったRubyの依存パッケージ（gem）の脆弱性を修正するため、`Gemfile.lock`だけを更新するPRを提案します。
稼働イメージへの反映には、利用者が更新後の`Gemfile.lock`でgemをインストールし、イメージを再ビルドして配置する必要があります。

更新は次の順に進みます。

1. 稼働イメージの[所見の置き場所](#bundler-package-selection)を調べ、アプリ側のgemの名前と版を`Gemfile.lock`と照合する
2. [候補の版をTrivyで検査](#bundler-target-versions)し、稼働版と同じ系で目標版を選ぶ
3. 目標版の[公開後の待機](#bundler-cooldown)を確かめ、[作業用のRubyとBundler](#bundler-runtime-selection)で[依存を解き直す](#bundler-worker-settings)
4. [ファイルの差分と更新前後の所見](#bundler-update-validation)を確かめ、検査を通った変更をPRにする

このページで使う用語は[用語](index.md#terms)を参照してください。

## Rubyの候補選定 {#bundler-package-selection}

更新対象は、Trivyが稼働イメージにインストールされたgemの仕様ファイル（gemspec）から検出した所見（`gemspec`）のうち、修正版情報がある`fixed`の所見です。
リポジトリの`Gemfile.lock`のスキャンだけでPRを作ることはありません。

スキャン対象のイメージの内容が確定した所見だけを置き場所で分類します。未確認の所見は`Gemfile.lock`と照合しません。
対応先ディレクトリの一覧を取得し、`Gemfile`、`Gemfile.lock`、`gems.rb`、`gems.locked`のいずれかを確認できた場合だけ、未確認の所見を`#unverified`に理由`scan_not_pinned`で記録します。

gemspecのパスを次の表と上から順に照合し、最初に当てはまる行でgemの置き場所と扱いを決めます。

| gemspecのパス | gemの置き場所 | 扱い |
| --- | --- | --- |
| パスが空、印字可能なASCII以外の文字を含む、先頭・末尾に`/`がある、`//`を含む、または`.`・`..`をパスの要素に含む | 不明 | `gem_location_unknown`で手動対応 |
| `specifications/default/`内にある（`usr/share/gems/specifications/default/`も含む） | Ruby本体 | `ruby_bundled_gem`で手動対応 |
| `rubygems-integration/`ディレクトリ内、または`usr/share/gems/`・`usr/lib64/gems/`配下にある | 不明 | `gem_location_unknown`で手動対応 |
| `lib/ruby/gems/<ABI>/specifications/`直下にあり、省略のないパッケージ一覧で同じRubyの既定のgemを確認できる | Ruby本体 | `ruby_bundled_gem`で手動対応 |
| 同じ形式のパスだが、一覧に省略があるか、同じRubyの既定のgemを確認できない | 不明 | `gem_location_unknown`で手動対応 |
| `usr/local/bundle/…/specifications/`などの`specifications/`内にある | アプリ側 | 依存ファイルと照合する |
| どの条件にも当てはまらない | 不明 | `gem_location_unknown`で手動対応 |

Ruby本体に同梱のgemは`Gemfile.lock`を更新しても残るため、修正版のgemを含むRubyに更新します。
アプリ側の版に置き換わったgemなら、重複するRuby本体側のgemをイメージから削除する方法もあります。[ZammadのIssue](https://github.com/zammad/zammad/issues/6258)に重複の例があり、[Dockerfile](https://github.com/zammad/zammad/blob/3e64b7146c7f5284eba35b75fd130ed023358eca/Dockerfile#L120-L123)で削除用のスクリプトを実行しています。

アプリ側のgemについては、所見の名前と版を`Gemfile.lock`と照合して更新候補を決めます。

| アプリ側の所見と`Gemfile.lock`の照合 | 扱い |
| --- | --- |
| 名前と稼働版がrubygems.orgの`GEM`節にある | `DEPENDENCIES`節に名前があれば直接依存、それ以外は推移的依存として更新候補にする |
| 同じ名前がないか、版が違う | `not_found_in_source`で手動対応にする |
| 同じ名前と版が`GIT`・`PATH`節にある | `non_registry_source`で手動対応にする |

必要なファイルと手動対応になる入力は、[Rubyの依存ファイル](remediation-dependency-formats.md#bundler-inputs)を参照してください。

### gemの目標版 {#bundler-target-versions}

gemの目標版は、稼働版と同じ系の修正版から選びます。
1.0以上では主版まで（`3.1.8`なら3 系）、0.xでは副版まで（`0.3.2`なら0.3 系）を合わせます。

1. rubygems.orgの索引から、稼働版より新しい正式版で、元の全platformに通常の版番号で取得できる配布物があり、プロジェクトのRubyと作業用のRubyGemsで使える版を集める
2. 稼働版と候補の版ごとに、そのgemだけを載せた小さな`Gemfile.lock`を作り、Trivyで検査する
3. 稼働版で対象の脆弱性がすべて検出されることを確かめ、同じ系を低い版から調べる
4. 対象の脆弱性がすべて消え、稼働版にない脆弱性も検出されない最も低い版を選ぶ

Trivyが報告した修正版の表記からは目標版を決めません。目標版を選べないgemは次の理由で手動対応になります。

| 目標版の選定結果 | 理由コード |
| --- | --- |
| rubygems.orgの索引に対象のgem自体がない | `gem_release_unverifiable` |
| 同じ系に条件を満たす版がなく、新しい系で見つかった | `gem_fix_in_other_series` |
| 稼働版と同じ系を調べ切り、どの系でも検査した候補はすべて条件を満たさなかった | `gem_fix_not_found` |
| 稼働版で対象の所見をすべて再現できないか、判定に必要な情報が足りない | `gem_fix_search_incomplete` |

探索上限に達したとき、稼働版と同じ系に未検査の候補が残れば`gem_fix_search_incomplete`です。
未検査の候補が新しい系だけに残る場合は`gem_fix_not_found`ですが、新しい系で検査して判定できなかった候補があれば`gem_fix_search_incomplete`です。

## 作業用のRubyとBundler {#bundler-runtime-selection}

作業用のRubyは、依存ファイルの更新を実行するために選びます。
[実行環境の一覧](remediation-reference.md#supported-runtimes)の`ruby`の行から、プロジェクトと同じ主版・副版で、公式イメージとRubyGemsの版がある行を使います。

1. `Gemfile.lock`の`RUBY VERSION`からプロジェクトの版を読み、節がなければ同じディレクトリの`.ruby-version`を読む
2. `BUNDLED WITH`と同じ版のBundlerを索引で調べ、作業用イメージのRubyとRubyGemsがその要求を満たすことを確かめる
3. rubygems.orgから取得するBundlerの`.gem`を、索引の同じ版のSHA-256と照合する

次の表は、作業用のRuby・Bundlerの選定や、取得したBundlerの照合で記録する理由コードです。

| 選定・照合の結果 | 理由コード |
| --- | --- |
| プロジェクトの系列に使える行がない | `ruby_runtime_unavailable` |
| 指定されたBundlerの版が索引にない | `tool_version_not_found` |
| 作業用のRubyまたはRubyGemsがBundlerの要求を満たさない | `tool_version_unsupported` |
| Bundlerのチェックサムがない、または配布物と一致しない | `tool_hash_unsupported`・`tool_hash_mismatch` |

## Rubyの実行設定 {#bundler-worker-settings}

更新は、作業用コンテナ（Kubernetesでは作業用Pod）で行います。
Bundlerは`Gemfile`をRubyコードとして実行するため、利用者の`Gemfile`は渡さず、`Gemfile.lock`の依存の要求から作業用の`Gemfile`を組み立てます。

`GIT`・`PATH`節のgemは、名前・版・依存の要求を持ち、コードを含まない仮のgemに置き換えます。
Bundlerは作業ディレクトリに置いた仮のgemの仕様を読み、元のGitリポジトリからの取得やgemのインストールは行いません。

1. 目標版への固定を加えた`Gemfile.pin`で`bundle lock --update <対象のgem名…> --conservative`を実行する
2. その結果を引き継ぎ、固定を加えていない作業用の`Gemfile`で`bundle lock`を実行する

2回の`bundle lock`では、作業用コンテナで次の環境変数を設定します。

| 環境変数 | 値・扱い |
| --- | --- |
| `HOME`・`GEM_HOME` | メモリ上の一時領域に用意する別々の空のディレクトリ |
| `GEM_PATH` | `GEM_HOME`、イメージのRubyの既定のgemディレクトリの順 |
| `BUNDLE_USER_HOME`・`BUNDLE_APP_CONFIG` | Bundlerのキャッシュと設定のために用意する別々の空のディレクトリ |
| `GEMRC` | `/dev/null` |
| `BUNDLE_SILENCE_ROOT_WARNING` | `1` |
| `BUNDLE_GEMFILE` | 各操作で使う`Gemfile.pin`または`Gemfile`の絶対パス |

Docker・Kubernetesともにルートファイルシステムを読み取り専用にし、非rootで実行します。
共通の制限は[作業用コンテナの制限](remediation-worker-logic.md#worker-restrictions)、通信先は[依存パッケージの取得](outbound-communication.md#dependency-downloads)を参照してください。

### 公開後の待機（cooldown） {#bundler-cooldown}

`Gemfile`の最初の文が`source "https://rubygems.org", cooldown: 3`なら、KestreLynx本体が公開から3日以上経った版だけを採用します。

| 設定 | 読み方 |
| --- | --- |
| 最初の文 | 空行とコメント行を飛ばし、取得元を一重か二重の引用符で囲んだ1行を読む |
| 日数 | 先頭に余分なゼロのない0〜365の整数で、0は待機なし |
| Bundlerの版 | 日数を指定するには`BUNDLED WITH`が4.0.13以上であることが必要 |
| 検査する範囲 | 同じディレクトリの`Gemfile`で始まるファイル（`Gemfile.lock`を除く）と、`eval_gemfile`が文字列で直接指定する読み込み先 |
| 手動対応 | 対応しないBundlerでの指定、別の書き方や複数の`cooldown`、`lockfile`の語は`unsupported_source_settings`（コメントや文字列内の記述も数える） |
| 読まない設定 | 実行環境の`BUNDLE_COOLDOWN`などの環境変数や、変数・式で選ぶ`eval_gemfile`の読み込み先 |

`cooldown`が1日以上の場合だけ、目標版と解き直して新しく入った版について、同じ版の配布物のうち最も遅い公開日時から日数を数えます。必要な公開日時が分からなければ`gem_release_unverifiable`です。
待機が必要なら`release_too_new`でそのlockfileの更新全体を保留し、すべての待機が終わる日時以降に再試行します。

## Rubyの更新結果の検査 {#bundler-update-validation}

更新結果は、ファイルの変更、依存の要求、rubygems.orgの索引、スキャン結果の条件をすべて満たした場合だけ採用します。

### ファイルと依存の変更

| 検査対象 | 採用条件 |
| --- | --- |
| 変更するファイル | 各操作の後と最後にすべての入力が残り、変わったのが`Gemfile.lock`だけであること |
| 仮の取得元 | 仮の節に過不足や重複がなく、各gemの仕様と依存の行が元と一致したら、元の`GIT`・`PATH`節を元の順で戻す |
| 節の変更 | 節の数と順を保ち、`GEM`節と既存の`CHECKSUMS`節だけが変わること |
| 版と配布物 | 対象がすべて目標版に移り、残るgemの版が下がらず、据え置いた版の行が変わらないこと |
| 索引 | 更新後の`GEM`節の全行で、名前・版・platformと依存の要求が索引に一致し、変更・削除した旧版の配布物も索引にあること |
| チェックサム | `CHECKSUMS`節があれば新しく入った配布物のSHA-256が索引と一致し、据え置いた行の値が変わらないこと |
| 依存の要求 | 版が記録された直接依存と各platformの行の依存がそれぞれの版の要求を満たし、循環や直接依存からたどれないgemがないこと |
| 変更範囲 | 対象と、それに連動して版を固定し直す依存元から、更新前か更新後にたどれるgemに限ること |
| 連動する依存元 | 対象の旧版への厳密な固定で更新が妨げられる場合、同じplatformの依存元が更新後も新しい版に厳密に固定すること |
| platform | 残るgemのplatformの組を保ち、追加・変更した行が依存するgem（Bundlerを除く）には同じplatformか汎用の`ruby`の行があること |
| Ruby・RubyGems | 新しく入った各配布物の要求を、プロジェクトのRubyと作業用イメージのRubyGemsがそれぞれ満たすこと |

元から`DEPENDENCIES`だけにある`bundler`以外の直接依存は、`PLATFORMS`にWindows系・Java系がなければ、更新後もどの取得元にも版がないことを確かめ、版の要求との照合を省きます。
`DEPENDENCIES`にある`bundler`の要求は`BUNDLED WITH`の版と照合し、満たさなければ`unsupported_lockfile`になります。

新しく入った配布物が索引にない場合や、依存の要求または新しく入った配布物のチェックサムが索引と一致しない場合は`distribution_mismatch`です。
更新前からある配布物が索引にない場合は、rubygems.orgの取り下げ一覧を調べます。

| 取り下げ一覧の確認結果 | 理由コード |
| --- | --- |
| 索引にない配布物すべてに取り下げの記録がある | `release_yanked` |
| 一覧に該当する記録がない配布物があるか、読み取り上限で一覧を確認できない | `gem_release_unverifiable` |
| 通信に失敗して一覧を取得できない | `distribution_lookup_failed` |

### スキャンと利用者のビルド

更新前後の`Gemfile.lock`だけを、同じTrivy・脆弱性データベース・重大度でスキャンして比較します。

1. 各ファイルの`bundler`の検査結果に、`GIT`・`PATH`を含む全取得元のgemの名前と版があることを確かめる
2. 更新前に検出した対象の脆弱性が消え、ファイル全体でgemの名前・版・脆弱性IDの組み合わせに新しい所見がないことを確かめる

マージ前のインストールについてPR本文に載る案内は、[RubyのPR](remediation-pr-results.md#bundler-pull-requests)を参照してください。

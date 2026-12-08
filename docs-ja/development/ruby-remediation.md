---
description: "gemの脆弱性を直すため、KestreLynxはGemfile.lockから組み立てたGemfileでBundlerを実行します。修正PRのブランチで、更新後のGemfile.lockをそのまま使ってインストールできることを確認しました。"
---

# Ruby の修正 PR の開発

- **状態:** 実装済み（検証用のリポジトリで PR の作成、PR のブランチで `Gemfile.lock` をそのまま使うインストール、Kubernetes の作業用 Pod での更新を確認）
- **開始日:** 2026年12月4日
- **最終更新:** 2026年12月6日

## 目的

稼働イメージで Trivy が見つけた gem の脆弱性をもとに、対応付けたリポジトリの `Gemfile.lock` だけを更新する修正 PR を作る。

対応範囲は[Rubyの依存ファイル](../documentation/remediation-dependency-formats.md#bundler-inputs)、更新の規則は[Rubyの更新](../documentation/remediation-bundler-logic.md)を参照。

## 方針

- 稼働イメージの所見と `Gemfile.lock` を名前と版で照合し、アプリ側にインストールされた gem を更新する
- 稼働版と候補の版をそれぞれ Trivy で検査し、所見を比べて目標版を選ぶ
- 利用者の `Gemfile` は作業用コンテナに渡さず、`Gemfile.lock` から組み立てた `Gemfile` で Bundler を実行する
- 返ってきた `Gemfile.lock` の差分、依存の要求、更新前後の所見を KestreLynx 本体で確かめる

## 決定事項

### 対象にする所見

修正 PR の対象を、Trivy が稼働イメージにインストールされた gem の仕様ファイルから検出した所見（種類 `gemspec`）に限る。リポジトリの `Gemfile.lock` の検査だけで PR は作らない。

gemspec の置き場所によって、同じ名前と版の gem でも `Gemfile.lock` の更新が届くかどうかが変わる。

| gem の置き場所 | 所見の扱い |
|---|---|
| アプリ側 | 名前と稼働版が `Gemfile.lock` の `GEM` 節にあるものを更新候補にする |
| Ruby 本体に同梱 | アプリ側の版を更新してもイメージに残るため、この所見を直す PR は作らない |
| 置き場所を判定できない | `Gemfile.lock` が管理する gem か確かめられないため、手動対応にする |

### 版の直し方

稼働版と候補の版ごとに、その gem だけを載せた `Gemfile.lock` を Trivy で検査する。稼働版で対象の脆弱性をすべて再現できたら、同じ系の候補を低い版から調べ、対象の脆弱性がすべて消え、稼働版にない脆弱性も出ない最も低い版を選ぶ。

対象の脆弱性が消えても新しい所見が出ると PR を作れないため、候補の所見を稼働版の所見と比べる。[rexml の候補の比較結果](#premise-results)を参照。

`bundle lock --update` には更新先の版を指定するオプションがないため、次の2回に分けて Trivy で選んだ版に更新する。

1. `bundler.pin` では、対象を目標版に固定した `Gemfile.pin` で `bundle lock --update <対象のgem名…> --conservative` を実行する
2. `bundler.relock` では、その結果を引き継ぎ、固定を加えていない作業用の `Gemfile` で `bundle lock` を実行し、対象が目標版のままで `DEPENDENCIES` 節が元と一致することを確かめる

`Gemfile` の最初の文が `source "https://rubygems.org", cooldown: 3` のように整数の日数を指定している場合だけ、その日数を読む。KestreLynx 本体が rubygems.org の索引で公開日時を確かめ、目標版や解き直して新しく入った版のどれかが指定の日数に届かなければ、`Gemfile.lock` の更新全体を保留する。詳しくは[公開後の待機（cooldown）](../documentation/remediation-bundler-logic.md#bundler-cooldown)を参照。

### `Gemfile` を実行しない

`Gemfile.lock` に記録された依存の要求から、作業用の `Gemfile` を組み立てる。Bundler は `Gemfile` を Ruby のコードとして実行するため、利用者のファイルをそのまま渡すと、依存の解決中にプロジェクトのコードが動く。

`GIT`・`PATH` 節の gem は、名前・版・依存の要求を保った仮の gem に置き換える。これで、元の Git リポジトリを取得したり、利用者の gemspec を実行したりせずに、その gem がほかの gem に求める版を Bundler に渡せる。

作業用の `Gemfile` が元の依存関係を保てるかについては、[公開アプリの lock での比較結果](#premise-results)を参照。

### 作業用コンテナ

実行環境の一覧からプロジェクトの Ruby と主版・副版が同じ公式 `ruby` イメージを選び、digest で固定する。プロジェクトの版は `Gemfile.lock` の `RUBY VERSION` から読み、その節がなければ同じディレクトリの `.ruby-version` を使う。

Bundler の版が違うと `BUNDLED WITH` や lockfile の書式が変わることがある。このため、`BUNDLED WITH` と同じ版の Bundler を rubygems.org から取得し、配布物の SHA-256 を索引と照合してから展開する。

Docker・Kubernetes ともにルートファイルシステムを読み取り専用にし、root 以外で Bundler を動かす。更新で実行するのは `bundle lock` で、gem のインストールもプロジェクトのコードの実行も行わない。

### 返ってきた結果の確かめ方

作業用コンテナが返したファイルを次の順に確かめ、最後に更新前後の `Gemfile.lock` を同じ条件でスキャンしてから PR にする。

| 順 | 確かめること | 通らないとき |
|---|---|---|
| 1 | 変わったファイルは `Gemfile.lock` だけで、仮の gem を元の `GIT`・`PATH` 節に戻すと `GEM` 節と既存の `CHECKSUMS` 節だけに差分がある | 結果を採用しない |
| 2 | 対象が目標版になり、版が下がった gem がなく、新しい配布物と依存の要求が索引に一致し、`CHECKSUMS` 節があれば SHA-256 も一致する | 結果を採用しない |
| 3 | 変更が対象とそれに連動する依存の範囲に収まり、各 platform の依存の要求を満たす | 結果を採用しない |
| 4 | プロジェクトの Ruby と作業用イメージの RubyGems が新しい配布物の要求を満たし、公開から `cooldown` の日数が経っている | 版の不足は手動対応とし、日数の不足は更新を保留する |
| 5 | Trivy が更新前後の全取得元の gem の名前と版を検出し、対象の所見が消え、新しい所見がない | 結果を採用しない |

採用条件は[Rubyの更新結果の検査](../documentation/remediation-bundler-logic.md#bundler-update-validation)を参照。

### 残る限界

実際の `Gemfile` を使ったインストールは、PR のブランチで確かめる。CI では次の点を補う。

| 限界 | 起きること | 補い方 |
|---|---|---|
| `Gemfile` の条件分岐は `Gemfile.lock` にすべて残るわけではない | 利用者の環境で同じ依存をインストールできるかは、作業用の `Gemfile` では確かめられない | Bundler の初回起動前に `BUNDLE_FROZEN=true` を設定し、プロジェクトの `Gemfile` で `bundle install` を実行する |
| `BUNDLE_GEMFILE` や `Gemfile` の設定で別の lockfile が選ばれることがある | インストールが成功しても PR の `Gemfile.lock` を使ったとは限らない | 同じ Bundler が使う lockfile の絶対パスを確認し、PR の `Gemfile.lock` に差分がないことも確かめる |

## 検証方法

検証内容を次の表に記載する。

| 確かめること | 方法 |
| --- | --- |
| gem の置き場所の判定、目標版の選択、作業用の `Gemfile` の組み立て、返ってきた結果の検査が正しいか | 単体テスト |
| 作業用コンテナで Bundler による更新が動くか | Docker の作業用コンテナと Kubernetes の作業用 Pod で結合テストを実行する |
| 修正計画から `Gemfile.lock` だけを変える PR を作れるか | KestreLynx が作る PR の差分を確認する |
| PR の `Gemfile.lock` をそのまま使ってインストールできるか | PR のブランチで PR 本文の CI の例を実行する |
| 作成済みの PR があるとき、PR の作成や依存ファイルの更新を繰り返さないか | 次の回の実行を確認する |
| 検証用のホストで起動と既存の対象のスキャンに問題がないか | 検証用のホスト2台に配置する |

### 検証環境

PR の検証には、検証用のリポジトリにある次のアプリを使う。

| アプリ | 再現する依存関係 |
| --- | --- |
| rubyapp | rack 3.1.8 と rexml 3.2.5 を直接使い、`PATH` の gem である localgem も rack を要求する |
| rubycool | rexml 3.3.8 を直接使い、`Gemfile` で `cooldown: 3` を指定する |

各アプリの実行環境と、検証に使うツールやホストを以下に示す。

- rubyapp は `Gemfile.lock` に記録された Ruby 3.4.13 と Bundler 2.6.9 を使う
- rubycool は `.ruby-version` で指定した Ruby 4.0.10 と Bundler 4.0.24 を使う
- 手元の Docker で作業用コンテナの結合テストを行い、PR の検証には KestreLynx を起動する
- 手元の Kubernetes（k3d）では作業用 Pod で結合テストを行う
- 検証用の Docker ホストと K3s ホストには、どちらにも Ruby のイメージはない
- スキャンには Trivy 0.77.0 を使う
- 作業用コンテナには amd64 の公式 `ruby` イメージを使う

### 設計の前提 {#premise-methods}

目標版の選び方と作業用の `Gemfile` の組み立ては、次の方法で確かめる。

- rexml の稼働版と候補をそれぞれ単独で載せた `Gemfile.lock` を Trivy で検査し、対象の所見が消え、稼働版にない所見も出ない最も低い版を調べる
- 公開アプリの `Gemfile.lock` から組み立てた `Gemfile` で、版の更新を指定せずに `bundle lock` を実行し、仮の節を元に戻して元のファイルとバイト単位で比べる

### 単体テスト

- gemspec の置き場所を判定し、gem の名前と版を `Gemfile.lock` と照合できることを確認する
- 稼働版と候補の版のスキャン結果から目標版を選ぶ条件と、`cooldown` の待機期間を確認する
- 作業用の `Gemfile` と仮の gem を組み立て、元の `GIT`・`PATH` 節を復元できることを確認する
- 版の引き下げ、依存の要求やチェックサムの不一致、platform の行の欠落がある更新を採用しないことを確認する

### 結合テスト

- Docker では Ruby 3.3・3.4 にそれぞれ Bundler 2.6.9 を組み合わせ、Ruby 4.0 と Bundler 4.0.24、Ruby 3.4 と Bundler 4.1.1 を加えた4通りで `Gemfile.lock` の更新を確認する
- k3d の作業用 Pod では Ruby 3.3・3.4・4.0 のそれぞれで `bundler.pin` と `bundler.relock` を実行し、返ってきた `Gemfile.lock` が検査を通るかを確認する

### PR

- KestreLynx に rubyapp と rubycool の修正計画から PR を作らせ、各 PR の差分で `Gemfile.lock` だけが変わり、対象の gem が目標版になったことを確認する
- PR 本文で、更新前後の `Gemfile.lock` 全体のスキャンで解消・残存・新規となった所見の件数を確認する
- 各アプリの公式 `ruby` イメージで PR 本文の CI の例を実行し、PR の `Gemfile.lock` を使ってインストールでき、ファイルに変更が残らないことを確認する
- PR 作成後にもう一度 KestreLynx を実行し、両方のアプリの修正計画が作成済みの PR に結び付き、PR の作成も依存ファイルの更新も繰り返さないことを確認する

### 検証用のホスト

Docker ホストと K3s ホストに KestreLynx を配置し、両方で起動と既存の対象のスキャン・通知を確認する。

## 検証結果

### 設計の前提 {#premise-results}

rexml 3.2.5 の対象の6件は 3.3.9 ですべて消えたが、3.3.9 では 3.2.5 にない CVE-2025-58767 が検出された。この6件が消え、新しい所見も出ない最も低い版は 3.4.2 だった。

公開されている Ruby のアプリ11個で、組み立てた `Gemfile` を使い、版の更新を指定せずに `bundle lock` を実行した。仮の節を元に戻すと、11個すべてで `Gemfile.lock` が元のファイルとバイト単位で一致した。

### 結合テスト

- Docker では Ruby 3.3 と Bundler 2.6.9、Ruby 3.4 と Bundler 2.6.9、Ruby 4.0 と Bundler 4.0.24、Ruby 3.4 と Bundler 4.1.1 の4通りすべてで更新が通過した
- k3d の作業用 Pod では Ruby 3.3・3.4・4.0 のすべてで `bundler.pin` と `bundler.relock` が完了し、返ってきた `Gemfile.lock` の検査も通過した

### PR

2026年12月5日に KestreLynx が検証用のリポジトリに作成した2件の[修正 PR](../documentation/remediation-pr-results.md#bundler-pull-requests)は、次の表のとおり `Gemfile.lock` だけを更新し、Trivy 0.77.0 による更新前後のスキャンで残存・新規の所見はなかった。

| PR | アプリ | 主な変更 | 更新前後のスキャン（解消/残存/新規） |
| --- | --- | --- | --- |
| #52 | rubyapp | rack 3.1.8 → 3.1.24、rexml 3.2.5 → 3.4.2 | 44件/0件/0件 |
| #53 | rubycool | rexml 3.3.8 → 3.4.2（公開後3日の条件を満たす版） | 2件/0件/0件 |

両方の PR のブランチで、各アプリの公式 `ruby` イメージを使った次の3つの確認が通過した。

- `BUNDLE_FROZEN=true` を設定し、アプリのディレクトリで `bundle install` を実行すると、インストールが完了した
- `test "$(bundle exec ruby -e 'puts Bundler.definition.lockfile')" = "$PWD/Gemfile.lock"` で、Bundler が使った lockfile が PR のものと一致した
- `git diff --exit-code -- Gemfile.lock` で、インストール後も `Gemfile.lock` に変更がないことを確認した

次の回の実行では、両方のアプリの修正計画がそれぞれ作成済みの PR に結び付き、新しい PR の作成も依存ファイルの更新の再実行もなかった。

### 検証用のホスト

Docker ホストと K3s ホストの両方で KestreLynx が起動し、既存の対象のスキャンと通知がエラーなく終わった。

## 未検証・次の作業

- arm64 で作業用コンテナの実行を確認する
- `Gemfile` の要求を書き換える必要がある更新や、依存元を上げて解き直す更新に対応する
- `force_ruby_platform` など、`Gemfile` にだけある指定が解決結果に与える影響は未検証

## 更新履歴

### 2026年12月6日

- 設計と実装
- Docker と Kubernetes での確認

---
description: "PHPのパッケージの脆弱性を直すため、KestreLynxはPackagistとTrivyで目標版を選び、composer.lockだけを更新します。更新後のインストールを確認し、作り直したイメージをスキャンしました。"
---

# PHP の修正 PR の開発

- **状態:** 実装済み（検証用のリポジトリで PR の作成、PR のブランチで `composer.lock` を使ったインストール、作り直したイメージのスキャン、Kubernetes の作業用 Pod での更新を確認）
- **開始日:** 2026年12月6日
- **最終更新:** 2026年12月7日

## 目的

稼働イメージで Trivy が見つけた Composer のパッケージの脆弱性をもとに、対応付けたリポジトリの `composer.lock` だけを更新する修正 PR を作る。

対応範囲は[PHPの依存ファイル](../documentation/remediation-dependency-formats.md#composer-inputs)、更新の規則は[PHPの更新](../documentation/remediation-composer-logic.md)を参照。

## 方針

- 稼働イメージにインストールされたパッケージの所見を、名前と稼働版で `composer.lock` と照合する
- Packagist の情報と候補の版ごとの Trivy の検査で目標版を選び、対象どうしの要求を確かめる
- 利用者の `composer.json` は作業用コンテナに渡さず、KestreLynx が書いた `composer.json` で Composer を動かす
- 返ってきた `composer.lock` をそのまま使わず、元の lock を土台に組み立て直し、依存関係と更新前後の所見を確かめる

## 決定事項

### 対象にする所見

修正 PR の対象は、稼働イメージの依存の配置先にある `composer/installed.json` から Trivy が報告した `composer-vendor` のうち、修正版の情報がある `fixed` の所見に限る。

| 絞り込む条件 | 理由 |
|---|---|
| 所見のパッケージ名と稼働版がリポジトリの `composer.lock` にある | イメージに実際に入っているパッケージを lock のエントリに対応付けるため |
| 元のエントリの取得先・参照先と依存関係の宣言が、Packagist の同じ名前・版の情報と一致する | 名前と版だけで選ぶと、別の取得元のパッケージを Packagist の配布物に置き換えるおそれがあるため |

Packagist との照合については、[公開アプリの lock での検証結果](#premise-results)を参照。

### 版の直し方

所見が消える最も低い候補を対象ごとに選び、対象どうしの要求を満たす目標版に整えてまとめて更新する。

1. 稼働版で対象の所見を再現する
2. Packagist の情報から、同じ系の安定版のうち、プロジェクトの要求、更新で版が変わらないパッケージ、PHP の版と両立し、脆弱性の報告やマルウェアの印がない版に絞る
3. 候補を Trivy で検査し、所見が1件も出ない最も低い版を選ぶ
4. Packagist の情報を使い、対象どうしの要求を満たすように[目標版](../documentation/remediation-composer-logic.md#composer-target-versions)を整える
5. まとめて更新できる対象の名前と版を指定して `composer update` を1回実行する

対象ごとに目標版を独立に選ぶと、まとめた更新が失敗することがあるため、更新前に対象どうしの要求を確かめる。[目標版の選び方による結果の違い](#premise-results)を参照。

まとめて更新する版が決まったら、プロジェクトの[公開後の待機期間（cooldown）](../documentation/remediation-composer-logic.md#composer-cooldown)を次のように適用する。

- 指定された期間は、目標版と更新に伴って入る依存の版の両方に適用する
- Packagist での公開から指定期間に満たない版があれば、lock 全体の更新を保留する

### `composer.json` をそのまま渡さない

利用者の `composer.json` から依存の解決に必要な項目を写し、プロジェクトの PHP の版を使う作業用の `composer.json` を書く。

| 扱い | 項目 |
|---|---|
| 写す | プロジェクトの名前・版、依存関係の宣言（`require`・`require-dev`・`conflict`・`replace`・`provide`）、安定版の選び方（`minimum-stability`・`prefer-stable`） |
| KestreLynx が書く | `config` には解決に使う PHP の版と、指定があれば正の cooldown の期間だけを書く |
| 写さない | `repositories`・`scripts`・`extra` |

依存の要求を保ちながら取得元を Packagist に限るため、利用者の取得元の指定は引き継がない。

解決に使う PHP の版は、次の順で決める。

1. `composer.json` の `config.platform.php` を読む
2. 指定がなければ lock の `platform-overrides.php` を読む
3. どちらにも指定がなければ、所見を lock と照合できた稼働イメージの `PHP_VERSION` を使う

作業用のファイルで同じ更新ができるかについては、[利用者の `composer.json` との比較結果](#premise-results)を参照。

### 作業用コンテナ

作業には[実行環境の一覧](../documentation/remediation-reference.md#supported-runtimes)にある公式 `composer` イメージを1つ使い、元の lock を書いた Composer の版には合わせない。

- 作業用の PHP と Composer の選び方
    - 解決に使う PHP の版は `config.platform.php` で渡すため、作業用とプロジェクトの PHP の系をそろえる必要はない
    - 目標版への更新に伴う依存の変更を `--minimal-changes` で必要な分に抑え、脆弱性の報告がある版を解決から外せる Composer を使う
- Composer の版が違うと `plugin-api-version` が変わることがあるため、元の値か、更新を実行した Composer が書く値を認める
- 作業用コンテナでの実行の制限
    - Docker・Kubernetes ともにルートファイルシステムを読み取り専用にする
    - 必要なのは依存の解決と lock の書き出しだけなので、パッケージをインストールせず、プロジェクトやパッケージのスクリプトとプラグインも実行しない

作業用の版が書いた lock については、[古い Composer での検証結果](#premise-results)を参照。

### 返ってきた結果の確かめ方

作業用コンテナが返した lock をそのまま使わず、元の lock を土台に PR に入れる `composer.lock` を組み立て直す。

| どこから取るか | PR に入れる内容 |
|---|---|
| 元の lock | 版が変わらないエントリ、利用者の `composer.json` に対応する `content-hash`、`platform-overrides` など |
| 返ってきた lock | 版を変更・追加したエントリは全体を Packagist と照合して使う |
| 元の lock または実行した Composer | `plugin-api-version` はどちらの値も認める |

Composer は版が変わらないパッケージの欄も書き換えることがあるため、そのエントリは元のまま残す。変更・追加したエントリの照合については、[Composer が書いた lock と Packagist の比較結果](#premise-results)を参照。

KestreLynx は次の順に検査し、組み立てた lock を PR に採用するかを決める。

| 順 | 確かめること | 通らないとき |
|---|---|---|
| 1 | 変わったファイルは `composer.lock` だけで、返ってきた lock の PHP の指定が解決に使った版と一致し、`plugin-api-version` が元の値か実行した Composer の値である | 結果を採用しない |
| 2 | 対象は目標版になり、版の引き下げや対象外の直接依存の変更がない | 結果を採用しない |
| 3 | 変更・削除する元の版は Packagist に由来し、変更・追加したエントリ全体が Packagist の公開内容と一致する | 結果を採用しない |
| 4 | 変更が対象とその依存の範囲に収まり、判定できる要求を満たし、判定できる `conflict` に当たらず、判定できないものが増えていない | 結果を採用しない |
| 5 | 入る版は脆弱性の報告やマルウェアの印がない安定版で、PHP と Composer の版が要求に合い、公開後の待機期間も過ぎている | 期間の不足は更新を保留し、ほかの不一致は採用しない |
| 6 | スキャン用の lockfile に写したパッケージを Trivy がすべて検出し、更新前にあった対象の所見が消え、新しい所見がない | 結果を採用しない |

最後の検査では、次の方法で更新前後の所見を Trivy で比べる。

- 元の lock と組み立てた lock のそれぞれから、`packages`・`packages-dev` の名前と版だけをスキャン用の lockfile に写す
- ブランチなどの開発版を除き、[更新前後の所見を同じ条件で比べる](../documentation/remediation-composer-logic.md#composer-update-validation)

### 残る限界

実行環境の要求はアプリのイメージで確かめ、lock だけで取得元や版を決められない更新は手動対応にする。

| 限界 | 起きること | 補い方 |
|---|---|---|
| PHP の拡張とライブラリの要求は KestreLynx では確かめない | 作業用コンテナで更新できても、アプリのイメージに必要な拡張やライブラリがあるとは限らない | 作り直したイメージで `composer check-platform-reqs` を実行し、本番用なら `--no-dev` を付ける |
| `repositories` に独自の取得元がある | 新しい名前はどの取得元から入るかを Packagist だけでは決められない | Packagist と一致する既存のパッケージだけを更新し、新しい名前の追加や Packagist が無効な場合は手動対応にする |
| 修正版が `composer.json` の要求の範囲外にある | 元の要求を保ったまま修正版に上げられない | 手動対応に残ったパッケージと理由を見て、要求の変更を判断する |

## 検証方法

目標版の選択から PR 作成後の実行まで、更新の各段階を次の方法で検証する。

| 確かめること | 方法 |
| --- | --- |
| 版と要求の比較、`content-hash` の計算、PR に入れる lock の組み立てと検査が正しいか | 単体テスト |
| 作業用の `composer.json` で同じ更新ができるか | 公開アプリで利用者の `composer.json` を使った場合と終了コード・lock を比べる |
| 選んだ目標版をまとめて解決できるか | 対象ごとに独立に目標版を選んだ組と、Packagist の情報を使って互いの要求を満たすように目標版を選んだ組で Composer を動かす |
| 計画した更新が検査とスキャンを通るか | Docker の作業用コンテナと k3d の作業用 Pod で結合テストを行う |
| 組み立てた lock を利用者の `composer.json` と合わせて使えるか | 公開アプリの lock で `composer validate --no-check-publish` と `composer install --dry-run` を実行する |
| PR の変更が稼働イメージの所見に届くか | PR のブランチからイメージを作り直してスキャンする |
| 作成済みの PR があるときに更新を繰り返さないか | 次の回の実行を確認する |

### 検証環境

PR の検証には、検証用のリポジトリにある次の2つのアプリを使う。

| アプリ | 再現する依存関係 |
| --- | --- |
| phpapp | guzzlehttp/guzzle 7.4.0 とその依存 guzzlehttp/psr7 2.1.0、laminas/laminas-diactoros 2.8.0、twig/twig v2.15.0 |
| phpcool | laminas/laminas-diactoros 2.8.0、`config.platform.php` は 8.1.0、cooldown は3日 |

設計の前提の確認、結合テスト、これらのアプリでの PR の検証には、それぞれ次の環境を使う。

- 2026年12月6日の設計の前提の確認には公開アプリの `composer.json`・`composer.lock`、公式 `composer` イメージの Composer 2.11.3・PHP 8.5.13、Trivy 0.77.0 を使う
- 12月7日の結合テストでは、手元の Docker と Kubernetes（k3d）で amd64 の公式 `composer` イメージ（Composer 2.11.3）を使う
- PR の検証では手元の Docker で KestreLynx を起動し、検証用のリポジトリの2アプリを使う
- phpapp の稼働イメージには公式 `php` イメージ（PHP 8.1）を使う

### 設計の前提 {#premise-methods}

所見の照合から PR に入れる lock の組み立てまで、公開アプリの依存ファイルを使って次の比較を行う。

| 確かめること | 方法 |
|---|---|
| 元のエントリと Packagist の対応 | 安定版の `source` の参照と `require`・`conflict`・`provide` を、Packagist の同じ名前・版の情報と比べる |
| 複数の目標版をまとめて解決できるか | Trivy の所見が消える最も低い版を対象ごとに選んだ組と、Packagist の情報で対象どうしの目標版を整えた組で更新を実行する |
| 作業用の `composer.json` で同じ更新ができるか | 作業用と利用者のファイルで同じパッケージを1つずつ更新し、終了コードと成功時の lock を比べる |
| 作業用の Composer が書いた lock を古い版で読めるか | `--minimal-changes`（2.7 から）と脆弱性の報告がある版の除外（2.9 から）に対応する版で lock を書き、古い版で検証とインストールの試行を行う |
| 返ってきた lock のどの部分を使えるか | 版が変わらないエントリは元の lock と比べ、変更・追加したエントリは Packagist の同じ版の情報と JSON の値で比べる |

### 単体テスト

- 約8,000件の入力で、版と要求の比較結果が公式 `composer` イメージの `composer/semver` の結果と一致することを確認する
- 公開アプリ13個の `composer.json` と PHP の `json_encode` の出力形式を試す105件の入力で、`content-hash` の計算結果が Composer の値と一致することを確認する
- PR に入れる lock では、版の変わらないエントリが元のバイト列のまま残り、作業用コンテナが返した lock のほかの部分が入らないことを確認する
- 範囲外の変更、版の引き下げ、Packagist と一致しないエントリ、満たされない要求、`conflict` に当たる組み合わせ、脆弱性の報告やマルウェアの印がある版、cooldown の期間に満たない版を含む更新を採用しないことを確認する

### 結合テスト

- Docker で1パッケージの更新、解決できない対象3通り、2パッケージをまとめた更新を実行する
- Docker と k3d で小さなプロジェクトの laminas/laminas-diactoros の更新を計画から検査・更新前後のスキャンまで通す

### 公開アプリの lock

- 12月7日に6アプリの lock で全深刻度の所見を対象に、Docker の作業用コンテナと実際の Packagist を使い、PR は作らず、検査と Trivy 0.77.0 による更新前後のスキャンまで行う
- 組み立てた lock を利用者の `composer.json` と合わせて検証し、版の変わらないエントリを元の lock とバイト単位で比べる

### PR

- 深刻度 MEDIUM 以上を対象に、両方の PR の差分と Trivy 0.77.0 による解消・残存・新規の所見を確認する
- PR のブランチで `composer validate --no-check-publish` と `composer install` を実行し、インストール後の `composer.lock` を確認する
- 作り直したアプリのイメージで `composer check-platform-reqs --no-dev` を実行し、Trivy で所見を確認する
- 次の回の実行で、既存の PR との対応と lock の更新の有無を確認する

## 検証結果

### 設計の前提 {#premise-results}

公開アプリの13個の lock にある安定版の2,288エントリでは、`source` の参照と `require`・`conflict`・`provide` が Packagist の情報と一致した。

対象ごとに Trivy の所見が消える最も低い版を独立に選んでまとめると、7アプリ中4アプリで Composer が失敗した。この選び方で更新を妨げたのは、次の条件だった。

| 更新を妨げた条件 | 確認したこと |
|---|---|
| Packagist の脆弱性の報告 | パッケージを1つずつ更新した80件のうち6件では、Trivy の所見が消える版にも報告が残っていた |
| 対象どうしの要求 | 目標版がほかの対象の要求を満たさなかった |
| 更新で版が変わらないパッケージ | 対象の新しい版がそのパッケージのより高い版を要求するか、そのパッケージが対象の新しい版の `conflict` に当たった |
| PHP の版 | 対象の新しい版を使うには PHP の版が足りなかった |

これらの条件を考慮して目標版を整えると、6アプリの計48パッケージを対象に、6アプリとも1回で更新できた。

作業用と利用者の `composer.json` で所見のある7アプリのパッケージを1つずつ更新したところ、80件すべてで終了コードが一致した。
成功した54件では、各 lock と `composer.json` の対応を示す `content-hash` を除いて lock がバイト単位で一致した。

2026年12月6日の確認では、Composer 2.11.3 が書いた lock を Composer 2.2・2.6・2.9 で使い、どの版でも `composer validate` と `composer install --dry-run --ignore-platform-reqs` は lock についての警告を出さなかった。

PR に入れるエントリの選び方については、Composer が書いた lock を元の lock と Packagist の情報に照らして確かめた。

- Composer 2.11 より前に書かれた lock を 2.11.3 で更新すると、1つのアプリでは版の変わらない71個のエントリにも `published-time` が加わった
- Composer 2.11.3 が書いた延べ341個のエントリ（名前と版の組は67組）は、Packagist の同じ版の情報から `version_normalized` と空の値の欄を除き、`notification-url` を足したものと、`keywords` の並びを除いて JSON の値が一致した

### 結合テスト

- Docker では1パッケージの更新と2パッケージをまとめた1回の更新が通り、解決できない対象3通りではいずれも更新が失敗して lock は変わらなかった
- Docker では laminas/laminas-diactoros 2.8.0 → 2.18.1 の更新が計画から検査・更新前後のスキャンまで通った
- k3d の作業用 Pod でも同じ更新が検査と更新前後のスキャンを通った

### 公開アプリの lock

公開アプリの lock ごとに、更新できた対象と手動対応に残った対象を数え、更新後に新しい所見がないかを確かめた。

| アプリ | 更新できた対象 | 理由つきで手動に残った対象 | 更新後の新しい所見 |
| --- | --- | --- | --- |
| BookStack | 4パッケージ | 0パッケージ | 0件 |
| Snipe-IT | 5パッケージ | 0パッケージ | 0件 |
| Leantime | 12パッケージ | 2パッケージ | 0件 |
| Monica | 20パッケージ | 8パッケージ | 0件 |
| wallabag | 2パッケージ | 24パッケージ | 0件 |
| Nextcloud の 3rdparty | 4パッケージ | 1パッケージ | 0件 |

更新できたアプリでは、組み立てた lock が元のプロジェクトで使えるか、版の変わらないエントリが保たれたかも確かめた。

- 6アプリとも、組み立てた lock と利用者の `composer.json` で `composer validate --no-check-publish` と `composer install --dry-run` が成功した
- 版の変わらないエントリは元の lock とバイト単位で一致した

wallabag で手動に残った対象の大半は、修正版が `composer.json` の要求か `extra.symfony.require`（4.4 系）の範囲外にあった。

### PR

2026年12月7日に KestreLynx が検証用のリポジトリに作成した2件の[修正 PR](../documentation/remediation-pr-results.md#composer-pull-requests)は、いずれも `composer.lock` だけを変更した。

| PR | アプリ | 主な変更 | 更新前後のスキャン（解消/残存/新規） |
| --- | --- | --- | --- |
| #56 | phpapp | guzzlehttp/guzzle 7.4.0 → 7.15.2、guzzlehttp/psr7 2.1.0 → 2.13.0（間接依存）、laminas/laminas-diactoros 2.8.0 → 2.18.1 | 22件/17件/0件 |
| #57 | phpcool | laminas/laminas-diactoros 2.8.0 → 2.18.1 | 2件/0件/0件 |

それぞれの PR で、アプリの設定と依存関係が更新内容や残存の所見にどう表れたかを確かめた。

- phpapp は `composer.json` に `config.platform` の指定がなく、稼働イメージの `PHP_VERSION`（8.1.34）で依存を解決した
- twig/twig v2.15.0 は修正版が `^2.15` の要求の外にあるため手動対応に残り（`composer_fix_outside_requirement`）、残存の17件はすべて twig/twig の所見だった
- phpapp では対象のほかに guzzlehttp/promises が 1.5.3 から 2.6.2 に上がり、symfony/polyfill-php80 v1.43.0 が加わった
- phpcool は `config.platform.php` の 8.1.0 で依存を解決し、cooldown の期間は3日だった

両方の PR のブランチを使い、インストールとイメージの再ビルドで更新の結果を確かめた。

- 両方の PR のブランチで `composer validate --no-check-publish` と `composer install` が成功し、インストール後も `composer.lock` は変わらなかった
- 両方のブランチから作り直したアプリのイメージで `composer check-platform-reqs --no-dev` が成功した
- 作り直したイメージを Trivy でスキャンすると、phpapp では対象の3パッケージの所見が消えて twig/twig だけが残り、phpcool では所見がなくなった

次の回の実行では2件とも作成済みの PR に結び付き、新しい PR の作成も `composer.lock` の更新の再実行もなかった。

## 未検証・次の作業

- arm64 で作業用コンテナの実行を確認する
- 検証用のホストに配置し、起動と既存の対象のスキャンを確認する
- `composer.json` の要求を書き換える必要がある更新や、依存元を上げて解き直す更新に対応する

## 更新履歴

### 2026年12月7日

- 設計と実装
- Docker と Kubernetes での確認

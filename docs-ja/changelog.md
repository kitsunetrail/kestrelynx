---
description: "KestreLynxの各版の公開日と主な変更を、新しい順にまとめています。どの版で機能が加わり、不具合が修正されたかを確認できます。変更内容の詳細や更新手順は、各版のリンク先にあるGitHubのリリースページで読めます。"
hide:
  - navigation
  - toc
---

# 更新履歴

KestreLynxの各版の主な変更をまとめています。版のリンクを開くと、GitHubのリリースページで詳細を確認できます。

| 版 | 公開日 | 主な変更 |
| --- | --- | --- |
| [v0.15.1](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.15.1) | 2027年1月2日 | コンテナイメージをArtifact Hubの一覧に載せるために必要な情報をイメージに追加 |
| [v0.15.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.15.0) | 2027年1月1日 | GitHub Appの登録だけで修正計画と修正PRを有効にできるよう変更 |
| [v0.14.7](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.7) | 2026年12月30日 | Rustの新しい安定版が出た後にCargoの依存関係を更新する修正PRが作成されなくなる不具合を修正 |
| [v0.14.6](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.6) | 2026年12月21日 | 新しいリリースの確認で取得したリリース情報を保存し、20時間は再利用するよう変更 |
| [v0.14.5](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.5) | 2026年12月20日 | コンテナの再作成や再起動の直後、またはKubernetesで短時間で終了したPodの直後に別のPodが起動したときに、使用状況の記録が不完全になることがある不具合を修正 |
| [v0.14.4](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.4) | 2026年12月20日 | コンテナの多いホストやSensorの再起動が続いたときにコンテナの使用状況の記録が不完全になることがある不具合を修正 |
| [v0.14.3](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.3) | 2026年12月19日 | AppArmorが有効なホストでSensorによるコンテナの使用状況の記録が不完全になることがある不具合を修正 |
| [v0.14.2](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.2) | 2026年12月19日 | CPUが1つのホストでSensorが予期せず終了することがある不具合を修正 |
| [v0.14.1](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.1) | 2026年12月16日 | 修正計画の通知で再ビルドの案内を読みやすい形式に変更 |
| [v0.14.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.0) | 2026年12月16日 | 脆弱性修正のためにGitHub Actionsで再ビルドを起動する機能を追加 |
| [v0.13.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.13.0) | 2026年12月14日 | 通知先の設定を任意に変更 |
| [v0.12.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.12.0) | 2026年12月10日 | Sensorの導入手順を簡略化 |
| [v0.11.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.11.0) | 2026年12月10日 | 未使用のapkパッケージを`Dockerfile`から削除するPRの作成に対応 |
| [v0.10.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.10.0) | 2026年12月7日 | Composerで管理するPHPパッケージの脆弱性に対し、`composer.lock`を更新する修正PRの作成に対応 |
| [v0.9.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.9.0) | 2026年12月6日 | スキャン対象のイメージをビルドキャッシュなしで再ビルドするとOSパッケージの脆弱性が解消する見込みがある場合に、Slack通知に案内を追加 |
| [v0.8.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.8.0) | 2026年12月6日 | Bundlerで管理するRubyのgemの脆弱性に対し、`Gemfile.lock`を更新する修正PRの作成に対応 |
| [v0.7.1](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.7.1) | 2026年12月4日 | 同梱のTrivyを0.77.0に更新 |
| [v0.7.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.7.0) | 2026年12月4日 | `config.yml`にタイムゾーンの設定項目を追加 |
| [v0.6.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.6.0) | 2026年12月4日 | Docker、Docker Compose、Kubernetesでの導入手順を簡略化 |
| [v0.5.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.5.0) | 2026年12月3日 | Rustの脆弱性修正で依存元のcrateも更新する必要がある場合に、修正PRの作成または更新手順の案内に対応 |
| [v0.4.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.4.0) | 2026年11月29日 | スキャン通知に新しいリリースの案内を追加 |
| [v0.3.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.3.0) | 2026年11月27日 | Cargoで管理するRustの依存パッケージを修正計画と修正PRの対象に追加 |
| [v0.2.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.2.0) | 2026年11月25日 | Trivyが検出しないJavaランタイムの脆弱性をスキャンの確認対象に追加 |
| [v0.1.1](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.1.1) | 2026年11月23日 | KestreLynxのイメージに含まれるAlpineパッケージの脆弱性を修正 |
| [v0.1.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.1.0) | 2026年11月22日 | 版番号を指定して使えるKestreLynxのイメージの配布を開始 |

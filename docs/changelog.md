---
description: "Browse KestreLynx releases newest first to see when features and fixes arrived. Follow each version’s link to GitHub for details and update instructions."
hide:
  - navigation
  - toc
---

# Changelog

This page lists the main changes in each KestreLynx release. Follow a version link to read the full release notes on GitHub.

| Version | Release date | Main change |
| --- | --- | --- |
| [v0.15.1](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.15.1) | January 2, 2027 | Added the information needed to list the container image on Artifact Hub |
| [v0.15.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.15.0) | January 1, 2027 | Simplified setup for remediation plans and pull requests by enabling both through GitHub App registration alone |
| [v0.14.7](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.7) | December 30, 2026 | Fixed an issue that prevented KestreLynx from opening pull requests to update Cargo dependencies after a new stable version of Rust was released |
| [v0.14.6](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.6) | December 21, 2026 | Changed release checks to save and reuse release information for 20 hours |
| [v0.14.5](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.5) | December 20, 2026 | Fixed issues that could leave runtime usage records incomplete for recreated or restarted containers and for Kubernetes Pods that started immediately after a short-lived Pod ended |
| [v0.14.4](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.4) | December 20, 2026 | Fixed issues that could leave runtime usage records incomplete on hosts with many containers or after repeated Sensor restarts |
| [v0.14.3](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.3) | December 19, 2026 | Fixed an issue that could leave a container's runtime usage record incomplete on hosts with AppArmor enabled |
| [v0.14.2](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.2) | December 19, 2026 | Fixed an issue that could cause the Sensor to exit unexpectedly on hosts with a single CPU |
| [v0.14.1](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.1) | December 16, 2026 | Made rebuild guidance easier to read in remediation plan notifications |
| [v0.14.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.14.0) | December 16, 2026 | Added support for starting CI rebuilds with GitHub Actions to fix vulnerabilities |
| [v0.13.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.13.0) | December 14, 2026 | Made notification destinations optional |
| [v0.12.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.12.0) | December 10, 2026 | Simplified Sensor setup |
| [v0.11.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.11.0) | December 10, 2026 | Added support for opening pull requests that remove unused apk packages from the `Dockerfile` |
| [v0.10.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.10.0) | December 7, 2026 | Added support for opening pull requests that update `composer.lock` to fix vulnerabilities in PHP packages managed by Composer |
| [v0.9.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.9.0) | December 6, 2026 | Added Slack guidance when rebuilding the scanned image without the build cache is expected to fix an OS package vulnerability |
| [v0.8.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.8.0) | December 6, 2026 | Added support for opening pull requests that update `Gemfile.lock` to fix vulnerabilities in Ruby gems managed by Bundler |
| [v0.7.1](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.7.1) | December 4, 2026 | Updated the bundled Trivy scanner to 0.77.0 |
| [v0.7.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.7.0) | December 4, 2026 | Added a time zone setting to `config.yml` |
| [v0.6.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.6.0) | December 4, 2026 | Simplified setup for Docker, Docker Compose, and Kubernetes |
| [v0.5.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.5.0) | December 3, 2026 | Added support for opening a pull request or suggesting update steps when a Rust fix also requires updates to dependent crates |
| [v0.4.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.4.0) | November 29, 2026 | Added a notice to scan notifications when a new release is available |
| [v0.3.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.3.0) | November 27, 2026 | Extended remediation plans and pull requests to cover Rust dependencies managed by Cargo |
| [v0.2.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.2.0) | November 25, 2026 | Added checks for Java runtime vulnerabilities that Trivy misses |
| [v0.1.1](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.1.1) | November 23, 2026 | Fixed vulnerabilities in the Alpine packages included in the KestreLynx image |
| [v0.1.0](https://github.com/kitsunetrail/kestrelynx/releases/tag/v0.1.0) | November 22, 2026 | Started publishing KestreLynx images that users can pin to a specific version |

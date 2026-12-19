---
description: "See how KestreLynx uses findings in running images to propose updates to image tags, Dockerfile base images, and dependencies, and when it opens a GitHub PR."
---

# Remediation plans and pull requests

!!! warning "Experimental feature"

    Remediation plans and fix pull requests are experimental features. Their configuration, notifications, and PR formats may change.

## Overview {#overview}

Remediation plans propose changes based on findings in running images. Enable fix PRs to open pull requests for eligible changes in the configured GitHub repositories.

Slack’s “Fix plan” shows proposals and PR states.
<span id="terms"></span>See [Terms](index.md#terms) for terminology.

### Features to enable {#overview-features}

After enabling remediation plans, you can enable remediation pull requests and CI rebuilds independently.
The table shows who does what for each feature.

| Enabled feature | What KestreLynx does | What you do |
| --- | --- | --- |
| Plans only | Reads configured sources, selects candidates, and compares image scan results | Review the proposal, pull or build the image, deploy it, and verify the deployment |
| Fix PRs also enabled | In addition to planning, updates and checks language packages and opens and manages PRs for eligible changes | Review and merge, pull or build the image, deploy it, and verify the deployment |
| [Enabling CI rebuilds](remediation-setup-rebuild.md) in addition to plans | Starts the specified GitHub Actions workflow and checks the run result and whether the findings have disappeared from the running images | Decide which steps the workflow performs and complete any remaining distribution or deployment steps |
| [Package removal PRs](remediation-removal.md#removal-overview) also enabled | Opens a PR to remove vulnerable apk packages via the Dockerfile if the Sensor did not observe their use during the observation period | Check the change before merging, then build and deploy |

With plans only, KestreLynx does not run package managers or write to GitHub. See [Execution scope of plans and PRs](remediation-logic.md#plan-and-pr-execution).

### Targets {#overview-targets}

For a ready-made image, the update target is its published tag. When building from your own source, configure the Dockerfile base image and dependency files as targets whether or not you push the image to a registry.

The table shows the proposal and possible PR change for each target.

| Target | Example | What the plan shows | Fix PR |
| --- | --- | --- | --- |
| Published image with a pinned tag | `nginx:1.27.0` | Candidate tags and scan comparisons | Tag change in Compose files, Kubernetes manifests, Kustomize, or Helm values |
| Published image with a floating tag | `latest` | Guidance to pull new content for the same tag | No PR |
| Dockerfile base image | `FROM python:3.12.3-slim` | Update candidates and scan comparisons | Pinned tag change in `FROM` |
| Language packages (npm, pnpm, pip, uv, Go, Maven, Gradle, Rust, Ruby, PHP) | `pnpm-lock.yaml`, `pom.xml`, `Cargo.lock`, `Gemfile.lock`, `composer.lock` | Update candidates | Dependency file changes |
| apk packages (Alpine, Wolfi, Chainguard) | `curl` | Removal candidate | Adds removal instructions to the Dockerfile if removal PRs are enabled |

The following conditions and exceptions apply to the update targets in the table above.

- To include Rust dependencies as update targets, build the binary with cargo-auditable's `cargo auditable build` because Trivy cannot detect dependencies in an image containing only a binary built with ordinary `cargo build`.
- For containers started with `docker run`, PRs can update Dockerfiles and dependencies but cannot change the image tag used at startup.

### Notification example {#overview-example}

This example Slack notification shows the changed file, PR number, and old and new versions for a newly opened dependency update PR.

```text
🔧 Fix plan

Image: example/app:latest
File to change: pnpm-lock.yaml in example/application
Pull request: #12 (opened now)
Update: package-a 1.2.3 → 1.2.4
```

See [Reading notifications](remediation-results.md) for field meanings, counts, and where to find detailed results.

### Supported environments {#overview-environments}

Plans and fix PRs support Docker mode (Compose and `docker run`) and Kubernetes mode. GitHub is the only source host, and language packages must come from public registries.

Only package removal PRs require the Sensor. See [Scope and requirements](remediation-reference.md#scope-and-requirements) for environment requirements and supported targets.

## Page guide {#contents}

This guide lists the pages to consult by topic.

To enable these features, follow the [setup instructions by environment](getting-started.md#environments).
The following pages provide an overview and details on preparing for setup.

| What you want to know | Page |
| --- | --- |
| Feature overview and your responsibilities | [Remediation plans and pull requests (overview)](#overview) |
| GitHub access, source mappings, private image authentication, and PR creation prerequisites | [Preparing for remediation plans and pull requests](remediation-setup.md) |
| Specifying which files to edit for Kubernetes image tag updates and which Dockerfiles to edit for base image updates | [Preparing Kubernetes image-tag updates](remediation-setup-kubernetes-tags.md) |
| Configuring disposable Pods that run package managers on Kubernetes | [Kubernetes work Pods](remediation-setup-work-pods.md) |
| Preparing a GitHub Actions workflow and mapping the Dockerfile | [Preparing a rebuild workflow and mapping the Dockerfile](remediation-setup-rebuild.md) |
| Eligible apk packages, removal PR prerequisites, settings, and checks before merging | [Package removal pull requests](remediation-removal.md#removal-requirements) |

Read the notification guide to check results when getting started.
The following pages also cover update results, PR checks, and troubleshooting.

| What you want to know | Page |
| --- | --- |
| Slack fields and where to find detailed results | [Reading notifications](remediation-results.md) |
| Update results and guidance such as “Re-pull” and “Rebuild” | [Reading update results and guidance](remediation-update-results.md) |
| PR descriptions | [PR contents](remediation-pr-results.md) |
| Why an update cannot reach a version reported to fix a vulnerability | [Guidance when a fixed version cannot be reached](remediation-fix-hints.md) |
| Collecting diagnostics and checking problems with plans, updates, PRs, CI rebuilds, or records | [When no candidate or PR appears](remediation-troubleshooting.md) |

Use the following pages when you need details of candidate selection and PR processing.

| What you want to know | Page |
| --- | --- |
| Execution scope of plans and PRs, and comparison conditions | [Processing flow](remediation-logic.md) |
| How published image candidates are selected | [Published images](remediation-image-logic.md) |
| Changes to manifests, Kustomize files, and Helm values | [Kubernetes tag update PRs](remediation-kubernetes-logic.md) |
| How Dockerfile update candidates are selected | [Base images](remediation-base-image-logic.md) |
| Which items cause KestreLynx to start the workflow and how it checks run results and finding resolution | [CI rebuilds and checks of running images](remediation-rebuild-logic.md) |
| Removal candidate conditions and apk simulation | [How package removals are selected](remediation-removal-logic.md#removal-candidate-conditions) |
| Package candidate and runtime selection, and acceptance of update results | [Common rules for language packages](remediation-package-logic.md) |
| Rules for Node.js and Python dependency updates | [npm, pnpm, uv, pip](remediation-node-python-logic.md) |
| Updates that also change packages depending on the target | [Re-resolution through dependent packages](remediation-reresolution-logic.md) |
| Go module update candidates and checks | [Go](remediation-go-logic.md) |
| Maven update candidates and checks | [Maven](remediation-maven-logic.md) |
| Gradle update candidates and checks | [Gradle](remediation-gradle-logic.md) |
| Rust update candidates and checks | [Rust](remediation-cargo-logic.md) |
| Ruby update candidates and checks | [Ruby](remediation-bundler-logic.md) |
| PHP update candidates and checks | [PHP](remediation-composer-logic.md) |
| Conditions for showing hints and checks on published releases | [How hints work when a package cannot reach its fix](remediation-fix-hints-logic.md) |
| How disposable containers run package managers | [Work containers](remediation-worker-logic.md) |
| Handling existing PRs and recording PR processing | [PR management and records](remediation-pr-logic.md) |

Use the following pages to look up supported features, file constraints, result values, and reason codes.

| What you want to know | Page |
| --- | --- |
| Supported environments, update targets, and runtimes | [Scope and requirements](remediation-reference.md) |
| Accepted syntax in Compose files, manifests, Kustomize files, Helm values, and Dockerfiles | [Formats of files specifying images](remediation-source-formats.md) |
| Requirements for dependency files and version declarations | [Dependency file and version declaration formats](remediation-dependency-formats.md) |
| Result values and reasons processing did not proceed | [Result values and reason codes](remediation-reason-codes.md) |
| Reasons related to image candidate selection and files to change | [Image and source reason codes](remediation-image-reason-codes.md) |
| Reasons package updates, PR processing, CI rebuilds, or follow-up checks did not proceed | [Update, PR processing, and rebuild reason codes](remediation-update-reason-codes.md) |
| Why a package removal was not proposed | [Package removal reason codes](remediation-removal-reason-codes.md#removal-reason-codes) |
| Webhook fields for removal proposals and PR checks | [Webhook package removal items](webhook-remediation-removal-reference.md#removal-items) |
| Webhook fields for rebuild start and follow-up results | [Webhook rebuild fields](webhook-remediation-rebuild-reference.md) |

Related configuration and specifications are on the following pages.

- [Configuration: Remediation plans and pull requests](configuration-remediation.md)
- [How KestreLynx works: Scan notification conditions](notification-conditions.md#notification-conditions)
- [How KestreLynx works: Common remediation plan fields](webhook-remediation-reference.md#remediation-fields)
- [How KestreLynx works: Communication destinations](outbound-communication.md#outbound-communication)

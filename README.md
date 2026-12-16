# KestreLynx

**English** | [日本語](README.ja.md)

[![CI](https://github.com/kitsunetrail/kestrelynx/actions/workflows/ci.yml/badge.svg)](https://github.com/kitsunetrail/kestrelynx/actions/workflows/ci.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub_Sponsors-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/kitsunetrail)

[Documentation](https://kestrelynx.dev/) ·
[Getting started](docs/documentation/getting-started.md) ·
[Configuration reference](docs/documentation/configuration.md) ·
[Trial reports](https://github.com/kitsunetrail/kestrelynx/discussions/categories/trying-kestrelynx)

> KestreLynx is open-source software that scans images used by running containers on Docker and Kubernetes with Trivy, prioritizes vulnerabilities by severity, CISA KEV, and EPSS, and automatically sends notifications about new vulnerabilities, newly available fixes, and other changes via Slack, email, or webhook.
> It compares update candidates by rescanning under the same conditions and can create remediation pull requests on GitHub to update image tags and dependency files already in use.
> After users merge and deploy, the next scan checks against saved history for vulnerabilities no longer detected.

[Comparison with other tools](docs/documentation/comparison.md) uses a running nginx container to compare update pull requests, image patching, and vulnerability checks before and after updates.

## What it does

### Remediation

The following features are available for findings detected in running images.

- **Update candidate comparison**: rescans before and after an update under the same conditions to compare resolved, remaining, and newly introduced findings
- **Pull requests to update image tags and dependency files**: remediation PRs that update the following image tags and dependency files in mapped GitHub repositories without moving version specifications to new configuration files or a different management method
    - Published image tags in Compose files
    - Image tags in plain Kubernetes manifests, Kustomize `images[].newTag`, and image tags in Helm values
    - Base image tags in Dockerfiles
    - Dependency files for npm, pnpm, pip, uv, Go, Maven (`pom.xml`), Gradle (`gradle.lockfile`), Rust (`Cargo.lock`), Ruby (`Gemfile.lock`), and PHP (`composer.lock`)
- **Re-resolution through dependent packages**: updates to dependent packages and dependency re-resolution for npm, pnpm, and uv under the supported conditions
- [**Enabling CI rebuilds**](docs/documentation/remediation-setup-rebuild.md)
    - Starts the specified GitHub Actions workflow when findings are expected to disappear with a rebuild alone
    - Checks the run result and whether findings have disappeared from the running images in the next cycle or a later cycle
- **Resolution checks after merge and deployment**: history carried forward from before the update into the next scan, with notifications for findings no longer detected in the running image and findings that remain open

### Scanning and notifications

- **Image scanning**: HIGH / CRITICAL detection by default for OS and language packages identified by [Trivy](https://github.com/aquasecurity/trivy) image scanning
- **Node.js, Python, and Java (Temurin) runtime checks**: checks the runtimes in official `node`, `python`, and `eclipse-temurin` images against each project's security advisories and adds findings for vulnerabilities that Trivy does not report
- **Scan deduplication**: shared results for images confirmed to be identical
- **Prioritization**: act now / watch / low, based on severity, CISA KEV, and EPSS
- **Runtime usage (experimental)**: optional Sensor for Docker or Kubernetes marks findings for packages in use and puts them first within the same priority, without changing priority; see [Runtime usage](docs/documentation/runtime-usage.md)
- **Package grouping**: fix availability, fixed versions, and upgrade-risk annotations
- **Unpatched vulnerabilities**: inclusion of findings without available fixes
- **Base-OS and package EOL**: prominent reporting at the top, separately from CVE priority, of unsupported base operating systems (EOL base) and packages with CVEs reported by vendors as out of support for this release (EOL package)
- **Change tracking**: new findings, added CVEs, newly available fixes, priority escalations, and resolutions
- **Environment identification**: optional environment name in Slack headers
- **Container identification**: container names, Compose project/service, and Kubernetes workload information in the generic webhook
- **Running-image verification**: scan pinning to observed identifiers such as digests, with identity matching

## Remediation plans and pull requests (experimental)

You can review update candidates in remediation plans and enable remediation pull requests and CI rebuilds as needed.

- Compare scan results before and after an update under the same conditions
    - Rescan the current and candidate images for published images and Dockerfile bases
    - Rescan dependency files before and after language-package updates
    - Compare resolved, remaining, and newly introduced findings
- Create remediation pull requests on GitHub that update the following parts of files you already use
    - Published image tags in Compose files
    - Image tags in plain Kubernetes manifests, [Kustomize `images[].newTag`](docs/documentation/remediation-setup-kubernetes.md#kustomize-pull-requests), and [image tags in Helm values](docs/documentation/remediation-setup-kubernetes.md#helm-values-pull-requests)
    - Base image tags in Dockerfiles
    - Dependency files for npm, pnpm, pip, uv, Go, Maven (`pom.xml`), Gradle (`gradle.lockfile`), Rust (`Cargo.lock`), Ruby (`Gemfile.lock`), and PHP (`composer.lock`)
    - Updates to dependent packages and dependency re-resolution for npm, pnpm, and uv under the supported conditions
    - npm, pnpm, pip, uv, Go, Gradle, Rust, Ruby, and PHP updates on Kubernetes require [work Pod configuration](docs/documentation/remediation-setup-work-pods.md#kubernetes-language-updates)
- Start a rebuild when findings are expected to disappear without source changes by [enabling CI rebuilds](docs/documentation/remediation-setup-rebuild.md)
    - Eligible images are those whose findings are expected to disappear when you pull the current base again or repeat the upgrade of all OS packages in the Dockerfile
    - KestreLynx starts the entire GitHub Actions workflow specified in the mapping
    - KestreLynx checks the run result and whether findings have disappeared from the running images in the next cycle or a later cycle
- Check for resolved findings in the next scan after merge and deployment
    - You review the changes, run CI before merging, merge, rebuild, and deploy
    - KestreLynx carries history forward from before the update and reports resolved findings

A candidate or pull request does not mean the running image has been fixed.
Review the comparison scope and run CI before merging.

KestreLynx itself does not build or deploy images.
Decide which build, distribution, and deployment steps the workflow performs and complete the remaining steps yourself.

The following restrictions apply to source hosts and language package sources.

- Language packages are retrieved only from the public npm registry, public PyPI, the public Go module proxy, Maven Central, crates.io, RubyGems, and Packagist
- Private language-package registries are not supported
- GitHub is the only supported source host

These screenshots show actual output from the [demo repository](https://github.com/kitsunetrail/kestrelynx-demo), which intentionally pins older images and dependencies, with the [generated PRs available on GitHub](https://github.com/kitsunetrail/kestrelynx-demo/pulls).

The Slack fix plan lists three created PRs and a Dockerfile base image update candidate marked “Needs a decision” because the candidate introduces new findings.

![Slack fix plan showing Compose, pip, and npm update PRs and a Dockerfile base image update candidate requiring a decision](docs/assets/screenshots/slack-fix-plan.png)

[PR #1](https://github.com/kitsunetrail/kestrelynx-demo/pull/1) proposes updating nginx from 1.27.0 to 1.27.5 and records the candidate scan comparison: 17 targeted findings resolved, 86 remaining.

![GitHub PR body with What, Change, and Verification sections, including 94 other findings remaining and no introduced findings](docs/assets/screenshots/pr-compose-body.png)

After PR #1 was merged and the running `proxy` container was replaced with nginx 1.27.5, the next scan reported resolutions for four packages with history carried over.

![Slack scan notification showing the nginx image update and resolutions for libabsl20220623, libavif15, libfreetype6, and liblzma5](docs/assets/screenshots/slack-resolved.png)

| Topic | Detailed page |
| --- | --- |
| Find the page for your task | [Page guide](docs/documentation/remediation.md#contents) |
| Enable remediation plans and fix pull requests | [Enabling remediation](docs/documentation/remediation-setup.md) |
| Start a rebuild with GitHub Actions | [Enabling CI rebuilds](docs/documentation/remediation-setup-rebuild.md) |
| Check which images are eligible for rebuilds and how findings are checked | [CI rebuilds and checks of running images](docs/documentation/remediation-rebuild-logic.md) |
| Diagnose missing candidates or PRs | [When no candidate or pull request appears](docs/documentation/remediation-troubleshooting.md) |
| Read Slack and PR contents | [Notifications](docs/documentation/remediation-results.md) and [PR contents](docs/documentation/remediation-pr-results.md) |
| Understand candidate selection and PR processing | [Processing flow](docs/documentation/remediation-logic.md) |
| Look up supported inputs and reason codes | [Support scope](docs/documentation/remediation-reference.md) and [Result values and reason codes](docs/documentation/remediation-reason-codes.md) |
| Look up settings and required permissions | [Configuration reference](docs/documentation/configuration.md) |
| Check notification conditions, webhook specifications, and outbound communication | [How KestreLynx works](docs/documentation/how-it-works.md) |

## Supported environments

| Target | Operation and scope |
| --- | --- |
| Docker | One instance per host; running images across all Compose projects and standalone containers |
| Kubernetes | In-cluster deployment; read-only scanning; all or selected namespaces; additional permissions limited to a work namespace for language-package updates |

- **Kubernetes ownership**: Deployment, StatefulSet, DaemonSet, Job, and CronJob associations (`unknown` for unresolved ownership)
- **Scan targets**: containers running at discovery time, including Kubernetes native sidecars
- **Excluded targets**: ordinary init containers and ephemeral containers
- **Verified Kubernetes setup**: Ubuntu on linux/amd64, single-node K3s 1.36 with containerd 2.3
- **Unverified Kubernetes setups**: multiple nodes, mixed architectures, arm64, EKS / GKE / AKS, and CRI-O
- **Details**: [verification record and constraints](docs/development/kubernetes-support.md)

## What a notification looks like

This example uses the default `diff` mode and English notification text. Slack uses Block Kit cards with a package heading and labeled lines.

```text
🛡️ KestreLynx [prod-vps] — scan results for 2026-06-28 09:00
12 images scanned, 3 affected
Changes since the last scan.
───
🆕 New since last scan (2)
Image: nginx:1.25.3

◆ libnghttp2-14
Installed: 1.52.0-1
Fixed in: 1.52.0-1+deb12u1
Upgrade risk: 🟢 distro security patch
Findings: CRITICAL 0 / HIGH 1

CVEs:
• CVE-2023-44487 · HIGH · EPSS >99% · CISA KEV (exploited in the wild) · HTTP/2: Multiple HTTP/2 enabled web servers are vulnerable to a DDoS attack (Rapid Reset Attack) · vendor advisory
───
Image: myapp:latest
◆ webpack [npm-pkg]
Installed: 4.46.0 · Fixed in: 5.89.0 (🟠 major version bump — needs care)
Findings: CRITICAL 0 / HIGH 1
CVEs: CVE-2024-37890 (EPSS 0.1%)
───
✅ Resolved since last scan (1)
• myapp:latest: postcss
───
📌 Open now: 🚨 1 act-now / 👀 2 watch / 🔕 4 low
oldest act-now/watch unresolved 12 day(s)
```

Long notifications continue in additional messages with repeated section and image headings. Each message also includes a short summary for notification previews and screen readers.

- **Changes detected**: changed findings and open counts, including priority escalations such as KEV additions
- **Open findings, no changes**: short summary
- **No issues or changes**: no notification by default (configurable with `notify.notify_on_clean`)
- **Weekly report**: full report on Mondays by default, with day selection and disabling options
- **Reference links**: advisories and vendor guidance from KEV

### Choosing a notification target

| Target | Delivery | Required settings |
| --- | --- | --- |
| Slack Incoming Webhook | Summary in the channel | `notify.slack_webhook_url` |
| Slack Bot | Summary plus a thread with open-finding details in diff mode | `notify.slack_bot_token` and `notify.slack_channel` |
| Generic webhook | Structured JSON POST with current scan results and, in diff mode, changes | `notify.generic_webhook_url` |
| Email | Plain-text summary over SMTP with required TLS | `notify.email` (`host`, `port`, `tls`, `from`, `to`) |

- **Slack Bot details**: evidence, references, and time open for act-now/watch findings; counts for low-priority findings
- **Report refresh**: on changes and weekly report days
- **Slack Bot on quiet days**: link to the last detailed report
- **Slack Bot requirements**: `chat:write` scope and invitation to the destination channel
- **Email TLS**: `starttls` or `tls` only; unencrypted SMTP is refused
- **Allowed combination**: either Slack Incoming Webhook or Slack Bot, plus the generic webhook and/or email
- **Unsupported combination**: Slack Incoming Webhook and Slack Bot together

## Quick start: Docker

You need a working Docker host. The distributed image includes Trivy.

1. Create a working directory and change to it.

    ```sh
    mkdir -p kestrelynx
    cd kestrelynx
    ```

2. Create `config.yml` in the same directory and, for Slack notifications, save the following two lines in it and replace the URL with the webhook URL for your destination.

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    If you are not configuring a notification destination, create an empty `config.yml` file.

3. Start KestreLynx and check the logs for startup and scan results.

    ```sh
    docker run -d --name kestrelynx \
      --restart unless-stopped \
      -v /var/run/docker.sock:/var/run/docker.sock:ro \
      -v "$PWD/config.yml:/etc/kestrelynx/config.yml:ro" \
      -v kestrelynx-state:/var/lib/kestrelynx \
      ghcr.io/kitsunetrail/kestrelynx:latest

    docker logs -f kestrelynx
    ```

- **Scan schedule**: if you omit `schedule.daily_at`, KestreLynx scans once at startup and then starts each subsequent scan 24 hours after the previous scan finishes
- **Timezone**: set `schedule.timezone` in `config.yml` (if omitted, the container's timezone applies, which defaults to UTC)
- **Persistent storage**: `kestrelynx-state` volume
- **Stored data**: diff history, first-seen dates, and intel cache
- **Recreation and updates**: reuse of the existing volume
- **Deployment unit**: one instance per host, covering all containers and Compose projects

### Enabling remediation plans

Remediation plans, remediation pull requests, and CI rebuilds are disabled by default.
After reviewing the remediation plan, you can enable remediation pull requests and CI rebuilds independently.

1. [Enable remediation plans](docs/documentation/remediation-setup.md#enable-fix-plans)
2. Check the target workloads, sources, and update candidates in the notification
3. Enable the features you need

    - To create remediation pull requests on GitHub, proceed to [Enabling remediation pull requests](docs/documentation/remediation-setup.md#enable-pull-requests)
    - To start rebuilds with GitHub Actions, proceed to [Enabling CI rebuilds](docs/documentation/remediation-setup-rebuild.md)

Remediation plans alone do not write to GitHub.
When CI rebuilds are enabled, KestreLynx starts the specified workflow even if remediation pull requests are disabled, then checks the run result and whether findings have disappeared from the running images in the next cycle or a later cycle.

Trial reports are welcome in [Discussions](https://github.com/kitsunetrail/kestrelynx/discussions/categories/trying-kestrelynx).

### Running with Docker Compose

1. Create a working directory, change to it, and download `docker-compose.yml`.

    ```sh
    mkdir -p kestrelynx
    cd kestrelynx
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/docker-compose.yml
    ```

2. Create `config.yml` in the same directory and, for Slack notifications, save the following two lines in it and replace the URL with the webhook URL for your destination.

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    If you are not configuring a notification destination, create an empty `config.yml` file.

3. Start KestreLynx and check the logs for startup and scan results.

    ```sh
    docker compose up -d
    docker compose logs -f
    ```

- **Configuration files**: [docker-compose.yml](docker-compose.yml) downloaded to the working directory and `config.yml` in the same directory

### Docker socket access

- **Discovery**: running-container listing through `GET /containers/json`
- **Runtime usage**: when `runtime.enabled: true`, the main agent uses `GET /containers/{id}/json`, creates, starts, and removes the Sensor container, and retrieves evidence files from it
- **Image access**: Docker API reads by Trivy
- **Container operations**: creation, startup, and removal of owned work containers for language-package updates when remediation pull requests are enabled, without modifying monitored application containers
- **Work-container restrictions**: non-root user, all capabilities dropped, no-new-privileges, and resource and time limits
- **Work-container writes**: limited to size-capped tmpfs with the distributed work image, with the same ownership and permission restrictions required for override images and no runtime inspection of all image file permissions
- **Work-container credentials**: no GitHub token, main configuration, or Docker socket, with output checked by KestreLynx
- **`:ro` limitation**: no restriction on Docker API permissions and no need to change the socket mount to `:rw` for PRs
- **Mount targets**: trusted images only

## Running on Kubernetes

1. Create `config.yml` in the working directory and configure a notification destination.

    The following is the minimal configuration for Slack notifications. Replace the URL with the webhook URL for your notification target.

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    If you are not configuring a notification destination, create an empty `config.yml` file.

    Set `kubernetes.namespaces` and `environment.name` in `config.yml` if needed.

2. Create the namespace, create the `kestrelynx-config` Secret from `config.yml`, and apply the manifest.

    To change the PVC, follow [Run inside the cluster](docs/documentation/getting-started.md#kubernetes-steps) to download [deploy/kubernetes.yaml](deploy/kubernetes.yaml), edit it, and use the file in place of the URL in the commands below.
    Set the timezone with `schedule.timezone` in `config.yml`. For an example, see [Scan schedule and timezone](docs/documentation/getting-started.md#schedule).

    ```sh
    kubectl create namespace kestrelynx
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --save-config
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes.yaml
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    kubectl logs -n kestrelynx deployment/kestrelynx -f
    ```

- **Activation**: KestreLynx automatically scans the cluster if it starts in a Pod and `/var/run/docker.sock` does not exist at startup
- **Unnecessary components**: Docker socket and per-node agents
- **Connectivity requirement**: scanner Pod access to the target registry for Trivy image retrieval
- **Private registry credentials**: configure `registries` in `config.yml` ([setup instructions](docs/documentation/getting-started.md#kubernetes-private-registry), scanning verified with single-node K3s and private images on `ghcr.io`)
- **Credential inheritance**: no automatic transfer of workload `imagePullSecrets`
- **Unsupported scope**: node-only images, deleted registry digests, K3s `registries.yaml` mirrors/rewrites, and air-gapped clusters
- **History storage**: PVC, with no concurrent writes to the same state file by multiple instances
- **Supplied Deployment**: one replica with the `Recreate` strategy

## Key configuration

See [config.example.yml](config.example.yml) for all configuration options and the [configuration reference](docs/documentation/configuration.md) for notification and scheduling details.

| Setting | Behavior |
| --- | --- |
| `schedule.daily_at` | Daily scan time (`09:00` in the example; 24-hour interval if omitted or empty) |
| `schedule.run_on_start` | Startup scan (default: `true`) |
| `scan.severity` | Included severities (default: `[HIGH, CRITICAL]`) |
| `notify.language` | Language for Slack and email notifications and PR bodies: `en` (default) or `ja`; other values are configuration errors, and the generic webhook remains in English |
| `notify.mode` | `diff`: change notifications (default); `full`: full report every scan |
| `notify.full_report_day` | Weekly report day in diff mode (default: `monday`; disabled: `never`) |
| `notify.notify_on_clean` | Notifications with no issues or changes (default: `false`) |
| `environment.name` | Optional environment name for reports (example: `prod-vps`) |
| `state.path` | History file (default: `/var/lib/kestrelynx/state.json`) |
| `triage.enabled` | `true`: KEV/EPSS prioritization (default); `false`: severity-based notifications |
| `triage.act_now_epss` / `triage.watch_epss` | EPSS thresholds (defaults: `0.10` / `0.01`) |

- **Environment-name characters**: lowercase alphanumerics and hyphens, with alphanumeric first and last characters
- **Environment-name length**: 1–63 characters, or empty
- **Multiple environments**: separate environment names and state storage per instance
- **History continuity after rebuilds or migrations**: retention of the environment name and state

## Development

```sh
go test ./... -short   # fast unit tests (no Docker / network needed)
go test ./...          # also runs integration tests that use Trivy (needs trivy + network)
go build ./...
```

Build and preview the documentation locally:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-docs.txt
mkdocs serve
```

Preview the Japanese documentation in a separate process:

```sh
mkdocs serve --config-file mkdocs.ja.yml
```

Each build generates 1200 × 630 Open Graph images and X cards for all English
and Japanese pages using the title and description metadata. The layout is in
[`overrides/social/kestrelynx.yml`](overrides/social/kestrelynx.yml). The label
below the service name is DEVELOPMENT LOG for `development/`,
TECHNICAL ARTICLES for `articles/`, and DOCUMENTATION elsewhere, using the same
English labels on both language sites.
The first build downloads Noto Sans JP from Google Fonts into `.cache/`.
Image generation also requires Cairo; on Debian/Ubuntu, install `libcairo2`
with `sudo apt-get install libcairo2` before building.

Documentation changes pushed to `main` are built and deployed by
[`docs.yml`](.github/workflows/docs.yml). Before the first deployment, select
**GitHub Actions** under **Settings → Pages → Build and deployment → Source**.

## License

[GNU AGPL-3.0](LICENSE). Copyright (c) 2026 Kitsune Trail.

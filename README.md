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

### Scanning and notifications

KestreLynx identifies the images used by running containers and detects vulnerabilities in the following ways.

- It pins scan targets to observed identifiers such as digests, verifies that they match the running images, and shares scan results for images confirmed to be identical.
- It detects vulnerabilities in OS and language packages identified by [Trivy](https://github.com/aquasecurity/trivy) image scanning (HIGH / CRITICAL by default).
- It checks the Node.js, Python, and Java (Temurin) runtimes in official `node`, `python`, and `eclipse-temurin` images against each project's security advisories and adds findings for vulnerabilities that Trivy does not report.

KestreLynx prioritizes findings and groups them by package in notifications.

- It assigns findings to one of three priority levels based on severity, CISA KEV, and EPSS (act now / watch / low).
- The optional [Sensor (runtime usage, experimental)](docs/documentation/runtime-usage.md) for Docker or Kubernetes marks findings for packages in use and puts them first within the same priority level without changing their priority.
- For each package, KestreLynx shows fix availability, fixed versions, and upgrade-risk annotations.
- It also reports vulnerabilities without available fixes.
- It highlights the following two types of findings at the top of notifications, separately from CVE priority.
    - Unsupported base operating systems (EOL base)
    - Packages with CVEs reported by vendors as out of support for this release (EOL package)

Notifications show what has changed since the previous scan and identify the affected environments and containers.

- KestreLynx reports new findings, added CVEs, newly available fixes, priority escalations, and resolutions.
- Slack headers can include an optional environment name.
- The generic webhook includes container names, Compose project and service names, and Kubernetes workload information.

### Remediation

The following features are available for findings detected in running images.

- **Update candidate comparison**
    - For published images and Dockerfile base images, KestreLynx rescans the current and candidate images under the same conditions.
    - For language packages, it rescans the dependency files before and after the update under the same conditions.
    - It compares resolved, remaining, and newly introduced findings.
- **Pull requests to update image tags and dependency files**
    - KestreLynx creates remediation pull requests that update existing files in mapped GitHub repositories without moving version specifications to new configuration files or a different management method.
    - For npm, pnpm, and uv, it also updates dependent packages and re-resolves dependencies under the supported conditions.
- [**CI rebuilds**](docs/documentation/remediation-setup-rebuild.md)
    - KestreLynx starts the entire GitHub Actions workflow specified in the mapping when pulling the current base image again or repeating the upgrade of all OS packages in the Dockerfile is expected to resolve findings without source changes.
    - In the next cycle or a later cycle, it checks the run result and whether the findings have disappeared from the running images.
- **Resolution checks after merge and deployment**
    - The next scan carries history forward from before the update and reports findings no longer detected in the running image and findings that remain open.
- [**Package removal pull requests**](docs/documentation/remediation-removal.md#removal-overview)
    - KestreLynx opens a PR that adds instructions to the Dockerfile to remove vulnerable apk packages from the image if the Sensor did not observe their use during the observation period.

Pull requests to update image tags and dependency files can change the following parts of your files.

- Published image tags in Compose files
- Image tags in plain Kubernetes manifests, [Kustomize `images[].newTag`](docs/documentation/remediation-setup-kubernetes-tags.md#kustomize-pull-requests), and [image tags in Helm values](docs/documentation/remediation-setup-kubernetes-tags.md#helm-values-pull-requests)
- Base image tags in Dockerfiles
- Dependency files for npm, pnpm, pip, uv, Go, Maven (`pom.xml`), Gradle (`gradle.lockfile`), Rust (`Cargo.lock`), Ruby (`Gemfile.lock`), and PHP (`composer.lock`)

## Remediation plans and pull requests

Registering a GitHub App enables remediation plans and pull requests starting with the next scan, with no need to edit `config.yml` or restart KestreLynx.
If you set `remediation.pull_requests.enabled: false`, KestreLynx generates only remediation plans and does not create pull requests or write to GitHub.

CI rebuilds are disabled by default.
If you enable CI rebuilds by setting `remediation.rebuild.enabled: true`, KestreLynx starts the specified GitHub Actions workflow even if remediation pull requests are disabled.

A candidate or pull request does not mean the running image has been fixed.
Review the changes and the scope of the scan comparison, and run CI before merging.

KestreLynx itself does not build or deploy images.
Decide which build, distribution, and deployment steps the workflow performs and complete any remaining merge, rebuild, and deployment steps yourself.

The following restrictions apply to source hosts and language package sources.

- GitHub is the only supported source host.
- Language packages are retrieved only from the public npm registry, public PyPI, the public Go module proxy, Maven Central, crates.io, RubyGems, and Packagist.
- Private language-package registries are not supported.

npm, pnpm, pip, uv, Go, Gradle, Rust, Ruby, and PHP updates on Kubernetes require [work Pod configuration](docs/documentation/remediation-setup-work-pods.md#kubernetes-language-updates).

These screenshots show actual output in English from the [demo repository](https://github.com/kitsunetrail/kestrelynx-demo), which intentionally pins older images and dependencies, with the [generated PRs available on GitHub](https://github.com/kitsunetrail/kestrelynx-demo/pulls).

The Slack fix plan lists three created PRs and a Dockerfile base image update candidate marked “Needs a decision” because the candidate introduces new findings.

![Slack fix plan showing Compose, pip, and npm update PRs and a Dockerfile base image update candidate requiring a decision](docs/assets/screenshots/slack-fix-plan.png)

[PR #1](https://github.com/kitsunetrail/kestrelynx-demo/pull/1) proposes updating nginx from 1.27.0 to 1.27.5. The candidate scan comparison shows that 17 targeted findings would be resolved and 86 would remain.

![GitHub PR body with What, Change, and Verification sections, including 94 other findings remaining and no introduced findings](docs/assets/screenshots/pr-compose-body.png)

After PR #1 was merged and the running `proxy` container was replaced with nginx 1.27.5, the next scan reported resolutions for four packages with history carried over.

![Slack scan notification showing the nginx image update and resolutions for libabsl20220623, libavif15, libfreetype6, and liblzma5](docs/assets/screenshots/slack-resolved.png)

See the [Page guide](docs/documentation/remediation.md#contents) for details on how to configure remediation plans and pull requests and how they work.

## Supported environments

The following table shows how to deploy KestreLynx and what it scans in each environment.

| Target | Operation and scope |
| --- | --- |
| Docker | One instance per host, covering running images across all Compose projects and standalone containers |
| Kubernetes | In-cluster deployment with read-only scanning across all or selected namespaces and additional permissions limited to a work namespace for language-package updates |

KestreLynx scans containers that are running when it retrieves the container list.
This includes Kubernetes native sidecars and excludes ordinary init containers and ephemeral containers.

### Kubernetes

The following configuration and connectivity requirements apply to in-cluster scanning.

- **Automatic scan target detection**
    - KestreLynx automatically scans the cluster without additional configuration if it starts in a Pod and `/var/run/docker.sock` does not exist at startup.
    - Scanning requires neither a Docker socket nor per-node agents.
    - KestreLynx identifies the Deployment, StatefulSet, DaemonSet, Job, or CronJob that owns each container and uses `unknown` when it cannot resolve ownership.
- **Registry access**
    - The scanner Pod needs access to the target registry so that Trivy can retrieve images.
    - Configure [private registry credentials](docs/documentation/getting-started-kubernetes.md#kubernetes-private-registry) under `registries` in `config.yml`.
    - KestreLynx does not automatically inherit credentials from workload `imagePullSecrets`.
    - Node-only images, deleted registry digests, K3s `registries.yaml` mirrors and rewrites, and air-gapped environments are outside the supported scope.
- **History storage**
    - KestreLynx stores history on a PVC.
    - Multiple instances must not write to the same state file concurrently.
    - The supplied Deployment uses one replica with the `Recreate` strategy.

Kubernetes verification covers the following environments.

- KestreLynx has been verified on Ubuntu (linux/amd64) with single-node K3s 1.36 and containerd 2.3.
- Scanning has been verified with single-node K3s and private images on `ghcr.io`.
- Multiple nodes, mixed architectures, arm64, EKS / GKE / AKS, and CRI-O have not been verified.

For details, see the [verification record and constraints](docs/development/kubernetes-support.md).

## What a notification looks like

This example uses the default `diff` mode and `notify.language: en`. Slack uses Block Kit cards with a package heading and labeled lines.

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

In `diff` mode, notification contents depend on the scan results and what has changed since the previous scan.

- When there are changes, KestreLynx reports changed findings and open counts, including priority escalations such as KEV additions.
- When findings remain open and there are no changes, it sends a short summary.
- When there are no issues or changes, it sends no notification by default (configurable with `notify.notify_on_clean`).
- The weekly report includes the full results on Mondays by default, and you can change the day or disable the report.

Notifications also include links to advisories and vendor guidance from KEV.

### Choosing a notification target

The following table shows what each notification target receives and which settings it requires.

| Target | Delivery | Required settings |
| --- | --- | --- |
| Slack Incoming Webhook | Summary in the channel | `notify.slack_webhook_url` |
| Slack Bot | Summary plus a thread with open-finding details in diff mode | `notify.slack_bot_token` and `notify.slack_channel` |
| Generic webhook | Structured JSON POST with current scan results and, in diff mode, changes | `notify.generic_webhook_url` |
| Email | Plain-text summary over SMTP with required TLS | `notify.email` (`host`, `port`, `tls`, `from`, `to`) |

If you use a Slack Bot, check the following setup requirements and when the detailed report is refreshed.

- Grant the `chat:write` scope and invite the bot to the destination channel.
- The detailed report includes evidence, references, and time open for act-now and watch findings, along with counts for low-priority findings.
- When findings remain open, KestreLynx refreshes the detailed report if there are changes, the weekly report is due, or no valid link to the previous detailed report exists.
- When KestreLynx does not refresh the detailed report, the notification includes a link to the previous detailed report if a valid link is available.

Email supports only `starttls` or `tls` for TLS settings. KestreLynx refuses unencrypted SMTP.

Choose either Slack Incoming Webhook or Slack Bot.
You can combine the selected Slack target with the generic webhook, email, or both.

## Quick start

Choose where to run KestreLynx and check the [requirements](docs/documentation/getting-started.md#requirements) (the published image includes Trivy).
To register a GitHub App, use a browser signed in to GitHub with the repository owner's account (or an organization owner's account if the repository belongs to an organization).

### Docker

Follow these steps to start KestreLynx on a host running Docker and register a GitHub App to enable remediation plans and pull requests.

1. Create a working directory and change to it.

    ```sh
    mkdir -p kestrelynx
    cd kestrelynx
    ```

2. Create `config.yml` in the working directory and configure a notification destination.

    For Slack notifications, replace the URL in the following example with the webhook URL for your destination.

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    If you are not configuring a notification destination, create an empty `config.yml` file.

3. If you monitor private images, add `registries` at the top level of `config.yml`, replacing the hostname and credentials in the following example with your own.

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "example-read-token"
    ```

    For Docker Hub and `ghcr.io` settings, see [Configuring private image authentication](docs/documentation/getting-started-docker.md#docker-registry-auth).

4. Start KestreLynx.

    ```sh
    docker run -d --name kestrelynx \
      --restart unless-stopped \
      -v /var/run/docker.sock:/var/run/docker.sock:ro \
      -v "$PWD/config.yml:/etc/kestrelynx/config.yml:ro" \
      -v kestrelynx-state:/var/lib/kestrelynx \
      ghcr.io/kitsunetrail/kestrelynx:latest
    ```

5. Run the following command, replacing `<owner>` with the name of the GitHub user or organization that owns the source repository for your running containers.

    ```sh
    docker exec -it kestrelynx kestrelynx github register <owner>
    ```

6. Open the URL printed by the command in your browser and click “Create GitHub App” on GitHub to create the app.
7. Copy the single line of text on the next page, paste it at the command's prompt, and press Enter to submit it.
8. In the command output, open the link to install the app, select the repositories you want KestreLynx to work with (the repository that builds the image and, if you use Compose, the repository containing the Compose file), and install the app.

Registering a GitHub App enables remediation plans and pull requests starting with the next scan, with no need to edit `config.yml` or restart KestreLynx. KestreLynx scans once at startup and then starts each subsequent scan 24 hours after the previous scan finishes.

[Setup with Docker](docs/documentation/getting-started-docker.md) walks you through setting up CI rebuilds, the Sensor, and package removal PRs in that order.

### Docker Compose

Follow these steps to start KestreLynx with Docker Compose and register a GitHub App to enable remediation plans and pull requests.

1. Create a working directory, change to it, and download [docker-compose.yml](docker-compose.yml).

    ```sh
    mkdir -p kestrelynx
    cd kestrelynx
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/docker-compose.yml
    ```

2. Create `config.yml` in the working directory and configure a notification destination.

    For Slack notifications, replace the URL in the following example with the webhook URL for your destination.

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    If you are not configuring a notification destination, create an empty `config.yml` file.

3. If you monitor private images, add `registries` at the top level of `config.yml`, replacing the hostname and credentials in the following example with your own.

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "example-read-token"
    ```

    For Docker Hub and `ghcr.io` settings, see [Configuring private image authentication](docs/documentation/getting-started-compose.md#compose-registry-auth).

4. Start KestreLynx.

    ```sh
    docker compose up -d
    ```

5. In the directory containing `docker-compose.yml`, run the following command, replacing `<owner>` with the name of the GitHub user or organization that owns the source repository for your running containers.

    ```sh
    docker compose exec kestrelynx kestrelynx github register <owner>
    ```

6. Open the URL printed by the command in your browser and click “Create GitHub App” on GitHub to create the app.
7. Copy the single line of text on the next page, paste it at the command's prompt, and press Enter to submit it.
8. In the command output, open the link to install the app, select the repositories you want KestreLynx to work with (the repository that builds the image and the repository containing the Compose file), and install the app.

Registering a GitHub App enables remediation plans and pull requests starting with the next scan, with no need to edit `config.yml` or restart KestreLynx. KestreLynx scans once at startup and then starts each subsequent scan 24 hours after the previous scan finishes.

[Setup with Docker Compose](docs/documentation/getting-started-compose.md) walks you through setting up CI rebuilds, the Sensor, and package removal PRs in that order.

### Kubernetes

Follow these steps to start KestreLynx inside a Kubernetes cluster and register a GitHub App to enable remediation plans and pull requests.

1. Create a working directory and change to it.

    ```sh
    mkdir -p kestrelynx
    cd kestrelynx
    ```

2. Create `config.yml` in the working directory and configure a notification destination.

    For Slack notifications, replace the URL in the following example with the webhook URL for your destination.

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    If you are not configuring a notification destination, create an empty `config.yml` file.

    If needed, follow the [in-cluster setup instructions](docs/documentation/getting-started-kubernetes.md#kubernetes-steps) to specify the namespaces to scan in `kubernetes.namespaces` and the environment name in `environment.name`.

3. If you monitor private images, add `registries` at the top level of `config.yml`, replacing the hostname and credentials in the following example with your own.

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "example-read-token"
    ```

    For Docker Hub and `ghcr.io` settings, see [Authenticate to private registries inside the cluster](docs/documentation/getting-started-kubernetes.md#kubernetes-private-registry).

4. Start KestreLynx.

    If the cluster has no default StorageClass or you want to change the capacity, follow the [in-cluster startup instructions](docs/documentation/getting-started-kubernetes.md#kubernetes-steps) to edit the PVC in [deploy/kubernetes.yaml](deploy/kubernetes.yaml) and use the edited file in place of the URL in the `kubectl apply` command below.

    ```sh
    kubectl create namespace kestrelynx
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --save-config
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes.yaml
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

5. Run the following command, replacing `<owner>` with the name of the GitHub user or organization that owns the source repository for your running containers.

    ```sh
    kubectl exec -it -n kestrelynx deployment/kestrelynx -- kestrelynx github register <owner>
    ```

6. Open the URL printed by the command in your browser and click “Create GitHub App” on GitHub to create the app.
7. Copy the single line of text on the next page, paste it at the command's prompt, and press Enter to submit it.
8. In the command output, open the link to install the app, select the repositories you want KestreLynx to work with (the repository that builds the image and the repository containing the manifests), and install the app.

Registering a GitHub App enables remediation plans and pull requests starting with the next scan, with no need to edit `config.yml` or restart KestreLynx. KestreLynx scans once at startup and then starts each subsequent scan 24 hours after the previous scan finishes.

[Setup on Kubernetes](docs/documentation/getting-started-kubernetes.md) walks you through setting up CI rebuilds, the Sensor, and package removal PRs in that order.
You can also [connect from outside the cluster](docs/documentation/getting-started-kubernetes.md#kubernetes-outside).

See [config.example.yml](config.example.yml) for examples of all settings and the [configuration reference](docs/documentation/configuration.md) for the default values and constraints for each setting.

Trial reports are welcome in [Discussions](https://github.com/kitsunetrail/kestrelynx/discussions/categories/trying-kestrelynx).

## Docker socket access

When running with Docker or Docker Compose, KestreLynx and Trivy use the Docker API for the following operations.

- **Scanning**
    - KestreLynx lists running containers through `GET /containers/json`.
    - Trivy uses the Docker API to read images.
- **Runtime usage**
    - When `runtime.enabled: true`, the main KestreLynx agent uses `GET /containers/{id}/json`.
    - The main agent creates, starts, and removes the Sensor container and retrieves evidence files from it.
- **Remediation pull requests**
    - When remediation pull requests are enabled, KestreLynx creates, starts, and removes its own work containers for language-package updates.
    - It does not modify monitored application containers.

The following restrictions apply to work containers used for language-package updates.

- They run as a non-root user with all capabilities dropped, `no-new-privileges` set, and limits on resources and execution time.
- The distributed work image limits writes to a size-capped tmpfs.
- Override images must meet the same ownership and permission restrictions.
- KestreLynx does not inspect the permissions of every file in the image at runtime.
- Work containers receive no GitHub token, main KestreLynx configuration, or Docker socket.
- KestreLynx checks the output of work containers.

Mounting the Docker socket with `:ro` does not restrict Docker API permissions.
You do not need to change the socket mount to `:rw` to create remediation pull requests.

Mount the Docker socket only into containers running trusted images.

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

---
description: "KestreLynx uses /etc/kestrelynx/config.yml for scan targets, registry credentials, schedules, scans, prioritization, notifications, remediation plans and PRs."
---

# Configuration

This page describes the YAML configuration file. The container image uses `/etc/kestrelynx/config.yml` by default. Unknown YAML fields produce an error.

The complete annotated example is available in [`config.example.yml`](https://github.com/kitsunetrail/kestrelynx/blob/main/config.example.yml).

## Scan targets {#scan-target}

No settings in this section are needed to scan a Docker host.

If you omit `kubernetes.enabled`, its value depends on where KestreLynx runs.

| Where KestreLynx runs | Value when omitted | Scan target |
| --- | --- | --- |
| Docker or Docker Compose | `false` | Docker host |
| Kubernetes Pod (`/var/run/docker.sock` is absent at startup) | `true` | Kubernetes cluster |
| Kubernetes Pod (`/var/run/docker.sock` is present at startup) | `false` | Docker host |

When connecting from a Pod inside the cluster, leave `kubernetes.api_server`, `kubernetes.token_file`, `kubernetes.ca_file`, and `kubernetes.tls_server_name` empty.

In Kubernetes mode, when `schedule.run_on_start` is enabled, KestreLynx waits up to 30 seconds before the first scan for all containers in its own Pod to be reported as `Running` by the API.

- It identifies its own Pod using the ServiceAccount namespace and `HOSTNAME`.
- It skips the wait if it cannot read its own Pod, such as when running outside the cluster, using another cluster's API server, or when `HOSTNAME` is not the Pod name.
- If not all containers are `Running` within 30 seconds, it logs a warning and starts the scan.

| Option | Default | Description |
| --- | --- | --- |
| `kubernetes.enabled` | auto | Set to `true` to scan a Kubernetes cluster or `false` to scan a Docker host. |
| `kubernetes.namespaces` | `[]` | Namespaces to scan. Empty or omitted means every namespace. Each value must be 1–63 bytes of lowercase alphanumerics and hyphens, starting and ending with an alphanumeric. |

#### Connecting from outside the cluster {#scan-target-outside}

When connecting to the API server from outside the cluster, such as from a Docker container on another host, set `kubernetes.enabled: true` and configure the connection options below.

Language-package updates using work Pods have not been verified when connecting from outside the cluster.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `kubernetes.api_server` | yes | empty | API server URL starting with `https://` and reachable from KestreLynx. |
| `kubernetes.token_file` | yes | empty | File containing a token for a ServiceAccount with the permissions in the supplied ClusterRole (`deploy/kubernetes/clusterrole.yaml`). The file is reread on every scan, so replacing it takes effect on the next scan without a restart. Tokens created with `kubectl create token` expire, and scans fail after expiration. A non-expiring token can be created using a Secret of type `kubernetes.io/service-account-token` with the `kubernetes.io/service-account.name` annotation set to the ServiceAccount name. |
| `kubernetes.ca_file` | yes | empty | File containing the cluster CA certificates in PEM format. The file is reread on every scan. It must be readable and contain valid PEM certificates at runtime; there is no insecure fallback. |
| `kubernetes.tls_server_name` | When the host name or address in `api_server` is absent from the API server's certificate | empty | Name present in the certificate, such as `kubernetes`, to use for TLS certificate validation. Used when connecting through a load balancer or DNS name, for example. Empty means no server-name override. |

## Image registry authentication {#registries}

Configure private registry credentials in the top-level `registries` setting.
These credentials are used when Trivy fetches images from the registry on that host for scanning. They are also used when remediation planning reads information from the same registry about tags and images being considered as update targets.

Connections use HTTPS only, and certificates must be trusted by KestreLynx.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `registries` | no | `[]` | Per-host image registry credentials. |

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `host` | yes | none | Hostname or IPv4 address as used in image names, with an optional port from `1` to `65535`; no scheme, path, or user information. Hostnames are case-insensitive, and `docker.io`, `index.docker.io`, and `registry-1.docker.io` are treated as the same host. Credential entries must not have duplicate `host` values after normalization. |
| `username` | yes | none | Nonempty string without whitespace, control characters, or `:`. |
| `password` | yes | none | Nonempty password or access token without whitespace or control characters. |
| `token_hosts` | no | `[]` | Additional token service hosts allowed to receive credentials; each value uses the same format as `host`. For Docker Hub authentication, set `host: docker.io` and `token_hosts: [auth.docker.io]`. |

See [Credential destinations](outbound-communication.md#credential-destinations) for environment variables used by Trivy, their exemption from `token_hosts` restrictions, and destination and redirect restrictions, and [Private image authentication](remediation-setup.md#configure-registry-auth) for setup instructions.

## Schedule {#schedule}

| Option | Default | Description |
| --- | --- | --- |
| `schedule.daily_at` | empty | Set the daily scan time in `HH:MM` format, or leave it empty to start each scan 24 hours after the previous scan finishes. |
| `schedule.timezone` | empty | The IANA timezone name (such as `Asia/Tokyo` or `UTC`) used for the time in `schedule.daily_at`, the weekday in `notify.full_report_day`, and log timestamps. |
| `schedule.run_on_start` | `true` | Run one scan immediately when KestreLynx starts. |

- If set, `schedule.timezone` takes precedence over the `TZ` environment variable.
- If you omit `schedule.timezone`, KestreLynx uses the timezone from `TZ` if set, the timezone from the container's `/etc/localtime` if `TZ` is unset, or UTC if neither is present.
- Values such as `Tokyo`, `+09:00`, and `Local` are invalid timezone names and cause a configuration error at startup.

## Scanning {#scan}

See the following pages for scan decision rules, limitations, and data download destinations.

- Node.js: [Node.js runtime findings](scan-logic.md#node-runtime), [Node.js advisory downloads](outbound-communication.md#node-runtime-download)
- Python: [Python runtime findings](scan-logic.md#python-runtime), [Python advisory downloads](outbound-communication.md#python-runtime-download)
- Java: [Java runtime findings](scan-logic.md#java-runtime), [Java advisory downloads](outbound-communication.md#java-runtime-download)
- CVEs without severity: [Severity](scan-logic.md#severity), [CVE record downloads](outbound-communication.md#cve-record-download)

| Option | Default | Description |
| --- | --- | --- |
| `scan.severity` | `[HIGH, CRITICAL]` | Severities retained for analysis and notification, including Node.js, Python, and Java runtime findings. Allowed values are `UNKNOWN`, `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL`. |
| `scan.node_runtime.enabled` | `true` | Download security advisories and check the Node.js version recorded in `NODE_VERSION` against them. `false` disables both downloads and checks. |
| `scan.python_runtime.enabled` | `true` | Download security advisory data and check the CPython version recorded in `PYTHON_VERSION` against it. `false` disables both downloads and checks. |
| `scan.java_runtime.enabled` | `true` | Enables Java runtime checks, with `false` disabling advisory downloads, JDK `release` file reads, and version checks. |
| `scan.java_runtime.read_images` | `true` | Setting this to `false` disables only `release` file reads and keeps checks based on a Temurin-format `JAVA_VERSION` environment variable. |
| `scan.java_runtime.read_limits.registry_bytes_per_cycle` | `2GiB` | Maximum compressed data read from registries per scan, in bytes as a positive integer or as a positive integer followed by `B`, `KiB`, `MiB`, or `GiB`. |
| `scan.java_runtime.read_limits.docker_bytes_per_cycle` | `8GiB` | Maximum data read from Docker Engine per scan, in bytes as a positive integer or as a positive integer followed by `B`, `KiB`, `MiB`, or `GiB`. |
| `scan.cve_record_severity.enabled` | `true` | Retrieve records for CVEs that Trivy reports as `UNKNOWN` and use their scoring to determine severity; `false` disables retrieval and severity replacement. |

## Prioritization {#triage}

See [Outbound communication](outbound-communication.md#outbound-communication) for where KestreLynx connects and what it sends.

| Option | Default | Description |
| --- | --- | --- |
| `triage.enabled` | `true` | Enable CISA KEV- and EPSS-based prioritization. |
| `triage.act_now_epss` | `0.10` | EPSS probability at or above which a CVE becomes act now. Must be at least `triage.watch_epss` and at most `1`. |
| `triage.watch_epss` | `0.01` | EPSS probability at or above which a CVE is at least watch. Must be greater than `0` and at most `triage.act_now_epss`. |
| `triage.kev_url` | empty | Override the CISA KEV feed URL, for example with a local mirror. |
| `triage.epss_url` | empty | Override the EPSS feed URL, for example with a local mirror. |

## Checking for new releases {#release-check}

At the start of each scan, KestreLynx checks for a release newer than the version you are running so it can let you know when a new release is available.
The following option controls the check. See [Outbound communication](outbound-communication.md#release-check-download) for the destination and the information retrieved.

| Option | Default | Description |
| --- | --- | --- |
| `release_check.enabled` | `true` | Set to `false` to disable the release lookup and the release notice in notifications. |

## Notifications {#notifications}

### Notification destinations {#notify-destinations}

Notification destinations are optional. If you configure none, KestreLynx sends no notifications and writes the results of every scan to the log.

Configure either a Slack incoming webhook or the bot-token pair, not both. A generic webhook and email can be used alongside either Slack delivery method.

See [Thread reports](slack-display.md#thread-display) for thread placement and footers, and [Notification language](slack-display.md#notification-language) for the content that is translated.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `notify.slack_webhook_url` | no | empty | Slack incoming webhook URL for channel notifications. |
| `notify.slack_bot_token` | When `notify.slack_channel` is set | empty | Slack bot token with `chat:write`. Bot delivery supports thread posts and links to the previous report. |
| `notify.slack_channel` | When `notify.slack_bot_token` is set | empty | Destination Slack channel ID for bot delivery. |
| `notify.generic_webhook_url` | no | empty | Endpoint that receives structured JSON. |
| `notify.email.host` | When any `notify.email` field is set | empty | SMTP host name or IP, without a scheme or port. |
| `notify.email.port` | When any `notify.email` field is set | none | SMTP port (`1`–`65535`). |
| `notify.email.tls` | When any `notify.email` field is set | none | `starttls` (upgrade after connect) or `tls` (implicit TLS). Unencrypted SMTP is refused. |
| `notify.email.username` | When `notify.email.password` is set | empty | SMTP username. Omit together with `password` when SMTP authentication is not used. |
| `notify.email.password` | When `notify.email.username` is set | empty | SMTP password. Omit together with `username` when SMTP authentication is not used. |
| `notify.email.from` | When any `notify.email` field is set | empty | Sender address. |
| `notify.email.to` | When any `notify.email` field is set | empty | One or more recipient addresses. |
| `notify.language` | no | `en` | Language for Slack and email notifications and PR bodies: `en` or `ja`; other values are configuration errors. Generic webhook JSON remains in English. |

### Running without a notification destination {#no-notify-destination}

Scanning, remediation PR creation, CI rebuilds, and follow-up checks work as usual without a notification destination.
KestreLynx logs a warning at startup and on every scan, then writes the following log entries for each scan in place of notifications.

| Log entry | Contents |
| --- | --- |
| `scan results` | Scan totals for images scanned, images with findings, findings by severity, images with an unsupported OS, and scan errors, plus new and resolved counts since the previous scan in `diff` mode |
| `image results` | One entry per image with findings, showing the image name, affected package count, how many of those packages have fixes, and findings by severity |
| `pull request unit` | When remediation PRs are enabled, the status, repository, and path for each update unit, the PR number and URL if a PR exists, and the reason if available |
| `pull request problem` | When remediation PRs are enabled, a warning about a problem preventing PR creation |
| `rebuild request` | Repository, workflow, branch, start result, link to the run, run result, result of the check of the running images, and the reason if available |
| `rebuild problem` | A warning about a problem blocking CI rebuilds and the reason |

In `rebuild request`, `status` shows the start result and `run_state` shows the run result.
Once the check of the running images is complete, `images` shows the result, `gone` shows the number of findings that disappeared, and `remaining` shows the number of findings that remain.

KestreLynx records rebuild results written to the log as already reported.

The following example shows the `scan results` and `image results` log entries.

```text
level=INFO msg="scan results" images=2 affected=1 new=19 resolved=0 critical=5 high=91 eosl=0 scan_errors=0
level=INFO msg="image results" image=docker.io/rancher/k3s:v1.31.5-k3s1 packages=24 fixable=23 critical=5 high=91
```

If you start without creating `config.yml`, Docker creates an empty directory at that path, which KestreLynx treats as a missing configuration file, logging a warning (`no config file was found: ...`) and starting with all defaults.
To configure KestreLynx later, remove that directory, create `config.yml`, and recreate the container.

### Notification mode {#notify-mode}

See [Package changes](diff-logic.md#package-changes) for changes treated as differences, and [Scan notification conditions](notification-conditions.md#notification-conditions) for when notifications are sent.

| Option | Default | Description |
| --- | --- | --- |
| `notify.mode` | `diff` | `diff` reports changes; `full` reports all current findings on every scan. |
| `notify.full_report_day` | `monday` | Weekday for a full report in diff mode. Use a weekday name from `monday` through `sunday`, or `never` to disable it. |
| `notify.notify_on_clean` | `false` | Send a notification when no vulnerabilities are found. |

## State and environment name {#state}

See [Setup instructions](getting-started.md) for persisting the directory containing `state.path`, and [History continuity](diff-logic.md#state-lifecycle) for how history is handled.

| Option | Default | Description |
| --- | --- | --- |
| `state.path` | `/var/lib/kestrelynx/state.json` | File used for scan history and diff calculations. |
| `environment.name` | empty | Name for this instance's scan history. Empty means the unnamed default environment. A non-empty value must be 1–63 bytes of lowercase alphanumerics and hyphens, starting and ending with an alphanumeric; values are not normalized. It appears as `[name]` in the Slack header and as `environment.name` in the generic webhook. Adding, changing, or removing the name does not reset history, change first-seen dates, or re-notify existing findings. |

## Remediation plans and pull requests {#remediation}

See the [remediation overview](remediation.md#contents) for an entry point and [Enabling remediation](remediation-setup.md) for setup instructions.

### Basic settings {#remediation-basics}

Configure whether to enable remediation plans and remediation PRs and where to store records.
To enable CI rebuilds, first enable remediation plans, then set [`rebuild_workflow`](#remediation-rebuild-workflow) for each mapping.

See [Plan and PR execution scope](remediation-logic.md#plan-and-pr-execution) for the processing enabled by each setting, and [Stored files](remediation-pr-logic.md#stored-records) for stored content.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.enabled` | no | `false` | Enable remediation plans in Docker or Kubernetes mode. |
| `remediation.pull_requests.enabled` | no | `false` | Enable remediation pull requests. Requires remediation plans and a GitHub token. |
| `remediation.storage_dir` | no | `/var/lib/kestrelynx/remediation` | Absolute directory for plans, delivery records, PR records, rebuild request records, the tool cache, the fetched runtime table, and records of fetched work images. |

Changing `state.path` does not change the storage location specified by `remediation.storage_dir`.

### GitHub access {#remediation-github}

Configure the tokens used to read source files on GitHub, create and manage remediation PRs, start rebuilds, and check run results.

When remediation PRs are enabled, every repository in `remediation.mappings` requires a token.
Even when remediation PRs are disabled, the repository in each mapping that specifies `rebuild_workflow` requires a token.

If the owner of a repository that requires a token is not listed in `tokens` and no default token is configured, KestreLynx reports a startup error.

KestreLynx selects tokens from the following settings.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.github.token` | no | empty | Default GitHub token for repositories whose owners are not listed in `tokens`; must not contain whitespace or control characters. |
| `remediation.github.tokens` | no | `[]` | List of GitHub tokens by owner. A matching repository owner's token is used instead of the default token. |
| `remediation.github.tokens[].owner` | yes | none | GitHub user or organization name. Matching is case-insensitive; duplicate owners cause an error. |
| `remediation.github.tokens[].token` | yes | none | Nonempty GitHub token for that owner's repositories; must not contain whitespace or control characters. |

#### Required token permissions

The following table shows the permissions required for GitHub tokens.
Use fine-grained tokens limited to the target repositories.

| Purpose | Required token permissions |
| --- | --- |
| Reading source code from public repositories to create remediation plans | None |
| Reading source code from private repositories to create remediation plans | Contents: Read |
| Creating and managing remediation PRs | Contents and Pull requests: Read and write |
| Starting a rebuild and checking the run result | Contents: Read, Actions: Read and write |
| Creating and managing remediation PRs and starting rebuilds in the same repository | Contents, Pull requests, and Actions: Read and write |

A token with Actions: Read and write permissions can also cancel and rerun workflows.
The only write KestreLynx performs for a rebuild is to start the specified workflow.

See [Credential destinations](outbound-communication.md#credential-destinations) for where the token is sent.

### Source mappings {#remediation-mappings}

Use `remediation.mappings` to specify the GitHub repository and source files associated with each running container.
KestreLynx reads these files to create remediation plans and uses them as update targets when remediation PRs are enabled.

All sources in one entry use the same `repository` and `base_branch`.
For sources in different repositories or on different branches, create separate entries with the same `workload`.

To start a rebuild, specify `dockerfile` and [`rebuild_workflow`](#remediation-rebuild-workflow) in the same entry.
See [Supported input formats](remediation-reference.md#supported-inputs) for supported file formats.

Use the following option to configure the list of mappings.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.mappings` | no | `[]` | Lists the associations between running containers and the GitHub files used for remediation plans, remediation PRs, and CI rebuilds. |

#### docker run {#remediation-mappings-docker-run}

For a container started with `docker run`, set `workload` to `container/<name>`.

Specify `dockerfile` to update the Dockerfile's base image or `dependencies` to update language packages.
Configure either source type or both.

```yaml
remediation:
  mappings:
    - workload: container/example-api
      repository: example/application
      base_branch: main
      dockerfile:
        path: Dockerfile
      dependencies:
        directory: .
```

The following options configure mappings for containers started with `docker run`.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.mappings[].workload` | yes | none | Copy the `workload=` value (`container/<name>`) from the `running workload` line in the startup logs, preserving its case. |
| `remediation.mappings[].repository` | yes | none | Specifies the GitHub repository containing the target files, in `owner/name` form. |
| `remediation.mappings[].base_branch` | yes | none | Specifies the Git branch used to read the target files, target remediation PRs, and start the workflow. |
| `remediation.mappings[].dockerfile.path` | When `dockerfile` is set | none | Specifies the path to the Dockerfile used to build the target image, relative to the repository root. |
| `remediation.mappings[].dockerfile.target` | no | Last stage in the Dockerfile | Names the stage used to build the target image. The base image inherited by this stage is the update target. |
| `remediation.mappings[].rebuild_workflow` | no | none | In the same entry as `dockerfile`, specify the filename of the [workflow for CI rebuilds](#remediation-rebuild-workflow). |
| `remediation.mappings[].dependencies.directory` | When `dependencies` is set | none | Specifies the directory containing the dependency files that manage the language packages to update, relative to the repository root. Use `.` for the repository root. |

#### Compose {#remediation-mappings-compose}

For a service running with Compose, set `workload` to `compose/<project>/<service>`.

Choose `compose` to update image tags in a Compose file, `dockerfile` to update a Dockerfile's base image, or `dependencies` to update language packages.
Specify one or more of these three source types.

```yaml
remediation:
  mappings:
    - workload: compose/shop/web
      repository: example/shop
      base_branch: main
      compose:
        path: compose.yml
      dependencies:
        directory: .
```

The following options configure mappings for Compose services.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.mappings[].workload` | yes | none | Use the target service's `workload=` value (`compose/<project>/<service>`) from the `running workload` line in the startup logs. |
| `remediation.mappings[].repository` | yes | none | Specifies the GitHub repository containing the target files, in `owner/name` form. |
| `remediation.mappings[].base_branch` | yes | none | Specifies the Git branch used to read the target files, target remediation PRs, and start the workflow. |
| `remediation.mappings[].compose.path` | When `compose` is set | none | Specifies the path to the target Compose file, relative to the repository root. |
| `remediation.mappings[].compose.service` | no | Service name from `workload` | Specify the service name in the Compose file only if it differs from the running service's name. |
| `remediation.mappings[].dockerfile.path` | When `dockerfile` is set | none | Specifies the path to the Dockerfile used to build the target image, relative to the repository root. |
| `remediation.mappings[].dockerfile.target` | no | Last stage in the Dockerfile | Names the stage used to build the target image. The base image inherited by this stage is the update target. |
| `remediation.mappings[].rebuild_workflow` | no | none | In the same entry as `dockerfile`, specify the filename of the [workflow for CI rebuilds](#remediation-rebuild-workflow). |
| `remediation.mappings[].dependencies.directory` | When `dependencies` is set | none | Specifies the directory containing the dependency files that manage the language packages to update, relative to the repository root. Use `.` for the repository root. |

You can omit `dockerfile` when the Dockerfile and build stage can be determined from the Compose `build` setting.
See [Base image selection](remediation-base-image-logic.md#base-image-selection) for the supported conditions and checks against an explicit `dockerfile` setting.

To start a rebuild, specify `dockerfile` explicitly.
You can also specify `compose` in the same entry.

#### Kubernetes {#remediation-mappings-kubernetes}

For a Kubernetes container, set `workload` to `<kind>/<namespace>/<name>/<container>`.
Use `deployment`, `statefulset`, `daemonset`, `job`, `cronjob`, or `pod` for `kind`. The next three values are the namespace, workload name, and container name.

For image tag updates, choose `manifest` for a plain manifest, `kustomize` for Kustomize, or `helm_values` for a Helm values file.
For each container, specify only the one method that manages its image tag.

Specify `dockerfile` for Dockerfile base image updates or `dependencies` for language package updates.
Each entry requires at least one source type.

When remediation plans are enabled, mappings to namespaces outside the scope of `kubernetes.namespaces` produce a startup warning and are not used in plans.

```yaml
remediation:
  mappings:
    - workload: deployment/example/web/app
      repository: example/application
      base_branch: main
      manifest:
        path: apps/web.yaml
      dockerfile:
        path: docker/Dockerfile
      dependencies:
        directory: .
```

The following options configure mappings for Kubernetes containers.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.mappings[].workload` | yes | none | Use the target container's `workload=` value from the `running workload` line in the startup logs. |
| `remediation.mappings[].repository` | yes | none | Specifies the GitHub repository containing the target files, in `owner/name` form. |
| `remediation.mappings[].base_branch` | yes | none | Specifies the Git branch used to read the target files, target remediation PRs, and start the workflow. |
| `remediation.mappings[].manifest.path` | When `manifest` is set | none | Specifies the path to the manifest containing the target container's image tag, relative to the repository root. |
| `remediation.mappings[].manifest.object.kind` | no | Manifest `kind` corresponding to the `workload` kind | Specifies the kind of the target object in the file. Use the `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob`, or `Pod` kind that corresponds to the `workload` kind. |
| `remediation.mappings[].manifest.object.name` | no | `name` from `workload` | Specifies the target object's name in the file. Set this when the name in the file differs from the running workload's name. |
| `remediation.mappings[].kustomize.path` | When `kustomize` is set | none | Specifies the path to the target Kustomize file, relative to the repository root. The filename must be `kustomization.yaml`, `kustomization.yml`, or `Kustomization`. |
| `remediation.mappings[].kustomize.image` | When `kustomize` is set | none | Identifies the `images` entry whose `newTag` will be updated, using that entry's `name` value. Do not include a tag or digest. |
| `remediation.mappings[].kustomize.affects` | no | `[]` | Lists every container other than `workload` affected by changing the selected `images` entry's tag, using `<kind>/<namespace>/<name>/<container>` form. Include ordinary init containers. Before omitting this setting, confirm that only the container identified by `workload` is affected. |
| `remediation.mappings[].helm_values.path` | When `helm_values` is set | none | Specifies the path to the target values file, relative to the repository root. The extension must be `.yaml` or `.yml`. |
| `remediation.mappings[].helm_values.key` | When `helm_values` is set | none | Identifies the key that specifies the image, such as `image` or `app.image`. Select the entry containing `repository` and `tag`, or a string entry such as `nginx:1.27.2`, rather than the `tag` field itself. Dots separate levels; each key name uses letters, digits, `_`, or `-`. |
| `remediation.mappings[].helm_values.affects` | no | `[]` | Lists every container other than `workload` affected by changing the tag at the selected values key, using `<kind>/<namespace>/<name>/<container>` form. Include ordinary init containers. Before omitting this setting, confirm that only the container identified by `workload` is affected. |
| `remediation.mappings[].dockerfile.path` | When `dockerfile` is set | none | Specifies the path to the Dockerfile used to build the target image, relative to the repository root. |
| `remediation.mappings[].dockerfile.target` | no | Last stage in the Dockerfile | Names the stage used to build the target image. The base image inherited by this stage is the update target. |
| `remediation.mappings[].rebuild_workflow` | no | none | In the same entry as `dockerfile`, specify the filename of the [workflow for CI rebuilds](#remediation-rebuild-workflow). |
| `remediation.mappings[].dependencies.directory` | When `dependencies` is set | none | Specifies the directory containing the dependency files that manage the language packages to update, relative to the repository root. Use `.` for the repository root. |

See [Kustomize PR configuration](remediation-setup-kubernetes.md#kustomize-pull-requests) and [Helm values PR configuration](remediation-setup-kubernetes.md#helm-values-pull-requests) for examples and instructions for listing affected containers.

### Workflow for CI rebuilds {#remediation-rebuild-workflow}

Specify the GitHub Actions workflow that KestreLynx may start for each mapping between a running container and a Dockerfile.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.mappings[].rebuild_workflow` | no | none | Specifying the filename of a workflow directly under `.github/workflows/` enables CI rebuilds for that mapping. |

Use a filename such as `build.yml` that meets the following requirements.

- The extension must be `.yml` or `.yaml`, and the filename must be at most 255 bytes including the extension
- Only ASCII letters, digits, `.`, `_`, and `-` are allowed, and the filename must not start with `.` or `-`
- Paths containing directory names, empty strings, and `null` are not allowed

CI rebuilds require `remediation.enabled: true`, `dockerfile` in the same mapping, and a [GitHub token](#remediation-github) for the target repository.
You can use CI rebuilds even when `remediation.pull_requests.enabled` is `false`.

KestreLynx starts the entire workflow on `base_branch` in the `repository` specified in the same mapping.
You cannot select individual jobs.

See [Enabling CI rebuilds](remediation-setup-rebuild.md) for configuring `workflow_dispatch` and workflow inputs, and [CI rebuilds and checks of running images](remediation-rebuild-logic.md) for eligible targets.

### Processing limits {#remediation-limits}

Configure processing limits for creating remediation plans, comparing update candidates, creating remediation PRs, and related operations.

See [Reason codes](remediation-reason-codes.md#reason-codes) for outcomes caused by limits, [PR management](remediation-pr-logic.md#pr-management) for PR handling, and [Work container execution](remediation-worker-logic.md#worker-execution) for execution deadlines and cleanup.

The [Newer series check](remediation-image-logic.md#newer-series-check) shares the candidate-scan, baseline-rescan, tag-listing, and registry-request limits with normal processing.

| Option | Default | Description |
| --- | --- | --- |
| `remediation.limits.candidate_scans_per_cycle` | `10` | Candidate-image scans per cycle; positive integer. |
| `remediation.limits.baseline_rescans_per_cycle` | `10` | Baseline rescans per cycle to match comparison conditions; positive integer. |
| `remediation.limits.registry_requests_per_cycle` | `200` | Image-registry HTTP requests per cycle, including token exchanges; positive integer. Requests that check whether authentication is required before scanning running images do not count toward this limit, but the same requests before scanning candidate images do count. |
| `remediation.limits.tag_pages_per_repository` | `20` | Tag-list requests per image repository, including requests to find the target version series; positive integer. |
| `remediation.limits.cycle_timeout` | `30m` | Deadline for planning, dependency updates, and PR processing; positive duration, excluding ordinary running-image scans. |
| `remediation.limits.new_prs_per_cycle` | `3` | New PRs per cycle when PRs are enabled; positive integer. |
| `remediation.limits.open_prs` | `10` | Open KestreLynx PRs across all configured repositories when PRs are enabled; positive integer. |
| `remediation.limits.dependency_jobs_per_cycle` | `3` | Dependency update units attempted per cycle; positive integer, not a count of packages or containers. |
| `remediation.limits.job_timeout` | `6m` | Deadline for each work container's creation, execution, and result collection; from `1m` to `60m30s`. |

KestreLynx makes up to five rebuild requests per cycle.
This limit applies separately from the PR limit and cannot be changed in the configuration.

### Package removal {#remediation-package-removal}

These options configure package removal PRs that use Sensor observations.

| Option | Default | Description |
| --- | --- | --- |
| `remediation.package_removal.enabled` | `false` | Enable package removal PRs. Requires `remediation.pull_requests.enabled` and `runtime.enabled` to be `true`. |
| `remediation.package_removal.observation_days` | `7` | Set the minimum observation period from each container's startup to an integer from 1 to 90 days. |
| `remediation.package_removal.keep` | `[]` | List up to 256 distinct apk package names to exclude from removal. |

For environment-specific instructions, see [Enable package removal](remediation-removal.md#enable-removal).

### Work containers {#remediation-worker}

Work containers are disposable containers used to run dependency updates (such as lockfile updates) with npm, pnpm, pip, uv, Go, Gradle, Rust, Ruby, or PHP separately from KestreLynx itself when updating language packages for remediation PRs.
The runtime table records the execution version, official image pinned by digest, and end-of-support date for each Node.js, Python, Go, Gradle, Rust, Ruby, and Composer series used for language package updates.

See [Pinning official images](remediation-worker-logic.md#worker-images) for pinning and handling unavailable work images, [Supported runtimes](remediation-reference.md#supported-runtimes) for version series, and [Work image downloads](outbound-communication.md#worker-image-downloads) for network destinations.

See [Waiting after tool publication](remediation-node-python-logic.md#tool-release-age), [Tool downloads and verification](remediation-node-python-logic.md#tool-verification), and [Tool cache reuse](remediation-node-python-logic.md#tool-cache) for tool handling.

See [Container inputs](remediation-worker-logic.md#worker-inputs) for checks when passing the worker program to a container.

| Option | Default | Description |
| --- | --- | --- |
| `remediation.worker.registry` | empty | Leave empty for Docker Hub or specify a lowercase mirror `host[:port][/path]` (no scheme, tag, digest, `//`, or `..`, and only lowercase letters, digits, `.`, `_`, and `-` in path components) serving the official contents of `library/node`, `library/python`, `library/golang`, `library/gradle`, `library/rust`, `library/ruby`, and `library/composer` under that host and path. |
| `remediation.worker.runtime_table.update` | `true` | Enable [updates to the runtime table](remediation-worker-logic.md#runtime-table-updates); `false` uses only the table supplied with KestreLynx, without fetching or using a saved table. |
| `remediation.worker.runtime_table.repository` | `ghcr.io/kitsunetrail/kestrelynx-runtimes` | Repository used to change the [source of the runtime table](remediation-worker-logic.md#runtime-table-updates) to a mirror. |
| `remediation.worker.tool_versions.min_release_age` | `72h` | Minimum wait between publication and use of npm, pnpm, uv, or Bundler; positive duration such as `72h` or `30m`, excluding `0` and negative values. |
| `remediation.worker.tool_versions.cache_max_size` | `1GiB` | Maximum npm, pnpm, uv, and Bundler cache size; integer bytes or an integer followed by `B`, `KiB`, `MiB`, or `GiB`, with a minimum of `128MiB`. |
| `remediation.worker.program_dir` | empty | Empty or an absolute directory containing a worker program for development; not required for standard releases. |

Specify `remediation.worker.runtime_table.repository` in lowercase `host[:port]/path` form without a scheme, tag, digest, `//`, or `..`.
The tag is fixed at `1` and cannot be configured.

Credentials are not sent to the default source, even if `registries` contains credentials for `ghcr.io`.
When a different repository is specified, KestreLynx uses the `registries` credentials for that host.

#### Kubernetes {#remediation-worker-kubernetes}

These settings apply to language-package updates in Kubernetes mode. The user applies the work namespace and necessary resources following the [setup steps](remediation-setup-work-pods.md#kubernetes-language-updates).

These settings apply only when KestreLynx scans a Kubernetes cluster. Invalid names, image names, or numeric values cause a startup error.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.worker.kubernetes.namespace` | When another `remediation.worker.kubernetes` field is set | empty | Namespace for work Pods. When unset, language-package updates other than Maven require manual action with `work_namespace_not_configured`. |
| `remediation.worker.kubernetes.service_account` | no | `kestrelynx-work` | ServiceAccount for work Pods; specify one without permissions or a token. |
| `remediation.worker.kubernetes.priority_class` | no | `kestrelynx-work` | PriorityClass for work Pods; specify one with `preemptionPolicy: Never`. |
| `remediation.worker.kubernetes.receiver_image` | When updating language packages from outside the cluster | empty | KestreLynx image for the container receiving input files, in `repository@sha256:...` form. When empty, read the digest-pinned image name from the status of KestreLynx's own Pod. Outside the cluster, KestreLynx cannot obtain this image name from its own Pod, so leaving this empty prevents language-package updates with `work_image_unavailable`. |
| `remediation.worker.kubernetes.max_concurrent_pods` | no | `1` | Maximum work Pods held by the same instance at once, from `1` to `16`, including finished Pods that have not been deleted and excluding Pods already being deleted; the work namespace's ResourceQuota limits the total including those. |
| `remediation.worker.kubernetes.runtime_class` | no | empty | Unsupported and must remain empty; setting it requires manual action with `work_runtime_class_unsupported`. |

## Runtime usage {#runtime}

[Runtime usage](runtime-usage.md) is an experimental feature. See that page for Sensor setup, observation rules, muting conditions, notification resumption, and permissions.
For the Kubernetes installation procedure, see [Sensor setup on Kubernetes](runtime-usage-kubernetes.md).

Containers with the label `io.kestrelynx.runtime.exclude=true` are excluded from runtime usage assessment; only the lowercase value `true` matches.

| Option | Default | Description |
| --- | --- | --- |
| `runtime.enabled` | `false` | Read Sensor evidence and include runtime usage in notifications. On Docker, the main agent starts the Sensor container. |
| `runtime.mute_unfixable_not_in_use` | `false` | Mute eligible findings with no fix and no observed use for 7+ days in Slack. Requires `runtime.enabled: true`; priority is unchanged and all findings remain in the generic webhook. |
| `runtime.evidence_dir` | `/var/lib/kestrelynx-runtime` | Absolute path where the evidence volume of a manually started Docker Sensor is mounted in the main container. |

On Kubernetes, the main Pod uses the following settings to fetch and store observations from each node.

| Option | Default | Description |
| --- | --- | --- |
| `runtime.kubernetes.namespace` | `kestrelynx-runtime` | Name of the namespace containing the Sensor and relay DaemonSets. |
| `runtime.kubernetes.sensor_daemonset` | `kestrelynx-sensor` | Name of the Sensor DaemonSet. |
| `runtime.kubernetes.relay_daemonset` | `kestrelynx-relay` | Name of the relay DaemonSet, which must differ from the Sensor DaemonSet name. |
| `runtime.kubernetes.relay_port` | `8443` | TCP port on which the relay listens, from `1` to `65535`. |
| `runtime.kubernetes.tls_server_name` | `kestrelynx-relay` | DNS name used to verify the relay’s TLS certificate. |
| `runtime.kubernetes.ca_file` | `/etc/kestrelynx-relay/ca.crt` | Absolute path to the CA certificate used to verify the relay’s certificate. |
| `runtime.kubernetes.token_file` | `/etc/kestrelynx-relay/token` | Absolute path to the file containing the token accepted by the relay. |
| `runtime.kubernetes.store_dir` | `node-evidence` in the directory containing `state.path` | Absolute path to the directory where the main Pod stores observations fetched from the nodes. |
| `runtime.kubernetes.exclude_nodes` | `[]` | List unique node names to skip collection on those nodes without counting their missing reports as Sensor failures. |

---
description: "Configure KestreLynx scan targets, registry credentials, schedules, scanning, prioritization, release checks, state, environment name and runtime usage in YAML."
---

# Configuration

This page describes the YAML configuration file. The container image uses `/etc/kestrelynx/config.yml` by default. Unknown YAML fields produce an error.

The complete annotated example is available in [`config.example.yml`](https://github.com/kitsunetrail/kestrelynx/blob/main/config.example.yml).

[Notification settings](configuration-notifications.md) and [settings for remediation plans and pull requests](configuration-remediation.md) are described on separate pages.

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

To pull images from GitHub Container Registry (`ghcr.io`), set `password` to a personal access token (classic) with the `read:packages` scope.
Fine-grained personal access tokens cannot be used.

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

At the start of a scan, KestreLynx checks for a release newer than the version you are running.
If it can read a saved copy of the release information fetched less than 20 hours ago, it uses that copy without making a connection. Otherwise, it fetches the release information.
The following option controls the check. See [Outbound communication](outbound-communication.md#release-check-download) for the destination and the information retrieved.

| Option | Default | Description |
| --- | --- | --- |
| `release_check.enabled` | `true` | Set to `false` to disable the release lookup and the release notice in notifications. |

## State and environment name {#state}

See [Setup instructions](getting-started.md) for persisting the directory containing `state.path`, and [History continuity](diff-logic.md#state-lifecycle) for how history is handled.

| Option | Default | Description |
| --- | --- | --- |
| `state.path` | `/var/lib/kestrelynx/state.json` | File used for scan history and diff calculations. |
| `environment.name` | empty | Name for this instance's scan history. Empty means the unnamed default environment. A non-empty value must be 1–63 bytes of lowercase alphanumerics and hyphens, starting and ending with an alphanumeric; values are not normalized. It appears as `[name]` in the Slack header and as `environment.name` in the generic webhook. Adding, changing, or removing the name does not reset history, change first-seen dates, or re-notify existing findings. |

## Runtime usage {#runtime}

[Runtime usage](runtime-usage.md) is an experimental feature. See that page for observation rules, muting conditions, notification resumption, and permissions.
For Sensor installation instructions, see the setup guide for [Docker](getting-started-docker.md#docker-runtime), [Docker Compose](getting-started-compose.md#compose-runtime), or [Kubernetes](getting-started-kubernetes.md#kubernetes-runtime).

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

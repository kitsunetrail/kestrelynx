---
description: "Set up the KestreLynx Sensor on a Docker host and learn what in_use, not_observed, and unavailable mean in notifications. Kubernetes setup has a separate page."
---

# Runtime usage

!!! warning "Experimental feature"

    Sensor (runtime usage) is an experimental feature.
    Its configuration, display, and evidence formats may change, and the feature may be frozen.

An optional Sensor container on a Docker host observes packages used by running programs.
KestreLynx includes the observations in Slack and webhook notifications.
For Kubernetes, see the separate [Sensor setup on Kubernetes](runtime-usage-kubernetes.md) page.

Runtime usage does not change vulnerability priority.

[Remediation plans and pull requests (experimental)](remediation.md) do not require
the Sensor and can be used with `runtime.enabled: false`.

Only [package removal PRs](remediation-removal.md#removal-requirements) use Sensor observations to select removal candidates.

## Meaning of usage

The table explains what each of the three values shown in notifications tells you about package use.

| Usage | Meaning |
| --- | --- |
| `in_use` | Use was confirmed under the rules below. |
| `not_observed` | Use was not confirmed during the observation window. This does not mean unused. |
| `unavailable` | Evidence is insufficient to assess usage. A reason is included. |

The Node.js, Python, and Java runtimes in the table refer to the runtimes themselves that KestreLynx checks against security advisories (see [Node.js runtime findings](scan-logic.md#node-runtime), [Python runtime findings](scan-logic.md#python-runtime), and [Java runtime findings](scan-logic.md#java-runtime)).
The following table lists the rules for marking each package type as in use.

| Package type | Rule for marking it in use |
| --- | --- |
| OS package | A running process executed a file from the package or loaded it as a library, as seen by sampling or by eBPF execution and library-load events from short-lived processes. |
| Language package compiled into a binary, such as Go or Rust | The executable identified by Trivy's Target is running as a process. |
| Language package loaded by a runtime, such as Python, Node.js, Java, Ruby, or PHP | All packages in the ecosystem are considered in use when a corresponding runtime process, such as `python`, `node`, `java`, `ruby`, `php`, or `php-fpm`, is running in the container. |
| Node.js, Python, and Java runtimes | The runtime executable is running as a process. |

Treating all packages in an ecosystem as in use because its runtime process is running is KestreLynx's conservative classification rule, rather than confirmation that each dependency is actually used.

Function calls and module imports are not checked. Reading a data file does not
count as evidence of use.

See [Runtime usage display](slack-runtime-display.md) for Slack text and observed evidence, and [Order within a section](slack-display.md#within-section-order) for ordering.
Webhook fields are described in [Runtime fields](webhook-runtime-reference.md).

### Runtime executables {#runtime-executables}

The executable paths described below are used only when runtime usage is enabled, to assess whether the Node.js, Python, and Java runtimes are in use based on Sensor evidence of the executables running.

- The Node.js runtime executable is handled as follows.
    - The executable is `bin/node` under the Node.js installation directory, which is `/usr/local` in official `node` images, giving the path `/usr/local/bin/node`.
    - The installation directory is determined by removing the trailing `/lib/node_modules/npm` from the npm path reported by Trivy.
    - If npm is not found, the executable path is assumed to be `/usr/local/bin/node`.
- The Python runtime executable is handled as follows.
    - The executable is the Python runtime with a version number in its filename, located in `/usr/local/bin` in official `python` images.
    - If the `PYTHON_VERSION` environment variable specifies a version in the 3.12 release line, the executable path is `/usr/local/bin/python3.12`.
    - In official images, `python3` is a symbolic link to this executable, and the Sensor records the path after following the link.
- The Java runtime executable is handled as follows.
    - When KestreLynx reads the `release` file, it marks that JDK as in use if `bin/java` under its directory is running
    - If the same Java 8 JDK also has `jre/bin/java`, a process running either executable marks the JDK as in use
    - When the check uses the environment variable instead of a `release` file, the executable is `bin/java` under `JAVA_HOME`
    - For an environment-based check, the Sensor usage assessment reports `binary path unknown` if `JAVA_HOME` is unset or is not an absolute path

## Requirements

Docker hosts require Docker and cgroup v2.
For Kubernetes requirements, see [Sensor setup on Kubernetes](runtime-usage-kubernetes.md).

The Sensor container that the main agent starts runs as non-root UID 65532 with the following settings.

- `pid: host`
- `cgroup: host`
- `userns_mode: host`
- `network_mode: none`
- `read_only: true`
- `cap_drop: [ALL]`
- `cap_add: [SYS_PTRACE, DAC_READ_SEARCH, BPF, PERFMON]`
- A seccomp profile that the main agent passes to Docker when it creates the container

eBPF observation of short-lived processes requires a kernel with BTF. Without
BPF or PERFMON, without BTF, or on a cgroup v1 host, the Sensor warns and continues
with sampling only. Short-lived processes cannot be observed in that mode.

| Environment | Verification |
| --- | --- |
| Ubuntu 26.04 | Linux 7.0, AppArmor enabled, Docker 29.5.1; x86_64, cgroup v2 with the systemd driver. |
| WSL2 | Linux 6.6, Docker Engine 29.1.3; x86_64, cgroup v2 with the systemd driver. |
| WSL2 (cgroupfs driver) | Linux 6.6, Docker Engine 29.1.3; x86_64, cgroup v2 with the cgroupfs driver. |
| WSL2 (userns-remap) | Linux 6.6, Docker Engine 29.1.3; x86_64, cgroup v2 with the systemd driver. |
| arm64 | Unverified. |

On hosts with AppArmor enabled, reads of files in unconfined or privileged
containers are denied, and those containers receive `permission denied`.
Files in containers using `docker-default` can be read.

## Sensor setup

### Enable runtime usage

To enable runtime usage, update the main agent's configuration and restart it.

1. Add the following setting to the main agent's `config.yml`.

    ```yaml
    runtime:
      enabled: true
    ```

2. Run the following command in the main agent's Compose directory.

    ```bash
    docker compose restart
    ```

The main agent uses the Docker API to create and start `kestrelynx-sensor` from its own image and sets the label `io.kestrelynx.runtime.exclude: "true"` to exclude the container from usage assessment.
The Sensor saves evidence in the named volume `kestrelynx-runtime`.

When the main agent starts from an updated image, it recreates its Sensor container from the same image.
At startup and before each scan, the main agent restarts its Sensor container if it has stopped.

On the scan immediately after the main container restarts, the Sensor may not
yet have observed a new container. Its image can temporarily show
`container not observed`; this clears on the next scan.

To disable runtime usage, set `runtime.enabled` back to `false` and restart the main agent.
It removes the Sensor container it created and keeps the `kestrelynx-runtime` evidence volume.

### Muting findings without a fix {#muting-findings-without-a-fix}

`runtime.mute_unfixable_not_in_use` defaults to `false` and takes effect only
with `runtime.enabled: true`:

```yaml
runtime:
  enabled: true
  mute_unfixable_not_in_use: true
```

A package is muted only when all groups from the latest scan for the same image and package
meet every condition below.

- No fix is available for the target platform: the status is `affected` (including `fix_deferred`, `unknown`, and related statuses) or `will_not_fix`.
- Runtime usage is `not_observed`; `unavailable` is not eligible.
- The Sensor has observed every container used in the assessment for at least 7 days, to cover weekly activity.
- Priority is not Act now.

Packages with any `fixed` or EOL groups are not muted. EOL is always notified.

Image names with failed scans or unconfirmed digests are not muted for that cycle.

Muting does not change priority.
For the same image and package, muting ends when any of the following applies.

- A group is in use
- A group has Act now priority
- A group has `fixed` status with a fix available
- A group has `end_of_life` status
- Usage cannot be assessed, or a container included in the assessment has been observed for fewer than 7 days
- The fix status is no longer eligible for muting

See [Muted findings display](slack-runtime-display.md#muted-display) for Slack display and counts, and [Normal package changes](diff-logic.md#normal-changes) for the evaluation order when other changes occur at the same time.
The generic webhook retains all muted findings; additional fields are described in [Packages](webhook-reference.md#package-fields) and [Normal package changes](webhook-diff-reference.md#new-fields).

### Start the Sensor manually {#manual-sensor}

Use the supplied Compose file to set observation options or to keep using a Sensor installed with the earlier procedure.

1. Place [`docker-compose.sensor.yml`](https://github.com/kitsunetrail/kestrelynx/blob/main/deploy/docker/docker-compose.sensor.yml) and [`sensor-seccomp.json`](https://github.com/kitsunetrail/kestrelynx/blob/main/deploy/docker/sensor-seccomp.json) from `deploy/docker/` in the same directory and start the Sensor there.

    ```bash
    docker compose -f docker-compose.sensor.yml up -d
    ```

2. Add a read-only mount of the Sensor's evidence volume to the main agent's Compose file.

    ```yaml
    services:
      kestrelynx:
        volumes:
          - kestrelynx-runtime:/var/lib/kestrelynx-runtime:ro
    volumes:
      kestrelynx-runtime:
        external: true
    ```

3. Set `runtime.enabled` to `true` in the main agent's `config.yml` and recreate the main container from its Compose directory.

    ```bash
    docker compose up -d
    ```

The default `runtime.evidence_dir` is `/var/lib/kestrelynx-runtime`. A custom
path must be absolute and match the Sensor's `--evidence-dir`.

If the evidence volume is mounted at `runtime.evidence_dir`, the main agent reads the evidence file there and skips creating a Sensor.
Without a mount, if a `kestrelynx-sensor` container exists that the main agent did not create, the agent fetches evidence from that container without starting, recreating, or removing it.

`cgroup: host` is required because, in its own cgroup namespace, the Sensor
reads other containers' `/proc/<pid>/cgroup` paths relative to that namespace's
root and cannot match them to any container. On a cgroup v2 host, without this
setting, the Sensor exits at startup with exit code 1 and the following error
on standard error. With `docker run`, use `--cgroupns host`.

```text
kestrelynx sensor: sensor: this container is not in the host's cgroup namespace; run it with `cgroup: host` (compose) or `--cgroupns host` (docker run)
```

`userns_mode: host` is required when the Docker daemon has userns-remap enabled;
without it, sharing the host PID namespace is refused. In other environments,
this setting is the same as the default.

### Observation options

Only a manually started Sensor accepts the following options in its Compose `command`.

| Option | Default | Description |
| --- | --- | --- |
| `--interval` | `30s` | Sampling interval, from `10s` to `5m`. |
| `--exclude-id` | — | Exclude a container by at least the first 12 characters of its ID. Repeatable. |
| `--evidence-dir` | `/var/lib/kestrelynx-runtime` | Evidence directory. |

Containers with `io.kestrelynx.runtime.exclude=true` are excluded from usage
assessment. Only the lowercase value `true` matches.

When runtime usage is enabled and the main agent starts the Sensor, the agent uses the following Docker API endpoints.

- `GET /containers/json`
- `GET /containers/{id}/json`
- `POST /containers/create`
- `POST /containers/{id}/start`
- `DELETE /containers/{id}`
- `GET /containers/{id}/archive`

## Sensor status {#sensor-status}

See [Sensor warnings](slack-warnings-display.md#sensor-warnings) for warning text by status, and [Sensor information](webhook-runtime-reference.md#sensor-fields) for webhook fields.

| Status | Meaning |
| --- | --- |
| `ok` | Normal operation. |
| `not_reporting` | No evidence file yet, for example before the Sensor starts or just after startup. |
| `stale` | The last report is older than the greater of 10 times the interval and 5 minutes. |
| `evidence_invalid` | The evidence file failed validation. |
| `permission_denied` | The Sensor's reads are being denied. |
| `isolation_failed` | Setting up the restrictions on operations other than reading failed, and observation has not started. |
| `isolation_degraded` | The Sensor is running with some of the restrictions on operations other than reading ineffective. |
| `degraded` | Some observations are unavailable, for example because Sensor processing is stalled. |

When the Sensor as a whole reports `isolation_failed` or `permission_denied`,
usage is unavailable except where use has already been confirmed.
When a report is stale, `not_observed` becomes `unavailable` with reason
`sensor_stale`.

## Permissions

### Access

The Sensor can read process information and files, including configuration files,
across all containers on the host.

`SYS_PTRACE` and `DAC_READ_SEARCH` allow the Sensor to read other containers'
`/proc/<pid>/` information: executables, loaded libraries, open-file lists,
and listening sockets. They also allow reads of package databases in container
filesystems.

`BPF` and `PERFMON` are used only to load eBPF programs at startup and are
dropped after loading.

### Restrictions on operations other than reading

- No network, Docker socket, or `config.yml`
- A read-only root filesystem, with writes limited to the Sensor's own evidence volume
- Self-applied no-new-privileges and clearing of the dumpable flag at startup
- A seccomp profile and an additional filter applied by the Sensor at startup that together deny opening files for writing, ptrace, reading or writing other processes' memory, and creating sockets
- Package-database parsing in child processes restricted by Landlock and seccomp, with no writes, network, or exec

The container settings omit no-new-privileges because the image's file capabilities
must take effect at startup. On an AppArmor-enabled host, all 25 tested
dangerous operations were denied.

### Evidence file

When the main agent starts the Sensor, it uses the Docker API to fetch the evidence file from the Sensor container.

The main agent only reads evidence files and rejects files that fail validation
of format, limits, or allowed values. Evidence is stored as `procfs.json` in
the Sensor volume, owned by the Sensor UID with permissions `0644`.

## Observation limits {#observation-limits}

- Observation begins after the Sensor starts; short-lived processes that ended earlier cannot be captured
- `not_observed` covers only the observation window and does not establish that a package is unused, including for containers already running before the Sensor starts
- Very short-lived containers that finish before the Sensor ever discovers them are outside the observation scope
- Data-file reads do not establish package use
- Runtime-based language-package assessment covers the whole ecosystem and does not establish function calls or module imports

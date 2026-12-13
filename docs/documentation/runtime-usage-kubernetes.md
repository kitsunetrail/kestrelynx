---
description: "Deploy KestreLynx Sensor and relay per Kubernetes node. See usage in alerts, Sensor status, Pod permissions, cert and token auto-renewal and observation limits."
---

# Sensor setup on Kubernetes

!!! warning "Experimental feature"

    Sensor (runtime usage) is an experimental feature.
    Its configuration, display, and evidence formats may change, and the feature may be frozen.

On Kubernetes, separate DaemonSets run a Sensor Pod and a relay Pod on each node, and the main KestreLynx Pod fetches each node's observations from its relay.
For the meaning of runtime usage, muting conditions, and shared observation limits, see [Runtime usage](runtime-usage.md).

## Architecture

The diagram shows how the main Pod gets observations from a single node.

```mermaid
flowchart LR
    subgraph node["Each node"]
        S["Sensor"] -->|observes| C["Target container"]
        S -->|writes to| D["/var/lib/kestrelynx-runtime"]
        R["Relay"] -->|reads from| D
    end
    M["Main KestreLynx Pod"] -->|TLS on TCP 8443 with a token| R
```

The table lists the Pods and the Job that provides the relay Secrets.

| Component | Location | Role |
| --- | --- | --- |
| Sensor | Each node | Observes containers with `--platform kubernetes` and writes the results to the node. |
| Relay | Each node | Reads observations on its node and serves them to the main Pod. |
| Main Pod | `kestrelynx` namespace | Uses each node's observations to report package usage. |
| Job and CronJob for Secrets | `kestrelynx` namespace | The Job creates the relay certificate and token Secrets, and the CronJob checks them daily. |

## Requirements

The cluster and its nodes must meet the following requirements.

- The cluster allows DaemonSets that use `hostPID` and `hostPath`.
- The nodes use cgroup v2.
- The container runtime is containerd.

The following table lists the environments checked.

| Environment | Verification |
| --- | --- |
| K3s v1.36.5 (1 node) | Verified on Ubuntu 26.04 with Linux 7.0, AppArmor enabled, containerd 2.3.4, the cgroup v2 systemd driver, and x86_64. |
| K3s v1.31.5 (k3d, 2 nodes) | Verified on WSL2 with Linux 6.18, containerd 1.7.23, the cgroup v2 cgroupfs driver, and x86_64. |
| arm64 | Unverified. |
| IPv6 clusters | Unverified. |

## Installation

If you installed the main Deployment with a v0.10.0 or earlier manifest, first reapply the main manifest so the Deployment mounts the `kestrelynx-relay-client` Secret.

```sh
kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes.yaml
```

If you edited `kubernetes.yaml` during installation, specify a file with the same edits in place of the URL.

Follow these steps to add the Sensor and relay to a cluster where KestreLynx is already running.

1. Run the following command to install the Sensor and relay.

    ```sh
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-sensor.yaml
    ```

    If you pin the main image tag, use the following command to download the manifest instead of running the command above.

    ```sh
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-sensor.yaml
    ```

    Set every `image` tag in `kubernetes-sensor.yaml` to match the main image tag and apply the edited file.

    ```sh
    kubectl apply -f kubernetes-sensor.yaml
    ```

2. Compare the node list with the `NODE` column and check that each node has one `Running` Sensor Pod and one `Running` relay Pod.

    ```sh
    kubectl get nodes
    kubectl get pods -n kestrelynx-runtime -o wide
    ```

3. Add the following setting to `config.yml` in the working directory.

    ```yaml
    runtime:
      enabled: true
    ```

    Follow the steps for [running inside a Kubernetes cluster](getting-started.md#kubernetes-update-config) and run the following commands in the same directory to update the Secret and restart the Pod.

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    ```

At the destination configured in `config.yml`, check the next scan notification for [Slack usage labels](slack-runtime-display.md#usage-labels) or [webhook runtime usage](webhook-runtime-reference.md#finding-runtime).

## Migrating an existing Sensor installation

If you installed the Sensor using the v0.11.0 procedure, you can migrate with your existing certificates and token.

Run the command from step 1 of the installation procedure.

```sh
kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-sensor.yaml
```

After migration, you can remove the seccomp profile installed under `/var/lib/kubelet/seccomp/kestrelynx` on each node because the Sensor no longer uses it.

## Configuration

With the names in the distributed manifests, the only setting you need to add is `runtime.enabled: true`. The [runtime usage settings](configuration.md#runtime) list all options.

List the names of nodes without a Sensor in `runtime.kubernetes.exclude_nodes`. Usage is unavailable for containers on those nodes, and their missing reports do not count as Sensor failures.

```yaml
runtime:
  enabled: true
  kubernetes:
    exclude_nodes:
      - worker-2
```

## Sensor status

The values have the same meaning as in [Sensor status](runtime-usage.md#sensor-status). On a cluster with multiple nodes, notifications show the worst status among nodes that are not excluded.

If collection or validation fails, use confirmed by previously accepted observations stays `in_use`.
The table gives the reason reported when usage is `unavailable` for a container on the node.

| Node condition | How containers on that node are assessed |
| --- | --- |
| Observations could not be fetched | The reason is “sensor not reporting” (`sensor_not_reporting`) without saved observations, or “sensor report is stale” (`sensor_stale`) with saved observations. |
| The response failed validation | The reason is “evidence invalid” (`evidence_invalid`). |
| The node is in `exclude_nodes` | KestreLynx skips collection and gives the reason “sensor not reporting” (`sensor_not_reporting`). |

## Permissions {#permissions}

The distributed manifests give the Sensor and relay the following permissions.

| Setting | Sensor | Relay |
| --- | --- | --- |
| UID / GID (non-root) | `65532:65532` | `65533:65532` |
| `hostPID` | `true` | `false` |
| Capabilities | Drops `ALL` and adds `SYS_PTRACE`, `DAC_READ_SEARCH`, `BPF`, and `PERFMON`. | None |
| `allowPrivilegeEscalation` | `true` | `false` |
| seccomp | `RuntimeDefault` | `RuntimeDefault` |
| AppArmor | `Unconfined` | Unspecified |
| Root filesystem | Read-only | Read-only |
| Node directories | Read/write observations and read-only `/sys/fs/cgroup` | Read-only observations |
| ServiceAccount token | No mount | No mount |

The following permissions cover Sensor startup, evidence directory setup, and access to the relay Secrets.

- At startup, the Sensor applies its own seccomp filter in addition to `RuntimeDefault`.
- The kubelet creates `/var/lib/kestrelynx-runtime`, and the Sensor Pod's init container runs as root with only `CHOWN` and `FOWNER` to set the directory owner and group to `65532:65532` and its mode to `0750`.
- The Job's ServiceAccount can only create Secrets in the two namespaces and get or update the four relay Secrets.

Where the cluster enforces NetworkPolicy, the policies allow incoming Pod traffic to the relay only from the main Pod on TCP 8443, deny incoming Pod traffic to the Sensor, and deny outgoing connections from the Sensor and relay.
If the main Pod's namespace restricts outgoing traffic, allow TCP 8443 from the main Pod to the relays.

The `kestrelynx-runtime` namespace enforces the `privileged` Pod Security level, and the Sensor and relay containers each set `privileged: false`.

## Renewing certificates and tokens {#certificate-renewal}

The `kestrelynx-relay-secrets` Job creates the relay CA, server certificate, and token and stores them in four Secrets.
The `kestrelynx-relay-secrets-renew` CronJob checks them daily and updates them automatically as needed.

The table lists the Secrets stored in each namespace.

| Namespace | Secrets |
| --- | --- |
| `kestrelynx-runtime` | `kestrelynx-relay-tls`, `kestrelynx-relay-token` |
| `kestrelynx` | `kestrelynx-relay-client`, `kestrelynx-relay-ca` |

The CronJob renews certificates and replaces tokens under the following conditions.

- The server certificate is valid for 825 days and is reissued under the same CA when 30 days or less remain.
- The CA is valid for 10 years, and as expiry approaches, the CronJob distributes the new CA certificate to the main Pod before switching the relay's server certificate to the new CA.
- The CronJob replaces the token only if a Secret that holds it is missing or its contents are invalid.

## Observation limits

The following Kubernetes limits apply in addition to the shared [observation limits](runtime-usage.md#observation-limits).

- The Sensor cannot identify containers on clusters with a nondefault kubelet `--cgroup-root` or on kind clusters.
- Where the nodes themselves run as containers, as in k3d, events from containers that already existed on other nodes when the Sensor started are counted as events with an unidentified container.

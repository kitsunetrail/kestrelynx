---
description: "Set up the KestreLynx Sensor and relay on each Kubernetes node, enable runtime usage in notifications, and check Sensor status and observation limits."
---

# Sensor setup on Kubernetes

!!! warning "Experimental feature"

    Sensor (runtime usage) is an experimental feature.
    Its configuration, display, and evidence formats may change, and the feature may be frozen.

On Kubernetes, separate DaemonSets run a Sensor Pod and a relay Pod on each node, and the main KestreLynx Pod fetches each node’s observations from its relay.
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

The Pods in the diagram have the following locations and roles.

| Component | Location | Role |
| --- | --- | --- |
| Sensor | Each node | Observes containers with `--platform kubernetes` and writes the results to the node. |
| Relay | Each node | Reads observations on its node and serves them to the main Pod. |
| Main Pod | `kestrelynx` namespace | Uses each node’s observations to report package usage. |

## Requirements

The cluster and its nodes must meet the following requirements.

- The cluster allows DaemonSets that use `hostPID` and `hostPath`.
- The nodes use cgroup v2.
- The container runtime is containerd.
- You can create a directory and install a seccomp profile as root on each node.

The following table lists the environments checked.

| Environment | Verification |
| --- | --- |
| K3s v1.36.5 (1 node) | Verified on Ubuntu 26.04 with Linux 7.0, AppArmor enabled, containerd 2.3.4, the cgroup v2 systemd driver, and x86_64. |
| K3s v1.31.5 (k3d, 2 nodes) | Verified on WSL2 with Linux 6.18, containerd 1.7.23, the cgroup v2 cgroupfs driver, and x86_64. |
| arm64 | Unverified. |
| IPv6 clusters | Unverified. |

## Installation

Follow these steps to add the Sensor and relay to a cluster where KestreLynx is already running.

1. Go to the root of the KestreLynx repository containing `deploy/kubernetes/sensor/`.

    If you do not have a local copy, clone the repository and enter it.

    ```sh
    git clone https://github.com/kitsunetrail/kestrelynx.git
    cd kestrelynx
    ```

2. Copy `deploy/docker/sensor-seccomp.json` to each node and run these commands as root in the directory containing the copy.

    If you changed the kubelet root on a node, substitute the configured root in the second command.

    ```sh
    install -d -o 65532 -g 65532 -m 0750 /var/lib/kestrelynx-runtime
    install -D -m 0644 sensor-seccomp.json /var/lib/kubelet/seccomp/kestrelynx/sensor-seccomp-v1.json
    ```

3. From the root of your local repository, create the namespace for the Sensor and relay.

    ```sh
    kubectl apply -f deploy/kubernetes/sensor/00-namespace.yaml
    ```

4. With `openssl` and `kubectl` available, check that the main Pod’s namespace exists and create the three Secrets for the certificates and token.

    ```sh
    kubectl get namespace kestrelynx
    deploy/kubernetes/sensor/make-relay-secrets.sh
    ```

5. Apply the Sensor and relay DaemonSets and the NetworkPolicy manifests.

    If you pin the main image tag, set the same tag on the `image` references in `10-sensor.yaml` and `20-relay.yaml` before applying them.

    ```sh
    kubectl apply -f deploy/kubernetes/sensor/10-sensor.yaml
    kubectl apply -f deploy/kubernetes/sensor/20-relay.yaml
    kubectl apply -f deploy/kubernetes/sensor/30-networkpolicy.yaml
    ```

6. Compare the node list with the `NODE` column and check that each node has one `Running` Sensor Pod and one `Running` relay Pod.

    ```sh
    kubectl get nodes
    kubectl get pods -n kestrelynx-runtime -o wide
    ```

7. Run the following command from the repository root to update the main Deployment so it mounts the `kestrelynx-relay-client` Secret.

    If you edited `kubernetes.yaml` during installation, for example to change the image tag or storage settings, make the same edits to `deploy/kubernetes.yaml` before applying it.

    ```sh
    kubectl apply -f deploy/kubernetes.yaml
    ```

8. Add the following setting to `config.yml` in the working directory.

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

9. At the destination configured in `config.yml`, check the next scan notification for [Slack usage labels](slack-runtime-display.md#usage-labels) or [webhook runtime usage](webhook-runtime-reference.md#finding-runtime).

!!! warning "If you applied the DaemonSets before preparing the nodes"

    If you run step 5 before step 2, Pods can stay in `ContainerCreating` even after the nodes are ready. Once step 2 is complete, delete the pending Pods so the DaemonSets recreate them.

    ```sh
    kubectl delete pods -n kestrelynx-runtime -l app.kubernetes.io/part-of=kestrelynx --field-selector=status.phase=Pending
    ```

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

## Permissions

The distributed manifests give the Sensor and relay the following permissions.

| Setting | Sensor | Relay |
| --- | --- | --- |
| UID / GID (non-root) | `65532:65532` | `65533:65532` |
| `hostPID` | `true` | `false` |
| Capabilities | Drops `ALL` and adds `SYS_PTRACE`, `DAC_READ_SEARCH`, `BPF`, and `PERFMON`. | None |
| `allowPrivilegeEscalation` | `true` | `false` |
| seccomp | `Localhost` (`kestrelynx/sensor-seccomp-v1.json`) | `RuntimeDefault` |
| AppArmor | `Unconfined` | Unspecified |
| Root filesystem | Read-only | Read-only |
| Node directories | Read/write observations and read-only `/sys/fs/cgroup` | Read-only observations |
| ServiceAccount token | No mount | No mount |

Where the cluster enforces NetworkPolicy, the policies allow incoming Pod traffic to the relay only from the main Pod on TCP 8443, deny incoming Pod traffic to the Sensor, and deny outgoing connections from the Sensor and relay.
If the main Pod’s namespace restricts outgoing traffic, allow TCP 8443 from the main Pod to the relays.

The `kestrelynx-runtime` namespace enforces the `privileged` Pod Security level, and the Sensor and relay containers each set `privileged: false`.

## Renewing certificates and tokens

Rerun `make-relay-secrets.sh` from step 4 to replace the `kestrelynx-relay-tls`, `kestrelynx-relay-token`, and `kestrelynx-relay-client` Secrets together.
Certificates are valid for 825 days by default. Set the `DAYS` environment variable when running the script to change the validity period.

## Observation limits

The following Kubernetes limits apply in addition to the shared [observation limits](runtime-usage.md#observation-limits).

- The Sensor cannot identify containers on clusters with a nondefault kubelet `--cgroup-root` or on kind clusters.
- Where the nodes themselves run as containers, as in k3d, events from containers that already existed on other nodes when the Sensor started are counted as events with an unidentified container.

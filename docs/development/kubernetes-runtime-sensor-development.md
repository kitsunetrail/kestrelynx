---
description: "One manifest adds a Sensor and relay per node. KestreLynx checks package use only from local Sensor records. Tests span evidence retrieval through notification."
---

# Kubernetes Sensor development

- **Status:** Implemented (verified evidence retrieval through notification on two local k3d nodes and on K3s on the validation host)
- **Started:** December 9, 2026
- **Last updated:** December 13, 2026

## Purpose

Use the Sensor to observe which packages running containers use in a Kubernetes cluster and include package usage in vulnerability notifications. We implemented the layout described in [Kubernetes Sensor Feasibility](kubernetes-runtime-sensor.md), with a Sensor and a relay on each node.

For installation instructions, see [Sensor setup on Kubernetes](../documentation/runtime-usage-kubernetes.md).

## Approach

- Run a Sensor and a relay on each node using separate DaemonSets, and grant observation privileges only to the Sensor
- Determine whether a container uses a package using only records from the Sensor on the node where that container runs
- Exclude records with ambiguous container identities or gaps in observation when deciding that a package showed no use
- Install the Sensor and relay with one manifest so operators can deploy them without working as root on each node or preparing certificates by hand
- Distinguish environments verified from evidence retrieval through notification from those that still need testing

## Decisions

### Placement and evidence flow

Each node runs two Pods, a Sensor Pod that observes containers and a relay Pod that passes the Sensor's records to the main Pod. On this page, "evidence" means the file in which the Sensor records its observations.

Evidence reaches the main Pod in three steps.

1. The Sensor observes containers running on the same node and writes evidence to `/var/lib/kestrelynx-runtime` on that node
2. The relay on the same node opens the evidence directory read-only
3. The main KestreLynx Pod connects to each node's relay over TLS and presents a token to fetch the evidence

The diagram shows how observation and retrieval work for one node and how a Job creates the Secrets used for the connection.

```mermaid
flowchart LR
    subgraph node["Each node"]
        S["Sensor"] -->|observes| C["Target container"]
        S -->|writes to| D["/var/lib/kestrelynx-runtime"]
        R["Relay"] -->|reads from| D
    end
    M["Main KestreLynx Pod"] -->|TLS on TCP 8443 with a token| R
    J["Job"] -->|creates| K["Certificate and token Secrets"]
    K -->|CA certificate and token| M
    K -->|Server certificate and token| R
```

For the permissions granted to the Sensor and relay, see [Permissions](../documentation/runtime-usage-kubernetes.md#permissions).

### Container identification

The Sensor uses the host's cgroup directories to identify which container a process belongs to. On a Kubernetes node, each container has a cgroup directory whose path includes the Pod UID and the container ID.

The Sensor matches processes to containers as follows.

- Mount the host's cgroup hierarchy read-only and traverse it on each search for containers
- Treat a directory as a container cgroup only if its path matches the format used by the systemd or cgroupfs driver
- Read the process lists in the container's cgroup and its descendant cgroups to obtain the PIDs of processes in the container
- Before and after reading information about a process, check that the process with that PID belongs to the same container's cgroup

The Sensor marks records with gaps in observation as incomplete. An incomplete record can establish that a package is in use, but it cannot establish that the package showed no use.

The Sensor handles uncertain container membership and its own container as follows.

| Case | Handling |
| --- | --- |
| The same PID appears in the process lists of two containers | Assign the PID to neither container and mark both records as incomplete |
| The same container ID appears in two places | Skip observation at both locations |
| The Sensor cannot read the process list for a container's cgroup | Mark that container's record as incomplete |
| The scan reaches a limit, such as 50,000 visits or 30 seconds, or fails to read the hierarchy | Mark the records for all containers running during that pass as incomplete |
| The Sensor's own container | At startup, locate the container in the host hierarchy and exclude it from observation, refusing to start if its Pod UID differs from the value supplied by Kubernetes |

Where nodes themselves run as containers, the path in a kernel notification for a new cgroup can have a different starting point from the path in the mounted hierarchy. The Sensor checks that the inode of the directory identified by the path matches the cgroup ID in the notification and uses notification paths once it has established their starting point.

### Evidence transfer

The Sensor that writes the evidence, the relay that serves it, and the main Pod that receives it each perform checks to keep the main Pod from mistaking old evidence or evidence from another node for the evidence it needs.

- **Sensor**
    - Use a lock so only one Sensor can write to the node's evidence directory
    - Check the directory owner and mode at startup and refuse to start if either is incorrect or the lock cannot be acquired
    - Record the node name, the boot ID that changes each time the node boots, the Sensor's Pod UID, the evidence sequence number, and the observed container's Pod UID in the evidence

- **Relay**
    - Open the evidence directory read-only without privileges to observe containers
    - Listen for connections using TLS 1.3 or later and respond only to clients that present a valid token
    - Skip files that are still being written or have an invalid format

- **Main Pod**
    - Check that the relay Pod UID is the same before and after the fetch and that the IP used for the connection belongs to that Pod
    - Check that the node name in the evidence matches the node contacted and that the Kubernetes API places the Sensor with the recorded Pod UID on that node
    - For evidence written during the same Sensor run, check that the sequence number is higher than the last one accepted
    - Store accepted evidence on the main Pod's volume by node identifier (Node UID) and delete a node's saved evidence seven days after the node disappears from the node list

### Assessing package usage

To determine which packages a container uses, the main Pod consults only the evidence written by the Sensor on the node where that container runs. It checks that the container ID and Pod UID in the evidence match the running container and that the container is running the same image that was scanned.

In notifications, "not observed" means that the Sensor did not confirm use of the package. Evidence can support this assessment only if it meets both conditions.

- The main Pod fetched the evidence from the relay and accepted it in the current cycle
- The Sensor container that wrote the evidence is still running after the fetch

From evidence saved in earlier cycles, the main Pod uses only records that establish "in use".

If retrieval or validation fails, packages whose use is confirmed by saved evidence remain "in use". When usage is unavailable, the reason depends on the node's condition.

| Node condition | How containers on that node are assessed |
| --- | --- |
| Evidence could not be fetched | Report "sensor not reporting" if there is no saved evidence, or "sensor report is stale" if there is |
| The fetched evidence fails validation | Report "evidence invalid" |
| The node is excluded by configuration | Skip retrieval and report "sensor not reporting" without counting the node as a Sensor failure |

A failure on one node does not affect the assessment of containers running on other nodes. Notifications show the worst Sensor status among the nodes included in the assessment.

### Restrictions on the Sensor

The Sensor has permission to read information about processes in other containers. Restrictions on the Sensor limit the impact on the node if the Sensor malfunctions or is compromised.

The seccomp and AppArmor settings serve the following purposes.

| Restriction | Setting | Reason |
| --- | --- | --- |
| seccomp | At startup, the Sensor applies its own filter on top of the runtime default (`RuntimeDefault`) | Nodes do not need a dedicated profile |
| AppArmor | Set only the Sensor to `Unconfined` | Sensor startup stalled under the default profile on the validation host with AppArmor enabled |

For details of the startup stall observed on K3s on the validation host, see [AppArmor and stalled startup](kubernetes-runtime-sensor.md#apparmor-startup).

The Sensor applies the restrictions to all threads at startup. To avoid leaving the Sensor running if setup stalls, it sets a kernel timer to forcibly terminate it after three minutes and cancels the timer once setup is complete on every thread.

### Installation

Operators can prepare everything needed for the Sensor by applying one manifest. It includes an init container to prepare each node's evidence directory and a Job to create the certificates and token for the connection between the main Pod and the relay.

Operators apply the manifest, check that the Sensor and relay Pods have started on each node, and enable observation in the main Pod's configuration.

The manifest handles directory setup, credential creation, and renewal as follows.

- **Node evidence directory**
    - If the directory is missing, the kubelet creates it and the Sensor Pod's init container sets its owner and mode
    - The init container runs as root with only the `CHOWN` and `FOWNER` capabilities

- **Certificates and token**
    - The initial Job creates a certificate authority (CA), the relay's server certificate, and a token, and stores them in four Secrets across the namespaces used by the main Pod and the relay
    - The CronJob checks daily and updates only the certificates or token that need renewal
    - Because Kubernetes RBAC cannot restrict Secret creation by name, the Job can create Secrets only in those two namespaces and can get or update only the four named Secrets

CA rotation normally follows this order to keep the main Pod and relay connected throughout the change.

1. Distribute the new CA certificate to the main Pod first
2. Wait one hour after distribution, then reissue the relay's server certificate under the new CA
3. Keep the old CA certificate in the main Pod for one hour after reissuing the server certificate, provided the old CA certificate is still valid

For certificate lifetimes and renewal conditions, see [Renewing certificates and tokens](../documentation/runtime-usage-kubernetes.md#certificate-renewal).

### Remaining limitations

The following limits apply to container identification, restrictions on the Sensor, installation, and renewal.

| Limitation | Effect | Handling or mitigation |
| --- | --- | --- |
| Clusters with a nondefault kubelet `--cgroup-root`, and kind clusters | The Sensor cannot identify containers | We treat these configurations as unsupported and document them under Observation limits in the setup guide |
| Nodes that run as containers, as in k3d | The Sensor also receives events from containers that already existed on other nodes when it started | Count them as events with an unidentified container |
| AppArmor does not confine the Sensor | The Sensor lacks the layer of protection provided by Docker's default profile | Use seccomp, Landlock, a non-root user, and a read-only root filesystem |
| A changed manifest is reapplied during the five minutes that a completed Job remains | Only the Job fails with an error because it is immutable | Changes to the other resources still apply |
| The CA is rotated with 48 hours or less left on the server certificate | Rotation skips the wait, so evidence retrieval can fail until the main Pod reloads the new CA | The notification reports the retrieval failure |

## Verification method

Unit tests check container identification and the conditions for accepting evidence. Tests on local k3d and on the validation host cover installation through notification.

| What to verify | Method |
| --- | --- |
| Container identification | Compare container IDs and Pod UIDs obtained from the cgroup hierarchy with the values in the Kubernetes API |
| Evidence retrieval and storage | Check that the main Pod fetches evidence from each node's relay and stores it by Node UID |
| Usage assessment | Check observed package use and the usage labels and Sensor status in notifications |
| Installation and migration from the previous procedure | Try a fresh installation, reapply the same manifest, and apply it to an environment installed using the previous procedure |
| Certificate renewal | Vary the renewal conditions in unit tests and check a scheduled CronJob run on the validation host |

### Test environment

The two environments used different cgroup v2 drivers and AppArmor settings.

| Item | Local k3d | Validation host |
| --- | --- | --- |
| Configuration | 2 nodes | 1 node |
| Kubernetes | K3s v1.31.5 | K3s v1.36.5 |
| OS and kernel | WSL2, Linux 6.18 | Ubuntu 26.04, Linux 7.0 |
| containerd | 1.7.23 | 2.3.4 |
| cgroup v2 driver | cgroupfs | systemd |
| AppArmor | Absent | Enabled |
| CPU | x86_64 | x86_64 |

### Unit tests

- Resolve PIDs from cgroup process lists and check how discovery handles misleading cgroup names below a container, unreadable lists, a PID in multiple lists, duplicate container IDs, and scan limits
- Check that the Sensor uses new cgroup notifications to identify containers only after establishing the starting point of their paths
- Test the relay's token validation and rotation, concurrency limits, and TLS, and check that it never returns invalid files or files still being written
- Check that the main Pod fetches evidence from the relay, validates its source and contents, and stores evidence that meets the ordering conditions
- Test initial certificate and token creation, renewal that preserves the CA and token, migration from an environment without a CA, uninterrupted CA rotation, and retries after conflicting updates

### Tests on running clusters

- On both k3d nodes, check Sensor startup and self-checks, match container IDs and Pod UIDs against the API, and verify relay retrieval, storage, and notification
- Replace the Sensor and relay on k3d and check evidence acceptance in the next cycle, then recreate the observed containers and check events immediately after startup
- On k3d, test a fresh installation, reapplication of the same manifest, migration from the previous procedure, and init container behavior with an existing evidence directory
- On the validation host with the systemd driver and AppArmor enabled, check Sensor startup, matching against the API, evidence acceptance by the main Pod, migration from the previous procedure, and scheduled CronJob execution

## Verification results

### Local k3d {#k3d-results}

The main Pod fetched and stored evidence from both nodes and reported package usage in notifications. The results cover observation through notification and the behavior after container replacement.

| What we verified | Result |
| --- | --- |
| Sensor startup and self-checks | The Sensor started on both nodes and passed checks for preventing privilege gain, restricting memory dumps, seccomp, Landlock, and eBPF |
| Container identification | The container IDs and Pod UIDs recorded by the Sensor matched the Kubernetes API |
| The Sensor's own container | The Sensor excluded its own container from observation |
| Package usage | In a Pod running `nginx:1.30-alpine`, the Sensor recorded the packages that supplied the running executables and the programs executed immediately after startup |
| Retrieval from the relay | With TLS, token authentication, and NetworkPolicy in place, the main Pod fetched evidence from the relay on each node |
| Storage | The main Pod stored evidence in a separate directory for each node on its volume |
| Notifications | Package usage showed all three states: in use, not observed, and unavailable |
| Sensor and relay replacement | In the next cycle, the main Pod accepted evidence from both nodes as current, and the notification showed Sensor status `ok` |
| Recreating the observed containers | In both trials, the Sensor recorded startup events without loss on both nodes |

Installation tests covered different initial conditions and ways of applying the manifest.

| What we verified | Result |
| --- | --- |
| Installation without existing namespaces, Secrets, or node evidence directories | The Job created the Secrets, the Sensor and relay Pods reached `Running` within seconds, and the notification showed Sensor status `ok` |
| Reapplying the same manifest | The Job made no changes |
| Migration from the previous procedure | The main Pod received both the old and new CA certificates, and the notification showed Sensor status `ok` |
| Existing evidence directories | The init container succeeded with owner and mode `65532:65532` and `0750`, and with `root:root` and `0755` |
| Applying the manifest from the published URL | The Job completed, and the Sensor and relay Pods reached `Running` on both nodes |

### Validation host {#host-results}

We tested the combination of the cgroup v2 systemd driver, AppArmor enabled, and containerd 2.3.4 only on the validation host.

- The Sensor started, both evidence and event status were `ok`, and all self-checks for preventing privilege gain, restricting memory dumps, and seccomp passed
- The container IDs and Pod UIDs recorded by the Sensor matched the Kubernetes API for all three Pods checked
- The Sensor missed 10 events immediately after the first startup and two immediately after startup with the changed manifest, leaving the affected container records incomplete
- The main Pod accepted evidence from the relay without warnings, saved it to its volume, and sent the notification for that cycle without errors
- Applying one manifest to an environment installed using the previous procedure completed the Job and preserved the existing server certificate and token
- During migration, the init container accepted the existing evidence directory with its owner and mode already set correctly, and the Sensor ran with `RuntimeDefault` seccomp
- The scheduled CronJob run succeeded, and the Sensor and relay Pods ran for 47 hours after the manifest change without restarting

## Unverified areas and next steps

- Verify operation on arm64 and on IPv6 clusters
- Verify operation on a cluster with multiple physical nodes, since the only multi-node tests used k3d nodes that share a kernel
- Check how the main Pod handles saved evidence when a node is recreated
- Measure the load from Sensor cgroup scans and evidence retrieval by the main Pod on clusters with many Pods or events

## Update history

### December 13, 2026

- Design and implementation
- Verification on k3d and the validation host

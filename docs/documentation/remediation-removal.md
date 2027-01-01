---
description: "Review apk removal PR targets, prerequisites, and settings in KestreLynx, what to check before merging, and how later scans affect notifications."
---

# Package removal pull requests

!!! warning "Experimental feature"

    Package removal PRs are an experimental feature. Their configuration, notifications, and PR formats may change.

KestreLynx can open a pull request that adds instructions to a Dockerfile to remove vulnerable apk packages whose use the Sensor did not observe during the observation period (`not_observed`).
Package removal pull requests are disabled by default.

## What the pull request proposes {#removal-overview}

The PR only appends instructions to the end of the target build stage in the Dockerfile. It preserves the existing lines.

In this fictional example, `apk add` keeps `ca-certificates-bundle`, which contains only data. After removing `apk-tools`, the last instruction restores the `node` user.

```dockerfile
USER 0
RUN /sbin/apk add --no-network ca-certificates-bundle && /sbin/apk del --no-network apk-tools
USER node
```

When proposing a removal, KestreLynx handles findings and the Dockerfile as follows.

- It considers vulnerable packages whether or not a fixed version is available.
- Proposing a removal does not change vulnerability priority or the decision to mute a notification.
- KestreLynx neither builds an image from the changed Dockerfile nor starts that image.

## Supported images and requirements {#removal-requirements}

Before enabling package removal PRs, check the image and environment requirements.

| Condition | Requirement |
| --- | --- |
| Image OS | The image must use apk and have a Trivy OS family of `alpine`, `wolfi`, or `chainguard` (Debian, Ubuntu, and RHEL-family images are outside this scope). |
| Sensor | Install the Sensor following the instructions for [Docker](getting-started-docker.md#docker-runtime), [Docker Compose](getting-started-compose.md#compose-runtime), or [Kubernetes](getting-started-kubernetes.md#kubernetes-runtime) and set `runtime.enabled: true`. |
| Remediation PRs | Enable remediation PRs (register a GitHub App and omit `remediation.pull_requests.enabled`, or set it to `true`) and make sure KestreLynx can determine the workload’s Dockerfile [automatically](remediation-setup.md#automatic-targets) or through a [manual mapping](remediation-setup.md#map-source). |
| Kubernetes | Complete the same [work Pod setup](remediation-setup-work-pods.md#kubernetes-language-updates) used for language package updates. |

## Enable package removal {#enable-removal}

Follow the “Enabling package removal pull requests” section of the setup guide for [Docker](getting-started-docker.md#docker-removal), [Docker Compose](getting-started-compose.md#compose-removal), or [Kubernetes](getting-started-kubernetes.md#kubernetes-removal).

### Values for the `work-offline/` manifests {#work-offline-values}

If you changed values in `deploy/kubernetes/work/` when [preparing the work Pod manifests](remediation-setup-work-pods.md#work-pod-manifests), use the following values for the same keys in the files of the same name in `work-offline/`.

| Value changed in `work/` | Value to use in `work-offline/` |
| --- | --- |
| Work namespace name | New name with `-offline` appended (63 characters maximum in total) |
| Work ServiceAccount name and PriorityClass name | Same names as in `work/` |
| Main KestreLynx Pod's ServiceAccount name and namespace, `data.receiverRepository`, `data.arch` | Same values as in `work/` |
| `data.workRepositories` (when using a mirror via `remediation.worker.registry`) | Value of `remediation.worker.registry` followed by `/library/alpine` |

Keep `metadata.name` in `51-validatingadmissionpolicybinding.yaml` set to `kestrelynx-work-offline`.
The simulation Pods reuse the resources created by `20-priorityclass.yaml` and `50-validatingadmissionpolicy.yaml` in `work/`, and `spec.egress` in `work-offline/40-networkpolicy.yaml` stays an empty list (`[]`).

## Settings {#removal-settings}

Use `remediation.package_removal` to enable removal PRs, set the observation period, and specify packages to keep.

| Option | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Enable package removal PRs. |
| `observation_days` | `7` | Set the minimum observation period from each container's startup to an integer from 1 to 90 days. |
| `keep` | `[]` | List up to 256 distinct apk package names to exclude from removal. |

For example, to keep `curl` for operational use, add it to `keep`.

```yaml
remediation:
  package_removal:
    enabled: true
    keep:
      - curl
```

## Checks before merging {#removal-before-merge}

KestreLynx checks the Sensor's observation records and uses apk to simulate removal using only the target image's package records, without starting the image.

Before merging, check the change described in the PR.

- Build the image and start it the same way you start the live workload.
- Check that none of your operating procedures use a command from any package the PR removes.

When deciding whether to merge, account for the following uses and effects that KestreLynx does not verify.

- Reads of data files or scripts read by a shell.
- Work that runs only outside the observation period, such as a monthly job or manual incident response.
- Commands people run inside a container, for example with `docker exec`.
- The removal result if the base image changes before the rebuild.
- Changes to users or files made by scripts that run when a package is removed.

See [Package removal pull requests](remediation-pr-results.md#removal-pull-requests) for the checks recorded in the PR.

## What happens after the PR is opened {#removal-after-pr}

KestreLynx follows up according to the PR state and the images running in the affected workloads.

| Situation | What KestreLynx does |
| --- | --- |
| The PR is open. | At each scan it checks the proposal again and adds a comment if, for example, the Sensor observes use of a package the PR removes, without automatically closing or rewriting the PR. |
| The PR was closed without merging. | It does not open another PR for the same change, so add a package name to `keep` to exclude it from future proposals as well. |
| The PR was merged. | The notification lists the PR under “Rebuild” while the original image is still running. |
| The rebuilt images are running. | The PR item disappears from notifications once KestreLynx confirms that every affected image removed and kept the expected packages and that the findings for the removed packages have cleared. |

For details, see [Reading notifications](remediation-results.md), [How package removals are selected](remediation-removal-logic.md#removal-candidate-conditions), [Package removal reason codes](remediation-removal-reason-codes.md#removal-reason-codes), and [Webhook package removal items](webhook-remediation-removal-reference.md#removal-items).

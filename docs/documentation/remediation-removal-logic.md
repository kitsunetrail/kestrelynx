---
title: How package removals are selected
description: "Learn how KestreLynx uses Sensor observations and apk records to select packages for removal, checks the Dockerfile change, and rechecks removal pull requests."
---

# How package removals are selected

KestreLynx uses Sensor observations and records from running images to decide which packages to propose for removal. See [Package removal pull requests](remediation-removal.md#removal-overview) for how to enable removal and handle a PR.

## Processing flow

Each scan checks a possible removal in the following order.

1. Group the running images mapped to the same build stage of the same Dockerfile.
2. Check the observation conditions for every container running each image.
3. Read each image’s installed package records and the list of requirements apk is to retain (`world`).
4. Identify the packages that must stay and select packages for removal.
5. Simulate the change with apk to check the names and versions of all packages it would remove.
6. Prepare the Dockerfile instructions that agree across all images and open a PR if the PR creation conditions are met.

## How running images are grouped {#removal-unit}

KestreLynx groups workloads by repository, base branch, Dockerfile path, and target build stage. The stage comes from `target` in the Dockerfile mapping or `build.target` in Compose. If omitted, it defaults to the last stage.

The following conditions prevent KestreLynx from treating the target stage independently of other workloads or stages.

- Another stage uses the target as its `FROM` base or takes files from it (`removal_stage_shared`).
- Workloads mapped to different build stages run the same underlying image, even under different tags (`removal_image_shared`).
- Another workload mapped to the same source could use the target stage, and its build stage cannot be confirmed (`removal_mapping_unconfirmed`).

## Candidate conditions {#removal-candidate-conditions}

KestreLynx checks the running images, source, and findings for each target stage.

| Condition | Reason code when unmet |
| --- | --- |
| Every running image was scanned and its identity was confirmed. | `removal_not_applicable` |
| The scan reports Alpine, Wolfi, or Chainguard as the OS. | `removal_not_applicable` |
| The image configuration can be read within the size limit. | `removal_config_incomplete` |
| The Dockerfile can be retrieved and parsed, and the target stage identified. | `dockerfile_file_not_found`, `dockerfile_invalid`, or another [source reason](remediation-image-reason-codes.md#source-reasons). |
| The observation records establish whether any OS package with a finding is `not_observed`. | `removal_usage_unavailable` |
| At least one `not_observed` OS package with a finding can be removed while preserving the packages that must stay. | `removal_nothing_removable` |
| All images agree on the names passed to apk, the names and versions removed, and the instructions and their insertion point. | `removal_images_differ` |

KestreLynx considers all findings within `scan.severity` that identify an OS package by name and installed version. A finding is eligible whether or not a fixed version is available.

## Observation requirements {#removal-observation}

`not_observed` means the Sensor did not observe use during the observation period. Each container running the image must meet the following conditions.

| Condition | Handling and reason code when unmet |
| --- | --- |
| No container is excluded from observation by a label. | No candidate (`removal_container_excluded`). |
| Every container has a usable observation record. | No candidate (`removal_usage_unavailable`). |
| Every container has been observed since startup. | Manual handling requires recreating the affected container while the Sensor is running (`removal_startup_not_observed`). |
| Every container has been observed for at least `remediation.package_removal.observation_days`. | The decision is deferred until continued observation reaches the required duration (`removal_observation_short`). |
| Every package observed in use is present in the image records at the observed version. | No candidate (`removal_container_db_differs`). |

A startup script can run a program only once, as the container starts. Observation that begins later misses that use.

For each container, KestreLynx counts elapsed 24-hour periods up to the time of the check, starting from the later of the start of the current Sensor record and the container’s start time.

## Packages that stay {#removal-kept-packages}

A package whose use was not observed can still be needed by a dependency or startup command. KestreLynx keeps the following packages.

| Packages kept | Reason |
| --- | --- |
| Packages observed in use in any container, and their dependencies | Removing them would take files away from an observed operation. |
| Packages that hold only data | Reads are unobserved, so any names needed to keep data packages that would otherwise be removed are passed to `apk add` first. |
| Packages that provide `sh` or hold `/bin/sh` | The image keeps its shell. |
| Owners of files named by startup settings | Files used by `ENTRYPOINT`, `CMD`, and `HEALTHCHECK`, or by Kubernetes `command`, `args`, exec probes, and exec lifecycle hooks, must stay. |
| Packages named in `remediation.package_removal.keep` | The operator has explicitly selected them to stay. |

For `apk del`, KestreLynx selects packages listed in `world` by name alone or with an exact version. It follows the dependencies that would also be removed and selects a combination that removes packages with findings while preserving the packages that must stay.

If no package with a finding can be removed this way, there is no candidate (`removal_nothing_removable`).

## Dockerfile change {#removal-dockerfile-change}

This fictional example keeps `ca-certificates-bundle` and removes `apk-tools`.

```dockerfile
RUN /sbin/apk add --no-network ca-certificates-bundle && /sbin/apk del --no-network apk-tools
```

The end of the target stage and its effective user determine how KestreLynx adds the instructions.

- Append the instructions immediately before the next `FROM` or at the end of the file, preserving existing lines.
- Include only the deletion command in `RUN` if no package needs to be passed to `apk add`.
- If the final `USER` is non-root, matches the image configuration, and can be restored exactly, insert `USER 0` before `RUN` and restore the original `USER` afterward.

The following conditions prevent KestreLynx from confirming the edit.

- A `SHELL` instruction or an image shell setting changes how `RUN` executes (`removal_dockerfile_shell`).
- The target stage or a stage it inherits from contains `ONBUILD` (`removal_dockerfile_onbuild`).
- A `VOLUME` covers the package records or a file affected by removal, or its location cannot be determined (`removal_dockerfile_volume`).
- The original user cannot be restored after `RUN` (`removal_user_unresolved`).
- The target stage already contains an instruction deleting one of the same packages (`removal_already_in_source`).

## Simulation with apk {#removal-simulation}

KestreLynx passes only the `installed` and `world` records from the target image to the work container without starting the target image.

The following table shows where apk uses those records to simulate the removal.

| Runtime environment | Where the simulation runs |
| --- | --- |
| Docker | A work container without network access |
| Kubernetes | A work Pod in a separate namespace with network traffic blocked |

The simulation uses apk series 2 or 3 to match the target image.

A candidate must pass the following checks. A result that disagrees with the prediction gives `removal_simulation_mismatch`.

- Simulating `apk add` for packages that must stay leaves the installed packages unchanged.
- Simulating `apk del` removes every predicted name and version exactly once and performs no other operation.

## PR management {#removal-pr-management}

In addition to the [usual PR management rules](remediation-pr-logic.md#pr-management), KestreLynx rechecks removal PRs it created and recorded and that nobody has modified.

The following table shows how KestreLynx handles each result when it rechecks an open PR against the running images using the original names passed to apk.

| Open PR recheck result | KestreLynx action |
| --- | --- |
| A container was observed using a package the PR would remove. | Comment on the PR with the names observed in use. |
| The removal no longer meets the conditions it met when the PR was opened (for example, a package the PR would remove was added to `remediation.package_removal.keep`). | Comment on the PR with the reason. |
| Repeating the calculation on the current running images gives a different list of packages to remove or different Dockerfile instructions from those in the PR. | Comment on the PR with the differences in instructions or packages. |
| The removal is the same. | Leave the PR open without a new comment. |
| The removal could not be checked. | Leave the decision for a later scan without a new comment. |

In public repositories, PR comments give only the reason code when the removal conditions are no longer met.
As in private repositories, the comments list the names of packages observed in use and show what KestreLynx would now propose.

A recheck comment leaves the PR open and preserves its description. KestreLynx comments only once on the same result.

For a merged PR, scan notifications show whether the removal has reached the running images.

| Merged PR state | Display |
| --- | --- |
| An image on which the PR was based is still running. | The “Rebuild” section lists the PR as waiting for a rebuild. |
| A newer image still has a targeted package or finding, or lacks a package to be kept or its `world` entry. | The “Needs another look” section lists the discrepancies. |
| All running images are newer and the removal and retention requirements are confirmed. | The recheck entry for this PR disappears. |
| The running images could not be checked. | The “Rebuild” section identifies the PR whose deployment could not be confirmed. |

KestreLynx replaces an older removal PR with a new PR for the same stage when all the following conditions hold.

- Nobody has modified the original PR.
- The current recheck confirms the same removal as the original PR.
- The new candidate removes every package the original PR would remove plus at least one more.
- The new candidate covers every finding the original PR was expected to clear.

A closed PR is not proposed again for the same stage and the same names passed to `apk del` and `apk add`.

Removal PRs count toward `remediation.limits.new_prs_per_cycle` and `remediation.limits.open_prs` together with other remediation PRs.

## Limitations

The following limits apply to what KestreLynx can verify.

- KestreLynx does not build the changed Dockerfile or check that the image starts and works.
- The Sensor cannot observe reads of data files or scripts read by a shell.
- Observation cannot establish which packages are needed by work that runs only outside the observation period.
- If a Kubernetes container uses `envFrom` and the Pod’s `env` omits required explicit values such as `PATH`, KestreLynx cannot resolve its startup settings or propose a removal (`removal_startup_unresolved`).
- Language packages and OS packages managed by tools other than apk are outside the scope of removal.

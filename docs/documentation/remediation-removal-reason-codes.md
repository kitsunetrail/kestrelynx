---
title: Package removal reason codes
description: "Look up KestreLynx package removal reason codes in notifications and webhooks, from Sensor observation and apk simulation to checks on open pull requests."
---

# Package removal reason codes

Use this page to look up a package removal reason in KestreLynx notifications or webhooks and see what you can check. For the order in which KestreLynx evaluates a candidate, see [How package removals are selected](remediation-removal-logic.md#removal-unit).

## Reason codes {#removal-reason-codes}

### Observation

These codes indicate whether observation covered container startup and whether the observed packages can be used to assess a removal.

| Code | Meaning | What to do |
| --- | --- | --- |
| `removal_container_excluded` | A label excludes a container running the image from observation. | Check whether the container should be included in observation. |
| `removal_usage_unavailable` | Usage cannot be determined for a container, a package, or a package that depends on it. | Check the Sensor and its observation records on [Docker](runtime-usage.md) or [Kubernetes](runtime-usage-kubernetes.md). |
| `removal_startup_not_observed` | A container was not observed from startup. | Recreate the affected container while the Sensor is running. |
| `removal_observation_short` | At least one container has not reached the required observation period. | Continue observing the container that needs more time. |
| `removal_container_db_differs` | A package observed in use is absent from the image records at the observed version. | Check for packages added or changed after the container started. |

### Images and package records

These codes describe whether KestreLynx could identify the running images and read their installed packages and dependencies from the apk records.

| Code | Meaning | What to do |
| --- | --- | --- |
| `removal_not_applicable` | The image could not be scanned or identified, or its OS is outside the supported apk families. | Check the OS in the scan and the identity of the running image. |
| `removal_config_incomplete` | The image configuration exceeded the read limit. | — |
| `removal_db_unreadable` | The image’s package records could not be read or parsed. | Check image retrieval and the contents of `installed` and `world`. |
| `removal_world_unsupported` | An entry in `world` excludes a package. | Check the exclusion in `world`. |
| `removal_db_inconsistent` | The `world` requirements, installed packages, and dependency records do not describe a consistent installation. | Compare the `world` requirements with the installed packages. |
| `removal_db_unsupported` | The package records contain an unsupported conditional installation rule. | — |
| `removal_images_differ` | Images for the same stage give different removal results or Dockerfile edits. | Compare the image versions and package records across workloads. |

### Selecting packages for removal

These codes explain why no combination could be selected or why an individual package with a finding stays.

| Code | Meaning | What to do |
| --- | --- | --- |
| `removal_startup_unresolved` | The container’s startup settings could not be traced to the files they use. | Check the startup command, environment variables, working directory, and health checks. |
| `removal_provider_ambiguous` | Multiple packages satisfy a dependency of the proposed removal, so the required provider is uncertain. | — |
| `removal_nothing_removable` | No package with a finding can be removed while preserving the packages that must stay. | — |
| `removal_too_many_packages` | The package combinations or the number of names for a command exceeded a selection limit. | — |
| `removal_selection_too_costly` | Computing the removal from the dependency graph exceeded the work limit. | — |
| `removal_needed_by_in_use` | A package observed in use needs this package. | — |
| `removal_needed_by_kept` | This package meets a retention condition itself or is needed by a package that stays. | — |
| `removal_data_only` | The package was retained because it holds only data, whose use cannot be observed. | — |
| `removal_would_remove_kept` | Removing this package would also remove a package that must stay. | — |

### Dockerfile

These codes concern source mappings, relationships between stages, and whether the removal instructions can run at the intended location.

| Code | Meaning | What to do |
| --- | --- | --- |
| `removal_mapping_unconfirmed` | The target stage of a workload mapped to the same source cannot be established. | Compare the Dockerfile paths and targets in the mappings and Compose build settings. |
| `removal_image_shared` | Workloads with different target stages run the same underlying image. | Check the image identity and the mapping for each workload. |
| `removal_stage_shared` | Another stage inherits from the target stage or could take files from it. | Check `FROM` and instructions that take files from other stages. |
| `removal_dockerfile_shell` | A stage’s `SHELL` instruction or the image shell setting changes how `RUN` executes. | Check the shell configured for `RUN`. |
| `removal_dockerfile_onbuild` | The target stage or a stage it inherits from contains `ONBUILD`. | Check the `ONBUILD` instructions in those stages. |
| `removal_dockerfile_volume` | A volume covers an affected path, or its location cannot be established. | Check the volume declarations in the Dockerfile and image. |
| `removal_dockerfile_unterminated` | The Dockerfile ends partway through an instruction. | Check the final instruction and its line continuation. |
| `removal_user_unresolved` | The stage’s effective user cannot be restored after the removal. | Compare the last `USER` with the user configured in the running image. |
| `removal_already_in_source` | The stage already has an instruction deleting one of the same packages. | Compare the existing instruction with the packages still present in the running image. |
| `removal_no_apk` | The executable apk path or the `sh` needed by `RUN` could not be confirmed in the image. | Check `apk-tools` and `/bin/sh` in the image. |
| `removal_dockerfile_unsupported` | KestreLynx cannot establish how Docker would interpret part of the file. | Check the Dockerfile syntax identified in the details. |

### Simulation with apk

These codes indicate whether apk ran in the work container and confirmed the predicted removal.

| Code | Meaning | What to do |
| --- | --- | --- |
| `removal_apk_series_unsupported` | No work image could be selected for the image’s apk series. | Check the `apk-tools` version in the image. |
| `removal_simulation_failed` | The apk simulation could not be run. | Check the execution result for the work container or work Pod. |
| `removal_simulation_mismatch` | The apk output did not confirm that exactly the predicted removal would take place. | — |

### PR rechecks

These codes explain what changed when an existing PR was checked against running images or why a new removal PR could not be opened.

| Code | Meaning | What to do |
| --- | --- | --- |
| `removal_awaiting_rebuild` | A merged base-image update has not reached the running images. | Build and deploy the image with the merged base-image update. |
| `removal_kept_by_config` | A name the PR would remove is now listed in `keep`. | Compare `remediation.package_removal.keep` with the PR’s removal list. |
| `removal_world_changed` | The installed packages or `world` entries no longer fit the PR’s removal and retention instructions. | Compare the names passed to apk in the PR with the current `installed` and `world` records. |
| `removal_selection_changed` | Current findings, usage, or dependencies no longer support the original selection. | Check the PR comment for the packages whose handling changed. |
| `removal_stage_unknown` | The PR’s target stage cannot be identified in the current Dockerfile. | Compare the PR target with the current stage names and positions. |
| `removal_open_pr_differs` | An open removal PR for the same Dockerfile cannot be replaced. | Review the existing PR against the [PR management rules](remediation-removal-logic.md#removal-pr-management). |
| `removal_set_too_large` | The removal exceeds the amount that can be recorded in the PR description. | — |

---
title: Webhook package removal items
description: "Read apk package removal candidates for each Dockerfile build stage in the KestreLynx webhook and interpret the results of checks on open and merged PRs."
---

# Webhook package removal items

In the KestreLynx webhook, each `remediation.removal_items[]` entry contains the apk package removal candidates and the results of checks on removal PRs for one Dockerfile build target stage.
The webhook omits the entire `removal_items` array when there are no entries.

## Item fields {#removal-items}

This excerpt shows a PR candidate to remove packages for which the Sensor did not observe use during the observation period. The example values are fictional.

```json
{
  "key": "removal:ex/app@main:Dockerfile#stages[0]:runtime",
  "workloads": ["compose/shop/web"],
  "category": "pr_candidate",
  "source": {"repository": "ex/app", "base_branch": "main", "path": "Dockerfile", "stage": 0, "stage_name": "runtime"},
  "target": "runtime",
  "observation_days": 7,
  "remove": ["example-tool"],
  "removed": [
    {"name": "example-lib", "version": "2.0-r0"},
    {"name": "example-tool", "version": "1.0-r0"}
  ],
  "targets": [{"name": "example-lib", "version": "2.0-r0"}],
  "findings": [{
    "vuln_id": "CVE-2031-12345",
    "package": {"ecosystem": "alpine", "class": "os", "name": "example-lib"},
    "version": "2.0-r0",
    "severity": "HIGH"
  }],
  "added": ["RUN /sbin/apk del --no-network example-tool"],
  "line": 8,
  "runtime": "apk3",
  "build_verified": false
}
```

Each element of `removal_items[]` has the following fields. The last column follows the conventions in [Report fields](webhook-reference.md#report-fields).

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `key` | string | Key identifying the build target stage in the remediation plan | — |
| `workloads` | array of strings | Target workload keys | `[]` |
| `category` | string | [Plan category](remediation-reason-codes.md#category-values) for the removal candidate | — |
| `reason` | string | [Removal reason code](remediation-removal-reason-codes.md#removal-reason-codes) or [shared reason code](remediation-reason-codes.md#reason-codes) explaining the category | omitted |
| `detail` | string | Additional explanation of the category or reason | omitted |
| `source` | object | Information identifying the Dockerfile and build target stage | — |
| `target` | string | Stage name specified as the build target | omitted |
| `images` | array of objects | Running images considered for this stage | omitted |
| `observation_days` | integer | Required Sensor observation period in days for each container | — |
| `remove` | array of strings | Package names passed to `apk del` | omitted |
| `keep` | array of strings | Package names passed to `apk add` first so they stay installed | omitted |
| `removed` | array of objects | All packages removed in the apk simulation, including dependencies | omitted |
| `targets` | array of objects | Packages in `removed[]` with a vulnerability reported in a target running image | omitted |
| `findings` | array of objects | Findings from scans of the running images for packages in `removed[]` | omitted |
| `skipped` | array of objects | Vulnerable packages kept despite the Sensor observing no use during the observation period | omitted |
| `skipped_more` | boolean | `true` when additional entries were left out of `skipped[]` | omitted when `false` |
| `added` | array of strings | Dockerfile instructions to append to the build target stage, one per line | omitted |
| `line` | integer | One-based Dockerfile line number where the first line of `added[]` is inserted | omitted when `0` |
| `apk_version` | string | Version information reported by the apk used for the simulation | omitted |
| `runtime` | string | Identifier of the work image used for the simulation (`apk2` or `apk3`) | omitted |
| `build_verified` | boolean | Always `false` because KestreLynx neither builds nor starts the edited image | `false` |
| `checks` | array of objects | [Results of checks on removal PRs](#removal-checks) for the same stage | omitted |

### Source information

Within `source`, the repository, branch, and path identify the Dockerfile, and `stage` identifies the build target stage within it.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `repository` | string | Repository containing the Dockerfile, in `owner/repository` format | — |
| `base_branch` | string | Base branch from which the Dockerfile is read | — |
| `commit_sha` | string | Commit SHA confirmed on the base branch | omitted |
| `path` | string | Dockerfile path relative to the repository root | — |
| `origin` | string | [Source of the information](webhook-remediation-dockerfile-reference.md#dockerfile-source-fields) used to locate the Dockerfile | omitted |
| `automatic` | boolean | [Whether KestreLynx automatically selected all mappings](webhook-remediation-dockerfile-reference.md#dockerfile-source-fields) for this Dockerfile | omitted when `false` |
| `compose_path` | string | Repository-relative path of the Compose file used to locate the Dockerfile | omitted |
| `files` | array of objects | [Source files](webhook-remediation-dockerfile-reference.md#dockerfile-source-file-fields) read | omitted |
| `stage` | integer | Zero-based index of the build target stage | omitted when not identified |
| `stage_name` | string | `AS` name of the build target stage | omitted |

### Running images and containers

Each element of `images[]` identifies a running image and the apk records used to assess it.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `image` | object | [Image information](webhook-remediation-reference.md#remediation-image-state) identifying the running image and its reference | — |
| `containers` | array of objects | Containers running this image that are included in observation | omitted |
| `installed_sha256` | string | SHA-256 digest of the apk installed package database | omitted |
| `world_sha256` | string | SHA-256 digest of the apk `world` file listing explicitly requested packages | omitted |

Each element of `images[].containers[]` identifies a container and records when the Sensor began observing it.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `id` | string | Container ID reported by the container runtime | omitted |
| `name` | string | Container name | — |
| `observed_since` | string | Start of the observation period, using the later of the start of the Sensor record and the container start time | `0001-01-01T00:00:00Z` |
| `generation_since` | string | Time when the Sensor started its record for this run of the container | `0001-01-01T00:00:00Z` |
| `started_at` | string | Container start time reported by the runtime | `0001-01-01T00:00:00Z` |
| `init_pid` | integer | Host PID of the container's initial process | omitted when `0` |
| `init_starttime` | integer | Start time of the initial process in clock ticks since host boot | omitted when `0` |
| `since_start` | boolean | Whether the Sensor observed processes from the start of the container | `false` |

### Packages removed and their findings

Entries in `removed[]` and `targets[]` identify packages and their versions with the following fields.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `name` | string | Package name | — |
| `version` | string | Version installed in the running image | — |

Each element of `findings[]` identifies a vulnerability reported for a package being removed and indicates whether the same vulnerability would remain.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `vuln_id` | string | Vulnerability ID | — |
| `package` | object | Package for which the finding was reported | — |
| `package.ecosystem` | string | Package ecosystem identified by the scan | `""` |
| `package.class` | string | `os` for an OS package | — |
| `package.name` | string | Name of the package with the finding | — |
| `version` | string | Installed version for which the vulnerability was reported | — |
| `severity` | string | Reported severity | omitted |
| `remains` | boolean | `true` when the same running image also has a finding with this vulnerability ID for a package that stays | omitted when `false` |
| `entities` | array of strings | The `image.ref` and `image.entity` of each image with the finding, joined by a vertical bar | omitted |

### Packages skipped

Each element of `skipped[]` identifies a package that stays and gives the reason for keeping it.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `name` | string | Name of the package that stays | — |
| `version` | string | Version installed in the running image | — |
| `reason` | string | [Reason code](remediation-removal-reason-codes.md#removal-reason-codes) explaining why removal was skipped | — |
| `by` | array of strings | Names of `world` entries that need this package, or of packages that must stay but would be removed with it | omitted |

## Results of checks on removal PRs {#removal-checks}

Each element of `checks[]` is the result of checking one removal PR against the images currently running. Use `source.repository` and `number` to identify the PR.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `number` | integer | Removal PR number | — |
| `url` | string | Removal PR URL | omitted |
| `state` | string | State of the PR being checked (`open` or `merged`) | — |
| `outcome` | string | Result of the check | — |
| `reason` | string | [Removal reason code](remediation-removal-reason-codes.md#removal-reason-codes) or [shared reason code](remediation-reason-codes.md#reason-codes) explaining the result | omitted |
| `detail` | string | Additional explanation of the result | omitted |
| `in_use` | array of strings | Names of packages the PR removes that the Sensor observed a container using | omitted |
| `now_added` | array of strings | Dockerfile instructions the current simulation would add when the result differs from the PR | omitted |
| `now_purged` | array of strings | Names of packages the current simulation removes in addition to those listed in the PR | omitted |
| `no_longer_purged` | array of strings | Names of packages listed for removal in the PR that stay in the current simulation | omitted |
| `left` | array of objects | `name` and `version` of packages listed for removal that remain in a newer image | omitted |
| `left_findings` | array of strings | PR findings still reported in a newer image, in `vulnerability ID (package name)` format | omitted |
| `missing` | array of strings | Names of packages the PR keeps that are absent from a newer image or its `world` file | omitted |
| `mismatches` | array of objects | Differences from the PR for each newer image | omitted |
| `removed` | array of objects | `name` and `version` of packages recorded for removal in the PR | omitted |
| `entities` | array of strings | `image.entity` values of the running images used to confirm the original proposal | omitted |
| `noted` | boolean | `true` when KestreLynx has commented on the PR about this or an earlier check | omitted when `false` |

For an open PR, `outcome` indicates whether the same removal can still be proposed. For a merged PR, it indicates whether the running images reflect the proposal.

| Value | Meaning |
| --- | --- |
| `in_use` | The Sensor observed a container using a package the open PR removes. |
| `premise_broken` | The settings, source, running images, or observations show why the removal in the open PR can no longer be proposed. |
| `not_checked` | The available information was insufficient to finish checking the open PR. |
| `differs` | The instructions to add or the package names to remove now differ from the open PR. |
| `same` | The instructions to add and the package names to remove still match the open PR. |
| `merged_not_checked` | The check could not establish whether the running images reflect the merged PR. |
| `merged_awaiting_rebuild` | An image used to confirm the original proposal is still running after the merge. |
| `merged_mismatch` | A newer image retains a targeted package or finding, or lacks a package the PR keeps or its `world` entry. |
| `merged_applied` | Every target image is newer, the targeted packages and findings are gone, and every package the PR keeps is installed and listed in `world`. |

### Differences by image

Each element of `checks[].mismatches[]` identifies an image that differs from the merged PR and describes the differences found in that image.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `entity` | string | `image.entity` of the running image with the mismatch | — |
| `left` | array of objects | `name` and `version` of packages listed for removal that are still installed | omitted |
| `not_kept` | array of objects | `name` and `version` of packages the PR keeps that are installed but absent from `world` | omitted |
| `findings` | array of objects | `name` and `version` of packages for which a targeted finding is still reported | omitted |
| `missing` | array of strings | Names of packages the PR keeps that are absent from the image or its `world` file | omitted |

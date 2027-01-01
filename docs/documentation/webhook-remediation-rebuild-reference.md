---
title: Webhook rebuild fields
description: "Use rebuilds and rebuild_problems in KestreLynx webhooks to check GitHub Actions start and run results, image replacement, and findings in running images."
---

# Webhook rebuild fields

This page describes the start results, run results, and checks of the running images for CI rebuilds in `remediation` in the generic webhook.
See [Remediation plan overview](webhook-remediation-reference.md#remediation-overview) for the overall structure of the remediation plan.

See [Report fields](webhook-reference.md#report-fields) for how to read the tables.
Timestamps are in RFC 3339 format.

## Rebuild fields {#remediation-rebuild-fields}

The following direct-child fields of `remediation` show the start results and follow-up check results for CI rebuilds.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `rebuilds` | array of objects | Start results and follow-up check results for each target | omitted when empty |
| `rebuild_problems` | array of objects | [Problems that prevent rebuilds from starting](#rebuild-problem-fields) | omitted when empty |

The following structure shows the main fields, including those that may be omitted.

```text
remediation
├── dockerfile_items[]            Dockerfile items
├── rebuilds[]
│   ├── key                       Key identifying the target
│   ├── repository
│   ├── workflow
│   ├── base_branch
│   ├── items[]                   Items in the current plan
│   ├── status                    Start result
│   ├── reason
│   ├── detail
│   ├── record_id                 ID identifying the rebuild request
│   ├── requested_at
│   ├── request                   Rebuild request status
│   ├── plan_commit
│   ├── pairs[]                   Base digest or OS package and fixed version
│   ├── no_cache
│   ├── covered
│   ├── record_only
│   ├── workloads[]               Workloads targeted by the rebuild
│   │   ├── entities[]
│   │   └── findings[]
│   ├── run_id
│   ├── run_url
│   ├── run                       GitHub Actions run
│   ├── follow_up                 Check of the running images
│   │   ├── workloads[]
│   │   │   ├── images
│   │   │   ├── entities[]
│   │   │   ├── gone[]
│   │   │   ├── remaining[]
│   │   │   └── unverified[]
│   │   ├── closed
│   │   └── closed_at
│   └── progress                  Final check result and counts
└── rebuild_problems[]
    ├── reason
    └── detail
```

Even when `rebuilds[].status` is `triggered`, it is still unknown whether the run succeeded or the findings were resolved.
Check `run.state` for the run result and `follow_up` and `progress` for the check of the running images.

## Targets and start results {#rebuild-target-fields}

Each element of `rebuilds[]` represents the start result for one workflow in one repository on the specified branch.

Each element of `rebuilds[]` has the following fields for the target and start result.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `key` | string | Key identifying the target by repository, workflow, and branch | — |
| `repository` | string | Target GitHub repository in `owner/repository` format | — |
| `workflow` | string | Filename specified in `rebuild_workflow` in a manual mapping, or the filename of the build workflow KestreLynx found automatically | — |
| `base_branch` | string | Name of the branch on which to start the workflow | — |
| `items` | array of strings | List of `dockerfile_items[].key` values in the current plan corresponding to this result | omitted when empty |
| `status` | string | [Status value](remediation-reason-codes.md#rebuild-trigger-status) indicating the start result | — |
| `reason` | string | Reason code indicating why the workflow could not be started or explaining another start result, as described in [Reasons for CI rebuilds and follow-up checks](remediation-update-reason-codes.md#rebuild-reasons) | omitted |
| `detail` | string | Additional explanation of the start result or reason | omitted |

`key` uses the format `owner/repository:workflow-filename@branch-name`, with the repository name in lowercase.
Use `record_id` to distinguish different requests for the same target.

The values of `status` are as follows.

| Value | Meaning |
| --- | --- |
| `triggered` | GitHub accepted the rebuild request in the current or an earlier cycle |
| `unknown` | It is unknown whether the workflow started |
| `refused` | GitHub refused to start the workflow |
| `skipped` | KestreLynx did not start the workflow and will reconsider it in the next cycle |
| `deferred` | KestreLynx could not send the rebuild request and deferred it to the next cycle |
| `blocked` | KestreLynx could not use the rebuild records and did not start the workflow |

If the build workflow KestreLynx found is not [ready for rebuilds](remediation-setup-rebuild.md#check-rebuild-workflow), `status` is `skipped` and `reason` is `rebuild_no_dispatch_trigger`, `rebuild_no_cache_input`, or `rebuild_no_base_pull`.
KestreLynx skips this check for workflows specified in `rebuild_workflow` under `remediation.mappings`.

The webhook includes `deferred` results even when Slack or email does not show a line for the corresponding workflow.
See [Delivery conditions by destination](notification-conditions.md#remediation-destination-conditions) for notification delivery conditions.

## Rebuild requests and their scope {#rebuild-request-fields}

A rebuild request records the time of the request and the bases or OS packages for which findings are expected to disappear after a rebuild.

Each element of `rebuilds[]` has the following fields for the rebuild request and its scope.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `record_id` | string | ID identifying the rebuild request | omitted when there is no corresponding request |
| `requested_at` | string | Time recorded immediately before sending the rebuild request | omitted when there is no corresponding request |
| `request` | string | [Status](remediation-reason-codes.md#rebuild-trigger-status) recorded for the rebuild request | omitted when there is no corresponding request |
| `plan_commit` | string | SHA of the commit from which the Dockerfile was read for the remediation plan | omitted when a single commit cannot be determined |
| `pairs` | array of objects | Base digest or OS package and fixed version for each Dockerfile item | omitted when empty |
| `no_cache` | boolean | `true` when the string `"true"` was passed to the workflow input `no_cache` | omitted when `false` |
| `covered` | boolean | `true` when the target and the commit used for the remediation plan are the same and KestreLynx does not start the workflow again for the recorded scope | omitted when `false` |
| `record_only` | boolean | `true` when the result is reported from the record of an earlier request whose items do not appear in the current plan | omitted when `false` |

The values of `request` are as follows.

| Value | Meaning |
| --- | --- |
| `accepted` | GitHub accepted the request |
| `unknown` | It is unknown whether GitHub accepted the request |
| `refused` | GitHub refused the request |

`covered` is `true` even when `request` is `unknown`.
KestreLynx does not automatically start the workflow again for the same scope even if the run fails or findings remain in the running images.

Each element of `pairs[]` has the following fields.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `item` | string | Key of the target Dockerfile item | — |
| `base_digest` | string | Manifest digest of the current base image for the target platform | omitted for OS package updates |
| `package` | string | Name of the OS package for which the upgrade of all OS packages in the Dockerfile is expected to install a fixed version | omitted for base updates |
| `fixed` | string | Fixed version of the target OS package | omitted for base updates |

`pairs[]` contains the following fields depending on why findings are expected to disappear.

| Why findings are expected to disappear | Fields emitted |
| --- | --- |
| The rebuilt image inherits the version in the current base | `item`, `base_digest` |
| The Dockerfile upgrades all OS packages | `item`, `package`, `fixed` |

When a single rebuild request covers both a base update and OS package updates, `pairs[]` contains separate elements for each.

`no_cache` indicates that the workflow was asked to avoid using the cache.
Check the GitHub Actions run logs to see whether the build actually ran without using the build cache.

Read the scope of `items`, `pairs`, and `workloads` as follows.

| Start result | `items` | `pairs` and `workloads` |
| --- | --- | --- |
| Current request | Target items in the current plan | Scope of the current request |
| Rebuild skipped, deferred, or blocked | Target items in the current plan | Scope of the current rebuild candidate |
| Workflow already started by an earlier request, or start result unknown | Current target items that were included in that request | Scope at the time of that request |
| `record_only` is `true` | omitted | Scope at the time of the earlier request |

Even when there are multiple earlier requests for the same target, each element of `rebuilds[]` represents one request.
Check `rebuilds.json` for the results of other requests.

See [CI rebuilds and checks of running images](remediation-rebuild-logic.md) for rebuild eligibility and the rules that prevent repeated starts for the same scope.

## Workloads and target findings {#rebuild-workload-fields}

`rebuilds[].workloads` shows the workloads targeted by the rebuild and the findings expected to disappear in each workload.

Each element of `workloads[]` has the following fields.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `workload` | string | Target [workload key](webhook-diff-reference.md#reference-change-fields) | — |
| `entities` | array of strings | List of strings identifying the content of the images running in the cycle when the rebuild was requested | omitted when empty |
| `entities_unknown` | boolean | `true` when the content of some or all of the images running in that cycle could not be identified | omitted when `false` |
| `findings` | array of objects | Findings expected to disappear from that workload after the rebuild | omitted when empty |

`entities[]` contains identifying strings in the same format as `content` in [Image information](webhook-remediation-reference.md#remediation-image-state).
When KestreLynx did not start the workflow or deferred the request to the next cycle, these strings identify the images checked for the current plan.

When `entities_unknown` is `true` or `entities` is empty, KestreLynx cannot determine whether the workload's images have been replaced.

Each element of `findings[]` has the following fields.
Each element of `gone[]`, `remaining[]`, and `unverified[]` in [Check of the running images](#rebuild-follow-up-fields) has the same fields.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `vuln_id` | string | Vulnerability ID | — |
| `name` | string | Package name or name of the runtime itself | — |
| `version` | string | Version installed when the finding became a rebuild target | `""` |
| `class` | string | `os` (OS package) or `lang` (language package) | omitted |
| `type` | string | Detection source type in the scan result, such as `alpine` or `node-pkg` | omitted |
| `path` | string | Location where the package was found | omitted |
| `runtime` | boolean | `true` for a finding in the runtime itself | omitted when `false` |

For findings in the runtime itself, `name` is one of `Node.js`, `Python runtime`, or `Java runtime`, and `class`, `type`, and `path` are omitted.

`version` in `remaining[]` also shows the version installed when the finding became a rebuild target.
Check the latest [package fields](webhook-reference.md#package-fields) for the version installed in the replacement image.

## GitHub Actions runs {#rebuild-run-fields}

`rebuilds[].run` shows the most recent information obtained by checking the run using the run ID GitHub returned for the rebuild request.

Each element of `rebuilds[]` has the following fields for the run.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `run_id` | integer | Run ID GitHub returned when it accepted the rebuild request | omitted when unavailable |
| `run_url` | string | URL for opening the GitHub Actions run | omitted when there is no run ID |
| `run` | object | Run state and information from the most recent check | omitted when there is no check result |

When `run_id` is present, KestreLynx checks the run with the same ID from the next cycle until follow-up checks end.
When GitHub accepted the request but there is no `run_id`, or when it is unknown whether the workflow started, KestreLynx checks only the running images.

`run` has the following fields.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `state` | string | [Run state](remediation-reason-codes.md#rebuild-run-status) from the most recent check | — |
| `conclusion` | string | Run conclusion returned by GitHub, or `not_found` | omitted |
| `head_branch` | string | Name of the branch used for the run | omitted |
| `head_sha` | string | SHA of the commit used for the run | omitted |
| `path` | string | Path to the workflow file used for the run | omitted |
| `actor` | string | Login name of the GitHub account that started the run | omitted |
| `attempt` | integer | Attempt number for the same run ID, including reruns | omitted when `0` |
| `checked_at` | string | Time the response to the run state check was received | — |

The relationship between `run.state` and `run.conclusion` is as follows.

| `state` | `conclusion` | Meaning |
| --- | --- | --- |
| `running` | omitted | Queued or running |
| `success` | `success` | The run succeeded |
| `failure` | `failure`, `timed_out`, `startup_failure` | The run failed, timed out, or failed to start |
| `cancelled` | `cancelled` | The run was cancelled |
| `unknown` | `not_found` | The run could no longer be found before its conclusion was obtained |
| `unknown` | Any other conclusion, or omitted | The run ended, but KestreLynx could not confirm whether it succeeded, failed, or was cancelled |

`plan_commit` is the commit used for the remediation plan, and `run.head_sha` is the commit actually used for the run.

In a cycle when run information could not be obtained, the previous check result may remain.
Check `run.checked_at` to see when the state was checked.

## Check of the running images {#rebuild-follow-up-fields}

`rebuilds[].follow_up` shows whether the images have been replaced since the cycle when the rebuild request was sent and whether the target findings disappeared after image replacement.

`follow_up` has the following fields.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `checked_at` | string | Time KestreLynx began retrieving the list of running containers in the most recent cycle in which it checked the images | — |
| `workloads` | array of objects | Image replacement and finding check results for each workload | omitted when empty |
| `closed` | string | [Reason the follow-up checks ended](#rebuild-progress-fields) | omitted while checks continue |
| `closed_at` | string | Time KestreLynx began checking earlier rebuild requests in the cycle when follow-up checks ended | omitted while checks continue |

`follow_up` is omitted until the first check result is available after the rebuild request is sent.
While checks continue, it contains the results from the most recent cycle in which the images were checked.

Each element of `follow_up.workloads[]` has the following fields.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `workload` | string | Key of the workload targeted by the rebuild | — |
| `images` | string | Image replacement status compared with the cycle when the rebuild was requested | — |
| `entities` | array of strings | Strings identifying the images running in that workload in the most recent cycle in which the images were checked | omitted unless all images could be identified |
| `gone` | array of objects | Findings confirmed to have disappeared from the replacement images | omitted when empty |
| `remaining` | array of objects | Findings that remained in at least one replacement image | omitted when empty |
| `unverified` | array of objects | Findings for which KestreLynx could not confirm whether they had disappeared from the replacement images | omitted when empty |

`workloads[].entities` identifies the images from the cycle when the rebuild was requested, and `follow_up.workloads[].entities` identifies the images from the most recent cycle in which they were checked.
Compare entries with the same `workload` value.

The values of `follow_up.workloads[].images` are as follows.

| Value | Meaning |
| --- | --- |
| `same` | The only images running in the workload are images that were also running in the cycle when the rebuild was requested |
| `replacing` | Old and new images are running together, or an earlier image is still running elsewhere, such as in another workload |
| `replaced` | KestreLynx confirmed that the workload's images have been replaced and that the earlier images are no longer running anywhere else |
| `absent` | KestreLynx could not confirm that any images were running in the workload |
| `unscanned` | Some running images could not be scanned, or the scanned content could not be identified |
| `untracked` | KestreLynx could not identify all the images running in the cycle when the rebuild was requested, so comparison is impossible |

`gone`, `remaining`, and `unverified` contain the results of checking the target findings when `images` is `replaced`.
See [Workloads and target findings](#rebuild-workload-fields) for the fields of each element.

When an earlier image is still running in another workload, `images` may be `replacing` even if `follow_up.workloads[].entities` does not contain that image.

Even when `images` is `replaced`, findings may remain in `unverified` if KestreLynx could not determine which workload a Kubernetes Pod belongs to or could not sufficiently examine the target package or runtime itself.
See [CI rebuilds and checks of running images](remediation-rebuild-logic.md) for how the checks work.

## Completion of follow-up checks and counts in notifications {#rebuild-progress-fields}

`follow_up.closed` shows why follow-up checks ended, and `progress` shows the final result and counts reported in remediation plan notifications.

The relationship between `follow_up.closed` and `progress.phase` is as follows.

| `follow_up.closed` | `progress.phase` | Meaning |
| --- | --- | --- |
| omitted | `progress` omitted | Follow-up checks continue |
| `resolved` | `resolved` | All findings covered by the checks disappeared |
| `remaining` | `remaining` | All findings covered by the checks were examined, and at least one remained |
| `superseded` | `progress` omitted | GitHub accepted a later request for the same target, or it is unknown whether the later request succeeded |
| `expired` | `expired` | Follow-up checks ended 14 days after the rebuild request |
| `untracked` | `progress` omitted | There are no images that can be compared and no run awaiting completion |

`rebuilds[].progress` has the following fields.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `phase` | string | Final check result reported in notifications | — |
| `gone` | integer | Number of target findings that disappeared across the entire rebuild request | omitted when the count is zero or the phase is `expired` |
| `remaining` | integer | Number of target findings that remained across the entire rebuild request | omitted when the count is zero or the phase is `expired` |
| `at` | string | `follow_up.checked_at` from the cycle when follow-up checks ended | — |

`follow_up.workloads[].gone` and `remaining` are arrays of findings, and `progress.gone` and `remaining` are counts for the entire request.
Adding the lengths of the arrays for each workload may count the same finding more than once.

Read the counts for the entire request as follows.

- Workloads that cannot be compared because the images running in the cycle when the rebuild was requested could not be identified are excluded from the counts
- A finding checked in multiple workloads counts once across the entire request
- If the finding remains in any workload in which it was checked, it counts as one remaining finding
- While follow-up checks continue, `progress` is omitted even if the results for some findings are already known

KestreLynx distinguishes findings by vulnerability ID, package name, recorded version, package class, detection source type, location, and whether the finding is in the runtime itself.

The timestamp fields differ as follows.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `requested_at` | string | Time recorded immediately before sending the rebuild request | omitted when there is no corresponding request |
| `run.checked_at` | string | Time the GitHub Actions run state was checked | omitted when `run` is absent |
| `follow_up.checked_at` | string | Time KestreLynx began retrieving the list of running containers | omitted when `follow_up` is absent |
| `follow_up.closed_at` | string | Time KestreLynx began checking earlier rebuild requests in the cycle when follow-up checks ended | omitted while checks continue |
| `progress.at` | string | Time KestreLynx began retrieving the list of running containers in the cycle when follow-up checks ended | omitted when `progress` is absent |

After follow-up checks end, KestreLynx displays the results and timestamps recorded at completion without checking the run or images again for the same request.

Even when KestreLynx confirms that the findings have been resolved, it cannot establish that the running images were built by that run.
[`final_image_verified`](webhook-remediation-dockerfile-reference.md#dockerfile-rebuild-check) for the Dockerfile item remains `false`.

## Problems that prevent rebuilds from starting {#rebuild-problem-fields}

`remediation.rebuild_problems` indicates that KestreLynx cannot proceed with starting rebuilds because of problems such as saving the remediation plan or accessing rebuild records.

Each element of `rebuild_problems[]` has the following fields.

| Field | Type | Meaning | When there is no value |
| --- | --- | --- | --- |
| `reason` | string | Reason code identifying the problem that prevents rebuilds from starting, as described in [Reasons for CI rebuilds and follow-up checks](remediation-update-reason-codes.md#rebuild-reasons) | — |
| `detail` | string | Additional explanation of the problem | omitted |

The field to check depends on the scope of the problem.

| Field to check | Scope of the problem |
| --- | --- |
| `rebuilds[].reason` | Reasons GitHub refused to start an individual workflow, KestreLynx did not start it, or similar reasons |
| `rebuild_problems[].reason` | Failures to save the remediation plan, read or save rebuild records, or similar problems |
| `problems[].reason` | [Problems that stopped PR writes](webhook-remediation-pr-reference.md#remediation-problem-fields) |

Even when `rebuild_problems` is present, KestreLynx may already have sent requests in that cycle.
Check `rebuilds` for individual start results.

## Examples of rebuild notification data {#rebuild-json-example}

The following two examples are excerpts from `remediation` received in the webhook after a rebuild starts.
The repository names, image identifiers, findings, timestamps, and other values are fictitious.

### Finding expected to disappear with the current base and a pending check after a successful run {#rebuild-json-pending}

In this example, the run of `build.yml` started for a finding expected to disappear with the current base has succeeded.
`follow_up.workloads[].images` is `same`, and the running images have yet to be replaced.

```json
{
  "remediation": {
    "rebuilds": [
      {
        "key": "example/app:build.yml@main",
        "repository": "example/app",
        "workflow": "build.yml",
        "base_branch": "main",
        "items": [
          "dockerfile:example/app@main:Dockerfile#stages[0]"
        ],
        "workloads": [
          {
            "workload": "compose/shop/web",
            "entities": [
              "config:sha256:1111111111111111111111111111111111111111111111111111111111111111"
            ],
            "findings": [
              {
                "vuln_id": "CVE-2031-0001",
                "name": "Node.js",
                "version": "24.1.0",
                "runtime": true
              }
            ]
          }
        ],
        "status": "triggered",
        "record_id": "rb-12",
        "requested_at": "2031-12-13T09:03:00+09:00",
        "request": "accepted",
        "run_id": 123456789,
        "run_url": "https://github.com/example/app/actions/runs/123456789",
        "run": {
          "state": "success",
          "conclusion": "success",
          "head_branch": "main",
          "path": ".github/workflows/build.yml",
          "actor": "example-builder",
          "attempt": 1,
          "checked_at": "2031-12-14T09:02:05+09:00"
        },
        "follow_up": {
          "checked_at": "2031-12-14T09:00:00+09:00",
          "workloads": [
            {
              "workload": "compose/shop/web",
              "images": "same",
              "entities": [
                "config:sha256:1111111111111111111111111111111111111111111111111111111111111111"
              ]
            }
          ]
        },
        "pairs": [
          {
            "item": "dockerfile:example/app@main:Dockerfile#stages[0]",
            "base_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
          }
        ],
        "covered": true
      }
    ]
  }
}
```

`follow_up.closed` and `progress` are omitted.
The run succeeded, but KestreLynx has yet to confirm whether the target finding disappeared.

### Upgrade of all OS packages and a finding that remained after image replacement {#rebuild-json-remaining}

In this example, KestreLynx started the workflow with `no_cache` for two findings expected to disappear with the upgrade of all OS packages in the Dockerfile.
After image replacement, one target finding disappeared and one remained.

```json
{
  "remediation": {
    "rebuilds": [
      {
        "key": "example/api:build.yml@main",
        "repository": "example/api",
        "workflow": "build.yml",
        "base_branch": "main",
        "workloads": [
          {
            "workload": "compose/shop/api",
            "entities": [
              "config:sha256:3333333333333333333333333333333333333333333333333333333333333333"
            ],
            "findings": [
              {
                "vuln_id": "CVE-2031-0002",
                "name": "libcrypto3",
                "version": "3.5.1-r0",
                "class": "os",
                "type": "alpine"
              },
              {
                "vuln_id": "CVE-2031-0003",
                "name": "libssl3",
                "version": "3.5.1-r0",
                "class": "os",
                "type": "alpine"
              }
            ]
          }
        ],
        "status": "triggered",
        "record_id": "rb-13",
        "requested_at": "2031-12-12T09:03:00+09:00",
        "request": "accepted",
        "no_cache": true,
        "run_id": 123456790,
        "run_url": "https://github.com/example/api/actions/runs/123456790",
        "run": {
          "state": "success",
          "conclusion": "success",
          "head_branch": "main",
          "path": ".github/workflows/build.yml",
          "actor": "example-builder",
          "attempt": 1,
          "checked_at": "2031-12-14T09:02:05+09:00"
        },
        "follow_up": {
          "checked_at": "2031-12-14T09:00:00+09:00",
          "workloads": [
            {
              "workload": "compose/shop/api",
              "images": "replaced",
              "entities": [
                "config:sha256:4444444444444444444444444444444444444444444444444444444444444444"
              ],
              "gone": [
                {
                  "vuln_id": "CVE-2031-0002",
                  "name": "libcrypto3",
                  "version": "3.5.1-r0",
                  "class": "os",
                  "type": "alpine"
                }
              ],
              "remaining": [
                {
                  "vuln_id": "CVE-2031-0003",
                  "name": "libssl3",
                  "version": "3.5.1-r0",
                  "class": "os",
                  "type": "alpine"
                }
              ]
            }
          ],
          "closed": "remaining",
          "closed_at": "2031-12-14T09:02:00+09:00"
        },
        "progress": {
          "phase": "remaining",
          "gone": 1,
          "remaining": 1,
          "at": "2031-12-14T09:00:00+09:00"
        },
        "pairs": [
          {
            "item": "dockerfile:example/api@main:Dockerfile#stages[0]",
            "package": "libcrypto3",
            "fixed": "3.5.2-r0"
          },
          {
            "item": "dockerfile:example/api@main:Dockerfile#stages[0]",
            "package": "libssl3",
            "fixed": "3.5.2-r0"
          }
        ],
        "covered": true,
        "record_only": true
      }
    ]
  }
}
```

Because `record_only` is `true`, `items`, which lists items in the current plan, is omitted.
Check `pairs[].item` for the Dockerfile items at the time of the rebuild request.

`progress.remaining` is `1`, and the corresponding finding is `CVE-2031-0003` for `libssl3` in `follow_up.workloads[].remaining`.
Because `covered` is `true`, KestreLynx does not automatically start the workflow again for the same scope even though a finding remains.

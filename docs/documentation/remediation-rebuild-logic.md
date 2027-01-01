---
title: CI rebuilds and checks of running images
description: "See when KestreLynx starts rebuilds in GitHub Actions, how it avoids repeats, and how it checks run results and whether findings remain in running images."
---

# CI rebuilds and checks of running images

KestreLynx starts the GitHub Actions workflow you specify for images whose findings are expected to disappear when rebuilt without changing the source.

See the setup guide for [Docker](getting-started-docker.md#docker-rebuilds), [Docker Compose](getting-started-compose.md#compose-rebuilds), or [Kubernetes](getting-started-kubernetes.md#kubernetes-rebuilds) for instructions on enabling CI rebuilds and [Reading update results and re-pull and rebuild guidance](remediation-update-results.md) for interpreting notifications.

## From the rebuild request to the follow-up check {#rebuild-flow}

In the cycle when KestreLynx requests a rebuild, it checks whether GitHub accepted the request.
Starting with the next cycle, it reports the run result and the check of the running images separately.

The following diagram shows the sequence when the workflow publishes the image to a registry and either the workflow or the user deploys it.

```mermaid
sequenceDiagram
    participant K as KestreLynx
    participant G as GitHub Actions
    participant R as Registry
    participant E as Runtime environment
    actor U as User

    Note over K,E: Cycle when the rebuild is requested
    K->>E: Identify and scan the running images
    K->>K: Save the remediation plan and process PRs if enabled
    K->>G: Request that the workflow start on the specified branch
    G-->>K: Confirm acceptance of the request
    K-->>U: Report the start result

    G->>G: Rebuild the image
    G->>R: Publish the image
    alt The workflow deploys the image
        G->>E: Switch to the new image
    else The user deploys the image
        U->>E: Switch to the new image
    end
    E->>R: Pull the new image

    loop From the next cycle until the checks end
        K->>E: Identify and scan the running images
        opt A run ID was obtained at startup
            K->>G: Check the status of that run
            G-->>K: Return the run status
        end
        K->>K: Check image replacement and the target findings
        opt The results to report have changed
            K-->>U: Report the run result and the result of the check of the running images
        end
    end
```

Even if the next cycle begins before the run or deployment finishes, KestreLynx checks the images running at that time.
KestreLynx itself does not build, publish, or deploy images.

## Eligible items {#rebuild-eligibility}

KestreLynx separately checks whether findings are expected to disappear after a rebuild that pulls the current base again and after a rebuild that upgrades all OS packages in the Dockerfile.

For automatic fix targets, if `remediation.rebuild.enabled` is `true`, KestreLynx starts the build workflow it found.
Whether or not the build uses the build cache, KestreLynx checks that all three of the following conditions are met before sending a rebuild request.

- The workflow's `on` includes `workflow_dispatch`.
- `on.workflow_dispatch.inputs` declares `no_cache` with `type` omitted or set to `boolean` or `string`.
- Every `docker/build-push-action` step that builds the target image includes `pull: true` under `with`.

The `automatic fix target` line in the logs shows the results of these checks.
For help reading it, see [Checking rebuild workflow readiness](remediation-setup-rebuild.md#check-rebuild-workflow).

For manual mappings, KestreLynx starts the workflow specified by `rebuild_workflow` in the same mapping entry as `dockerfile`, regardless of the `remediation.rebuild.enabled` setting.
It starts the workflow without performing the three checks above.

A workflow specified in a manual mapping must support `workflow_dispatch` and requires the `no_cache` input only when using the build cache.
For details, see [Workflow for CI rebuilds](configuration-remediation.md#remediation-rebuild-workflow).

Whether remediation pull requests are enabled or any remediation pull requests are open does not affect the decision to start the workflow.

### Findings expected to disappear with the current base {#rebuild-current-base}

An item is eligible when findings in the running image are expected to disappear after pulling the base currently referenced by the floating tag in `FROM` again.

KestreLynx uses the [check against the current base](remediation-base-image-logic.md#rebuild-check) to select eligible items as follows.

1. Select items for which the base of every running image using the same `FROM` differs from the current base
2. Check that the matching status of the entire item is `checked` and that some findings are expected to disappear
3. Among the workloads where those findings are expected to disappear, select those for which the current base's digest is known for each running image

Findings expected to disappear include findings in the Node.js, Python, and Java runtimes themselves as well as OS and language package findings.

If the matching status is `partial` or `not_checked`, or the result could not be recorded, KestreLynx does not start the workflow based on the comparison with the current base alone.
[Manual rebuild guidance](remediation-base-image-logic.md#rebuild-commands) may appear.

### Findings expected to disappear with OS package upgrades {#rebuild-package-upgrades}

An item is eligible when the Dockerfile includes an upgrade of all OS packages and rebuilding without the build cache is expected to install a fixed version.
KestreLynx can start the workflow even when the base has not changed or findings remain in the current base.

KestreLynx selects findings from the scan results of the running images that meet the following conditions.

- The finding is for an OS package, has the status `fixed`, and has a fixed version
- The command that upgrades all packages in the Dockerfile targets the package's OS
- The package is neither a package installed with a version specified in the Dockerfile nor a package installed at the same version as that specification

Findings for packages hidden in notifications can also be a reason to start the workflow.
If the image name specified for the workload differs from the running image's name or the specified image name cannot be confirmed, KestreLynx does not start the workflow based on an upgrade of all OS packages.

KestreLynx may fail to recognize a version pin and start the workflow once, for example when the version comes from outside the Dockerfile.
If findings remain in the replacement image, the result of the check of the running images reports that they remain.

See [OS package upgrades in the Dockerfile](remediation-base-image-logic.md#package-upgrades) for the commands and operating systems covered, and [Limitations of reading the Dockerfile](remediation-base-image-logic.md#package-upgrade-limits) for cases where an older version remains after an upgrade.

## Images excluded from CI rebuilds {#rebuild-excluded-images}

KestreLynx starts rebuilds for images pulled from a registry.
If even one of the following images is running in a target workload, KestreLynx excludes that workload from both the reasons to start the workflow and the follow-up check.

| Running image | Processing |
| --- | --- |
| An image identified as built or loaded on the host | Exclude as a [local build](remediation-image-logic.md#local-builds) |
| An image for which KestreLynx cannot determine whether it was built on the host | Exclude because its origin cannot be confirmed |
| An image with a candidate under the same floating tag whose content differs from the running image | Exclude on the assumption that a rebuilt image has already been published |

When multiple workloads use images with the same name and content, KestreLynx excludes all workloads sharing an image identified as built on the host or one whose origin cannot be confirmed.

Even if they use the same Dockerfile, workloads that pull a different image from a registry remain eligible if they have findings expected to disappear.

The following diagram shows how KestreLynx decides between re-pulling a published image and rebuilding it for workloads with CI rebuilds enabled.

```mermaid
flowchart TD
    A["Check the origin of the running images"] -->|"Built on the host or origin unknown"| H["Do not start the workflow"]
    A -->|"All pulled from a registry"| B["Does the same floating tag of the published image have a candidate with different content?"]
    B -->|"Yes"| C["Compare the published image without starting the workflow"]
    C -->|"Improvement confirmed"| D["Recommend re-pulling the same tag"]
    C -->|"Improvement could not be confirmed"| E["Use the published image comparison result"]
    B -->|"No"| F["Did the check against the current base confirm that findings are expected to disappear?"]
    F -->|"Yes"| I["Mark as eligible to start the workflow"]
    F -->|"No"| G["Are findings expected to disappear with an upgrade of all OS packages?"]
    G -->|"Yes"| I
    G -->|"No"| H
    H -->|"A manual rebuild is needed"| J["Provide guidance on the manual steps"]
    I --> K["Compare earlier rebuild requests with the current plan"]
```

If there is a candidate under the same floating tag of the published image, KestreLynx does not start the workflow even when it cannot confirm an improvement from re-pulling.
This exclusion does not apply to newer patch candidates for pinned tags or to images specified by digest alone.

Determining the origin of an image has the following limitations.

- If scanning an image stored on the host does not yield a registry digest, KestreLynx does not start the workflow even when the image name includes a registry host
- For image names of the form `docker.io/library/<name>`, even when the registry host or `library/` is omitted, KestreLynx does not start the workflow if it cannot confirm a response from Docker Hub when retrieving published image candidates or checking tags
- With containerd, even locally built images may have a registry digest, and if KestreLynx cannot distinguish them using information such as Compose's `build:`, it may start the workflow unnecessarily once

Even when rebuild guidance appears, none of the following alone causes KestreLynx to start the workflow.

- The version range specified for pip allows a fixed version
- Resolving Go standard library findings requires rebuilding with a newer version of Go
- A rebuild is pending to incorporate changes from a merged PR

## Inputs passed to the workflow {#rebuild-workflow-inputs}

When an upgrade of all OS packages is a reason to start the workflow, KestreLynx checks whether it can pass the `no_cache` input to ask the workflow to build without the build cache.

The branch on which the workflow starts is the `base_branch` in the Dockerfile mapping.
GitHub validates inputs against the declarations in the workflow file on that branch.

KestreLynx also reads the workflow file from the commit on `base_branch` used for the remediation plan.
To start the workflow with `workflow_dispatch`, the workflow file must also be present on the repository's default branch.

KestreLynx determines which inputs to pass based on the reason for starting the workflow and the workflow's declarations as follows.

| Reason for starting the workflow and workflow declarations | What KestreLynx does |
| --- | --- |
| Pulling the current base again is the only reason | Request that the workflow start without inputs |
| An upgrade of all OS packages is one of the reasons, and the `type` of `on.workflow_dispatch.inputs.no_cache` is `boolean` or `string` | Pass the string `"true"` as `no_cache` |
| `no_cache` is declared in the same location with `type` omitted | Pass the string `"true"` as `no_cache` |
| An upgrade of all OS packages is one of the reasons, but `no_cache` is not declared or has a different type | Request that the workflow start without inputs |
| The file needed to check the declarations cannot be retrieved because of a communication failure, a GitHub rate limit, or a similar problem | Do not start the workflow and decide again in the next cycle |

If `on` is written as a single word or an array, or the `no_cache` declaration is included through a YAML merge key, KestreLynx requests that the workflow start without inputs.

KestreLynx also requests that the workflow start without inputs if the file is missing, is not a regular file, is a Git LFS pointer, exceeds 1 MiB, or cannot be read as YAML.
Whether GitHub accepts the request depends on the workflow file and its trigger configuration.

KestreLynx passes no inputs other than `no_cache`.
Make sure the workflow can start without inputs and, if it uses a cache, have the build process honor `no_cache`.

## Avoiding repeated rebuilds for the same targets {#rebuild-deduplication}

KestreLynx starts the workflow with a single request for items with the same repository, workflow, and `base_branch`, even when they span multiple Dockerfiles or workloads.

When the commit used for the remediation plan is the same, KestreLynx compares the following information for each Dockerfile item to determine whether the targets are the same as in an earlier request.

| Reason for starting the workflow | Information compared with earlier requests |
| --- | --- |
| Pulling the current base again | The manifest digest of the current base for each OS and CPU architecture |
| Upgrade of all OS packages | OS package names and fixed versions |

KestreLynx treats requests that GitHub accepted and requests for which it is unknown whether the workflow started as earlier starts.
If multiple earlier requests together cover all current targets, KestreLynx does not start the workflow again.

If there is even one new target, KestreLynx starts the workflow once with all current targets.
If a package that previously caused the workflow to start for an upgrade of all OS packages is also a current target, KestreLynx includes it when determining the [inputs passed to the workflow](#rebuild-workflow-inputs).

The following table shows example decisions for the same repository, workflow, and branch.

| Change since the previous start | Processing in the current cycle |
| --- | --- |
| A base update and an upgrade of all OS packages are eligible together for the first time | Start the workflow once |
| The only change is that there are fewer target items | Do not start the workflow |
| Only the finding IDs or counts have changed, with the same base, packages, and fixed versions | Do not start the workflow |
| Targets covered by separate earlier requests now appear together | Do not start the workflow |
| A new target has been added | Start the workflow once |
| The digest of the current base has changed | The workflow can start again to pull the current base again |
| A different fixed version has been released for the same OS package | The workflow can start again for an upgrade of all OS packages |
| The commit used for the plan has changed | Decide based on the new plan |
| The run failed or was cancelled, or findings remain | Do not automatically start the workflow again for the same targets |
| GitHub rejected the request | Try again in the next cycle |
| It is unknown whether the workflow started | Do not automatically start the workflow again and check GitHub Actions |

For an upgrade of all OS packages, KestreLynx does not start the workflow again for the same package and fixed version if the only change is the installed package version in the running image or the presence of `no_cache`.

Even when the commit used for the plan has changed, KestreLynx uses the [published image comparison result](remediation-image-logic.md#published-image-tags) if different content has already been published under the same floating tag.

When there are multiple earlier requests for the same target, the notification shows the result of one of them.
You can check the results of the other requests in the [rebuild request records](remediation-pr-logic.md#stored-records).

If the rebuild request records are lost, KestreLynx may start the workflow again for the same targets.

## Deferring rebuilds to the next cycle {#rebuild-deferral}

KestreLynx checks whether it can start the workflow at the commit used for the plan and reevaluates items for which it did not start the workflow using the next cycle's plan.

The following table shows when KestreLynx does not start the workflow or defers a rebuild to the next cycle.

| Situation in the current cycle | Processing |
| --- | --- |
| The Dockerfiles built by the same workflow were read at different commits | Decide using a plan in which the commits match |
| `base_branch` was updated after the plan was made | Recreate the plan from the updated branch and decide again |
| The latest commit on `base_branch` could not be confirmed immediately before starting the workflow | Check the branch again in the next cycle |
| Communication failed while checking the inputs needed for an upgrade of all OS packages | Retrieve the workflow file again in the next cycle |
| The number of rebuild requests sent in one cycle reached 5 | Defer the remaining rebuilds to the next cycle |
| GitHub's rate limit was reached | Try again in a cycle after the limit is lifted |
| A limit on GitHub requests, the amount of file data read, or processing time was reached | Reevaluate requests that could not be sent using the next cycle's plan |

The limit of 5 requests per cycle applies separately from the limit on the number of remediation pull requests created.
Requests sent to GitHub count toward the limit of 5 even when GitHub rejects them.

KestreLynx stops starting rebuilds if it cannot save the remediation plan or read earlier rebuild request records.
If it cannot record a rebuild request, it does not send that request either.

See [Checking why a workflow did not start](remediation-troubleshooting.md#check-missing-rebuild) for how to identify the cause.

## Run results and checks of running images {#rebuild-follow-up}

For requests that GitHub accepted and requests for which it is unknown whether the workflow started, KestreLynx checks the running images every cycle starting with the next cycle.

If KestreLynx obtained a run ID when it requested the rebuild, it also checks the run with that ID.
The checks continue even if the item that prompted the request disappears from the remediation plan.

### Run results {#rebuild-run-result}

The start result and the availability of a run ID determine what KestreLynx can check in GitHub Actions.

| Start result | Run ID | What is checked from the next cycle onward |
| --- | --- | --- |
| GitHub accepted the request | Available | The run result and the running images |
| GitHub accepted the request | Unavailable | The running images only |
| It is unknown whether the workflow started | Unavailable | The running images only |
| GitHub rejected the request | Unavailable | No checks for this request |

If a run ID was obtained, KestreLynx checks the run every cycle until the follow-up check ends, even after the run has finished.
If you rerun the workflow with the same run ID in GitHub Actions, KestreLynx reflects the status of the rerun.

KestreLynx determines the run result from the GitHub Actions status as follows.

| GitHub Actions status | Run result |
| --- | --- |
| Queued or running | Running |
| Success | Success |
| Failure, timeout, or startup failure | Failure |
| Cancelled | Cancelled |
| The run ended for another reason or could no longer be found before its completion was confirmed | The result could not be confirmed |

If a temporary communication failure prevents KestreLynx from reading the run, it retains the last confirmed status.
The check of the running images continues even if the run fails or is cancelled.

### Published images and running images {#rebuild-published-images}

For the check of the running images, KestreLynx uses the images that were actually running in each workload during the cycle when the rebuild was requested and during the current cycle.

The steps required for deployment depend on the tag under which the workflow publishes the image.

| Tag published by the workflow | Steps to replace the running image |
| --- | --- |
| The same tag as the running image | Pull the image again with the same tag and recreate the containers with the new image |
| A different tag for each build | Check the published tag, switch to the image with that tag, and deploy |
| The tag in use is published only at release time | Confirm that the image has been published under the tag in use before deploying |

If the workflow also deploys the image, KestreLynx checks the resulting image replacement.
A change in the content referenced by a tag in the registry alone does not establish that the running image has been replaced.

KestreLynx does not identify the tag generated by the workflow or select a release tag to start the workflow.
It checks the expected improvement from re-pulling the same tag through the [published image comparison](remediation-image-logic.md#published-image-tags).

### Image replacement {#rebuild-image-replacement}

KestreLynx determines whether images have been replaced by comparing the identifiers of the images running in the workload during the cycle when the rebuild was requested with the identifiers confirmed in the current scan.

When multiple containers use the same image, KestreLynx counts identical identifiers only once.
The following table shows the results for each workload.

| State of the running images | Processing |
| --- | --- |
| KestreLynx could not confirm the identifiers of all running images in the cycle when the rebuild was requested | Exclude the workload from the image replacement comparison |
| The target workload cannot be found or has no running images in the current cycle | Check again in the next cycle |
| In the current cycle, at least one image cannot be scanned or its identifier cannot be confirmed | Check again in the next cycle |
| Only the same images as before are running | Not replaced |
| Both old and new images are running | Replacement in progress |
| The images have been replaced in the target workload, but an earlier image is running in another workload | Replacement in progress |
| All images in the target workload could be checked and none of the earlier images could be found anywhere | Replaced |

When checking whether an earlier image remains in another workload, KestreLynx considers only images it could list and whose identifiers it could confirm by scanning in that cycle.

### Findings after image replacement {#rebuild-finding-check}

For workloads whose images have been replaced, KestreLynx checks the findings that were expected to disappear from each workload when the rebuild was requested.
It determines the result from each cycle's scan results without carrying over the previous cycle's assessment.

Even when a package version has changed, KestreLynx uses the following information to check whether the same vulnerability remains.

| Target | Information used for matching |
| --- | --- |
| OS package | Vulnerability ID, package name, and OS type |
| Language package | Vulnerability ID, package name, type, and package location if recorded |
| Language runtime itself | Vulnerability ID and the name of the runtime itself |

For language packages, KestreLynx compares locations while ignoring version differences in Python `.dist-info` and `.egg-info` names and jar filenames.
Even when the location of a finding in the current scan cannot be identified, KestreLynx considers the finding to remain if the other information matches.

When a finding is not detected, KestreLynx also checks whether it was able to analyze the target type.

- For OS packages, check that the OS could be identified and that a package list for that OS is available
- For language packages, check that a package list for the target type is available
- For language runtimes themselves, check that the target runtime could be detected and examined
- For the Java runtime itself, KestreLynx can also determine that a finding is absent when analysis of the files in the image has finished and no JDK was found

On Kubernetes, KestreLynx also checks Pods whose namespace and container name match those of the target workload but whose workload membership cannot be confirmed.

The following table shows how KestreLynx assesses each finding after image replacement.

| Scan result | Assessment |
| --- | --- |
| The finding is present in at least one image belonging to the target workload | Remains |
| The target type could be analyzed and the finding is absent from every image, including those in Pods that may belong to the target workload | Gone |
| The finding was not detected, but KestreLynx cannot confirm whether the target type could be analyzed | Unconfirmed |
| The finding is present only in a Pod whose workload membership cannot be confirmed, or its absence from that Pod cannot be confirmed | Unconfirmed |

Even if the run succeeds and the findings disappear from the running images, KestreLynx cannot determine whether that run built those images.
Because KestreLynx checks the running images for the cycle before sending the rebuild request, it also cannot determine when the images were replaced.

You can check progress in [Webhook rebuild fields](webhook-remediation-rebuild-reference.md) and the [rebuild request records](remediation-pr-logic.md#stored-records).

## When follow-up checks end {#rebuild-completion}

For each rebuild request, KestreLynx checks the run result and the running images before deciding whether to end the follow-up check.
Completion of the run alone does not establish that the findings have disappeared.

To determine whether the findings are present or absent, at least one workload must be comparable and all of the following conditions must be confirmed.

- The images have been replaced in every comparable workload
- For each workload, none of the findings expected to disappear from that workload remain unconfirmed

KestreLynx excludes workloads for which it could not confirm all running image identifiers in the cycle when the rebuild was requested from both the comparison and the finding counts.

KestreLynx counts findings that have disappeared and findings that remain after removing duplicates across the entire rebuild request.
It distinguishes findings by package type, class, name, version and location recorded in the rebuild request, and vulnerability ID, and counts findings in language runtimes themselves separately.

When the same finding was expected to disappear from multiple workloads, KestreLynx counts it as follows.

| Check result | Counting and follow-up |
| --- | --- |
| The finding has disappeared from all target workloads | Count it once as gone |
| The finding remains in any target workload | Count it once as remaining |
| The finding remains in one workload and is unconfirmed in another | Count it once as remaining and continue checking the workloads where it is unconfirmed |
| The finding has not been confirmed to remain and is unconfirmed in at least one workload | Exclude it from both the gone and remaining counts and continue checking |

KestreLynx evaluates the following conditions in order from the top of the table to decide when to end the follow-up check.

| When the follow-up check ends | Processing |
| --- | --- |
| All target findings have been assessed and some remain | Report the counts of findings that have disappeared and findings that remain |
| All target findings have been assessed and all have disappeared | Report the number of findings that have disappeared and that none remain |
| GitHub accepted a later request for the same repository, workflow, and branch, or it is unknown whether the workflow started for that later request | End the follow-up check for the earlier request |
| 14 days have passed since the rebuild request | Report that the follow-up check has ended even if the assessment of the findings could not be completed |
| No workload is comparable and either there is no run ID or the run has finished | End the follow-up check without determining whether the findings have disappeared or remain |

Even in the cycle when 14 days have passed, KestreLynx uses the assessment of the findings in the running images if it can complete that assessment.
If GitHub rejects a later request, KestreLynx continues the follow-up check for the earlier request.

After the follow-up check ends, KestreLynx displays the final result for the same request.

The rules for [avoiding repeated rebuilds for the same targets](#rebuild-deduplication) continue to apply after the follow-up check ends.

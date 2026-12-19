---
description: "KestreLynx starts your GitHub Actions workflow when rebuilding should resolve findings and reports the run result and whether they remain in the running image."
---

# Rebuild workflow trigger development

- **Status:** Implemented (verified GitHub responses in a validation repository and the sequence from starting the workflow through confirming that findings disappeared in the production environment and on the validation host)
- **Started:** December 14, 2026
- **Last updated:** December 19, 2026

## Purpose

For items whose findings were expected to disappear with a rebuild alone, KestreLynx previously provided only manual rebuild guidance. Operators had to identify the target repository and start the build themselves.

Have KestreLynx start the GitHub Actions workflow specified by the operator to eliminate these manual steps. After starting the workflow, report the run result and whether the findings have disappeared from the running image.

For setup instructions, see [Adding a trigger to the workflow](../documentation/remediation-setup-rebuild.md#configure-workflow-dispatch). For what happens after the workflow starts, see [From the rebuild request to the follow-up check](../documentation/remediation-rebuild-logic.md#rebuild-flow).

## Approach

- Limit KestreLynx to starting the operator's workflow without building, publishing, or deploying images itself, and let the operator decide which steps the workflow performs, including deployment
- Require just one additional setting in the Dockerfile mapping, `rebuild_workflow`, which specifies the workflow filename
- Start the workflow only for items for which KestreLynx has confirmed that findings are expected to disappear after a rebuild
- Avoid starting the workflow repeatedly for the same targets and do not automatically retry requests when it is unknown whether the workflow started
- Even after a successful run, check whether the findings have disappeared in a scan after the running image has been replaced

## Decisions

### Eligible items

- KestreLynx starts the workflow for items that meet either of the following conditions
    - The check for [findings expected to disappear with the current base](../documentation/remediation-rebuild-logic.md#rebuild-current-base) confirms that pulling the base currently referenced by the floating tag in `FROM` again is expected to resolve findings
    - For [findings expected to disappear with OS package upgrades](../documentation/remediation-rebuild-logic.md#rebuild-package-upgrades), the Dockerfile includes a command to upgrade all OS packages, and the running image has OS package findings with fixed versions
- The [images excluded from CI rebuilds](../documentation/remediation-rebuild-logic.md#rebuild-excluded-images) fall into the following groups
    - Images built on the host (because rebuilding them through a workflow does not replace the running image) and images whose origin cannot be confirmed
    - Images for which content different from the running image has already been published under the same floating tag (because re-pulling the published image is sufficient)
- Whether remediation pull requests are enabled does not affect the decision to start the workflow

### How the workflow starts

- KestreLynx uses GitHub's `workflow_dispatch` to start the workflow on the `base_branch` specified in the Dockerfile mapping
    - GitHub rejects requests for workflows without the trigger and can return a run ID in the response when it accepts a request
    - KestreLynx does not use `repository_dispatch` because GitHub accepts the request even when no workflow listens for the event, making it impossible to tell from the response whether a workflow started
- The token requires Actions: Read and write permission
- When an upgrade of all OS packages is a reason to start the workflow, KestreLynx passes the string `"true"` if the workflow declares the `no_cache` input for `workflow_dispatch`
    - Reusing the layer containing the upgrade command from the build cache prevents the command from running and the fixed versions from being installed
    - Because GitHub validates inputs against the workflow declarations on the branch specified in the request and rejects undeclared inputs, KestreLynx reads the workflow from the commit on `base_branch` used for the remediation plan and starts the workflow without inputs if the declaration is absent (see [Inputs passed to the workflow](../documentation/remediation-rebuild-logic.md#rebuild-workflow-inputs))
    - The input name is fixed to avoid adding another setting

For the GitHub responses verified in the validation repository, see the [design assumption results](#premise-results).

### Avoiding repeated rebuilds for the same targets

- KestreLynx combines items with the same repository, workflow, and branch into a single request
- KestreLynx sends at most five rebuild requests to GitHub per scan and defers the sixth and subsequent requests until the next scan
- KestreLynx [compares the current plan with earlier rebuild requests](../documentation/remediation-rebuild-logic.md#rebuild-deduplication) and skips the workflow if the remediation plan uses the same commit and the reason for starting the workflow is the same as before
    - For a rebuild that pulls the current base again, the digest of the current base has not changed since the earlier request
    - For an upgrade of all OS packages, the plan targets the same fixed versions of the same OS packages as the earlier request
- In the following cases, starting the workflow again for the same targets would produce the same result, so KestreLynx restores manual rebuild guidance without automatically restarting the workflow
    - The run failed or was cancelled
    - Findings remained after the image was replaced
- If KestreLynx receives no response and cannot tell whether the workflow started, it does not automatically retry the request and asks the operator to check GitHub Actions for a run
    - KestreLynx does not infer whether the workflow started from the list of runs because it could mistake another run of the same workflow for the requested run

### Run results and checks of running images

- KestreLynx reads only the GitHub Actions run whose ID it received in the response to the rebuild request and treats a successful run as confirmation only that the image was built
- Because the operator handles deployment, KestreLynx checks the running images to determine whether findings have disappeared
    - On every scan, it checks for [image replacement](../documentation/remediation-rebuild-logic.md#rebuild-image-replacement) using only the results of that scan
    - Once all images in the target workloads have been replaced, it uses the results of that scan to report whether all findings expected to disappear at the time of the rebuild request have disappeared or some remain
    - If it still cannot determine the result 14 days after the request, it [ends the follow-up check](../documentation/remediation-rebuild-logic.md#rebuild-completion)
- Slack and email show only the [workflow start and follow-up results](../documentation/remediation-update-results.md#workflow-results) for the rebuild request, the run, and the check of the running images, and operators can check the progress of image replacement and finding checks in the webhook and rebuild request records

### Remaining limitations

The operator's choice of workflow and KestreLynx's checks of the running images address the following limitations of item selection and follow-up checks.

| Limitation | What can happen | How to account for it |
| --- | --- | --- |
| KestreLynx does not check what the workflow does | If the specified workflow includes deployment, it replaces the running environment every time it starts | The operator chooses [which workflow to specify in the Dockerfile mapping](../documentation/remediation-setup-rebuild.md#map-rebuild-workflow) |
| KestreLynx cannot identify packages whose versions are pinned outside the Dockerfile | It may start a build once that does not install the fixed version | Report that findings remain after image replacement and do not start the workflow again for the same targets |
| With containerd, even locally built images may have a registry digest | KestreLynx may start the workflow unnecessarily once | Exclude images identified as local builds through information such as the Compose `build` setting |
| The response to the rebuild request contains no run ID, or it is unknown whether the workflow started | KestreLynx cannot track the run result | Continue checking only the running images |
| Rebuilding does not replace the running image, for example when [the tag in use is published only at release time](../documentation/remediation-rebuild-logic.md#rebuild-published-images) | KestreLynx cannot determine whether the findings have disappeared | Report that the follow-up check ended 14 days after the rebuild request |

## Verification method

We use a validation repository to check the responses from the APIs for starting workflows, unit tests to check the decisions to start workflows and assess the results, and live environments to verify the sequence from starting the workflow through confirming that findings disappear.

| What to check | Method |
| --- | --- |
| Whether the response indicates whether the workflow started and provides a run ID | Compare the responses from the two APIs in the validation repository |
| Which branch's declarations GitHub uses to validate inputs | Declare different inputs on each branch and start the workflow |
| Whether KestreLynx selects the correct items and passes the correct inputs to the workflow | Vary the remediation plan and workflow declarations in unit tests and compare the results |
| Whether KestreLynx avoids repeated starts for the same targets and distinguishes run results from finding check results | Vary GitHub responses and the results of each scan in unit tests |
| Whether findings disappear from the running images after the workflow starts | Examine rebuild request records and logs in an environment with manual deployment and one with automatic image replacement |

### Test environment

We used a validation repository on GitHub to check GitHub API responses and the example workflow.

The production environment runs Docker Compose. The workflow publishes images to a registry, and deployment is manual. The validation host runs K3s. The workflow publishes images, and Flux automatically replaces the running images with the new ones.

In the production environment and on the validation host, we granted the fine-grained token Actions: Read and write permission.

### Design assumptions {#premise-methods}

We called the GitHub APIs in the validation repository to check how the responses varied with the conditions for starting the workflow and what information we could read from the resulting runs.

| What to check | Method |
| --- | --- |
| Whether the response to a rebuild request can include a run ID | Compare requests with and without `return_run_details: true` |
| Whether GitHub rejects a request when there is no trigger | Send requests to a workflow without a `workflow_dispatch` trigger and to a repository with no workflow listening for `repository_dispatch` |
| Whether GitHub rejects undeclared inputs | Start the workflow with an input name absent from the workflow |
| Which branch's declarations GitHub uses to validate inputs | Declare an input on only one of the two branches, the default branch or the branch specified in the request |
| Whether the run result can be read by ID | Read a run using the ID returned in the response to the rebuild request and a nonexistent ID |
| Whether the build honors the request to bypass the cache | Run the example workflow on a push and through a rebuild request that passes `no_cache` |

### Unit tests

- Check that KestreLynx selects findings expected to disappear after pulling the current base again or upgrading all OS packages and excludes images built on the host and images with different content available under the same floating tag
- Vary the workflow's input declarations and check when KestreLynx passes `no_cache` and when it starts the workflow without inputs for an upgrade of all OS packages
- Simulate GitHub responses and check that KestreLynx distinguishes acceptance with and without a run ID, rejection, and cases where it is unknown whether the workflow started
- Save and reload rebuild request records and check that KestreLynx combines items with the same destination into a single request, skips previously requested targets, and sends no more than five requests per scan
- Vary the run status and running images in each scan and check the assessment of image replacement and remaining findings and the end of the follow-up check after 14 days

### Live environments {#environment-methods}

Run KestreLynx in the production environment and on the validation host with a workflow specified in the Dockerfile mapping. Use KestreLynx's rebuild request records and logs to check whether GitHub accepted the request, how the run ended, and whether the target findings disappeared in the scan after image replacement.

## Verification results

### Design assumptions {#premise-results}

In the validation repository, we checked GitHub's responses to rebuild requests and requests to read runs by ID.

| Operation checked | Result |
| --- | --- |
| Call `workflow_dispatch` | `204` |
| Include `return_run_details: true` in the rebuild request | `200` and a run ID |
| Specify a workflow without a `workflow_dispatch` trigger | `422` |
| Pass an input the workflow does not declare | `422` |
| Send `repository_dispatch` to a repository with no workflow listening for `repository_dispatch` | `204` |
| Specify a different branch and pass an input declared only by the workflow on the default branch | `422` |
| Pass an input declared only by the workflow on the branch specified in the request | `204` |
| Read a run by ID | We retrieved the run status and result, and a nonexistent ID returned `404` |
| Call `workflow_dispatch` with a token that lacks Actions permission | `403` |
| Call `workflow_dispatch` with a token that has Actions: Read-only permission | `403` |

In the example workflow, passing `${{ inputs.no_cache }}` directly to `no-cache` in `docker/build-push-action` left the value empty when a push triggered the workflow, causing the build to fail.

With `${{ inputs.no_cache == true }}`, the build also succeeded on a push, and a build started with `no_cache` set to `true` included `--no-cache`.

### Live environments {#environment-results}

For three rebuild requests prompted by pulling the current base again, we checked the run results and the number of findings that disappeared after image replacement.

| Environment | Image | Rebuild request | Run | Image replacement | Findings after replacement |
| --- | --- | --- | --- | --- | --- |
| Production environment | Backend | Accepted | Success | Manual deployment | 16 of 16 disappeared |
| Production environment | Frontend | Accepted | Success | Manual deployment | 10 of 10 disappeared |
| Validation host | Web | Accepted | Success | Automatic replacement by Flux | 38 of 38 disappeared |

On the validation host, the run succeeded in about two minutes, and Flux replaced the image about six minutes after the workflow started. A push also triggered a build around the same time, so we cannot attribute the disappearance of all 38 findings solely to the run KestreLynx started.

In the scans after image replacement, KestreLynx sent no new rebuild requests in either the production environment or on the validation host.

KestreLynx started the workflows to upgrade all OS packages, targeting an upgrade of three packages (`busybox`, `busybox-binsh`, and `ssl_client`) from `1.38.0-r9` to the fixed version `1.38.0-r10`. Neither workflow declared `no_cache`, so KestreLynx started both without inputs.

For these two rebuild requests, we checked the run results and the number of findings that disappeared after the images were replaced.

| Environment | Image | Rebuild request | Run | Image replacement | Findings after replacement |
| --- | --- | --- | --- | --- | --- |
| Production environment | Backend | Accepted | Success | Manual deployment | 3 of 3 disappeared |
| Production environment | Frontend | Accepted | Success | Manual deployment | 3 of 3 disappeared |

After replacement, all three packages were at version `1.38.0-r13` in both images. KestreLynx sent no new rebuild requests in the scan after image replacement.

## Unverified areas and next steps

- Verify a build with `no_cache` passed to the workflow in a live environment
- Verify notifications in a live environment when a run fails, a run is cancelled, or findings remain after image replacement

## Update history

### December 19, 2026

- Verification of workflows started to upgrade all OS packages

### December 17, 2026

- Verification of responses without Actions write permission

### December 16, 2026

- Design and implementation
- Verification in the production environment and on the validation host

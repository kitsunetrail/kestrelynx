---
title: Preparing a rebuild workflow and mapping the Dockerfile
description: "Prepare a GitHub Actions workflow for KestreLynx rebuilds, handle required inputs, bypass the build cache, and map the workflow to a Dockerfile."
---

# Preparing a rebuild workflow and mapping the Dockerfile

Follow the “Enabling CI rebuilds” section of the setup guide for [Docker](getting-started-docker.md#docker-rebuilds), [Docker Compose](getting-started-compose.md#compose-rebuilds), or [Kubernetes](getting-started-kubernetes.md#kubernetes-rebuilds).
This page provides additional details on preparing the GitHub Actions workflow and mapping the Dockerfile.

## Required workflow inputs and the default branch {#configure-workflow-dispatch}

KestreLynx passes no inputs other than `no_cache`.
In `on.workflow_dispatch.inputs`, change `required: true` to `required: false` only for inputs that can be omitted when KestreLynx starts the workflow.

If any input cannot be omitted, keep it required and prepare a separate workflow for CI rebuilds.

For automatic fix targets, KestreLynx uses the repository's default branch.
If `base_branch` in a manual mapping differs from the repository's default branch, the same workflow file must also be present on the default branch.

## Allowing builds without the cache {#configure-rebuild-no-cache}

For automatic fix targets, `workflow_dispatch` must declare a `no_cache` input and the build step must specify `pull: true`, whether or not you use the build cache.

Manual mappings require `workflow_dispatch`, but the `no_cache` input is required only if you use the build cache.
If you use a manual mapping without the build cache, proceed to [Specifying the workflow in the Dockerfile mapping](#map-rebuild-workflow).

Follow these steps to allow builds without the cache.

1. Edit the workflow file on the default branch for automatic fix targets or on `base_branch` for manual mappings and add an optional `no_cache` input to `on.workflow_dispatch.inputs`

    For `no_cache`, omit `type` or set it to `boolean` or `string`.
    This example declares the input as a `boolean` and uses the cache for normal runs.

    ```yaml
    on:  # Keep existing triggers
      workflow_dispatch:  # Allow manual runs
        inputs:
          no_cache:  # Input for building without the cache
            type: boolean
            required: false  # Make the input optional
            default: false  # Use the cache for normal runs
    ```

2. Edit the build step to build without the cache when `no_cache` is `true`

    If you use `docker/build-push-action`, merge the following settings into `with` in the existing build step.

    ```yaml
    with:
      pull: true  # Pull the base image again
      no-cache: ${{ inputs.no_cache == true }}  # Bypass the cache when no_cache is true
    ```

    If you use `docker build`, specify `--no-cache` in addition to `--pull` when `no_cache` is `true`.

3. If you declare `no_cache` as a `string`, disable the cache when the input matches the string `"true"`

## Specifying the workflow in the Dockerfile mapping {#map-rebuild-workflow}

In a manual mapping, specify the rebuild workflow in `rebuild_workflow` in the same mapping entry as `dockerfile`.
For instructions on specifying the workflow in a manual mapping, see the setup guide for [Docker](getting-started-docker.md#docker-rebuild-mapping), [Docker Compose](getting-started-compose.md#compose-rebuild-mapping), or [Kubernetes](getting-started-kubernetes.md#kubernetes-rebuild-mapping).

You do not need to set `remediation.rebuild.enabled` for manual mappings.
When KestreLynx starts the workflow, the entire workflow runs, including any deployment steps.

This example starts `build.yml` on `main` in `example/application` for the Compose service `compose/example/app`.

```yaml
remediation:
  mappings:
    - workload: compose/example/app  # Running service
      repository: example/application  # Repository containing the Dockerfile and workflow
      base_branch: main  # Branch on which to start the workflow
      dockerfile:
        path: docker/Dockerfile  # Dockerfile to use for the build
        target: runtime  # Stage to build
      rebuild_workflow: build.yml  # Add this setting
```

The following table shows how to adapt the mapping above to different situations.

| Situation | How to write the mapping |
| --- | --- |
| Compose identifies the Dockerfile through `build` | Still include `dockerfile` in the same mapping entry as `rebuild_workflow` |
| The workflow builds a stage other than the last stage in the Dockerfile | Set `dockerfile.target` to that stage's name |
| You have configured `compose` | You can keep that setting as well |

If you have registered a GitHub App, you do not need to configure any settings to enable remediation plans and pull requests.
To start rebuilds without creating remediation PRs, add the following settings to the same `remediation` section.

```yaml
remediation:
  pull_requests:
    enabled: false  # Disable remediation PRs while keeping CI rebuilds enabled
```

See [Workflow for CI rebuilds](configuration-remediation.md#remediation-rebuild-workflow) for filename restrictions.

See [Workflow start and follow-up results](remediation-update-results.md#workflow-results) for how to interpret the results and what to do after the workflow starts.
If the workflow does not start, see [Checking a workflow that does not start](remediation-troubleshooting.md#check-missing-rebuild).

## Checking rebuild workflow readiness {#check-rebuild-workflow}

For automatic fix targets, check the `automatic fix target` lines in the logs after the next scan.
The following text appears at the end of `built_from` only when `remediation.rebuild.enabled` is `true`.

| End of `built_from` | Meaning |
| --- | --- |
| `, rebuilt by <workflow filename>` | The workflow is ready for rebuilds |
| `, not rebuilt by <workflow filename>: …` | A comma-separated list of all missing requirements follows the filename |

The following table lists the messages that appear after `not rebuilt by` and how to address them.

| Log message | What to do |
| --- | --- |
| `it has no workflow_dispatch trigger` | Add `workflow_dispatch` under `on` in the workflow |
| `its workflow_dispatch declares no no_cache input` | Declare `no_cache` in `on.workflow_dispatch.inputs` and omit `type` or set it to `boolean` or `string` |
| `its build step has no pull: true` | Add `pull: true` under `with` in every `docker/build-push-action` step that builds the target image |

Commit the edited workflow file to the default branch and check the logs again after the next scan.

If a rebuild is expected to resolve any findings, you can check why KestreLynx skipped the rebuild in the Slack notification on the line beginning with `Rebuild:` and containing `in CI`.
The generic webhook includes the reason code in `rebuilds[].reason`.

If multiple requirements are missing, the notification and webhook show only the first applicable reason in the following order.

1. `rebuild_no_dispatch_trigger`
2. `rebuild_no_cache_input`
3. `rebuild_no_base_pull`

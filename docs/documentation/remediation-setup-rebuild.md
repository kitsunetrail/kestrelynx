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

If `base_branch` differs from the repository's default branch, the same workflow file must also be present on the default branch.

## Allowing builds without the cache {#configure-rebuild-no-cache}

For workflows that use the build cache, make it possible to repeat the upgrade of all OS packages in the Dockerfile.
If you do not use the build cache, proceed to [Specifying the workflow in the Dockerfile mapping](#map-rebuild-workflow).

1. Edit the workflow file on `base_branch` and add an optional `no_cache` input to `on.workflow_dispatch.inputs`

    This example declares the input as a `boolean` and uses the cache for normal runs.

    ```yaml
    on:
      workflow_dispatch:
        inputs:
          no_cache:
            type: boolean
            required: false
            default: false
    ```

2. Edit the build step to build without the cache when `no_cache` is `true`

    If you use `docker/build-push-action`, merge the following settings into `with` in the existing build step.

    ```yaml
    with:
      pull: true
      no-cache: ${{ inputs.no_cache == true }}
    ```

    If you use `docker build`, specify `--no-cache` in addition to `--pull` when `no_cache` is `true`.

3. If you declare `no_cache` as a `string`, disable the cache when the input matches the string `"true"`

## Specifying the workflow in the Dockerfile mapping {#map-rebuild-workflow}

If the workflow builds a stage other than the last stage in the Dockerfile, set `dockerfile.target` to that stage's name.
Even when Compose identifies the Dockerfile through `build`, the same mapping entry as `rebuild_workflow` must include `dockerfile`.

This example starts `build.yml` on `main` in `example/application` for the Compose service `compose/example/app` while leaving remediation pull requests disabled.
The workflow builds the `runtime` stage.

```yaml
remediation:
  enabled: true
  pull_requests:
    enabled: false
  github:
    tokens:
      - owner: example
        token: example-token
  mappings:
    - workload: compose/example/app
      repository: example/application
      base_branch: main
      dockerfile:
        path: docker/Dockerfile
        target: runtime
      rebuild_workflow: build.yml
```

If you use remediation pull requests, leave `pull_requests.enabled` set to `true`.
If you have configured `compose`, you can keep that setting as well.

See [Workflow for CI rebuilds](configuration-remediation.md#remediation-rebuild-workflow) for filename restrictions.

See [Workflow start and follow-up results](remediation-update-results.md#workflow-results) for how to interpret the results and what to do after the workflow starts.
If the workflow does not start, see [Checking a workflow that does not start](remediation-troubleshooting.md#check-missing-rebuild).

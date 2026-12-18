---
title: Enabling CI rebuilds
description: "Set up a GitHub token, workflow inputs, and a Dockerfile mapping so KestreLynx can start a GitHub Actions workflow when a rebuild alone should resolve findings."
---

# Enabling CI rebuilds

Review remediation plans before enabling CI rebuilds for images used with Docker, Compose, or Kubernetes.
You can leave remediation pull requests disabled.

First follow [Enabling remediation plans](remediation-setup.md#enable-fix-plans) and verify remediation plan startup on [Docker](remediation-setup-docker.md#verify-fix-plans) or [Kubernetes](remediation-setup-kubernetes.md#kubernetes-verify-plans).

## Adding a trigger to the workflow {#configure-workflow-dispatch}

Edit the workflow file in the target GitHub repository so that KestreLynx can start the workflow.

1. In `.github/workflows/` in the mapped repository, open the file for the workflow that builds the image from the target Dockerfile on `base_branch`
2. Add `workflow_dispatch` to the existing `on` section and keep the other triggers

    This example adds just the trigger.

    ```yaml
    on:
      workflow_dispatch:
    ```

3. In `on.workflow_dispatch.inputs`, change `required: true` to `required: false` only for inputs that can be omitted when KestreLynx starts the workflow

    KestreLynx passes no inputs other than `no_cache`.
    If any input cannot be omitted, keep it required and prepare a separate workflow for CI rebuilds.

4. Edit the workflow's build step to pull the base image again if new content is available under the same tag

    If you use `docker build`, add `--pull`.
    If you use `docker/build-push-action`, add `pull: true` to `with` in the existing build step.

5. Commit the edited workflow file to `base_branch`

    If `base_branch` differs from the repository's default branch, place the same workflow file on the default branch as well.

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
4. Apply the workflow file changes to the target branch

## Specifying the workflow in the Dockerfile mapping {#map-rebuild-workflow}

In `config.yml`, add `rebuild_workflow` to each mapping for which you want to allow CI rebuilds.

1. Follow [Preparing GitHub access](remediation-setup.md#prepare-github-access) to grant the token for the target repository Contents: Read and Actions: Read and write permissions
2. Check that `remediation.enabled` is `true` in `config.yml`
3. Check `workload`, `repository`, and `base_branch` in the target entry in `remediation.mappings`
4. In the same entry, set `dockerfile.path` to the path of the Dockerfile used by the workflow and, if building a stage other than the last one, set `dockerfile.target` to that stage's name
5. Add `rebuild_workflow` at the same indentation level as `dockerfile` and specify only the filename directly under `.github/workflows/`

    This example starts `build.yml` on `main` in `example/application` for the Compose service `compose/example/app` while leaving remediation pull requests disabled.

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

    Merge these settings into your existing `config.yml` and replace the example values with your actual values.
    If you use remediation pull requests, leave `pull_requests.enabled` set to `true`.

6. Check that `dockerfile` is in the same entry as `rebuild_workflow` even when the Dockerfile can be determined from the Compose `build` setting

    If you have configured `compose`, you can keep that setting as well.
    See [Workflow for CI rebuilds](configuration-remediation.md#remediation-rebuild-workflow) for filename restrictions.

## Applying the configuration and verifying startup {#verify-rebuilds}

Apply the changes to `config.yml` and verify that KestreLynx starts the workflow when a scan finds eligible findings.

1. Run the commands below for your setup to apply the changes

    - For Docker, run the following command

        ```bash
        docker restart kestrelynx
        ```

    - For Docker Compose, run the following command in the directory containing `docker-compose.yml`

        ```bash
        docker compose restart
        ```

    - If you run KestreLynx inside a Kubernetes cluster, run the following commands in the working directory

        ```bash
        kubectl create secret generic kestrelynx-config \
          --namespace kestrelynx \
          --from-file=config.yml=config.yml \
          --dry-run=client -o yaml | kubectl apply -f -
        kubectl rollout restart -n kestrelynx deployment/kestrelynx
        kubectl rollout status -n kestrelynx deployment/kestrelynx
        ```

    - If you run KestreLynx outside a Kubernetes cluster, run the following command on the Docker host

        ```bash
        docker restart kestrelynx
        ```

2. Run the command for viewing logs on [Docker](remediation-setup-docker.md#verify-fix-plans) or [Kubernetes](remediation-setup-kubernetes.md#kubernetes-verify-plans) and check for `fix plan enabled` and `fix plan built`
3. After a scan with findings eligible for a rebuild as described in [CI rebuilds and checks of running images](remediation-rebuild-logic.md), look for a line starting with `Rebuild:` and containing `in CI` in the remediation plan notification

    If you have no notification destination configured, check the [`rebuild request` and `rebuild problem`](configuration-notifications.md#no-notify-destination) log entries.
    For the generic webhook, see [Webhook rebuild fields](webhook-remediation-rebuild-reference.md).

See [Workflow start and follow-up results](remediation-update-results.md#workflow-results) for how to read the display and what to do after the workflow starts.
If the workflow does not start, see [Checks when the workflow does not start](remediation-troubleshooting.md#check-missing-rebuild).

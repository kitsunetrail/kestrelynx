---
description: "Run KestreLynx with Docker Compose and get scan notifications. Enable remediation plans and pull requests, CI rebuilds, the Sensor, and package removal PRs."
---

# Setup with Docker Compose

Start KestreLynx with Docker Compose and configure notifications, remediation plans, remediation pull requests, CI rebuilds, the Sensor, and package removal pull requests.
First, check the [requirements](getting-started.md#requirements).

## Start KestreLynx and receive notifications {#compose-start}

Prepare `docker-compose.yml` and `config.yml` in a working directory and start KestreLynx with Docker Compose.

1. Create a working directory and change to it.

    ```bash
    mkdir kestrelynx
    cd kestrelynx
    ```

2. Run the following command to download `docker-compose.yml`.

    ```bash
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/docker-compose.yml
    ```

    You can inspect the file's contents in [docker-compose.yml on GitHub](https://github.com/kitsunetrail/kestrelynx/blob/main/docker-compose.yml).

3. Create `config.yml` in the same directory and set `slack_webhook_url` to the webhook URL for your destination.

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    If you do not use a Slack Incoming Webhook, configure notifications as follows for your destination.

    - For a destination other than Slack, see [Notification destinations](configuration-notifications.md#notify-destinations).
    - If you are [running without a notification destination](configuration-notifications.md#no-notify-destination), create an empty `config.yml` file.

4. Run the following commands to start KestreLynx and display the logs.

    ```bash
    docker compose up -d
    docker compose logs -f
    ```

    The `kestrelynx-state` volume preserves scan history and the intel feed cache, so do not delete this volume.

5. Check the logs as described in [Verify startup](getting-started.md#verify-start).

## Enabling remediation plans {#compose-fix-plans}

To check update candidates for published images only, add the following settings to `config.yml` and proceed to step 3.

```yaml
remediation:
  enabled: true
```

To update image tags in a Compose file, Dockerfile base images, or language packages, map the target service to files on GitHub.

1. Run the following command to display the `running workload` lines in the startup logs and check the target workload's `workload=` value.

    ```bash
    docker compose logs kestrelynx 2>&1 | grep "running workload"
    ```

    Use `compose/<project>/<service>` for a monitored Compose service or `container/<name>` for a monitored container started with `docker run`.
    When using `container/<name>`, follow the [precautions in the Docker setup guide](getting-started-docker.md#docker-pull-requests) and avoid reusing the container name for another application.

2. Add [source mappings](remediation-setup.md#map-source) to `config.yml` using your actual repository, branch, and file paths.

    ```yaml
    remediation:
      enabled: true
      # github:  # private repositories only
      #   token: example-token  # Contents: Read
      mappings:
        - workload: compose/example/web  # value from step 1
          repository: example/application
          base_branch: main
          compose:  # Compose services only (omit this block for container/<name>)
            path: compose.yml
          dockerfile:  # base image
            path: Dockerfile
          dependencies:  # language packages
            directory: .
    ```

    For a private repository, remove the leading `# ` from the `github` and `token` lines and replace `example-token` with the token you obtained in [Preparing GitHub access](remediation-setup.md#prepare-github-access).

    You can omit `dockerfile` if KestreLynx can identify the Dockerfile from the Compose `build` setting.

3. If you use private images, add [registry credentials](remediation-setup.md#configure-registry-auth) at the top level of `config.yml`.

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "REPLACE_WITH_REGISTRY_READ_TOKEN"
    ```

    Replace the hostname and credentials with their actual values.

4. Run the following command in the directory containing `docker-compose.yml` to apply the changes.

    ```bash
    docker compose restart
    ```

5. Run `docker compose logs -f kestrelynx` and verify that `fix plan enabled` shows `pull_requests=false` and a `mappings` count matching the number of configured source mappings, and that `fix plan built` appears after the scan.

    Even if all three candidate counts in `fix plan built` (`update_candidate`, `dependency_update_candidates`, and `dockerfile_update_candidates`) are zero, this does not mean that remediation plans are disabled.

    Check the target images and update candidates in the [notification](remediation-results.md#slack-fields) or in [`plan.json`](remediation-pr-logic.md#stored-records) if you have no notification destination configured.
    If you configured source mappings, also verify the workloads and target files in `config.yml`.

## Enabling remediation pull requests {#compose-pull-requests}

When running on multiple hosts, follow [PR creation prerequisites and cautions](remediation-setup.md#enable-pr-creation) and assign PR creation for the same file to one instance.

After checking the update targets in the remediation plan, enable PR creation for the mapped repository.

1. In `config.yml`, keep the source mappings for remediation plans and enable remediation pull requests as follows.

    ```yaml
    remediation:
      enabled: true
      github:  # Add if missing, otherwise update token permissions
        token: example-token  # Contents and Pull requests: Read and write
      mappings:
        - workload: compose/example/web
          repository: example/application
          base_branch: main
          compose:  # Compose services only (omit this block for container/<name>)
            path: compose.yml
          dockerfile:
            path: Dockerfile
          dependencies:
            directory: .
      pull_requests:  # added
        enabled: true  # added
    ```

    Replace `example-token` with the token you obtained in [Preparing GitHub access](remediation-setup.md#prepare-github-access).
    If you also use CI rebuilds, the token needs Read and write permissions for Contents, Pull requests, and Actions.

2. Run the following command in the directory containing `docker-compose.yml` to apply the changes.

    ```bash
    docker compose restart
    ```

3. Run `docker compose logs -f kestrelynx` and verify that `fix plan enabled` includes `pull_requests=true`.

    Check the PR status on the [“Pull request” line](remediation-results.md#slack-fields) in the next notification.

## Enabling CI rebuilds {#compose-rebuilds}

Configure KestreLynx to start a GitHub Actions workflow for images whose findings are expected to be resolved by a rebuild alone.

1. Add a manual trigger to the build workflow in the target repository.

    ```yaml
    on:  # keep the existing triggers
      workflow_dispatch:  # added
    ```

    Check the [required inputs](remediation-setup-rebuild.md#configure-workflow-dispatch) and, if you use the build cache, add the [`no_cache` setting](remediation-setup-rebuild.md#configure-rebuild-no-cache).

2. Edit the `docker/build-push-action` build step to pull the base image again under the same tag.

    ```yaml
    with:
      pull: true  # added
    ```

    If you use `docker build`, add `--pull`.

3. Commit the edited workflow file to the mapping's `base_branch`.

    If `base_branch` differs from the repository's default branch, place the same workflow file on the default branch as well.

4. In `config.yml`, add the rebuild workflow to the source mapping for remediation plans.

    ```yaml
    remediation:
      enabled: true
      github:  # Add if missing, otherwise update token permissions
        token: example-token  # Contents: Read, Actions: Read and write
      mappings:
        - workload: compose/example/web
          repository: example/application
          base_branch: main
          compose:  # Compose services only (omit this block for container/<name>)
            path: compose.yml
          dockerfile:
            path: Dockerfile  # Dockerfile used by the workflow
          rebuild_workflow: build.yml  # added (filename directly under .github/workflows/)
          dependencies:
            directory: .
    ```

    Even when KestreLynx can identify the Dockerfile from the Compose `build` setting, you must specify `dockerfile` to start a rebuild.

    Replace `example-token` with the token you obtained in [Preparing GitHub access](remediation-setup.md#prepare-github-access).
    If you also use remediation pull requests, keep the `pull_requests` setting from [Enabling remediation pull requests](#compose-pull-requests) and the token permissions required for both features.

5. Run the following command in the directory containing `docker-compose.yml` to apply the changes.

    ```bash
    docker compose restart
    ```

6. After a scan with findings eligible for a rebuild, check the Slack notification for a line starting with `Rebuild:` and containing `in CI`.

    For a generic webhook, check the [rebuild fields](webhook-remediation-rebuild-reference.md).
    If you are [running without a notification destination](configuration-notifications.md#no-notify-destination), run `docker compose logs -f kestrelynx` and check both the `rebuild request` and `rebuild problem` lines.

    See [Workflow start and follow-up results](remediation-update-results.md#workflow-results) for how to interpret the results.
    If the workflow does not start, see [Checking a workflow that does not start](remediation-troubleshooting.md#check-missing-rebuild).

## Enabling runtime usage {#compose-runtime}

[Sensor (runtime usage)](runtime-usage.md) is an experimental feature.
The Sensor observes which packages running programs use, and KestreLynx shows runtime usage in Slack and webhook notifications.

You need a Docker host that uses cgroup v2. For details, see [Runtime usage](runtime-usage.md).

When you restart the main agent, it creates and starts the Sensor container.

1. Add the following settings to `config.yml`.

    ```yaml
    runtime:  # added
      enabled: true  # added
    ```

2. Run the following command in the directory containing `docker-compose.yml` to apply the changes.

    ```bash
    docker compose restart
    ```

3. Run `docker ps` and check that the `STATUS` of `kestrelynx-sensor` starts with `Up`.

    When you receive a scan notification in Slack, check that it contains no [Sensor warnings](slack-warnings-display.md#sensor-warnings).
    If you receive the notification via webhook, check that [`runtime.sensor_status`](webhook-runtime-reference.md#sensor-fields) is `ok`.

## Enabling package removal pull requests {#compose-removal}

KestreLynx opens a PR that adds instructions to the Dockerfile to remove vulnerable apk packages whose use the Sensor did not observe from the image.
This applies to images that use apk and have a Trivy OS family of `alpine`, `wolfi`, or `chainguard`.

First, enable the [Sensor](#compose-runtime) and [remediation pull requests](#compose-pull-requests) and map the workload to its Dockerfile in the source mappings.
For details, see [Supported images and requirements](remediation-removal.md#removal-requirements).

1. Add the two lines marked `# added` in the following example to the existing settings in `config.yml`.

    ```yaml
    runtime:
      enabled: true
    remediation:
      enabled: true
      github:
        token: example-token  # Contents and Pull requests: Read and write (also Actions: Read and write if you use CI rebuilds)
      mappings:
        - workload: compose/example/web
          repository: example/application
          base_branch: main
          compose:  # Compose services only (omit this block for container/<name>)
            path: compose.yml
          dockerfile:
            path: Dockerfile
          rebuild_workflow: build.yml  # only if you use CI rebuilds
          dependencies:
            directory: .
      pull_requests:
        enabled: true
      package_removal:  # added
        enabled: true  # added
    ```

    See [Package removal PR settings](remediation-removal.md#removal-settings) to specify packages to keep (`keep`) or set the observation period in days.

2. Run the following command in the directory containing `docker-compose.yml` to apply the changes.

    ```bash
    docker compose restart
    ```

3. Check that the Sensor can observe events through eBPF.

    Check that the Slack scan notification contains no [Sensor warnings](slack-warnings-display.md#sensor-warnings) or that [`runtime.events_status`](webhook-runtime-reference.md#sensor-fields) is `ok` in the webhook payload.

    If you have not received a scan notification via Slack or webhook, run the following command and check that `eBPF event collection unavailable` does not appear in the latest startup logs of the Sensor container.

    ```bash
    docker logs kestrelynx-sensor
    ```

4. While the Sensor is running, recreate any target containers that were already running when you installed the Sensor.

The first removal candidates can appear at a scan after the Sensor has continuously observed every target container from startup for at least `observation_days` days (7 by default).

When KestreLynx opens a PR, follow the [Checks before merging](remediation-removal.md#removal-before-merge).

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

## Configuring private image authentication {#compose-registry-auth}

If you monitor private images, configure the credentials that KestreLynx needs to read those images for remediation plans under `registries` at the top level of `config.yml`.

1. Replace the hostname and credentials in the following example with their actual values and add `registries` at the top level of `config.yml`.

    ```yaml
    registries:  # image registry credentials
      - host: registry.example.com  # registry hostname
        username: example-puller  # username
        password: "example-read-token"  # password or token
    ```

    For Docker Hub, specify `host: docker.io` and `token_hosts: [auth.docker.io]`.
    Since `ghcr.io` does not support fine-grained tokens, set `password` to a personal access token (classic) with the `read:packages` scope.

    For a description of each key, see [Image registry authentication](configuration.md#registries).

2. Run the following command in the directory containing `docker-compose.yml` to apply the changes.

    ```bash
    docker compose restart
    ```

## Enabling remediation with a GitHub App {#compose-github-app}

In this section, you register a GitHub App to enable remediation plans and pull requests, then configure CI rebuilds.
If KestreLynx cannot determine the fix target automatically or you do not use a GitHub App, follow the steps in the next section, [Enabling remediation manually](#compose-manual).

### Enabling remediation plans and pull requests {#compose-fix-plans}

Registering a GitHub App enables remediation plans and pull requests starting with the next scan, without editing `config.yml` or restarting KestreLynx.

Sign in to GitHub in a browser using the repository owner's account.
If the owner is an organization, sign in using an organization owner's account.

Follow these four steps to register a GitHub App.

1. In the directory containing `docker-compose.yml`, replace `<owner>` in the following command with the name of the user or organization that owns the repository containing the source for the running container, then run the command.

    ```bash
    docker compose exec kestrelynx kestrelynx github register <owner>
    ```

2. Open the URL displayed by the command in your browser and click “Create GitHub App” on GitHub.
3. Copy the single line of text from the next page, paste it into the command prompt, and press Enter to submit it.
4. Open the link to install the app displayed by the command, select the repositories you want KestreLynx to work with (the repository that builds the image and the repository containing the Compose file), and install the app.

If you need to register again, signed in with a different account, or have multiple owners (run the command for each owner), see [Registering a GitHub App](remediation-setup.md#register-github-app).

When registration succeeds, the command lists the features that take effect starting with the next scan near the end of its output.
With the default settings, it displays the following line.

```text
From the next cycle, KestreLynx makes fix plans and opens pull requests. No change of the configuration file and no restart is needed.
```

For each running workload not listed in `remediation.mappings`, KestreLynx automatically selects the fix target from the repositories the app is installed on.
KestreLynx begins determining the fix targets during the first scan that starts after registration is complete.

To check the fix targets without waiting for the next scan, run the following command in the directory containing `docker-compose.yml` to restart KestreLynx and run the startup scan.

```bash
docker compose restart
```

After the scan finishes, run the following command to check the fix target for each workload in the logs.

```bash
docker compose logs kestrelynx 2>&1 | grep "automatic fix target"
```

In this sample output, KestreLynx determined the fix target for the workload on the first line but could not determine it for the workload on the second line.

```text
time=2026-06-01T09:02:15.123Z level=INFO msg="automatic fix target" workload=compose/shop/web built_from="example-org/web@main Dockerfile Dockerfile, dependencies in . (node)" deployed_from="example-org/infra@main Compose file docker-compose.yml, service web"
time=2026-06-01T09:02:15.123Z level=INFO msg="automatic fix target: not decided, write a mapping for the workload in remediation.mappings to set one" workload=compose/shop/worker no_build_source="no workflow of an installed repository pushes its image name with docker/build-push-action" no_deploying_file="no Compose file of an installed repository is at the place its containers name and defines the service with its image"
```

For help reading the log lines, see [Automatic selection of fix targets](remediation-setup.md#automatic-targets).

Check the PR status on the [“Pull request” line](remediation-results.md#slack-fields) in the notification.

Additional configuration is needed only in the following cases.

| Case | What to do |
| --- | --- |
| KestreLynx cannot determine the fix target for a workload | [Set fix targets manually](#compose-manual-targets) |
| You want remediation plans without creating PRs | Set `remediation.pull_requests.enabled: false` and restart KestreLynx. |
| You run KestreLynx on multiple hosts | Select a given repository for installation on only one host. |
| You use a token instead of a GitHub App | [Use a token instead of a GitHub App](#compose-token) |

For configuration on multiple hosts, see [PR creation prerequisites and cautions](remediation-setup.md#enable-pr-creation).

If you changed `config.yml`, run the following command in the directory containing `docker-compose.yml` to apply the changes.

```bash
docker compose restart
```

### Enabling CI rebuilds {#compose-rebuilds}

Configure KestreLynx to start a GitHub Actions workflow for images whose findings are expected to be resolved by a rebuild alone.

1. Add a manual trigger and a `no_cache` input to the build workflow in the target repository.

    ```yaml
    on:  # keep the existing triggers
      workflow_dispatch:  # added
        inputs:  # added
          no_cache:  # added
            type: boolean  # added
            required: false  # added
            default: false  # added
    ```

    Check the [required inputs](remediation-setup-rebuild.md#configure-workflow-dispatch).

2. Add the following settings to the `docker/build-push-action` build step to pull the base image again and skip the cache when `no_cache` is `true`.

    ```yaml
    with:
      pull: true  # added
      no-cache: ${{ inputs.no_cache == true }}  # added
    ```

    KestreLynx cannot automatically find workflows that use `docker build`.
    [Specify the workflow in a manual mapping](#compose-rebuild-mapping).

3. Commit the edited workflow file to the repository's default branch.

4. Add the following settings to `config.yml` to start rebuilds for automatic fix targets.

    ```yaml
    remediation:
      rebuild:
        enabled: true  # start automatically discovered build workflows that are ready for rebuilds
    ```

    If you have already set `remediation.rebuild.enabled: true`, skip steps 4 and 5.
    Workflows you prepare later also become eligible starting with the next scan.

    Starting the workflow runs the entire workflow, including deployment if the workflow deploys the image.

    For workloads that use manual mappings, [add `rebuild_workflow` to the Dockerfile mapping](#compose-rebuild-mapping).

5. Run the following command in the directory containing `docker-compose.yml` to apply the changes.

    ```bash
    docker compose restart
    ```

6. After the next scan, run the following command and verify that `rebuilt by` appears on the `automatic fix target` line in the logs.

    ```bash
    docker compose logs kestrelynx 2>&1 | grep "automatic fix target"
    ```

    If `not rebuilt by` appears, see [Checking rebuild workflow readiness](remediation-setup-rebuild.md#check-rebuild-workflow).

7. After a scan with findings eligible for a rebuild, check the Slack notification for a line starting with `Rebuild:` and containing `in CI`.

    For a generic webhook, check the [rebuild fields](webhook-remediation-rebuild-reference.md).
    If you are [running without a notification destination](configuration-notifications.md#no-notify-destination), run `docker compose logs -f kestrelynx` and check both the `rebuild request` and `rebuild problem` lines.

    See [Workflow start and follow-up results](remediation-update-results.md#workflow-results) for how to interpret the results.
    If the workflow does not start, see [Checking a workflow that does not start](remediation-troubleshooting.md#check-missing-rebuild).

## Enabling remediation manually {#compose-manual}

This section explains how to specify a GitHub token, fix target mappings, and a rebuild workflow in `config.yml`.

### Using a token instead of a GitHub App {#compose-token}

If you do not register a GitHub App, specify a GitHub token in `config.yml` to enable remediation pull requests.

1. Obtain a fine-grained token limited to the target repositories.

    For the required permissions, see the table in [Using a GitHub token](remediation-setup.md#use-github-token).

2. Replace the token with its actual value and add the following settings to `config.yml` to enable remediation pull requests.

    ```yaml
    remediation:  # remediation plans and pull requests settings
      github:  # GitHub credentials
        token: example-token  # token from step 1
      pull_requests:  # remediation PR settings
        enabled: true  # enable remediation PRs
    ```

    If the target repositories have multiple owners, see [Using a GitHub token](remediation-setup.md#use-github-token) for how to specify the tokens.
    To enable remediation plans without creating remediation PRs, replace the two lines for `pull_requests.enabled` with `enabled: true` directly under `remediation` (`remediation.enabled`).

    Make the configuration file containing the token readable only by its owner and exclude it from commits to the repository.

3. Follow the steps in [Setting fix targets manually](#compose-manual-targets) to add mappings for all target workloads and apply the changes.

4. Verify that the `fix plan enabled` line in the startup logs includes `pull_requests=true`.

    ```bash
    docker compose logs kestrelynx 2>&1 | grep "fix plan enabled"
    ```

    If you enabled only remediation plans without creating remediation PRs in step 2, the same line shows `pull_requests=false`.

### Setting fix targets manually {#compose-manual-targets}

Specify the fix target (repository, branch, and file paths) for each workload in `remediation.mappings`.
If you registered a GitHub App, write a mapping for each workload whose fix target KestreLynx could not determine automatically, or if you use a token instead of a GitHub App, write a mapping for every target workload.

For a workload with a manual mapping, only the files listed in the mapping are fix targets.

1. Check the `workload=` value for the workload you want to map on the `running workload` line in the startup logs.

    ```bash
    docker compose logs kestrelynx 2>&1 | grep "running workload"
    ```

    If you registered a GitHub App, the `automatic fix target: not decided` lines identify workloads for which KestreLynx could not determine the fix target.

    ```bash
    docker compose logs kestrelynx 2>&1 | grep "automatic fix target: not decided"
    ```

    For how to interpret the reasons KestreLynx could not determine a fix target, see [Troubleshooting automatic selection of fix targets](remediation-troubleshooting.md#check-automatic-target).

2. Add the mapping to `config.yml` and replace the repository, branch, and file paths with their actual values.

    ```yaml
    remediation:  # remediation plans and pull requests settings
      mappings:  # mappings between workloads and files
        - workload: compose/shop/web  # workload= value from step 1
          repository: example/shop  # repository containing the target files
          base_branch: main  # target branch for remediation PRs
          compose:  # image tag updates in the Compose file
            path: compose.yml  # path from the repository root
          dockerfile:  # base image updates
            path: Dockerfile  # path from the repository root
          dependencies:  # language package updates
            directory: .  # dependency file directory
    ```

    Keep only the settings for the files you want to update.
    For a list of keys, see [Compose mappings](configuration-remediation.md#remediation-mappings-compose), and for how to choose the dependency file directory, see [Mapping the source](remediation-setup.md#map-source).

3. Run the following command in the directory containing `docker-compose.yml` to apply the changes.

    ```bash
    docker compose restart
    ```

4. Verify that the `mappings` value on the `fix plan enabled` line in the startup logs matches the number of configured mappings.

    ```bash
    docker compose logs kestrelynx 2>&1 | grep "fix plan enabled"
    ```

### Specifying the rebuild workflow manually {#compose-rebuild-mapping}

If you use a manual mapping or your workflow uses `docker build`, specify the workflow filename in the target workload's mapping to start a rebuild.
Manual mappings do not require the `remediation.rebuild.enabled` setting.

1. Place the workflow file on the mapping's `base_branch` and add a manual trigger (`workflow_dispatch`).

    The `no_cache` input is required only if you use the build cache.
    If `base_branch` differs from the repository's default branch, the same workflow file is also required on the default branch.

    For details, see [Allowing builds without the cache](remediation-setup-rebuild.md#configure-rebuild-no-cache).

2. In `config.yml`, add `rebuild_workflow` to the same mapping entry as `dockerfile`.

    ```yaml
    remediation:  # remediation plans and pull requests settings
      mappings:  # mappings between workloads and files
        - workload: compose/shop/web  # workload= value from the logs
          repository: example/shop  # repository containing the Dockerfile and workflow
          base_branch: main  # branch on which to start the workflow
          compose:  # image tag updates in the Compose file
            path: compose.yml  # path from the repository root
          dockerfile:  # Dockerfile used for the build
            path: Dockerfile  # path from the repository root
          rebuild_workflow: build.yml  # added
          dependencies:  # language package updates
            directory: .  # dependency file directory
    ```

    Even when KestreLynx can identify the Dockerfile from the Compose `build` setting, explicitly specify `dockerfile` in the same mapping entry as `rebuild_workflow`.
    For filename restrictions, see [Workflow for CI rebuilds](configuration-remediation.md#remediation-rebuild-workflow).

3. Run the following command in the directory containing `docker-compose.yml` to apply the changes.

    ```bash
    docker compose restart
    ```

4. After a scan with findings eligible for a rebuild, check the Slack notification for a line starting with `Rebuild:` and containing `in CI`.

    See [Workflow start and follow-up results](remediation-update-results.md#workflow-results) for how to interpret the results.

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

First, enable the [Sensor](#compose-runtime) and [register a GitHub App](#compose-fix-plans).
For details, see [Supported images and requirements](remediation-removal.md#removal-requirements).

1. Add the two lines marked `# added` in the following example to the existing settings in `config.yml`.

    ```yaml
    runtime:
      enabled: true
    remediation:  # add this line if missing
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

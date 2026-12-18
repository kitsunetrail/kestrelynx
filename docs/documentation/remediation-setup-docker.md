---
title: Enabling remediation plans and pull requests on Docker
description: "Map Compose services and docker run containers to GitHub files in the host's config.yml. Verify KestreLynx remediation plans before enabling pull requests."
---

# Enabling remediation plans and pull requests on Docker

Enable remediation plans and pull requests for Compose services and containers started with `docker run`.
Complete the shared preparation in [Enabling remediation plans](remediation-setup.md#enable-fix-plans) first.

If you only want to check candidates for published images without configuring mappings, merge the following minimal configuration into the host's `config.yml`.

```yaml
remediation:
  enabled: true
```

Proceed to [Verifying remediation plans](#verify-fix-plans).

If you configure mappings, use the section matching how the monitored containers are started, then [verify remediation plans](#verify-fix-plans) and [enable pull requests](#docker-enable-pull-requests).

Edit the host's `config.yml` in the KestreLynx deployment directory.
The `config.yml` created in [Setup instructions](getting-started.md) is mounted at `/etc/kestrelynx/config.yml` inside the container.

See [Terms](index.md#terms) for the terminology used on this page.

## Mapping Compose services {#compose-mappings}

Map Compose services to the files to update in a GitHub repository.

### Identifying the workload key {#identify-workload}

The KestreLynx startup logs show one `running workload` line per running workload. Containers in the same Compose service share one line.

```sh
docker logs kestrelynx 2>&1 | grep "running workload"
```

For a Compose service, the `workload=` value has the form `compose/<project>/<service>`.

```text
level=INFO msg="running workload" workload=compose/example/web image=nginx:1.27.0
```

Copy the target service's `workload=` value exactly as shown into `remediation.mappings[].workload`. In this example, the value is `compose/example/web`.

### Configuring the mapping {#compose-mapping-example}

Specify the file to update using the configuration keys selected in the shared [source mapping instructions](remediation-setup.md#map-source).

1. Replace the workload key, GitHub repository, branch, and target file in the example below with their actual values
2. Keep the notification destination in the host's `config.yml` and configure `remediation` for the files you want to update

    This example shows the complete `config.yml` for sending notifications to Slack and updating an image tag in a Compose file.

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    remediation:
      enabled: true
      mappings:
        - workload: compose/example/web
          repository: example/deployment
          base_branch: main
          compose:
            path: compose.yml
    ```

    Set `compose.service` to the service name in the Compose file only if it differs from the service name at the end of `workload`.

    This example updates the Dockerfile and dependency files of an application you build and run with Compose.
    Instead of the image tag example, merge the following configuration into `remediation` in the host's `config.yml`.

    ```yaml
    remediation:
      enabled: true
      mappings:
        - workload: compose/example/web
          repository: example/application
          base_branch: main
          dockerfile:
            path: Dockerfile
          dependencies:
            directory: .
    ```

    You can omit the `dockerfile` mapping if KestreLynx can identify the Dockerfile from the mapped service's `build` setting, as described in [Compose settings](configuration-remediation.md#remediation-mappings-compose).

See [Compose settings](configuration-remediation.md#remediation-mappings-compose) for configuration keys and constraints on multiple mappings, and [basic settings](configuration-remediation.md#remediation-basics) for the enablement keys.

## Mapping docker run containers {#docker-run-mappings}

In Docker mode, map containers started without Compose by their names.
For published images, KestreLynx does not create PRs that change the image tag used to start the container.

To update a Dockerfile or dependency files on GitHub, follow these steps.

1. Run `docker logs kestrelynx 2>&1 | grep "running workload"` and copy the target container's `workload=` value (`container/<name>`) into `remediation.mappings[].workload`
2. Replace the example values below with actual values and merge the configuration into `remediation` in the host's `config.yml`

    This example maps the Dockerfile and dependency directory for `example-api` in one entry.

    ```yaml
    remediation:
      enabled: true
      mappings:
        - workload: container/example-api
          repository: example/application
          base_branch: main
          dockerfile:
            path: Dockerfile
          dependencies:
            directory: .
    ```

    If the repositories or branches differ, use separate entries with the same `workload`.
    See the shared [source mapping instructions](remediation-setup.md#map-source) for preparing dependency directories and [docker run settings](configuration-remediation.md#remediation-mappings-docker-run) for name and configuration constraints.

When recreating a container for the same application, specify the same name with `docker run --name`.
KestreLynx does not verify that the container was built from the specified repository, so do not reuse its name for another application.

Reusing a name can cause PRs based on another application's findings to be created in the repository still named in the configuration.
See [docker run containers](remediation-reference.md#docker-run-containers) for when containers are included and image store limitations.

## Verifying remediation plans {#verify-fix-plans}

Apply the configuration and verify that remediation plans are enabled and have processed the targets.
The following commands use the configuration from the [setup guide](getting-started.md).

1. Restart the container using the command for how you started KestreLynx itself

    - If you started KestreLynx with Compose, run the following command in the directory containing `docker-compose.yml`

        ```sh
        docker compose restart
        ```

    - If you started KestreLynx with `docker run`, run the following command

        ```sh
        docker restart kestrelynx
        ```

2. Run `docker compose logs -f kestrelynx` for Compose, or `docker logs -f kestrelynx` for `docker run`
3. In the startup log `fix plan enabled`, verify that `mappings` equals the configured number of mappings and that `pull_requests=false`
4. In the scan after startup or at the next scheduled time, check for `scanned image` for the target image and `fix plan built` for the remediation plan

    Zero values for the candidate counts `update_candidate`, `dependency_update_candidates`, and `dockerfile_update_candidates` do not mean that plans are disabled.

5. When a notification arrives, check that the workload, source, and update target are as intended using the [displayed fields](remediation-results.md#slack-fields)

If startup fails, check the error message in the log and the [remediation plan and pull request settings](configuration-remediation.md).
If you cannot find a plan, follow [checking for a missing plan](remediation-troubleshooting.md#check-missing-plan).

## Enabling remediation pull requests {#docker-enable-pull-requests}

After [verifying plans](#verify-fix-plans) and reviewing the shared [PR creation prerequisites and precautions](remediation-setup.md#enable-pr-creation), enable remediation pull request creation using the following steps.

1. In the host's `config.yml`, set the following values under `remediation`, retaining the existing mappings, credentials, and storage location

    ```yaml
    remediation:
      enabled: true
      pull_requests:
        enabled: true
    ```

2. Follow step 1 of [Verifying remediation plans](#verify-fix-plans) to restart the container using the command for how you started KestreLynx itself

3. Run `docker compose logs -f kestrelynx` for Compose, or `docker logs -f kestrelynx` for `docker run`, and check that `fix plan enabled` includes `pull_requests=true`

4. In the next cycle’s notification, check the “Pull request” and “Update” lines against [Displayed fields](remediation-results.md#slack-fields) to verify the PR status and update contents

For npm, pnpm, pip, uv, Go, Gradle, Rust, Ruby, and PHP updates, KestreLynx uses the Docker API to create, start, and remove work containers.
Maven updates do not use work containers.

The Docker socket's `:ro` mount does not restrict API operations, so the supplied Compose configuration does not need to change to `:rw`.

If you use a Docker API proxy, allow work container creation, startup, and removal.
If no PR is created, see [checking for a missing PR](remediation-troubleshooting.md#check-missing-pr).

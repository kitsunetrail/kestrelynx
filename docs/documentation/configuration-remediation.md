---
description: "Configure GitHub tokens, source mappings, rebuild workflows, processing limits, package removal, and work containers for KestreLynx remediation plans and PRs."
---

# Settings for remediation plans and pull requests

See the [remediation overview](remediation.md#contents) for an entry point and [Setup instructions by environment](getting-started.md#environments) for how to enable remediation.

## Basic settings {#remediation-basics}

Configure whether to enable remediation plans, remediation PRs, and CI rebuilds for automatic fix targets, and where to store records.
To start a rebuild with a manual mapping, use [`rebuild_workflow`](#remediation-rebuild-workflow).

See [Plan and PR execution scope](remediation-logic.md#plan-and-pr-execution) for the processing enabled by each setting, and [Stored files](remediation-pr-logic.md#stored-records) for stored content.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.enabled` | no | Depends on GitHub App registration | On Docker and Kubernetes, `true` enables remediation plans and `false` disables them even if a GitHub App is registered. |
| `remediation.pull_requests.enabled` | no | Depends on GitHub App registration | With `true`, KestreLynx creates remediation PRs using a GitHub App or a token, and with `false`, it creates no remediation PRs even if a GitHub App is registered. |
| `remediation.rebuild.enabled` | no | `false` | When set to `true`, KestreLynx starts the build workflows it finds for automatic fix targets that are ready for rebuilds. |
| `remediation.storage_dir` | no | `/var/lib/kestrelynx/remediation` | Absolute directory for plans, delivery records, PR records, rebuild request records, the tool cache, the fetched runtime table, and records of fetched work images. |

If you omit either of the following settings, KestreLynx checks for registered GitHub Apps on each scan and acts as follows.

| Omitted setting | Behavior |
| --- | --- |
| `remediation.enabled` | Remediation plans are enabled if at least one GitHub App is registered. |
| `remediation.pull_requests.enabled` | If at least one GitHub App is registered, KestreLynx enables remediation PRs and uses only GitHub Apps for writes, without using tokens from `config.yml`. |

If you omit `remediation.enabled`, any of the following settings enables remediation plans regardless of GitHub App registration.

- `remediation.pull_requests.enabled: true`
- `remediation.rebuild.enabled: true`
- `remediation.package_removal.enabled: true`
- `rebuild_workflow`

Specifying both `remediation.rebuild.enabled: true` and `remediation.enabled: false` causes a configuration error.

When KestreLynx starts a rebuild with `remediation.rebuild.enabled: true`, the entire workflow runs, including deployment if the workflow deploys the image.
For instructions, see “Enabling CI rebuilds” in the setup guide for [Docker](getting-started-docker.md#docker-rebuilds), [Docker Compose](getting-started-compose.md#compose-rebuilds), or [Kubernetes](getting-started-kubernetes.md#kubernetes-rebuilds).

Changing `state.path` does not change the storage location specified by `remediation.storage_dir`.

## GitHub tokens {#remediation-github}

Configure GitHub tokens for repositories whose owners have no registered GitHub App.
KestreLynx does not use the tokens configured in this section for repositories whose owners have a registered GitHub App.

For instructions, see “Using a token instead of a GitHub App” in the setup guide for [Docker](getting-started-docker.md#docker-token), [Docker Compose](getting-started-compose.md#compose-token), or [Kubernetes](getting-started-kubernetes.md#kubernetes-token).
See [Credential checks](remediation-logic.md#credential-check) for the authentication method selected for each owner and how KestreLynx handles missing credentials.

The following table lists the GitHub token settings.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.github.token` | no | empty | Default GitHub token for repositories whose owners are not listed in `tokens`; must not contain whitespace or control characters. |
| `remediation.github.tokens` | no | `[]` | List of GitHub tokens by owner. A matching repository owner's token is used instead of the default token. |
| `remediation.github.tokens[].owner` | yes | none | GitHub user or organization name. Matching is case-insensitive; duplicate owners cause an error. |
| `remediation.github.tokens[].token` | yes | none | Nonempty GitHub token for that owner's repositories; must not contain whitespace or control characters. |

### Required token permissions

The following table shows the permissions required for GitHub tokens.
Use fine-grained tokens limited to the target repositories.

| Purpose | Required token permissions |
| --- | --- |
| Reading source code from public repositories to create remediation plans | None |
| Reading source code from private repositories to create remediation plans | Contents: Read |
| Creating and managing remediation PRs | Contents and Pull requests: Read and write |
| Starting a rebuild and checking the run result | Contents: Read, Actions: Read and write |
| Creating and managing remediation PRs and starting rebuilds in the same repository | Contents, Pull requests, and Actions: Read and write |

A token with Actions: Read and write permissions can also cancel and rerun workflows.
The only write KestreLynx performs for a rebuild is to start the specified workflow.

See [Credential destinations](outbound-communication.md#credential-destinations) for where the token is sent.

## Source mappings {#remediation-mappings}

For running workloads not listed in `remediation.mappings`, KestreLynx [automatically selects the fix target](remediation-setup.md#automatic-targets) from the repositories the GitHub App is installed on.
If KestreLynx cannot determine the fix target or you use a token instead of a GitHub App, write a mapping between the workload and the files on GitHub.

For workloads and repositories with a manual mapping, KestreLynx uses only the sources listed in the mapping.
All sources in one entry use the same `repository` and `base_branch`.

For sources in different repositories or on different branches, create separate entries with the same `workload`.
See [Supported input formats](remediation-reference.md#supported-inputs) for supported file formats.

To start a rebuild with a manual mapping, specify [`rebuild_workflow`](#remediation-rebuild-workflow) in the same entry as `dockerfile`.

Use the following option to configure the list of mappings.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.mappings` | no | `[]` | Lists the associations between running containers and the GitHub files used for remediation plans, remediation PRs, and CI rebuilds. |

### docker run {#remediation-mappings-docker-run}

For a container started with `docker run`, set `workload` to `container/<name>`.

Specify `dockerfile` to update the Dockerfile's base image or `dependencies` to update language packages.
Configure either source type or both.

```yaml
remediation:
  mappings:
    - workload: container/example-api
      repository: example/application
      base_branch: main
      dockerfile:
        path: Dockerfile
      dependencies:
        directory: .
```

The following options configure mappings for containers started with `docker run`.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.mappings[].workload` | yes | none | Copy the `workload=` value (`container/<name>`) from the `running workload` line in the startup logs, preserving its case. |
| `remediation.mappings[].repository` | yes | none | Specifies the GitHub repository containing the target files, in `owner/name` form. |
| `remediation.mappings[].base_branch` | yes | none | Specifies the Git branch used to read the target files, target remediation PRs, and start the workflow. |
| `remediation.mappings[].dockerfile.path` | When `dockerfile` is set | none | Specifies the path to the Dockerfile used to build the target image, relative to the repository root. |
| `remediation.mappings[].dockerfile.target` | no | Last stage in the Dockerfile | Names the stage used to build the target image. The base image inherited by this stage is the update target. |
| `remediation.mappings[].rebuild_workflow` | no | none | In the same entry as `dockerfile`, specify the filename of the [workflow for CI rebuilds](#remediation-rebuild-workflow). |
| `remediation.mappings[].dependencies.directory` | When `dependencies` is set | none | Specifies the directory containing the dependency files that manage the language packages to update, relative to the repository root. Use `.` for the repository root. |

### Compose {#remediation-mappings-compose}

For a service running with Compose, set `workload` to `compose/<project>/<service>`.

Choose `compose` to update image tags in a Compose file, `dockerfile` to update a Dockerfile's base image, or `dependencies` to update language packages.
Specify one or more of these three source types.

```yaml
remediation:
  mappings:
    - workload: compose/shop/web
      repository: example/shop
      base_branch: main
      compose:
        path: compose.yml
      dependencies:
        directory: .
```

The following options configure mappings for Compose services.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.mappings[].workload` | yes | none | Use the target service's `workload=` value (`compose/<project>/<service>`) from the `running workload` line in the startup logs. |
| `remediation.mappings[].repository` | yes | none | Specifies the GitHub repository containing the target files, in `owner/name` form. |
| `remediation.mappings[].base_branch` | yes | none | Specifies the Git branch used to read the target files, target remediation PRs, and start the workflow. |
| `remediation.mappings[].compose.path` | When `compose` is set | none | Specifies the path to the target Compose file, relative to the repository root. |
| `remediation.mappings[].compose.service` | no | Service name from `workload` | Specify the service name in the Compose file only if it differs from the running service's name. |
| `remediation.mappings[].dockerfile.path` | When `dockerfile` is set | none | Specifies the path to the Dockerfile used to build the target image, relative to the repository root. |
| `remediation.mappings[].dockerfile.target` | no | Last stage in the Dockerfile | Names the stage used to build the target image. The base image inherited by this stage is the update target. |
| `remediation.mappings[].rebuild_workflow` | no | none | In the same entry as `dockerfile`, specify the filename of the [workflow for CI rebuilds](#remediation-rebuild-workflow). |
| `remediation.mappings[].dependencies.directory` | When `dependencies` is set | none | Specifies the directory containing the dependency files that manage the language packages to update, relative to the repository root. Use `.` for the repository root. |

You can omit `dockerfile` when the Dockerfile and build stage can be determined from the Compose `build` setting.
See [Base image selection](remediation-base-image-logic.md#base-image-selection) for the supported conditions and checks against an explicit `dockerfile` setting.

To start a rebuild, specify `dockerfile` explicitly.
You can also specify `compose` in the same entry.

### Kubernetes {#remediation-mappings-kubernetes}

For a Kubernetes container, set `workload` to `<kind>/<namespace>/<name>/<container>`.
Use `deployment`, `statefulset`, `daemonset`, `job`, `cronjob`, or `pod` for `kind`. The next three values are the namespace, workload name, and container name.

For image tag updates, choose `manifest` for a plain manifest, `kustomize` for Kustomize, or `helm_values` for a Helm values file.
For each container, specify only the one method that manages its image tag.

Specify `dockerfile` for Dockerfile base image updates or `dependencies` for language package updates.
Each entry requires at least one source type.

When remediation plans are enabled, mappings to namespaces outside the scope of `kubernetes.namespaces` produce a startup warning and are not used in plans.

```yaml
remediation:
  mappings:
    - workload: deployment/example/web/app
      repository: example/application
      base_branch: main
      manifest:
        path: apps/web.yaml
      dockerfile:
        path: docker/Dockerfile
      dependencies:
        directory: .
```

The following options configure mappings for Kubernetes containers.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.mappings[].workload` | yes | none | Use the target container's `workload=` value from the `running workload` line in the startup logs. |
| `remediation.mappings[].repository` | yes | none | Specifies the GitHub repository containing the target files, in `owner/name` form. |
| `remediation.mappings[].base_branch` | yes | none | Specifies the Git branch used to read the target files, target remediation PRs, and start the workflow. |
| `remediation.mappings[].manifest.path` | When `manifest` is set | none | Specifies the path to the manifest containing the target container's image tag, relative to the repository root. |
| `remediation.mappings[].manifest.object.kind` | no | Manifest `kind` corresponding to the `workload` kind | Specifies the kind of the target object in the file. Use the `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob`, or `Pod` kind that corresponds to the `workload` kind. |
| `remediation.mappings[].manifest.object.name` | no | `name` from `workload` | Specifies the target object's name in the file. Set this when the name in the file differs from the running workload's name. |
| `remediation.mappings[].kustomize.path` | When `kustomize` is set | none | Specifies the path to the target Kustomize file, relative to the repository root. The filename must be `kustomization.yaml`, `kustomization.yml`, or `Kustomization`. |
| `remediation.mappings[].kustomize.image` | When `kustomize` is set | none | Identifies the `images` entry whose `newTag` will be updated, using that entry's `name` value. Do not include a tag or digest. |
| `remediation.mappings[].kustomize.affects` | no | `[]` | Lists every container other than `workload` whose tag is set by the selected `images` entry, using `<kind>/<namespace>/<name>/<container>` form. Include ordinary init containers. Before omitting this setting, confirm that only the container identified by `workload` uses that entry. |
| `remediation.mappings[].helm_values.path` | When `helm_values` is set | none | Specifies the path to the target values file, relative to the repository root. The extension must be `.yaml` or `.yml`. |
| `remediation.mappings[].helm_values.key` | When `helm_values` is set | none | Identifies the key that specifies the image, such as `image` or `app.image`. Select the entry containing `repository` and `tag`, or a string entry such as `nginx:1.27.2`, rather than the `tag` field itself. Dots separate levels; each key name uses letters, digits, `_`, or `-`. |
| `remediation.mappings[].helm_values.affects` | no | `[]` | Lists every container other than `workload` whose tag is set by the selected values key, using `<kind>/<namespace>/<name>/<container>` form. Include ordinary init containers. Before omitting this setting, confirm that only the container identified by `workload` uses that key. |
| `remediation.mappings[].dockerfile.path` | When `dockerfile` is set | none | Specifies the path to the Dockerfile used to build the target image, relative to the repository root. |
| `remediation.mappings[].dockerfile.target` | no | Last stage in the Dockerfile | Names the stage used to build the target image. The base image inherited by this stage is the update target. |
| `remediation.mappings[].rebuild_workflow` | no | none | In the same entry as `dockerfile`, specify the filename of the [workflow for CI rebuilds](#remediation-rebuild-workflow). |
| `remediation.mappings[].dependencies.directory` | When `dependencies` is set | none | Specifies the directory containing the dependency files that manage the language packages to update, relative to the repository root. Use `.` for the repository root. |

See [Kustomize PR configuration](remediation-setup-kubernetes-tags.md#kustomize-pull-requests) and [Helm values PR configuration](remediation-setup-kubernetes-tags.md#helm-values-pull-requests) for examples and guidance on which container to specify in `workload` and which containers to list in `affects`.

## Workflow for CI rebuilds {#remediation-rebuild-workflow}

In a manual mapping, set `rebuild_workflow` in the same entry as `dockerfile` to specify the GitHub Actions workflow to use for rebuilds.
For an example, see [Specifying the workflow in the Dockerfile mapping](remediation-setup-rebuild.md#map-rebuild-workflow).

Use the following key to specify the workflow.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.mappings[].rebuild_workflow` | no | none | Specify the filename of the rebuild workflow directly under `.github/workflows/`. |

Use a filename such as `build.yml` that meets the following requirements.

- The extension must be `.yml` or `.yaml`, and the filename must be at most 255 bytes including the extension
- Only ASCII letters, digits, `.`, `_`, and `-` are allowed, and the filename must not start with `.` or `-`
- Paths containing directory names, empty strings, and `null` are not allowed

Specifying `rebuild_workflow` enables CI rebuilds even if you omit `remediation.rebuild.enabled`.
It also enables remediation plans if you omit `remediation.enabled` and causes a configuration error if you set `remediation.enabled: false`.

For each owner of a repository whose manual mapping specifies `rebuild_workflow`, [register a GitHub App](remediation-setup.md#register-github-app) or [configure a token](#remediation-github).
See [Credential checks](remediation-logic.md#credential-check) for how KestreLynx handles missing credentials.

Even when `remediation.pull_requests.enabled` is `false`, KestreLynx starts the entire workflow on `base_branch` in `repository`.
You cannot select individual jobs.

See [Required workflow inputs and the default branch](remediation-setup-rebuild.md#configure-workflow-dispatch) for requirements for `workflow_dispatch` inputs and the default branch, and [CI rebuilds and checks of running images](remediation-rebuild-logic.md) for eligible targets.

## Processing limits {#remediation-limits}

Configure processing limits for creating remediation plans, comparing update candidates, creating remediation PRs, and related operations.

See [Reason codes](remediation-reason-codes.md#reason-codes) for outcomes caused by limits, [PR management](remediation-pr-logic.md#pr-management) for PR handling, and [Work container execution](remediation-worker-logic.md#worker-execution) for execution deadlines and cleanup.

The [Newer series check](remediation-image-logic.md#newer-series-check) shares the candidate-scan, baseline-rescan, tag-listing, and registry-request limits with normal processing.

| Option | Default | Description |
| --- | --- | --- |
| `remediation.limits.candidate_scans_per_cycle` | `10` | Candidate-image scans per cycle; positive integer. |
| `remediation.limits.baseline_rescans_per_cycle` | `10` | Baseline rescans per cycle to match comparison conditions; positive integer. |
| `remediation.limits.registry_requests_per_cycle` | `200` | Image-registry HTTP requests per cycle, including token exchanges; positive integer. Requests that check whether authentication is required before scanning running images do not count toward this limit, but the same requests before scanning candidate images do count. |
| `remediation.limits.tag_pages_per_repository` | `20` | Tag-list requests per image repository, including requests to find the target version series; positive integer. |
| `remediation.limits.cycle_timeout` | `30m` | Deadline for planning, dependency updates, and PR processing; positive duration, excluding ordinary running-image scans. |
| `remediation.limits.new_prs_per_cycle` | `3` | New PRs per cycle when PRs are enabled; positive integer. |
| `remediation.limits.open_prs` | `10` | Open KestreLynx PRs across all configured repositories when PRs are enabled; positive integer. |
| `remediation.limits.dependency_jobs_per_cycle` | `3` | Dependency update units attempted per cycle; positive integer, not a count of packages or containers. |
| `remediation.limits.job_timeout` | `6m` | Deadline for each work container's creation, execution, and result collection; from `1m` to `60m30s`. |

KestreLynx makes up to five rebuild requests per cycle.
This limit applies separately from the PR limit and cannot be changed in the configuration.

## Package removal {#remediation-package-removal}

These options configure package removal PRs that use Sensor observations.

| Option | Default | Description |
| --- | --- | --- |
| `remediation.package_removal.enabled` | `false` | To enable package removal PRs with `true`, set `runtime.enabled: true` and either register a GitHub App with `remediation.pull_requests.enabled` omitted or set `remediation.pull_requests.enabled: true`. |
| `remediation.package_removal.observation_days` | `7` | Set the minimum observation period from each container's startup to an integer from 1 to 90 days. |
| `remediation.package_removal.keep` | `[]` | List up to 256 distinct apk package names to exclude from removal. |

For instructions on enabling package removal pull requests, see the setup guide for [Docker](getting-started-docker.md#docker-removal), [Docker Compose](getting-started-compose.md#compose-removal), or [Kubernetes](getting-started-kubernetes.md#kubernetes-removal).

## Work containers {#remediation-worker}

Work containers are disposable containers used to run dependency updates (such as lockfile updates) with npm, pnpm, pip, uv, Go, Gradle, Rust, Ruby, or PHP separately from KestreLynx itself when updating language packages for remediation PRs.
The runtime table records the execution version, official image pinned by digest, and end-of-support date for each Node.js, Python, Go, Gradle, Rust, Ruby, and Composer series used for language package updates.

See [Pinning official images](remediation-worker-logic.md#worker-images) for pinning and handling unavailable work images, [Supported runtimes](remediation-reference.md#supported-runtimes) for version series, and [Work image downloads](outbound-communication.md#worker-image-downloads) for network destinations.

See [Waiting after tool publication](remediation-node-python-logic.md#tool-release-age), [Tool downloads and verification](remediation-node-python-logic.md#tool-verification), and [Tool cache reuse](remediation-node-python-logic.md#tool-cache) for tool handling.

See [Container inputs](remediation-worker-logic.md#worker-inputs) for checks when passing the worker program to a container.

| Option | Default | Description |
| --- | --- | --- |
| `remediation.worker.registry` | empty | Leave empty for Docker Hub or specify a lowercase mirror `host[:port][/path]` (no scheme, tag, digest, `//`, or `..`, and only lowercase letters, digits, `.`, `_`, and `-` in path components) serving the official contents of `library/node`, `library/python`, `library/golang`, `library/gradle`, `library/rust`, `library/ruby`, and `library/composer` under that host and path. |
| `remediation.worker.runtime_table.update` | `true` | Enable [updates to the runtime table](remediation-worker-logic.md#runtime-table-updates); `false` uses only the table supplied with KestreLynx, without fetching or using a saved table. |
| `remediation.worker.runtime_table.repository` | `ghcr.io/kitsunetrail/kestrelynx-runtimes` | Repository used to change the [source of the runtime table](remediation-worker-logic.md#runtime-table-updates) to a mirror. |
| `remediation.worker.tool_versions.min_release_age` | `72h` | Minimum wait between publication and use of npm, pnpm, uv, or Bundler; positive duration such as `72h` or `30m`, excluding `0` and negative values. |
| `remediation.worker.tool_versions.cache_max_size` | `1GiB` | Maximum npm, pnpm, uv, and Bundler cache size; integer bytes or an integer followed by `B`, `KiB`, `MiB`, or `GiB`, with a minimum of `128MiB`. |
| `remediation.worker.program_dir` | empty | Empty or an absolute directory containing a worker program for development; not required for standard releases. |

Specify `remediation.worker.runtime_table.repository` in lowercase `host[:port]/path` form without a scheme, tag, digest, `//`, or `..`.
The tag is fixed at `1` and cannot be configured.

Credentials are not sent to the default source, even if `registries` contains credentials for `ghcr.io`.
When a different repository is specified, KestreLynx uses the `registries` credentials for that host.

### Kubernetes {#remediation-worker-kubernetes}

These settings apply to language-package updates in Kubernetes mode. The user applies the work namespace and necessary resources following the [setup steps](remediation-setup-work-pods.md#kubernetes-language-updates).

These settings apply only when KestreLynx scans a Kubernetes cluster. Invalid names, image names, or numeric values cause a startup error.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `remediation.worker.kubernetes.namespace` | When another `remediation.worker.kubernetes` field is set | empty | Namespace for work Pods. When unset, language-package updates other than Maven require manual action with `work_namespace_not_configured`. |
| `remediation.worker.kubernetes.service_account` | no | `kestrelynx-work` | ServiceAccount for work Pods; specify one without permissions or a token. |
| `remediation.worker.kubernetes.priority_class` | no | `kestrelynx-work` | PriorityClass for work Pods; specify one with `preemptionPolicy: Never`. |
| `remediation.worker.kubernetes.receiver_image` | When updating language packages from outside the cluster | empty | KestreLynx image for the container receiving input files, in `repository@sha256:...` form. When empty, read the digest-pinned image name from the status of KestreLynx's own Pod. Outside the cluster, KestreLynx cannot obtain this image name from its own Pod, so leaving this empty prevents language-package updates with `work_image_unavailable`. |
| `remediation.worker.kubernetes.max_concurrent_pods` | no | `1` | Maximum work Pods held by the same instance at once, from `1` to `16`, including finished Pods that have not been deleted and excluding Pods already being deleted; the work namespace's ResourceQuota limits the total including those. |
| `remediation.worker.kubernetes.runtime_class` | no | empty | Unsupported and must remain empty; setting it requires manual action with `work_runtime_class_unsupported`. |

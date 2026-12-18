---
title: Enabling remediation plans and pull requests
description: "Configure GitHub access, source mappings, and private image authentication as needed in KestreLynx. Check plan notifications before enabling remediation PRs."
---

# Enabling remediation plans and pull requests

First enable remediation plans and check the notifications, then enable remediation pull requests.
Use this page for preparation shared across environments, then follow the environment-specific pages to apply the configuration and verify startup.

See [Overview](remediation.md#overview) for an overview and [Scope and requirements](remediation-reference.md#scope-and-requirements) for supported environments and inputs.
See [Communication destinations](outbound-communication.md#outbound-communication) for required destinations.

See [Terms](index.md#terms) for the terminology used on this page.

## Enabling remediation plans {#enable-fix-plans}

The outline below shows the nesting of the keys in `config.yml` related to remediation plans, remediation PRs, and CI rebuilds, along with the sections and pages for configuring them.

```yaml
registries:              # Configuring private image authentication (this page)
remediation:
  enabled:               # Enabling remediation plans (environment-specific pages)
  github:
    token:               # Preparing GitHub access (this page)
    tokens:              # Preparing GitHub access (this page)
  mappings:
    - workload:          # Mapping the source (choose keys on this page, write settings on environment-specific pages)
      repository:
      base_branch:
      dockerfile:
        path:
        target:
      rebuild_workflow:  # Enabling CI rebuilds (shared instructions)
  pull_requests:
    enabled:             # Enabling remediation pull requests (environment-specific pages)
```

Check the “How KestreLynx runs” table for the file or configuration location to edit and how to apply changes.

If you only want to check candidates for published images, skip preparing GitHub repositories, tokens, and mappings, and start at step 3.
If you also want to check base images or language packages, start at step 1.

Follow these steps in order.

1. [Prepare GitHub access](#prepare-github-access) by choosing the repositories and obtaining any required tokens (`remediation.github.token` or `remediation.github.tokens`)
2. Use [Mapping the source](#map-source) to choose the configuration keys to use in `remediation.mappings` and file locations for the update targets
3. If you use private images, [configure registry authentication](#configure-registry-auth) in the top-level `registries` setting
4. Follow the page for the environment being monitored to configure and apply `remediation.enabled` and the required mappings in `config.yml`, then verify remediation plan startup and notifications
5. To start rebuilds, follow [Enabling CI rebuilds](remediation-setup-rebuild.md) to configure the workflow and `rebuild_workflow`
6. To create remediation PRs, proceed to [Enabling remediation pull requests](#enable-pull-requests)

Choose the next page based on the environment being monitored.

| Environment being monitored | Next page |
| --- | --- |
| Compose or docker run | [Enabling remediation plans and pull requests on Docker](remediation-setup-docker.md) |
| Kubernetes | [Configure remediation plans](remediation-setup-kubernetes.md#kubernetes-plans) |

Check which file to edit and how to apply changes based on how you run KestreLynx.

| How KestreLynx runs | File or configuration location to edit | How to apply changes |
| --- | --- | --- |
| Compose | `config.yml` in the directory containing `docker-compose.yml` | Run `docker compose restart` in the same directory |
| docker run | The host's `config.yml` mounted at `/etc/kestrelynx/config.yml` | `docker restart kestrelynx` |
| Inside a Kubernetes cluster | `config.yml` in the working directory created in [Run inside the cluster](getting-started-kubernetes.md#kubernetes-steps) | Update the Secret and restart the Pod |
| Outside a Kubernetes cluster | `config.yml` on the Docker host | Run `docker restart kestrelynx` on the Docker host |

If you run KestreLynx inside a Kubernetes cluster, run the following commands in the working directory.

```bash
kubectl create secret generic kestrelynx-config \
  --namespace kestrelynx \
  --from-file=config.yml=config.yml \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl rollout restart -n kestrelynx deployment/kestrelynx
kubectl rollout status -n kestrelynx deployment/kestrelynx
```

Merge the examples below into the existing `config.yml` you are editing.
Do not add duplicate `remediation` sections to the same file.

In the provided Compose deployment, plans, PR processing records, and rebuild request records are stored in the state volume.
If you change `remediation.storage_dir`, choose a location that survives container recreation (see [Basic settings](configuration-remediation.md#remediation-basics)).

### Preparing GitHub access {#prepare-github-access}

To prepare for setting `remediation.github.token` or `remediation.github.tokens`, choose where to read source files, where to target PRs, where to start workflows, and which tokens are needed.
Check token requirements and permissions for your intended use.

| What you want to do | Token |
| --- | --- |
| Read source files from public repositories to create plans only | Not required |
| Read source files from private repositories to create plans only | Contents: Read |
| Create and manage remediation PRs in public or private repositories | Contents and Pull requests: Read and write |
| Start rebuilds in public or private repositories | Contents: Read, Actions: Read and write |
| Create and manage remediation PRs and start rebuilds in the same repository | Contents, Pull requests, and Actions: Read and write |

Prepare the repositories and tokens in the following order.

1. Choose the GitHub repositories and the branch used to read source files, target PRs, and start workflows
2. If a token is required, obtain a fine-grained token limited to the target repositories
3. If a token is required, configure it in `config.yml` according to how many owners the target repositories have
4. Make configuration files containing tokens readable only by their owner and exclude them from repository commits

If the target repositories have one owner (a user or organization), set a single token in `remediation.github.token` in `config.yml`.
Replace `example-token` with a token that has access to the target repositories.

```yaml
remediation:
  github:
    token: example-token
```

Set a token for each owner in `remediation.github.tokens` only if the target repositories have multiple owners.
A fine-grained token can grant access to repositories belonging to only one owner.

For `example-org/application` and `example-user/deployment`, merge the following settings into `remediation.github.tokens` in `config.yml`.
Replace the example tokens with tokens that have access to the target repositories of each owner.

```yaml
remediation:
  github:
    tokens:
      - owner: example-org
        token: example-token-for-org
      - owner: example-user
        token: example-token-for-user
```

Owners not listed in `tokens` use the default `remediation.github.token`.
You can omit the default token if you list every owner in `tokens`.

When PR creation is disabled and neither a per-owner token nor a default token is available, public repositories are read anonymously.
See [GitHub access](configuration-remediation.md#remediation-github) for configuration details.

### Mapping the source {#map-source}

To prepare for writing `remediation.mappings` on the environment-specific pages, choose the keys to use and target file locations based on what you want to update and the environment being monitored.

| What you want to update | Configuration key | Supported environments |
| --- | --- | --- |
| Image tags in a Compose file | `compose` | Compose |
| Image tags in Kubernetes manifests | `manifest` | Kubernetes |
| Tags in Kustomize `images` entries | `kustomize` | Kubernetes |
| Image tags in Helm values | `helm_values` | Kubernetes |
| Dockerfile base images | `dockerfile` | Compose, docker run, Kubernetes |
| Images whose findings are expected to disappear with a rebuild | `dockerfile` and `rebuild_workflow` | Compose, docker run, Kubernetes |
| Language packages | `dependencies` | Compose, docker run, Kubernetes |

To start a rebuild, check the location of the Dockerfile used by the workflow and specify `dockerfile` explicitly.
Even when the Dockerfile can be determined from the Compose `build` setting, `dockerfile` is required in the same entry as `rebuild_workflow`.

Both `path` and `directory` are relative to the GitHub repository root.
For example, `path: compose.yml` refers to `compose.yml` at the repository root.

For Maven, Gradle, Rust, Ruby, or PHP, set `dependencies.directory` to the following directory.

| Package manager | Directory to specify in `dependencies.directory` |
| --- | --- |
| Maven | The directory containing `pom.xml` |
| Gradle | The directory containing `gradle.lockfile`, the build script, and settings |
| Rust | [The directory containing the root `Cargo.toml` and `Cargo.lock`](remediation-dependency-formats.md#cargo-inputs) |
| Ruby | [The directory containing `Gemfile` and `Gemfile.lock`](remediation-dependency-formats.md#bundler-inputs) |
| PHP | [The directory containing `composer.json` and `composer.lock`](remediation-dependency-formats.md#composer-inputs) |

For a Maven multi-module project, specify the directory of the root `pom.xml` whose `modules` entries lead to each module.
If `pom.xml` is at the repository root, specify `.`.

Check [Gradle dependency files](remediation-dependency-formats.md#gradle-inputs) for locking configuration and required files.
See [Source mappings](configuration-remediation.md#remediation-mappings) for constraints on multiple mappings and [Basic settings](configuration-remediation.md#remediation-basics) for the enablement keys.

### Configuring private image authentication {#configure-registry-auth}

Set credentials for reading private images during remediation planning and regular scans in the top-level `registries` setting.
This configuration is unnecessary if you use only public images.

If authentication is required, edit `config.yml` in the following order.

1. Obtain credentials that can read the target images
2. Add `registries` for the target host at the top level of `config.yml`

    For `registry.example.com`, merge the following configuration and replace the credentials with the actual values.

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "REPLACE_WITH_REGISTRY_READ_TOKEN"
    ```

3. If the server that issues temporary tokens (the token service) uses a different host, verify the credential destination and add it to `token_hosts`

    For Docker Hub, merge the following configuration into `registries` in the same `config.yml` and replace the credentials with the actual values.

    ```yaml
    registries:
      - host: docker.io
        username: example-puller
        password: "REPLACE_WITH_REGISTRY_READ_TOKEN"
        token_hosts: [auth.docker.io]
    ```

See [Image registry authentication](configuration.md#registries) for configuration requirements and [Credential destinations](outbound-communication.md#credential-destinations) for destination restrictions.
To configure and apply authentication inside a Kubernetes cluster, follow [Authenticate to private registries inside the cluster](getting-started-kubernetes.md#kubernetes-private-registry).

## Enabling remediation pull requests {#enable-pull-requests}

Follow the environment-specific pages to set and apply `remediation.pull_requests.enabled` and verify remediation PRs.
Complete remediation plan startup verification for your environment and confirm that the notifications show the intended workloads, sources, and update targets before continuing.

First check [PR creation prerequisites and cautions](#enable-pr-creation), then follow the section for the environment being monitored.

| Environment being monitored | Next section |
| --- | --- |
| Compose or docker run | [Enabling remediation pull requests](remediation-setup-docker.md#docker-enable-pull-requests) |
| Kubernetes | [Configure remediation pull requests](remediation-setup-kubernetes.md#kubernetes-enable-pull-requests) |

### PR creation prerequisites and cautions {#enable-pr-creation}

Before enabling PR creation, check token permissions and assign responsibility across hosts.
Follow [Preparing GitHub access](#prepare-github-access) to verify that every mapped repository has a token with permission to create PRs.

When running on multiple hosts, assign PR creation for the same file in the same repository to one instance.
This applies to Compose files, Kubernetes manifests, Kustomize, Helm values, Dockerfiles, and dependency files.

PR deduplication operates per host.

On other hosts, either omit the relevant mappings or enable remediation plans only.
For plans only, set `remediation.pull_requests.enabled: false` and omit `rebuild_workflow` from the mappings.

Creating a PR may trigger workflows in the target repository that run on `pull_request`.
When editing the PR body, preserve the identifying marker in its HTML comment, which is used to reconcile and recover records.

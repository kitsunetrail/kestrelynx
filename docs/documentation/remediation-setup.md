---
title: Preparing for remediation plans and pull requests
description: "Check GitHub permissions, source mappings, and private registry credentials for KestreLynx remediation plans and PRs. Review PR creation requirements."
---

# Preparing for remediation plans and pull requests

To enable remediation plans and pull requests, follow the [setup instructions by environment](getting-started.md#environments).
This page provides the details those instructions refer to for GitHub access, source mappings, private image authentication, and PR creation prerequisites.

See [Overview](remediation.md#overview) for an overview and [Scope and requirements](remediation-reference.md#scope-and-requirements) for supported environments and inputs.
See [Communication destinations](outbound-communication.md#outbound-communication) for required destinations.

See [Terms](index.md#terms) for the terminology used on this page.

## Preparing GitHub access {#prepare-github-access}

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

## Mapping the source {#map-source}

When configuring `remediation.mappings` during setup, choose the keys and target file locations based on what you want to update and the environment being monitored.

| What you want to update | Configuration key | Supported environments |
| --- | --- | --- |
| Image tags in a Compose file | `compose` | Compose |
| Image tags in Kubernetes manifests | `manifest` | Kubernetes |
| Tags in Kustomize `images` entries | `kustomize` | Kubernetes |
| Image tags in Helm values | `helm_values` | Kubernetes |
| Dockerfile base images | `dockerfile` | Compose, docker run, Kubernetes |
| Images whose findings are expected to disappear with a rebuild | `dockerfile` and `rebuild_workflow` | Compose, docker run, Kubernetes |
| Language packages | `dependencies` | Compose, docker run, Kubernetes |

See [Preparing Kubernetes image-tag updates](remediation-setup-kubernetes-tags.md) for examples of configuring `manifest`, `kustomize`, `helm_values`, and `dockerfile` on Kubernetes.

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

## Configuring private image authentication {#configure-registry-auth}

Set credentials for reading private images during remediation planning and regular scans in the top-level `registries` setting.
This configuration is unnecessary if you use only public images.

If the server that issues temporary tokens (the token service) uses a different host from the registry, verify the credential destination and add that host to `token_hosts`.

For Docker Hub, specify `auth.docker.io` in `token_hosts` as shown below and replace the credentials with the actual values.

```yaml
registries:
  - host: docker.io
    username: example-puller
    password: "REPLACE_WITH_REGISTRY_READ_TOKEN"
    token_hosts: [auth.docker.io]
```

See [Image registry authentication](configuration.md#registries) for configuration requirements and [Credential destinations](outbound-communication.md#credential-destinations) for destination restrictions.
To configure and apply authentication inside a Kubernetes cluster, follow [Authenticate to private registries inside the cluster](getting-started-kubernetes.md#kubernetes-private-registry).

## PR creation prerequisites and cautions {#enable-pr-creation}

Before enabling PR creation, check token permissions and assign responsibility across hosts.
Follow [Preparing GitHub access](#prepare-github-access) to verify that every mapped repository has a token with permission to create PRs.

When running on multiple hosts, assign PR creation for the same file in the same repository to one instance.
This applies to Compose files, Kubernetes manifests, Kustomize, Helm values, Dockerfiles, and dependency files.

PR deduplication operates per host.

On other hosts, either omit the relevant mappings or enable remediation plans only.
For plans only, set `remediation.pull_requests.enabled: false` and omit `rebuild_workflow` from the mappings.

Creating a PR may trigger workflows in the target repository that run on `pull_request`.
When editing the PR body, preserve the identifying marker in its HTML comment, which is used to reconcile and recover records.

In the provided Compose deployment, plans, PR processing records, and rebuild request records are stored in the state volume.
If you change `remediation.storage_dir`, choose a location that survives container recreation (see [Basic settings](configuration-remediation.md#remediation-basics)).

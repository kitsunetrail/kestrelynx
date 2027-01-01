---
title: Preparing for remediation plans and pull requests
description: "Register a GitHub App or set tokens for KestreLynx remediation. Check automatic fix targets, source mappings, private image authentication, and PR precautions."
---

# Preparing for remediation plans and pull requests

To enable remediation plans and pull requests, follow the [setup instructions by environment](getting-started.md#environments).
This page explains how to prepare GitHub access, how KestreLynx selects fix targets, how to map sources and configure private image authentication, and what to check before creating PRs.

See [Overview](remediation.md#overview) for an overview and [Scope and requirements](remediation-reference.md#scope-and-requirements) for supported environments and inputs.
See [Communication destinations](outbound-communication.md#outbound-communication) for required destinations.

See [Terms](index.md#terms) for the terminology used on this page.

## Preparing GitHub access {#prepare-github-access}

Registering a GitHub App enables remediation plans and pull requests starting with the next scan without editing `config.yml` or restarting KestreLynx.
Register your own private GitHub App for each repository owner (a user or organization).

The following table shows when GitHub App registration is required.

| What you want to do | GitHub App registration |
| --- | --- |
| Read source files from public repositories to create plans only | Not required |
| Read source files from private repositories to create remediation plans | Required |
| Create and manage remediation PRs in public or private repositories | Required |
| Start rebuilds in public or private repositories | Required |

You can also [use a GitHub token](#use-github-token) instead of a GitHub App.

### Registering a GitHub App {#register-github-app}

In a browser, sign in to GitHub with the repository owner's account.
If the repository belongs to an organization, sign in with an organization owner's account.

You can use a browser on your own computer.
`<owner>` is the username or organization name of the owner of the repository containing the source for the running container.

Use the command for your environment to register the app inside the running KestreLynx container or Pod.

| Environment | Command |
| --- | --- |
| Docker (started with `docker run --name kestrelynx`) | `docker exec -it kestrelynx kestrelynx github register <owner>` |
| Docker Compose | `docker compose exec kestrelynx kestrelynx github register <owner>` |
| Kubernetes (inside the cluster) | `kubectl exec -it -n kestrelynx deployment/kestrelynx -- kestrelynx github register <owner>` |
| Kubernetes (started outside the cluster with `docker run --name kestrelynx`) | `docker exec -it kestrelynx kestrelynx github register <owner>` |

Follow these steps to register a GitHub App for each owner.

1. Replace `<owner>` in the command from the table with the actual username or organization name and run the command

    For Docker Compose, run the command in the directory containing `docker-compose.yml`.

    The command displays a start URL (`https://kestrelynx.dev/github-app/start/#...`) and waits for input.

2. Open the start URL in the browser you signed in with and check the GitHub App registration page on GitHub

    If you are signed in with a different account, GitHub creates the app under that account and the command rejects the registration.

3. Click “Create GitHub App” on GitHub to create the app

    The app name is prefilled with `kestrelynx-<owner>` (up to 34 characters).
    If the name is already in use, change it on the page before clicking “Create GitHub App”.

    Wait until the command displays the link to install the app before installing it.

4. Copy the single line of text on the next page, paste it into the command prompt, and press Enter to submit it

    Complete this step within one hour of starting registration.

    If you paste the wrong text, you have up to three attempts, including the first.
    The text you paste does not appear on the screen.

    If the command cannot receive the app details or the app differs from what you specified, delete the app on GitHub without installing it and register again.

    The command shows where to delete the app.
    For a personal account, go to Settings → Developer settings → GitHub Apps → your app → Advanced → Delete GitHub App.

5. In your browser, open the link to install the app shown by the command, select the repositories that build the images and those that contain the Compose files or manifests, and install the app

    The link to install the app is `https://github.com/apps/<app-name>/installations/new`.

6. Check the command output to confirm that registration is complete and see which features will be enabled starting with the next scan

    The command checks for installation every 5 seconds for up to 15 minutes.

    If any owners required for remediation PRs or rebuilds are still missing, use the commands shown to register the remaining owners.
    Once all required registrations are complete, you can use the feature starting with the next scan without restarting KestreLynx.

If you stop the command during steps 5 or 6 or the 15 minutes expire, run the same `register` command again.
You can resume at the installation check without recreating the app.

To start over, follow [Unregistering a GitHub App](#unregister-github-app) to run `unregister`, then run `register`.

### GitHub App permissions {#github-app-permissions}

The registered GitHub App is private, and only its owner can install it.
It does not use webhooks.

The app receives the following repository permissions.

| Permission | Permission level | Purpose |
| --- | --- | --- |
| Contents | Read and write | Read source files and create commits and branches |
| Pull requests | Read and write | Create, match, and close PRs and post comments |
| Actions | Read and write | Start rebuild workflows and check their results |
| Metadata | Read-only | Retrieve repository information |

The app can access only the repositories you select during installation.
The app's bot (`<app-name>[bot]`) is the author of remediation PRs and comments.

### Private key storage {#github-app-key-storage}

KestreLynx stores the app ID and private key under `remediation/github-apps/` on the `kestrelynx-state` volume (`/var/lib/kestrelynx` inside the container).
If you change `remediation.storage_dir`, KestreLynx stores them under `github-apps/` in the new directory.

You do not need to add anything to `config.yml`.
The state volume and its backups contain the private key.

### Unregistering a GitHub App {#unregister-github-app}

Follow these steps to unregister a GitHub App for each owner.

1. In the [registration command table](#register-github-app), find the command for your environment, replace `register` with `unregister` and `<owner>` with the actual username or organization name, and run the command

    This removes the registration details and private key from the KestreLynx host.
    The app and its installation remain on GitHub.

    Starting with the next scan, KestreLynx reads that owner's repositories using the per-owner token or, if unavailable, the default token, without requiring a restart.
    If neither token is available, KestreLynx reads only public repositories anonymously.

2. If you no longer need the app on GitHub, open the URL displayed by the command in your browser and delete the app

    Select Advanced → Delete GitHub App for the app.

If no other registered GitHub Apps remain and you have specified neither `remediation.enabled` nor any [settings](configuration-remediation.md#remediation-basics) that require remediation plans, KestreLynx disables remediation plans starting with the next scan.

### Using a GitHub token {#use-github-token}

For instructions on using a token, see the setup guide for [Docker](getting-started-docker.md#docker-token), [Docker Compose](getting-started-compose.md#compose-token), or [Kubernetes](getting-started-kubernetes.md#kubernetes-token).

If you use a token instead of a GitHub App, write a [source mapping](#map-source) in `remediation.mappings`.
KestreLynx automatically selects fix targets only in repositories the GitHub App is installed on.

To create remediation PRs with a token, add the following settings to `config.yml`.

```yaml
remediation:
  pull_requests:
    enabled: true  # Create remediation PRs with a GitHub App or token
```

If you omit `remediation.pull_requests.enabled`, KestreLynx uses only GitHub Apps to create remediation PRs.
To use remediation plans only without registering a GitHub App, set `remediation.enabled` to `true` in [Basic settings](configuration-remediation.md#remediation-basics).

For an owner with a registered GitHub App, KestreLynx uses only that app and ignores tokens in `config.yml`.
To switch from a token, leave the token settings in place and [register a GitHub App](#register-github-app).

Starting with the next scan, authentication for that owner switches to the app without a restart.
If you unregister the app, authentication switches back to the configured token starting with the next scan.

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

For owners without a registered GitHub App who are not listed in `tokens`, KestreLynx uses the default `remediation.github.token`.
You can omit the default token if you list every owner in `tokens`.

When no GitHub App is registered and neither a per-owner token nor a default token is available, KestreLynx reads public repositories anonymously.
See [GitHub tokens](configuration-remediation.md#remediation-github) for configuration details.

## Automatic selection of fix targets {#automatic-targets}

For each running workload not listed in `remediation.mappings`, KestreLynx automatically selects the fix target within the following limits.

- Only files on the default branch of repositories the GitHub App is installed on can be fix targets
- KestreLynx excludes archived repositories

KestreLynx determines the build source, the dependency file directory, and the file that deploys the workload as follows.

| Item | How KestreLynx selects it |
| --- | --- |
| Build source | Selects the Dockerfile by comparing the image name and tag pushed by a GitHub Actions workflow (`docker/build-push-action`) with the running image name and tag |
| Dependency file directory | Checks which dependency files the Dockerfile includes through instructions such as `COPY` and selects the directory containing the file if the instruction specifies a filename |
| File that deploys the Compose service | Selects a file only if exactly one file across the repositories the GitHub App is installed on has the same filename as the Compose file used at startup and specifies the running image name for the same service, and its repository path ends with the Compose file's path relative to the project directory at startup |
| Build source for an image that Compose built on the host | Uses the Dockerfile specified by `build` in the Compose file selected as the file that deploys the service |
| File that deploys the Kubernetes workload | Selects the manifest if exactly one definition matches the workload kind, name, namespace, and container, and the image name also matches |

KestreLynx checks the running image's tag as follows when determining the build source.

- If the workflow lists only fixed tags, KestreLynx can determine the build source only if the running image's tag is among them
- If the workflow uses expressions such as `${{ github.sha }}` or `docker/metadata-action` for tags, a tag mismatch does not rule out a candidate build source
- If the Dockerfile, build context, and build stage specified by `build` in the Compose file match the workflow build, KestreLynx can determine the build source even if the tags differ

KestreLynx makes the following assumptions when selecting fix targets for services started with Compose.

- You use the Compose file from Git on the host without changing its name or contents
- When building an image on the host, you use the same `-f` and `--project-directory` options as when starting the service

If your setup differs from these assumptions, write a mapping in `remediation.mappings`.

The following rules describe which dependency files KestreLynx targets for remediation and what it logs.

- KestreLynx automatically selects only one dependency file directory per workload
- Even if the directory contains dependency files for multiple languages, automatic mapping targets only the types of dependency files the Dockerfile includes
- If the Dockerfile also includes dependency files for another language from a different directory by filename, `built_from` shows `others not decided` and the reason

KestreLynx cannot determine the fix target automatically in the following cases.

| Situation | What to do |
| --- | --- |
| There are two or more candidates for the build source or the file that deploys the workload | Write a mapping in `remediation.mappings` |
| For an image that Compose built on the host, KestreLynx cannot identify a single Compose file containing the service's `build` setting, and `no_deploying_file` shows the reason | Write a mapping in `remediation.mappings` |
| You started the service with a version of Docker Compose earlier than 2.12.0 | Upgrade Docker Compose to 2.12.0 or later, rebuild any images built on the host, and restart the service, or write a mapping in `remediation.mappings` |
| The fixed tags in the workflow do not include the running image's tag | Switch to a new version pushed by the workflow to allow automatic selection, or write a mapping in `remediation.mappings` to keep using the current version |
| The workflow explicitly sets `ref` in `actions/checkout` to a tag or a branch other than the default branch | Write a mapping in `remediation.mappings` |
| In the build job, `actions/checkout` specifies `repository` or sets `path` to a value other than `.` | Write a mapping in `remediation.mappings` |
| A job specifies `context` in `docker/build-push-action` but has no `actions/checkout` step without options such as `if` or `continue-on-error` before the build step | Write a mapping in `remediation.mappings` |
| A job specifies `context` in `docker/build-push-action` and sets options such as `sparse-checkout` under `with` in `actions/checkout` | Write a mapping in `remediation.mappings` |
| KestreLynx cannot tell from the workflow which image name a build pushes (this can also prevent automatic selection of fix targets for other images) | Write a mapping in `remediation.mappings` |
| Only the dependency file directory is undetermined, and `built_from` shows `dependencies not decided` and the reason | To create remediation PRs for language packages, specify the Dockerfile path (`dockerfile.path`) and dependency file directory (`dependencies.directory`) in `remediation.mappings` |
| The workload uses the same image as a workload listed in `remediation.mappings` | Write a mapping in `remediation.mappings` |
| Kustomize `images`, Helm charts, templates, or similar mechanisms rewrite the definition before deployment | Write a mapping in `remediation.mappings` |
| KestreLynx cannot inspect a `docker/build-push-action` build step directly, for example because the workflow uses `docker build` in `run:` or calls a reusable workflow | Write a mapping in `remediation.mappings` |

The following are examples of reasons that follow `dependencies not decided`.

- The Dockerfile includes dependency files of the same type from multiple directories, so KestreLynx cannot identify a single source directory
- KestreLynx cannot determine which files `COPY` includes because the source uses a variable or the instruction specifies `--exclude`
- The build context contains dependency files that the Dockerfile does not include

For containers started with `docker run`, KestreLynx determines only the build source and does not create PRs to change image tags.

Depending on how the workflow or Compose file is written, KestreLynx may select the wrong file as the fix target.
If you write a mapping in `remediation.mappings` for the affected workload, KestreLynx uses that manual mapping for the workload.

Follow these steps to check the fix targets.

1. After the next scan, check the logs using the command in the setup guide for [Docker](getting-started-docker.md#docker-fix-plans), [Docker Compose](getting-started-compose.md#compose-fix-plans), or [Kubernetes](getting-started-kubernetes.md#kubernetes-fix-plans)
2. Look for the line beginning with `automatic fix target` for each workload, which appears on the first scan and whenever the result changes

Check the following keys for each `workload`.

| Key | Meaning |
| --- | --- |
| `built_from` | Shows the build source repository, branch, and Dockerfile and, if known, the dependency file directory followed by the target language in parentheses, as in `dependencies in . (node)` |
| `deployed_from` | The repository, branch, and Compose file or manifest that deploys the workload |
| `no_build_source` | Why KestreLynx could not determine the build source |
| `no_deploying_file` | Why KestreLynx could not determine which file deploys the workload |
| `not_used` | Why KestreLynx did not use a fix target it found, for example because a manual mapping already specifies the repository |

For services that Compose built on the host, `built_from` shows the Dockerfile specified by `build` in the Compose file, and `no_build_source` does not appear.

If KestreLynx cannot determine the fix target, see [Troubleshooting automatic selection of fix targets](remediation-troubleshooting.md#check-automatic-target).

## Mapping the source {#map-source}

Write a mapping in `remediation.mappings` for workloads whose fix targets KestreLynx could not determine automatically and for repositories where you use a token instead of a GitHub App.

For instructions on writing a mapping, see the setup guide for [Docker](getting-started-docker.md#docker-manual-targets), [Docker Compose](getting-started-compose.md#compose-manual-targets), or [Kubernetes](getting-started-kubernetes.md#kubernetes-manual-targets).

In a manual mapping for a workload, specify every file you want to update.
In a repository specified in a manual mapping, only the files listed in that mapping can be fix targets.

Use the following keys based on what you want to update and the environment being monitored.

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

To start a rebuild with a manual mapping, check the location of the Dockerfile used by the workflow and specify `dockerfile` explicitly.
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

To pull images from GitHub Container Registry (`ghcr.io`), set `password` to a personal access token (classic) with the `read:packages` scope.
You cannot use a fine-grained personal access token.

See [Image registry authentication](configuration.md#registries) for configuration requirements and [Credential destinations](outbound-communication.md#credential-destinations) for destination restrictions.

To configure and apply authentication for Docker or Docker Compose, follow the [Docker instructions](getting-started-docker.md#docker-registry-auth) or the [Docker Compose instructions](getting-started-compose.md#compose-registry-auth), respectively.
To configure and apply authentication inside a Kubernetes cluster, follow [Authenticate to private registries inside the cluster](getting-started-kubernetes.md#kubernetes-private-registry).

## PR creation prerequisites and cautions {#enable-pr-creation}

If you run KestreLynx on multiple hosts, install the GitHub App from only one host on any given repository.
For manual mappings, write mappings that update the same file on only one host.

PR deduplication operates per host.

To use remediation plans only on the other hosts, omit both `rebuild_workflow` and `remediation.rebuild.enabled` and add the following settings to `config.yml`.

```yaml
remediation:
  pull_requests:
    enabled: false  # Do not create remediation PRs even if a GitHub App is registered
```

Creating a PR may trigger workflows in the target repository that run on `pull_request`.
When editing the PR body, preserve the identifying marker in its HTML comment, which is used to reconcile and recover records.

In the provided Compose deployment, plans, PR processing records, and rebuild request records are stored in the state volume.
If you change `remediation.storage_dir`, choose a location that survives container recreation (see [Basic settings](configuration-remediation.md#remediation-basics)).

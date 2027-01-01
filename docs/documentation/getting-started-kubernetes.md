---
description: "Run KestreLynx inside or outside a Kubernetes cluster. Set up scan alerts, remediation plans and PRs, rebuilds, the in-cluster Sensor, and package removal PRs."
---

# Setup on Kubernetes

Configure notifications, remediation plans, remediation pull requests, CI rebuilds, the Sensor, and package removal pull requests for scanning a Kubernetes cluster.
First, check the [requirements](getting-started.md#requirements).

You can [deploy inside the cluster](#kubernetes-steps) or [connect from outside the cluster](#kubernetes-outside).
Choose the instructions that suit your environment. In either case, check the following two points.

- One instance covers one cluster.
- Trivy fetches images from the registry, so KestreLynx needs registry access from wherever it runs.

## Start KestreLynx inside the cluster and receive notifications {#kubernetes-steps}

Store `config.yml` in the cluster as a Secret and apply the deployment manifest to start KestreLynx.

1. Create a working directory and change to it.

    ```bash
    mkdir kestrelynx
    cd kestrelynx
    ```

2. Create `config.yml` in the working directory and set `slack_webhook_url` to the webhook URL for your destination.

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    Edit the same `config.yml` to suit your notification destination and scan targets.

    - For a destination other than Slack, see [Notification destinations](configuration-notifications.md#notify-destinations).
    - If you are [running without a notification destination](configuration-notifications.md#no-notify-destination), create an empty `config.yml` file.
    - To scan only specific namespaces, list them in `kubernetes.namespaces` (the default is all namespaces).
    - If multiple instances post to one Slack channel, set `environment.name` to a name that distinguishes the instance.
    - See [Configuration](configuration.md) for other settings.

3. Run the following command to create the namespace.

    ```bash
    kubectl create namespace kestrelynx
    ```

4. Create a Secret from `config.yml`.

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --save-config
    ```

5. Only if the cluster has no default StorageClass or you want to change the capacity, download the manifest with the following command and edit the PersistentVolumeClaim in `kubernetes.yaml`.

    ```bash
    curl -fsSLO https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes.yaml
    ```

    The following points cover the PersistentVolumeClaim defaults and how to apply an edited manifest.

    - The default is 1 GiB with `ReadWriteOnce` access.
    - If you edited the file, run the following command in place of the first line in the next step.

        ```bash
        kubectl apply -f kubernetes.yaml
        ```

6. Run the following commands to apply the manifest, wait for KestreLynx to start, and then check the logs.

    ```bash
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes.yaml
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    kubectl logs -n kestrelynx deployment/kestrelynx -f
    ```

    The following points describe the resources created by the deployment manifest and where to inspect it.

    - This creates a ServiceAccount, a read-only ClusterRole and its ClusterRoleBinding, a PVC, and a Deployment.
    - You can inspect the file's contents in [deploy/kubernetes.yaml on GitHub](https://github.com/kitsunetrail/kestrelynx/blob/main/deploy/kubernetes.yaml).

7. Check the logs as described in [Verify startup](getting-started.md#verify-start).

!!! warning "Do not run two copies"

    Do not change the replica count of 1 or the `Recreate` strategy in the Deployment, and do not share one state volume between two instances.
    Two Pods writing state data at the same time corrupt the scan history.

## Authenticate to private registries inside the cluster {#kubernetes-private-registry}

KestreLynx does not read inside Pods. It fetches the images used by Pods from registries to scan them, so images in private registries require credentials.
It does not reuse Pod `imagePullSecrets`.

1. Add `registries` to `config.yml` and set the registry and credentials for the images you want to scan.

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "example-read-token"
    ```

    Check the following settings for the registry you use.

    - See [Image registry authentication](configuration.md#registries) for each key, including `token_hosts`.
    - For Docker Hub, specify `host: docker.io` and `token_hosts: [auth.docker.io]`.
    - For `ghcr.io`, set `password` to a personal access token (classic) with the `read:packages` scope (fine-grained tokens are not supported).

2. Run the following commands in the working directory to update the Secret and restart the Pod.

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

If credentials are missing or incorrect, the image appears in notifications as a scan failure.

## Start KestreLynx outside the cluster and receive notifications {#kubernetes-outside}

Run KestreLynx on a Docker host outside the cluster and connect to the API server to scan the cluster.
Language-package updates using work Pods have not been verified in this setup. For details, see [Connecting from outside the cluster](configuration.md#scan-target-outside) on the configuration page.

1. Create a working directory and change to it.

    ```bash
    mkdir kestrelynx
    cd kestrelynx
    ```

2. Run the following commands to create the namespace and a ServiceAccount with read-only permissions.

    ```bash
    kubectl create namespace kestrelynx
    kubectl apply \
      -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes/serviceaccount.yaml \
      -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes/clusterrole.yaml \
      -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes/clusterrolebinding.yaml
    ```

3. Run the following commands to create a non-expiring ServiceAccount token as a Secret and wait for the token to be created.

    ```bash
    kubectl apply -f - <<'EOF'
    apiVersion: v1
    kind: Secret
    metadata:
      name: kestrelynx-token
      namespace: kestrelynx
      annotations:
        kubernetes.io/service-account.name: kestrelynx
    type: kubernetes.io/service-account-token
    EOF
    kubectl wait -n kestrelynx secret/kestrelynx-token --for=jsonpath='{.data.token}'
    ```

4. Run the following commands in the working directory to save the token and the cluster CA certificate to files.

    ```bash
    kubectl get secret -n kestrelynx kestrelynx-token -o jsonpath='{.data.token}' | base64 -d > token
    kubectl get secret -n kestrelynx kestrelynx-token -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
    chmod 600 token
    ```

    Keep `token` where only you can read it because it grants read access to the cluster.

5. Create `config.yml` in the working directory with the following contents and set the webhook URL for your destination and the API server URL.

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    kubernetes:
      enabled: true
      api_server: "https://kubernetes.example.com:6443"
      token_file: /etc/kestrelynx/token
      ca_file: /etc/kestrelynx/ca.crt
    ```

    Edit the same `config.yml` to suit your API server and notification destination.

    - Use the following command to check the URL used by `kubectl` and set `api_server` to an API server URL reachable from the KestreLynx container.

        Inside the container, `127.0.0.1` refers to the container itself.

        ```bash
        kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
        ```

    - If the URL's hostname or address is not included in the API server certificate, set `tls_server_name` following [Connecting from outside the cluster](configuration.md#scan-target-outside).
    - If you are [running without a notification destination](configuration-notifications.md#no-notify-destination), omit the two `notify` lines from the example above and save `config.yml`.
    - To scan images from private registries, add `registries` to the same `config.yml` following [Image registry authentication](configuration.md#registries).

6. Run the following commands to start KestreLynx and check the logs.

    ```bash
    docker run -d --name kestrelynx \
      --restart unless-stopped \
      -v "$PWD/config.yml:/etc/kestrelynx/config.yml:ro" \
      -v "$PWD/token:/etc/kestrelynx/token:ro" \
      -v "$PWD/ca.crt:/etc/kestrelynx/ca.crt:ro" \
      -v kestrelynx-state:/var/lib/kestrelynx \
      ghcr.io/kitsunetrail/kestrelynx:latest
    docker logs -f kestrelynx
    ```

    The `kestrelynx-state` volume preserves scan history and the intel feed cache, so do not delete this volume.

7. Check the logs as described in [Verify startup](getting-started.md#verify-start).

## Enabling remediation with a GitHub App {#kubernetes-github-app}

This section explains how to register a GitHub App to enable remediation plans and pull requests, then configure CI rebuilds.
If KestreLynx cannot determine the fix target automatically or you do not use a GitHub App, follow the instructions in the next section, [Enabling remediation manually](#kubernetes-manual).

### Enabling remediation plans and pull requests {#kubernetes-fix-plans}

When you register a GitHub App, KestreLynx enables remediation plans and pull requests starting with the next scan. You do not need to edit `config.yml` or restart KestreLynx.

In your browser, sign in to GitHub with the repository owner's account.
If an organization owns the repository, sign in as an organization owner.

Follow these four steps to register a GitHub App.

1. Run the command for your setup, replacing `<owner>` with the name of the user or organization that owns the repository containing the source code for the running container.

    If you run KestreLynx inside the cluster, run the following command.

    ```bash
    kubectl exec -it -n kestrelynx deployment/kestrelynx -- kestrelynx github register <owner>
    ```

    If you started KestreLynx outside the cluster with `docker run`, run the following command on the Docker host.

    ```bash
    docker exec -it kestrelynx kestrelynx github register <owner>
    ```

2. Open the URL displayed by the command in your browser and click “Create GitHub App” on GitHub.
3. Copy the single line of text on the next page, paste it at the command prompt, and press Enter to submit it.
4. Follow the command's link to install the app on the repositories you select for KestreLynx (those that build the images and those that store the manifests).

See [Registering a GitHub App](remediation-setup.md#register-github-app) if you need to register again, if you signed in with a different account, or if the repositories have multiple owners (run the command for each owner).

When registration succeeds, the command lists the features that take effect starting with the next scan near the end of its output.
With the default settings, it displays the following line.

```text
From the next cycle, KestreLynx makes fix plans and opens pull requests. No change of the configuration file and no restart is needed.
```

For each running workload not listed in `remediation.mappings`, KestreLynx automatically selects the fix target from the repositories the app is installed on.
KestreLynx begins determining the fix targets during the first scan that starts after registration is complete.

To check the fix targets without waiting for the next scan, restart KestreLynx to run the startup scan.

If you run KestreLynx inside the cluster, use the following command to restart it.

```bash
kubectl rollout restart -n kestrelynx deployment/kestrelynx
```

If you started KestreLynx outside the cluster with `docker run`, run the following command on the Docker host.

```bash
docker restart kestrelynx
```

After the scan finishes, check the fix target for each workload in the logs.

If you run KestreLynx inside the cluster, use the following command.

```bash
kubectl logs -n kestrelynx deployment/kestrelynx | grep "automatic fix target"
```

If you run KestreLynx outside the cluster, run the following command on the Docker host.

```bash
docker logs kestrelynx 2>&1 | grep "automatic fix target"
```

In this sample output, KestreLynx determined the fix target for the workload on the first line but could not determine it for the workload on the second line.

```text
time=2026-06-01T09:02:15.123Z level=INFO msg="automatic fix target" workload=deployment/example/web/app built_from="example-org/web@main Dockerfile docker/Dockerfile, dependencies in . (node)" deployed_from="example-org/infra@main manifest apps/web.yaml"
time=2026-06-01T09:02:15.123Z level=INFO msg="automatic fix target: not decided, write a mapping for the workload in remediation.mappings to set one" workload=deployment/example/worker/app no_build_source="no workflow of an installed repository pushes its image name with docker/build-push-action" no_deploying_file="no manifest of an installed repository defines the workload with its container"
```

For help reading the log lines, see [Automatic selection of fix targets](remediation-setup.md#automatic-targets).

Check the PR status on the [“Pull request” line](remediation-results.md#slack-fields) in the notification.

Additional configuration is needed only in the following cases.

| Situation | What to do |
| --- | --- |
| KestreLynx cannot determine the fix target for a workload | [Set fix targets manually](#kubernetes-manual-targets) |
| You want remediation plans without PRs | Set `remediation.pull_requests.enabled: false` and restart KestreLynx. |
| You run KestreLynx on multiple hosts | Select each repository for installation on only one host. |
| You use a token instead of a GitHub App | [Use a token instead of a GitHub App](#kubernetes-token) |
| You manage image tags with Kustomize `images` or Helm values | Write a mapping in `remediation.mappings` and restart KestreLynx. |
| You use update PRs for npm, pnpm, pip, uv, Go, Gradle, Rust, Ruby, or PHP | Prepare work Pods. |

For setups with multiple hosts, see [PR creation prerequisites and cautions](remediation-setup.md#enable-pr-creation).

For Kustomize and Helm configuration examples, see [Preparing Kubernetes image-tag updates](remediation-setup-kubernetes-tags.md).
Language package updates require [work Pod setup](remediation-setup-work-pods.md#kubernetes-language-updates).

### Applying changes to `config.yml` {#kubernetes-apply-config}

If you run KestreLynx inside the cluster, run the following commands in the working directory to update the Secret and restart the main KestreLynx Pod.

```bash
kubectl create secret generic kestrelynx-config \
  --namespace kestrelynx \
  --from-file=config.yml=config.yml \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl rollout restart -n kestrelynx deployment/kestrelynx
kubectl rollout status -n kestrelynx deployment/kestrelynx
```

If you run KestreLynx outside the cluster, run the following command on the Docker host.

```bash
docker restart kestrelynx
```

### Enabling CI rebuilds {#kubernetes-rebuilds}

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

2. Add the following settings to the `docker/build-push-action` build step to pull the base image again and skip the build cache when `no_cache` is `true`.

    ```yaml
    with:
      pull: true  # added
      no-cache: ${{ inputs.no_cache == true }}  # added
    ```

    KestreLynx cannot automatically find workflows that use `docker build`.
    [Specify the workflow in a manual mapping](#kubernetes-rebuild-mapping).

3. Commit the edited workflow file to the repository's default branch.

4. Add the following settings to `config.yml` to start rebuilds for automatic fix targets.

    ```yaml
    remediation:
      rebuild:
        enabled: true  # start automatically detected build workflows that are ready for rebuilds
    ```

    If you already set `remediation.rebuild.enabled: true`, skip steps 4 and 5.
    Workflows you prepare later also become eligible starting with the next scan.

    KestreLynx starts the entire workflow, including deployment if the workflow deploys the image.

    For workloads with manual mappings, [add `rebuild_workflow` to the Dockerfile mapping](#kubernetes-rebuild-mapping).

5. Apply the changes using the commands for your setup.

    If you run KestreLynx inside the cluster, run the following commands in the working directory.

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

    If you run KestreLynx outside the cluster, run the following command on the Docker host.

    ```bash
    docker restart kestrelynx
    ```

6. After the next scan, use the following command to verify that `rebuilt by` appears on the `automatic fix target` line in the logs.

    If you run KestreLynx inside the cluster, use the following command.

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "automatic fix target"
    ```

    If you run KestreLynx outside the cluster, run the following command on the Docker host.

    ```bash
    docker logs kestrelynx 2>&1 | grep "automatic fix target"
    ```

    If the line contains `not rebuilt by`, see [Checking rebuild workflow readiness](remediation-setup-rebuild.md#check-rebuild-workflow).

7. After a scan with findings eligible for a rebuild, check the Slack notification for a line starting with `Rebuild:` and containing `in CI`.

    For a generic webhook, check the [rebuild fields](webhook-remediation-rebuild-reference.md).
    If you are [running without a notification destination](configuration-notifications.md#no-notify-destination), run `kubectl logs -n kestrelynx deployment/kestrelynx -f` if KestreLynx runs inside the cluster or `docker logs -f kestrelynx` if it runs outside the cluster, and check both the `rebuild request` and `rebuild problem` lines.

    See [Workflow start and follow-up results](remediation-update-results.md#workflow-results) for how to interpret the results.
    If the workflow does not start, see [Checking a workflow that does not start](remediation-troubleshooting.md#check-missing-rebuild).

## Enabling remediation manually {#kubernetes-manual}

This section explains how to specify a GitHub token, fix target mappings, and a rebuild workflow in `config.yml`.

### Using a token instead of a GitHub App {#kubernetes-token}

If you do not register a GitHub App, add a GitHub token to `config.yml` to enable remediation pull requests.

1. Obtain a fine-grained token limited to the target repositories.

    For the required permissions, see the table in [Using a GitHub token](remediation-setup.md#use-github-token).

2. To enable remediation pull requests, add the following settings to `config.yml`, replacing `example-token` with your actual token.

    ```yaml
    remediation:  # settings for remediation plans and pull requests
      github:  # GitHub credentials
        token: example-token  # token from step 1
      pull_requests:  # remediation PR settings
        enabled: true  # enable remediation PRs
    ```

    If the target repositories have multiple owners, see [Using a GitHub token](remediation-setup.md#use-github-token) for how to specify the tokens.
    To enable remediation plans without creating remediation PRs, replace the two lines for `pull_requests.enabled` with `enabled: true` directly under `remediation` (`remediation.enabled`).

    Restrict read access to the configuration file containing the token to its owner and exclude the file from commits to the repository.

3. Follow the steps in [Setting fix targets manually](#kubernetes-manual-targets) to add mappings for all target workloads and apply the changes.

4. Verify that `pull_requests=true` appears on the `fix plan enabled` line in the startup logs.

    If you run KestreLynx inside the cluster, use the following command.

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "fix plan enabled"
    ```

    If you run KestreLynx outside the cluster, run the following command on the Docker host.

    ```bash
    docker logs kestrelynx 2>&1 | grep "fix plan enabled"
    ```

    If you enabled only remediation plans without remediation PRs in step 2, the same line shows `pull_requests=false`.

### Setting fix targets manually {#kubernetes-manual-targets}

In `remediation.mappings`, specify the fix target (repository, branch, and file paths) for each workload.
Write a mapping for each workload without an automatic fix target if you registered a GitHub App, or for every target workload if you use a token instead.

For a workload with a manual mapping, only the files listed in the mapping are fix targets.

1. On the `running workload` lines in the startup logs, check the `workload=` value for the workload you want to map.

    If you run KestreLynx inside the cluster, use the following command.

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "running workload"
    ```

    If you run KestreLynx outside the cluster, run the following command on the Docker host.

    ```bash
    docker logs kestrelynx 2>&1 | grep "running workload"
    ```

    If you registered a GitHub App, the `automatic fix target: not decided` lines show the workloads for which KestreLynx could not determine the fix target.

    If you run KestreLynx inside the cluster, use the following command.

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "automatic fix target: not decided"
    ```

    If you run KestreLynx outside the cluster, run the following command on the Docker host.

    ```bash
    docker logs kestrelynx 2>&1 | grep "automatic fix target: not decided"
    ```

    For help interpreting the reason KestreLynx could not determine the fix target, see [Troubleshooting automatic selection of fix targets](remediation-troubleshooting.md#check-automatic-target).

2. Add the mapping to `config.yml` and replace the repository, branch, and file paths with their actual values.

    ```yaml
    remediation:  # settings for remediation plans and pull requests
      mappings:  # mappings between workloads and files
        - workload: deployment/example/web/app  # workload= value from step 1
          repository: example/application  # repository containing the target files
          base_branch: main  # base branch for remediation PRs
          manifest:  # update the image tag in the manifest
            path: apps/web.yaml  # path relative to the repository root
          dockerfile:  # update the base image
            path: docker/Dockerfile  # path relative to the repository root
          dependencies:  # update language packages
            directory: .  # dependency file directory
    ```

    Keep only the entries for the files you want to update.
    See [Kubernetes mappings](configuration-remediation.md#remediation-mappings-kubernetes) for the list of keys and [Mapping the source](remediation-setup.md#map-source) for how to choose the dependency file directory.

    If you manage image tags with Kustomize `images` or Helm values, use the examples in [Preparing Kubernetes image-tag updates](remediation-setup-kubernetes-tags.md).

3. Apply the changes using the commands in [Applying changes to `config.yml`](#kubernetes-apply-config).

4. Verify that the `mappings` value on the `fix plan enabled` line in the startup logs matches the number of mappings you configured.

    If you run KestreLynx inside the cluster, use the following command.

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "fix plan enabled"
    ```

    If you run KestreLynx outside the cluster, run the following command on the Docker host.

    ```bash
    docker logs kestrelynx 2>&1 | grep "fix plan enabled"
    ```

### Specifying the rebuild workflow manually {#kubernetes-rebuild-mapping}

If you use a manual mapping or your workflow uses `docker build`, specify the workflow filename in the target workload's mapping so KestreLynx can start a rebuild.
You do not need to set `remediation.rebuild.enabled` for manual mappings.

1. Place the workflow file on the mapping's `base_branch` and add a manual trigger (`workflow_dispatch`).

    The `no_cache` input is required only if you use the build cache.
    If `base_branch` differs from the repository's default branch, place the same workflow file on the default branch as well.

    For details, see [Allowing builds without the cache](remediation-setup-rebuild.md#configure-rebuild-no-cache).

2. In `config.yml`, add `rebuild_workflow` to the same mapping entry as `dockerfile`.

    ```yaml
    remediation:  # settings for remediation plans and pull requests
      mappings:  # mappings between workloads and files
        - workload: deployment/example/web/app  # workload= value from the logs
          repository: example/application  # repository containing the Dockerfile and workflow
          base_branch: main  # branch on which to start the workflow
          manifest:  # update the image tag in the manifest
            path: apps/web.yaml  # path relative to the repository root
          dockerfile:  # Dockerfile used for the build
            path: docker/Dockerfile  # path relative to the repository root
          rebuild_workflow: build.yml  # added
          dependencies:  # update language packages
            directory: .  # dependency file directory
    ```

    For filename restrictions, see [Workflow for CI rebuilds](configuration-remediation.md#remediation-rebuild-workflow).

3. Apply the changes using the commands in [Applying changes to `config.yml`](#kubernetes-apply-config).

4. After a scan with findings eligible for a rebuild, check the Slack notification for a line starting with `Rebuild:` and containing `in CI`.

    See [Workflow start and follow-up results](remediation-update-results.md#workflow-results) for how to interpret the results.

## Enabling runtime usage {#kubernetes-runtime}

[Sensor (runtime usage)](runtime-usage.md) is an experimental feature.
The Sensor observes which packages running programs use, and KestreLynx shows runtime usage in Slack and webhook notifications.

You need a cluster whose nodes use containerd and cgroup v2 and that allows DaemonSets that use `hostPID` and `hostPath`.
Sensor operation has not been verified when KestreLynx runs outside the cluster.

If you installed the main Deployment with a v0.10.0 or earlier manifest or pin the main image tag, first see [Sensor setup on Kubernetes](runtime-usage-kubernetes.md).

If you run KestreLynx inside the cluster, follow these steps to add the Sensor and relay to each node.

1. Run the following command to apply the Sensor and relay manifest.

    ```bash
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-sensor.yaml
    ```

2. Compare the node list with the `NODE` column in the Pod list and check that each node has one `Running` Sensor Pod and one `Running` relay Pod.

    ```bash
    kubectl get nodes
    kubectl get pods -n kestrelynx-runtime -o wide
    ```

3. Add the following settings to `config.yml` in the working directory.

    ```yaml
    runtime:  # added
      enabled: true  # added
    ```

    Run the following commands in the same directory to update the Secret and restart the main KestreLynx Pod.

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

    When you receive a scan notification in Slack, check that it contains no [Sensor warnings](slack-warnings-display.md#sensor-warnings).
    If you receive the notification via webhook, check that [`runtime.sensor_status`](webhook-runtime-reference.md#sensor-fields) is `ok`.

## Enabling package removal pull requests {#kubernetes-removal}

These instructions apply when you run KestreLynx inside the cluster.

KestreLynx opens a PR that adds instructions to the Dockerfile to remove vulnerable apk packages whose use the Sensor did not observe from the image.
This applies to images that use apk and have a Trivy OS family of `alpine`, `wolfi`, or `chainguard`.

First, enable the [Sensor](#kubernetes-runtime) and [register a GitHub App](#kubernetes-fix-plans).
For details, see [Supported images and requirements](remediation-removal.md#removal-requirements).

Follow these steps to prepare work Pods and enable package removal PRs.

1. Check the [requirements](remediation-setup-work-pods.md#work-pod-requirements) for work Pods.

2. Run the following command to apply the work Pod manifest.

    ```bash
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-work.yaml
    ```

    Skip this step if you already applied the manifest for language package updates.

    If you need to change the names, image repositories, architecture (`amd64` by default), or address ranges for your installation, follow [Changing manifest values](remediation-setup-work-pods.md#work-pod-manifests) to edit the manifest before applying it.

3. Run the following command to apply the manifest for the Pods that use apk to simulate removal.

    ```bash
    kubectl apply -f https://raw.githubusercontent.com/kitsunetrail/kestrelynx/main/deploy/kubernetes-work-offline.yaml
    ```

    If you changed the supplied values in `kubernetes-work.yaml` from step 2, follow [Values for `kubernetes-work-offline.yaml`](remediation-removal.md#work-offline-values) to edit the manifest before applying it.

4. Of the lines marked `# added` in the following example, add only those missing from `config.yml` in the working directory.

    ```yaml
    runtime:
      enabled: true
    remediation:  # added (if present, add only the missing lines under the existing key)
      worker:  # added (same as above)
        kubernetes:  # added (same as above)
          namespace: kestrelynx-work  # added (name of the work namespace applied in step 2)
      package_removal:  # added
        enabled: true  # added (if set to false, change it to true)
    ```

    If you specify the same key twice, KestreLynx cannot read `config.yml` and will not start.

    If you changed the work ServiceAccount or PriorityClass name, follow [Configuration](remediation-setup-work-pods.md#work-pod-config) to update the corresponding values in `config.yml` as well.

    See [Package removal PR settings](remediation-removal.md#removal-settings) to specify packages to keep (`keep`) or set the observation period in days.

5. Run the following commands in the working directory to apply the changes.

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

6. Check that the Sensor can observe events through eBPF.

    Check that the Slack scan notification contains no [Sensor warnings](slack-warnings-display.md#sensor-warnings) or that [`runtime.events_status`](webhook-runtime-reference.md#sensor-fields) is `ok` in the webhook payload.

    If you have not received a scan notification via Slack or webhook, run the following command and check that `eBPF event collection unavailable` does not appear in the latest startup logs of any Sensor Pod.

    ```bash
    kubectl logs -n kestrelynx-runtime -l app.kubernetes.io/name=kestrelynx-sensor -c sensor --tail=-1 --prefix
    ```

7. While the Sensor is running, recreate any target containers that were already running when you installed the Sensor.

The first removal candidates can appear at a scan after the Sensor has continuously observed every target container from startup for at least `observation_days` days (7 by default).

When KestreLynx opens a PR, follow the [Checks before merging](remediation-removal.md#removal-before-merge).

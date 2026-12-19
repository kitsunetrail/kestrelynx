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

## Enabling remediation plans {#kubernetes-fix-plans}

To check update candidates for published images only, add the following settings to `config.yml` and proceed to step 3.

```yaml
remediation:
  enabled: true
```

To update image tags in manifests, Dockerfile base images, or language packages, map the target container to files on GitHub.

1. Check the target container's `workload=` value (`<kind>/<namespace>/<name>/<container>`) on the `running workload` lines in the startup logs.

    For example, `deployment/example/web/app` identifies the kind `deployment`, namespace `example`, workload name `web`, and container name `app`.

    If you run KestreLynx inside the cluster, use the following command.

    ```bash
    kubectl logs -n kestrelynx deployment/kestrelynx | grep "running workload"
    ```

    If you run KestreLynx outside the cluster, run the following command on the Docker host.

    ```bash
    docker logs kestrelynx 2>&1 | grep "running workload"
    ```

2. Add [source mappings](remediation-setup.md#map-source) to `config.yml` using your actual repository, branch, and file paths.

    ```yaml
    remediation:
      enabled: true
      # github:  # private repositories only
      #   token: example-token  # Contents: Read
      mappings:
        - workload: deployment/example/web/app  # value from step 1
          repository: example/application
          base_branch: main
          manifest:  # image tag in the manifest
            path: apps/web.yaml
          dockerfile:  # base image
            path: docker/Dockerfile
          dependencies:  # language packages
            directory: .
    ```

    For a private repository, remove the leading `# ` from the `github` and `token` lines and replace `example-token` with the token you obtained in [Preparing GitHub access](remediation-setup.md#prepare-github-access).

    Use one of `manifest`, [`kustomize`](remediation-setup-kubernetes-tags.md#kustomize-pull-requests), or [`helm_values`](remediation-setup-kubernetes-tags.md#helm-values-pull-requests) based on how you manage image tags.
    Omit the keys for targets you do not want to update.

3. If you use private images, add [registry credentials](remediation-setup.md#configure-registry-auth) at the top level of `config.yml` (skip to step 4 if you already configured all required hosts in [Authenticate to private registries inside the cluster](#kubernetes-private-registry)).

    ```yaml
    registries:  # If this list exists, add only the missing hosts
      - host: registry.example.com
        username: example-puller
        password: "REPLACE_WITH_REGISTRY_READ_TOKEN"
    ```

    Replace the hostname and credentials with their actual values.

4. Apply the changes using the commands for your setup.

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

5. Verify that the `fix plan enabled` log entry shows `pull_requests=false` and a `mappings` count matching the number of configured source mappings, and that `fix plan built` appears after the scan.

    Run `kubectl logs -n kestrelynx deployment/kestrelynx -f` if KestreLynx runs inside the cluster or `docker logs -f kestrelynx` if it runs outside the cluster.
    Even if all three candidate counts in `fix plan built` (`update_candidate`, `dependency_update_candidates`, and `dockerfile_update_candidates`) are zero, this does not mean that remediation plans are disabled.

    Check the target images and update candidates in the [notification](remediation-results.md#slack-fields) or in [`plan.json`](remediation-pr-logic.md#stored-records) if you have no notification destination configured.
    If you configured source mappings, also verify the workloads and target files in `config.yml`.

## Enabling remediation pull requests {#kubernetes-pull-requests}

For npm, pnpm, pip, uv, Go, Gradle, Rust, Ruby, and PHP updates, first complete [Preparing work Pods](remediation-setup-work-pods.md#kubernetes-language-updates).
Language-package updates using work Pods have not been verified when KestreLynx runs outside the cluster.

Check the update targets in the remediation plan before enabling remediation pull requests.
If you target multiple clusters, assign [PR creation](remediation-setup.md#enable-pr-creation) for the same file to one instance.

1. In `config.yml`, keep the source mappings for remediation plans and enable remediation pull requests as follows.

    ```yaml
    remediation:
      enabled: true
      github:  # Add if missing, otherwise update token permissions
        token: example-token  # Contents and Pull requests: Read and write
      worker:  # Only if you use work Pods for language package updates or removal PRs
        kubernetes:
          namespace: kestrelynx-work  # value specified when preparing work Pods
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
      pull_requests:  # added
        enabled: true  # added
    ```

    Replace `example-token` with the token you obtained in [Preparing GitHub access](remediation-setup.md#prepare-github-access).
    If you also use CI rebuilds, the token needs Read and write permissions for Contents, Pull requests, and Actions.

2. Apply the changes using the commands for your setup.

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

3. Verify that `fix plan enabled` includes `pull_requests=true` in the logs.

    Run `kubectl logs -n kestrelynx deployment/kestrelynx -f` if KestreLynx runs inside the cluster or `docker logs -f kestrelynx` if it runs outside the cluster.

    In the `pull request stage finished` log entry, `created` shows the number of PRs created and `problems` counts problems that stopped writes during PR processing, such as blocked writes or failures to save records.
    Failures to create individual PRs are excluded from `problems`.

    Check the status of each PR on the [“Pull request” line](remediation-results.md#slack-fields) in the next notification.

## Enabling CI rebuilds {#kubernetes-rebuilds}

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
      worker:  # Only if you use work Pods for language package updates or removal PRs
        kubernetes:
          namespace: kestrelynx-work  # value specified when preparing work Pods
      mappings:
        - workload: deployment/example/web/app
          repository: example/application
          base_branch: main
          manifest:
            path: apps/web.yaml
          dockerfile:
            path: docker/Dockerfile  # Dockerfile used by the workflow
          rebuild_workflow: build.yml  # added (filename directly under .github/workflows/)
          dependencies:
            directory: .
    ```

    Replace `example-token` with the token you obtained in [Preparing GitHub access](remediation-setup.md#prepare-github-access).
    If you also use remediation pull requests, keep the `pull_requests` setting from [Enabling remediation pull requests](#kubernetes-pull-requests) and the token permissions required for both features.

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

6. After a scan with findings eligible for a rebuild, check the Slack notification for a line starting with `Rebuild:` and containing `in CI`.

    For a generic webhook, check the [rebuild fields](webhook-remediation-rebuild-reference.md).
    If you are [running without a notification destination](configuration-notifications.md#no-notify-destination), run `kubectl logs -n kestrelynx deployment/kestrelynx -f` if KestreLynx runs inside the cluster or `docker logs -f kestrelynx` if it runs outside the cluster, and check both the `rebuild request` and `rebuild problem` lines.

    See [Workflow start and follow-up results](remediation-update-results.md#workflow-results) for how to interpret the results.
    If the workflow does not start, see [Checking a workflow that does not start](remediation-troubleshooting.md#check-missing-rebuild).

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

First, enable the [Sensor](#kubernetes-runtime) and [remediation pull requests](#kubernetes-pull-requests) and map the workload to its Dockerfile in the source mappings.
You also need to complete the same [work Pod setup](remediation-setup-work-pods.md#kubernetes-language-updates) used for language package updates. For details, see [Supported images and requirements](remediation-removal.md#removal-requirements).

Prepare the namespace for the work Pods that use apk to simulate removal, then apply the configuration.

1. Change to the root directory of the KestreLynx repository.

    If you do not have a local copy, run the following commands to clone the repository and enter its root directory.

    ```bash
    git clone https://github.com/kitsunetrail/kestrelynx.git
    cd kestrelynx
    ```

2. Apply the manifests in `deploy/kubernetes/work-offline/` in the following order.

    If you changed values in `deploy/kubernetes/work/`, check [Values for the `work-offline/` manifests](remediation-removal.md#work-offline-values) and edit the manifests before applying them.

    ```bash
    kubectl apply -f deploy/kubernetes/work-offline/00-namespace.yaml
    kubectl apply -f deploy/kubernetes/work-offline/30-resourcequota.yaml
    kubectl apply -f deploy/kubernetes/work-offline/40-networkpolicy.yaml
    kubectl apply -f deploy/kubernetes/work-offline/52-policy-params.yaml
    kubectl apply -f deploy/kubernetes/work-offline/51-validatingadmissionpolicybinding.yaml
    kubectl apply -f deploy/kubernetes/work-offline/10-rbac.yaml
    ```

3. Return to the working directory and add the two lines marked `# added` in the following example to the existing settings in `config.yml`.

    ```yaml
    runtime:
      enabled: true
    remediation:
      enabled: true
      github:
        token: example-token  # Contents and Pull requests: Read and write (also Actions: Read and write if you use CI rebuilds)
      worker:
        kubernetes:
          namespace: kestrelynx-work  # value specified when preparing work Pods
      mappings:
        - workload: deployment/example/web/app
          repository: example/application
          base_branch: main
          manifest:
            path: apps/web.yaml
          dockerfile:
            path: docker/Dockerfile
          rebuild_workflow: build.yml  # only if you use CI rebuilds
          dependencies:
            directory: .
      pull_requests:
        enabled: true
      package_removal:  # added
        enabled: true  # added
    ```

    See [Package removal PR settings](remediation-removal.md#removal-settings) to specify packages to keep (`keep`) or set the observation period in days.

4. Run the following commands in the working directory to apply the changes.

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    kubectl rollout status -n kestrelynx deployment/kestrelynx
    ```

5. Check that the Sensor can observe events through eBPF.

    Check that the Slack scan notification contains no [Sensor warnings](slack-warnings-display.md#sensor-warnings) or that [`runtime.events_status`](webhook-runtime-reference.md#sensor-fields) is `ok` in the webhook payload.

    If you have not received a scan notification via Slack or webhook, run the following command and check that `eBPF event collection unavailable` does not appear in the latest startup logs of any Sensor Pod.

    ```bash
    kubectl logs -n kestrelynx-runtime -l app.kubernetes.io/name=kestrelynx-sensor -c sensor --tail=-1 --prefix
    ```

6. While the Sensor is running, recreate any target containers that were already running when you installed the Sensor.

The first removal candidates can appear at a scan after the Sensor has continuously observed every target container from startup for at least `observation_days` days (7 by default).

When KestreLynx opens a PR, follow the [Checks before merging](remediation-removal.md#removal-before-merge).

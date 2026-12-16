---
description: "Set up KestreLynx with Docker, Docker Compose, or Kubernetes, check the startup logs, and send scan results for running images to Slack, email, or a webhook."
---

# Setup instructions

KestreLynx runs as one container per Docker host or as a single-replica Deployment inside a Kubernetes cluster.
It can also scan a Kubernetes cluster by connecting to its API server from a Docker container outside the cluster.

It discovers and scans the images used by running containers, then sends the results to Slack, email, or a webhook.

## Requirements

- An environment suited to how you run KestreLynx
    - To scan a Docker host, a Docker host with Docker Compose or the Docker CLI
    - To run inside a Kubernetes cluster, a cluster with `kubectl` access and persistent storage
    - To connect from outside a Kubernetes cluster, a cluster with `kubectl` access and a Docker host with the Docker CLI and access to the API server
- For notifications, at least one of the following destinations
    - Slack Incoming Webhook
    - Slack bot token and channel
    - Webhook URL
    - Email over TLS-only SMTP

## Run with Docker

Configure a notification destination in a working directory and start KestreLynx with Docker.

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

    - For a destination other than Slack, see [Notification destinations](configuration.md#notify-destinations).
    - If you are [running without a notification destination](configuration.md#no-notify-destination), create an empty `config.yml` file.

3. Run the following commands to start KestreLynx and display the logs.

    ```bash
    docker run -d --name kestrelynx \
      --restart unless-stopped \
      -v /var/run/docker.sock:/var/run/docker.sock:ro \
      -v "$PWD/config.yml:/etc/kestrelynx/config.yml:ro" \
      -v kestrelynx-state:/var/lib/kestrelynx \
      ghcr.io/kitsunetrail/kestrelynx:latest
    docker logs -f kestrelynx
    ```

    - The `kestrelynx-state` volume preserves scan history and the intel feed cache, so do not delete this volume.

4. Check the logs as described in [Verify startup](#verify-start).

## Run with Docker Compose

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

    - You can inspect the file's contents in [docker-compose.yml on GitHub](https://github.com/kitsunetrail/kestrelynx/blob/main/docker-compose.yml).

3. Create `config.yml` in the same directory and set `slack_webhook_url` to the webhook URL for your destination.

    ```yaml
    notify:
      slack_webhook_url: "https://hooks.slack.com/services/..."
    ```

    - For a destination other than Slack, see [Notification destinations](configuration.md#notify-destinations).
    - If you are [running without a notification destination](configuration.md#no-notify-destination), create an empty `config.yml` file.

4. Run the following commands to start KestreLynx and display the logs.

    ```bash
    docker compose up -d
    docker compose logs -f
    ```

    - The `kestrelynx-state` volume preserves scan history and the intel feed cache, so do not delete this volume.

5. Check the logs as described in [Verify startup](#verify-start).

## Verify startup {#verify-start}

The logs show what happens from startup through notification delivery. If you do not receive a notification, check for a line indicating that KestreLynx skipped the notification or a line with `level=ERROR`.

| Text in the logs | Meaning |
| --- | --- |
| `msg="kestrelynx started"` | KestreLynx loaded the configuration and started. |
| `msg="running workload"` | One line appears per running workload. Use the `workload=` value in your remediation plan mapping. |
| `msg="scanned image"` | KestreLynx scanned one image. |
| `msg="notification sent"` | KestreLynx sent a notification. |
| `msg="no issues and no changes; skipping notification"` | KestreLynx skipped the notification because there were no findings and no changes since the previous scan. This is normal. |
| `msg="next scan scheduled"` | The scan finished and KestreLynx is waiting for the next run. |
| `msg="load config"` with `level=ERROR` | KestreLynx could not load the configuration because `config.yml` is missing or invalid. It exited before startup. |
| `msg="initial scan cycle failed"` or `msg="scan cycle failed"` with `level=ERROR` | The scan or notification delivery failed. The `err=` value gives the reason and starts with `send notification` if delivery failed. |

## Run on Kubernetes

You can [deploy inside the cluster](#kubernetes-steps) or [connect from outside the cluster](#kubernetes-outside).
Choose the instructions that suit your environment.

- One instance covers one cluster.
- Trivy fetches images from the registry, so KestreLynx needs registry access from wherever it runs.

### Run inside the cluster {#kubernetes-steps}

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

    - For a destination other than Slack, see [Notification destinations](configuration.md#notify-destinations).
    - If you are [running without a notification destination](configuration.md#no-notify-destination), create an empty `config.yml` file.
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

    - This creates a ServiceAccount, a read-only ClusterRole and its ClusterRoleBinding, a PVC, and a Deployment.
    - You can inspect the file's contents in [deploy/kubernetes.yaml on GitHub](https://github.com/kitsunetrail/kestrelynx/blob/main/deploy/kubernetes.yaml).
    - If you use language-package updates, apply the additional manifests as described in [Work Pod configuration](remediation-setup-work-pods.md#kubernetes-language-updates).

7. Check the logs as described in [Verify startup](#verify-start).

!!! warning "Do not run two copies"

    Do not change the replica count of 1 or the `Recreate` strategy in the Deployment, and do not share one state volume between two instances.
    Two Pods writing state data at the same time corrupt the scan history.

### Authenticate to private registries inside the cluster {#kubernetes-private-registry}

KestreLynx does not read inside Pods. It fetches the images used by Pods from registries to scan them, so images in private registries require credentials.
It does not reuse Pod `imagePullSecrets`.

1. Add `registries` to `config.yml` and set the registry and credentials for the images you want to scan.

    ```yaml
    registries:
      - host: registry.example.com
        username: example-puller
        password: "example-read-token"
    ```

    - See [Image registry authentication](configuration.md#registries) for each key, including `token_hosts`.
    - For Docker Hub, specify `host: docker.io` and `token_hosts: [auth.docker.io]`.

2. Apply the changes to `config.yml` by following the steps in [Running inside a Kubernetes cluster](#kubernetes-update-config).

If credentials are missing or incorrect, the image appears in notifications as a scan failure.

### Run outside the cluster {#kubernetes-outside}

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

    - Keep `token` where only you can read it because it grants read access to the cluster.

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

    - Set `api_server` to an API server URL reachable from the KestreLynx container. Use the following command to check the URL used by `kubectl`. Inside the container, `127.0.0.1` does not refer to the Docker host.

        ```bash
        kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
        ```

    - If the URL's hostname or address is not included in the API server certificate, set `tls_server_name` following [Connecting from outside the cluster](configuration.md#scan-target-outside).
    - If you are [running without a notification destination](configuration.md#no-notify-destination), omit the two `notify` lines from the example above and save `config.yml`.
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

    - The `kestrelynx-state` volume preserves scan history and the intel feed cache, so do not delete this volume.

7. Check the logs as described in [Verify startup](#verify-start).

## Update the configuration {#update-config}

After editing `config.yml`, follow the steps below for how you run KestreLynx to apply the changes.

### Running with Docker {#docker-update-config}

1. Edit `config.yml` in the working directory.

2. Run the following command to restart the container, including when running KestreLynx outside a Kubernetes cluster.

    ```bash
    docker restart kestrelynx
    ```

### Running with Docker Compose {#compose-update-config}

1. Edit `config.yml` in the working directory.

2. Run the following command in the directory containing `docker-compose.yml`.

    ```bash
    docker compose restart
    ```

### Running inside a Kubernetes cluster {#kubernetes-update-config}

1. Edit `config.yml` in the working directory.

2. Run the following commands in the same directory to update the Secret and restart the Pod.

    ```bash
    kubectl create secret generic kestrelynx-config \
      --namespace kestrelynx \
      --from-file=config.yml=config.yml \
      --dry-run=client -o yaml | kubectl apply -f -
    kubectl rollout restart -n kestrelynx deployment/kestrelynx
    ```

## Remediation plans and pull requests {#remediation}

See the [remediation overview](remediation.md#overview) for an overview of the feature on Docker and Kubernetes.

| Action | Instructions |
| --- | --- |
| Enable update candidate planning | [Enabling remediation plans](remediation-setup.md#enable-fix-plans) |
| Enable GitHub PR creation | [Enabling fix pull requests](remediation-setup.md#enable-pull-requests) |
| Start a rebuild with GitHub Actions | [Enabling CI rebuilds](remediation-setup-rebuild.md) |

## Scan schedule and timezone {#schedule}

If you omit `schedule.daily_at`, KestreLynx scans once at startup and then starts each subsequent scan 24 hours after the previous scan finishes.

To scan at a fixed time each day, set `schedule.daily_at` and `schedule.timezone` in `config.yml`. Use the following settings to scan every day at 09:00 Japan Standard Time.

```yaml
schedule:
  daily_at: "09:00"
  timezone: Asia/Tokyo
```

If you omit `schedule.timezone`, KestreLynx interprets `schedule.daily_at` in the [container's timezone](configuration.md#schedule), which is UTC when you follow the setup instructions on this page.
Follow [Update the configuration](#update-config) to apply the changes.

## Reference pages

- [Configuration](configuration.md) — configuration options and defaults
- [Scan notification conditions](notification-conditions.md#notification-conditions) — delivery conditions for each notification mode

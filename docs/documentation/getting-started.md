---
description: "Check requirements and set up KestreLynx for Docker, Docker Compose, or Kubernetes. Verify startup in the logs and set the scan time and timezone."
---

# Setup instructions

KestreLynx runs as one container per Docker host or as a single-replica Deployment inside a Kubernetes cluster.
It can also scan a Kubernetes cluster by connecting to its API server from a Docker container outside the cluster.

It discovers and scans the images used by running containers, then sends the results to Slack, email, or a webhook.

## Requirements {#requirements}

Prepare the following items based on how you run KestreLynx and which features you use.

- An environment suited to how you run KestreLynx
    - To scan a Docker host, a Docker host with Docker Compose or the Docker CLI
    - To run inside a Kubernetes cluster, a cluster with `kubectl` access and persistent storage
    - To connect from outside a Kubernetes cluster, a cluster with `kubectl` access and a Docker host with the Docker CLI and access to the API server
- For notifications, at least one of the following destinations
    - Slack Incoming Webhook
    - Slack bot token and channel
    - Webhook URL
    - Email over TLS-only SMTP
- To create remediation PRs or start rebuilds, the target GitHub repository and a [registered GitHub App or configured GitHub token](remediation-setup.md#prepare-github-access) for each owner

## Setup instructions by environment {#environments}

Choose the instructions from the following table based on where you run KestreLynx.

| Environment where you run KestreLynx | Page |
| --- | --- |
| Docker | [Setup with Docker](getting-started-docker.md) |
| Docker Compose | [Setup with Docker Compose](getting-started-compose.md) |
| Kubernetes (deploy inside the cluster or connect from outside the cluster) | [Setup on Kubernetes](getting-started-kubernetes.md) |

Each page walks you through setting up scan notifications, remediation plans, remediation pull requests, CI rebuilds, runtime usage observation with the Sensor, and package removal pull requests, in that order.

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

## Scan schedule and timezone {#schedule}

If you omit `schedule.daily_at`, KestreLynx scans once at startup and then starts each subsequent scan 24 hours after the previous scan finishes.

To scan at a fixed time each day, set `schedule.daily_at` and `schedule.timezone` in `config.yml`. Use the following settings to scan every day at 09:00 Japan Standard Time.

```yaml
schedule:
  daily_at: "09:00"
  timezone: Asia/Tokyo
```

If you omit `schedule.timezone`, KestreLynx interprets `schedule.daily_at` in the [container's timezone](configuration.md#schedule), which is UTC when you follow the [setup instructions for your environment](#environments).

## Reference pages

See the following pages to change the configuration or notification conditions.

- [Configuration](configuration.md) — configuration options and defaults
- [Scan notification conditions](notification-conditions.md#notification-conditions) — delivery conditions for each notification mode

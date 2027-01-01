---
description: "Configure Slack, generic webhook, and email notifications in KestreLynx, learn what happens without a destination, and choose between diff and full modes."
---

# Notification settings

Use `notify` to configure notification destinations and the notification mode.

## Notification destinations {#notify-destinations}

Notification destinations are optional. If you configure none, KestreLynx sends no notifications and writes the results of every scan to the log.

Configure either a Slack incoming webhook or the bot-token pair, not both. A generic webhook and email can be used alongside either Slack delivery method.

See [Thread reports](slack-display.md#thread-display) for thread placement and footers, and [Notification language](slack-display.md#notification-language) for the content that is translated.

| Option | Required | Default | Description |
| --- | --- | --- | --- |
| `notify.slack_webhook_url` | no | empty | Slack incoming webhook URL for channel notifications. |
| `notify.slack_bot_token` | When `notify.slack_channel` is set | empty | Slack bot token with `chat:write`. Bot delivery supports thread posts and links to the previous report. |
| `notify.slack_channel` | When `notify.slack_bot_token` is set | empty | Destination Slack channel ID for bot delivery. |
| `notify.generic_webhook_url` | no | empty | Endpoint that receives structured JSON. |
| `notify.email.host` | When any `notify.email` field is set | empty | SMTP host name or IP, without a scheme or port. |
| `notify.email.port` | When any `notify.email` field is set | none | SMTP port (`1`–`65535`). |
| `notify.email.tls` | When any `notify.email` field is set | none | `starttls` (upgrade after connect) or `tls` (implicit TLS). Unencrypted SMTP is refused. |
| `notify.email.username` | When `notify.email.password` is set | empty | SMTP username. Omit together with `password` when SMTP authentication is not used. |
| `notify.email.password` | When `notify.email.username` is set | empty | SMTP password. Omit together with `username` when SMTP authentication is not used. |
| `notify.email.from` | When any `notify.email` field is set | empty | Sender address. |
| `notify.email.to` | When any `notify.email` field is set | empty | One or more recipient addresses. |
| `notify.language` | no | `en` | Language for Slack and email notifications and PR bodies: `en` or `ja`; other values are configuration errors. Generic webhook JSON remains in English. |

## Running without a notification destination {#no-notify-destination}

Scanning, remediation PR creation, CI rebuilds, and follow-up checks work as usual without a notification destination.
KestreLynx logs a warning at startup and on every scan, then writes the following log entries for each scan in place of notifications.

| Log entry | Contents |
| --- | --- |
| `scan results` | Scan totals for images scanned, images with findings, findings by severity, images with an unsupported OS, and scan errors, plus new and resolved counts since the previous scan in `diff` mode |
| `image results` | One entry per image with findings, showing the image name, affected package count, how many of those packages have fixes, and findings by severity |
| `fix plan item` | One entry per running image with `image` and `category` (decision), plus `reason`, `candidate` (target image), and `detail` when available |
| `fix plan dockerfile item` | One entry per Dockerfile `FROM` instruction with `repo`, `path`, and `category`, plus `base` (current base image), `reason`, `candidate` (target base image), and `detail` when available |
| `fix plan dependency item` | One entry per dependency file directory with `repo`, `directory`, and `category`, plus `manager`, `reason`, and `detail` when available |
| `fix plan removal item` | When package removal PRs are enabled, one entry per Dockerfile build stage with `repo`, `path`, and `category`, plus `stage`, `reason`, and `detail` when available |
| `pull request unit` | When remediation PRs are enabled, the status, repository, and path for each update unit, the PR number and URL if a PR exists, and the reason if available |
| `pull request problem` | When remediation PRs are enabled, a warning about a problem preventing PR creation |
| `rebuild request` | Repository, workflow, branch, start result, link to the run, run result, result of the check of the running images, and the reason if available |
| `rebuild problem` | A warning about a problem blocking CI rebuilds and the reason |

In `rebuild request`, `status` shows the start result and `run_state` shows the run result.
Once the check of the running images is complete, `images` shows the result, `gone` shows the number of findings that disappeared, and `remaining` shows the number of findings that remain.

KestreLynx records rebuild results written to the log as already reported.

The following example shows the `scan results` and `image results` log entries.

```text
level=INFO msg="scan results" images=2 affected=1 new=19 resolved=0 critical=5 high=91 eosl=0 scan_errors=0
level=INFO msg="image results" image=docker.io/rancher/k3s:v1.31.5-k3s1 packages=24 fixable=23 critical=5 high=91
```

If you start without creating `config.yml`, Docker creates an empty directory at that path, which KestreLynx treats as a missing configuration file, logging a warning (`no config file was found: ...`) and starting with all defaults.
To configure KestreLynx later, remove that directory, create `config.yml`, and recreate the container.

## Notification mode {#notify-mode}

See [Package changes](diff-logic.md#package-changes) for changes treated as differences, and [Scan notification conditions](notification-conditions.md#notification-conditions) for when notifications are sent.

| Option | Default | Description |
| --- | --- | --- |
| `notify.mode` | `diff` | `diff` reports changes; `full` reports all current findings on every scan. |
| `notify.full_report_day` | `monday` | Weekday for a full report in diff mode. Use a weekday name from `monday` through `sunday`, or `never` to disable it. |
| `notify.notify_on_clean` | `false` | Send a notification when no vulnerabilities are found. |

# KestreLynx

KestreLynx is open-source software that scans images used by running containers on Docker and Kubernetes with Trivy, prioritizes vulnerabilities by severity, CISA KEV, and EPSS, and automatically sends notifications about new vulnerabilities, newly available fixes, and other changes via Slack, email, or webhook.
It compares update candidates by rescanning under the same conditions and can create remediation pull requests on GitHub to update image tags and dependency files already in use.
After you merge and deploy, the next scan checks against saved history for vulnerabilities no longer detected.

## What it does

KestreLynx performs the following tasks for images used by running containers.

- It identifies the images used by running containers and scans their OS and language packages with [Trivy](https://github.com/aquasecurity/trivy).
- It assigns vulnerabilities to three priority levels (act now, watch, or low) based on severity, CISA KEV, and EPSS.
- It reports changes since the previous scan, including new vulnerabilities, newly available fixes, priority escalations, and resolutions, via Slack, email, or webhook.
- It rescans images or dependency files before and after a proposed update under the same conditions to show which findings would be resolved, remain open, or be introduced.
- It can open GitHub pull requests to update image tags in Compose files, plain Kubernetes manifests, Kustomize, and Helm values, base image tags in Dockerfiles, and dependency files for npm, pnpm, pip, uv, Go, Maven, Gradle, Rust, Ruby, and PHP.
- After you merge and deploy, the next scan uses saved history to report which vulnerabilities are no longer detected in the running image and which remain open.

## Getting started

Choose the setup guide for the environment where you want to run KestreLynx.

- [Setup with Docker](https://kestrelynx.dev/documentation/getting-started-docker/)
- [Setup with Docker Compose](https://kestrelynx.dev/documentation/getting-started-compose/)
- [Setup on Kubernetes](https://kestrelynx.dev/documentation/getting-started-kubernetes/)

The published container image is `ghcr.io/kitsunetrail/kestrelynx` and includes Trivy.

## Example output

These screenshots show actual output from the [demo repository](https://github.com/kitsunetrail/kestrelynx-demo), which intentionally pins older images and dependencies.

The Slack fix plan lists three created pull requests and a Dockerfile base image update candidate marked “Needs a decision” because the candidate introduces new findings.

![Slack fix plan showing Compose, pip, and npm update PRs and a Dockerfile base image update candidate requiring a decision](https://kestrelynx.dev/assets/screenshots/slack-fix-plan.png)

[PR #1](https://github.com/kitsunetrail/kestrelynx-demo/pull/1) proposes updating nginx from 1.27.0 to 1.27.5, and the scan comparison shows that 17 targeted findings would be resolved and 86 would remain.

![GitHub PR body with What, Change, and Verification sections, including 94 other findings remaining and no introduced findings](https://kestrelynx.dev/assets/screenshots/pr-compose-body.png)

After PR #1 was merged and the running `proxy` container was replaced with nginx 1.27.5, the next scan used saved history to report resolutions for four packages.

![Slack scan notification showing the nginx image update and resolutions for libabsl20220623, libavif15, libfreetype6, and liblzma5](https://kestrelynx.dev/assets/screenshots/slack-resolved.png)

## Links

These resources cover KestreLynx usage, comparisons with other tools, release history, source code, and licensing.

- [Documentation](https://kestrelynx.dev/)
- [Comparison with other tools](https://kestrelynx.dev/documentation/comparison/)
- [Changelog](https://kestrelynx.dev/changelog/)
- [Source code](https://github.com/kitsunetrail/kestrelynx)
- [License (AGPL-3.0)](https://github.com/kitsunetrail/kestrelynx/blob/main/LICENSE)

---
description: "KestreLynx opens PRs to remove vulnerable apk packages whose use the Sensor did not observe. We simulated removals and verified builds with test Dockerfiles."
---

# Package removal pull request development

- **Status:** Implemented (verified removal simulations and builds from edited Dockerfiles through unit tests using records from public images and integration tests on Docker and k3d)
- **Started:** December 7, 2026
- **Last updated:** December 11, 2026

## Purpose

Create pull requests to remove vulnerable apk packages from running images when the Sensor did not observe their use. This gives operators another way to resolve a finding alongside upgrading the package: remove the package itself.

For setup instructions, see [Enable package removal](../documentation/remediation-removal.md#enable-removal). For how KestreLynx selects candidates, see [Candidate conditions](../documentation/remediation-removal-logic.md#removal-candidate-conditions).

## Approach

- Limit package removal PRs to apk packages on Alpine and Wolfi and disable them by default
- Observe every container running the target image from startup and require the Sensor to have observed no use of the package for the configured number of days
- Simulate which packages would be removed together by passing the image's package records to apk without starting the target image
- Limit the Dockerfile change to appending instructions at the end of the target build stage
- Leave the build from the operator's Dockerfile and startup of the rebuilt image unverified, and report verified and unverified behavior separately in the [PR body](../documentation/remediation-pr-results.md#removal-pull-requests)

## Decisions

### Observations required for removal

The Sensor must observe every container running the target image from startup for at least `observation_days` days (7 by default).

KestreLynx handles vulnerability findings as follows when proposing a removal.

- Include packages whose findings have a fixed version among the removal candidates, because most Alpine findings have a fixed version and limiting removal to findings without one would leave very few candidates
- Preserve each finding's priority and the decision to mute its notification when proposing a removal

### Selecting packages for removal

KestreLynx passes `apk del` only the names in `world` (the list of explicitly installed packages) needed to remove a package with a finding. A removal is eligible only if the Sensor observed no use of any package that would be removed.

Packages fall into three kinds based on the files they contain.

| Kind | Identifying contents | Handling |
| --- | --- | --- |
| Executable content | A shared library or a file with execute permission in `bin`, `sbin`, or `libexec` | Eligible for removal only if the Sensor did not observe use |
| Data only | Data files such as certificates | Keep the package because the Sensor cannot observe data reads |
| No payload | A metapackage | Eligible for removal only if the Sensor did not observe use |

On `node:24-alpine`, removing `apk-tools` also removes `ca-certificates-bundle`, which holds only certificate files. To keep a data-only package that apk would otherwise remove, KestreLynx first adds it to `world` with `apk add`.

KestreLynx keeps the following packages needed for startup or operations regardless of their kind.

- Packages that contain the shell
- Packages that own files named by the image's `ENTRYPOINT`, `CMD`, or `HEALTHCHECK`, or by Kubernetes `command`, `args`, or exec probes
- Packages named in the `keep` setting

For the outcome of keeping certificates while removing `apk-tools`, see the [results from public images](#premise-results).

### Simulation with apk

KestreLynx takes just two files from the image, `installed` (the record of installed packages) and `world`, places them in an empty root directory in the work container, and runs `apk del --simulate`. It opens a PR only when the full list of packages it predicts will be removed matches the removal list from apk by both name and version.

The choice of image and runtime environment for the simulation follows these rules.

| Item | Choice and reason |
| --- | --- |
| Work image | Use an official `alpine` image with the same apk-tools series as the target image because series 2 and 3 differ in how they compare versions and format output |
| Docker | Run the simulation as a non-root user in a work container with no network access and a read-only root filesystem |
| Kubernetes | Run the simulation as a non-root user with a read-only root filesystem in a work Pod in a dedicated namespace that blocks all network traffic |

For the comparison between the two-file simulation and actual removal, see the [design assumption results](#premise-results). For simulations on Docker and k3d, see the [integration test results](#integration-results).

### Dockerfile change

KestreLynx appends lines immediately after the last instruction in the target build stage, preserving the existing lines. This keeps the build from failing if earlier instructions use packages selected for removal.

For example, when a stage ends with `USER node`, the following three lines keep the certificates and remove `apk-tools`.

```dockerfile
USER 0
RUN /sbin/apk add --no-network ca-certificates-bundle && /sbin/apk del --no-network apk-tools
USER node
```

The effective user at the end of the stage and the packages to keep determine which instructions appear in the example.

| Instruction | When to add it |
| --- | --- |
| `USER 0` | The effective user at the end of the stage is non-root |
| `apk add` in `RUN` | A data-only package would otherwise be removed and must stay |
| `apk del` in `RUN` | Always |
| `USER` restoring the original user | `USER 0` was added |

The removed files remain in a lower layer, so the change does not reduce image size. Reducing image size is outside the scope of the change. KestreLynx writes the absolute path to `apk` so the stage's `PATH` cannot select a different command with the same name.

For builds after the edit and commands run in the rebuilt images, see the [results for the six test Dockerfiles](#integration-results).

### Rechecking a PR after it is opened

After opening a PR, KestreLynx rechecks the basis for removal on every scan. If the evidence changes, it posts a comment without automatically closing the PR or rewriting its body.

Automatically closing a PR after a temporary change in observations would make it impossible to distinguish that closure from an operator's decision to decline the proposal.

What happens after the check depends on the state of the PR.

| Situation | Action |
| --- | --- |
| While the PR is open, the Sensor observes use of a package marked for removal, or a change to the configuration or source affects the basis for removal | Comment on the PR to explain what changed |
| The PR was closed without merging | Do not propose the same change again, and let the operator name packages in `keep` to exclude them from future proposals |
| The PR was merged | Once the rebuilt image is running, check that the packages were removed as planned and the target findings are gone |

### Remaining limitations

Checks by the operator before merge and by KestreLynx after merge address the following limitations of observation and simulation.

| Limitation | What can happen | How to account for it |
| --- | --- | --- |
| KestreLynx does not build the operator's Dockerfile or start the resulting image | The added lines can cause the build to fail, or the rebuilt image can fail to run | State this in the PR body and ask the operator to verify the build and startup before merging |
| The Sensor does not observe reads of data files or scripts read by a shell | If a package contains both executables and data, the Sensor cannot tell that another program reads only its data | Keep data-only packages, packages that contain the shell, and packages that own files named by startup settings |
| Some operations run only outside the observation period | Removal can affect a command used only by a monthly job or during manual work | Extend the observation period or name the package in `keep` |
| The base image has changed by the time of the rebuild | The rebuild can remove more packages than predicted or leave a package that was expected to go | After merging, check the rebuilt image for packages that should have been removed |
| Observation must start at container startup | Containers started before or at the same time as the Sensor and services recreated more frequently than the required observation period are ineligible | Give the reason in the remediation plan |

## Verification method

Unit tests check candidate selection and PR decisions. Public images and test Dockerfiles provide the comparison between simulation and actual removal.

| What to check | Method |
| --- | --- |
| Whether a simulation using only two files matches actual removal | Compare the simulation with an actual `apk del` on a public image |
| Whether the selected packages and those removed with them match apk's result | Compare them in unit tests using records from real images and output from apk |
| Whether the added lines build and the removed packages match the simulation | Build the test Dockerfiles before and after the edit in integration tests and compare the images |
| Whether the simulation runs in a work container and a work Pod | Run the simulation in integration tests on Docker and k3d |
| Whether PR creation and recheck decisions are correct | Check the decisions in unit tests with simulated GitHub responses |

### Test environment

The design assumption checks and the records used in unit tests drew on five public images: `nginx:1.30-alpine`, `node:24-alpine`, `alpine:3.18`, `alpine:3.22`, and `wolfi-base`.

The check that the simulation could run with only two files used apk-tools 3.0.9 from the official `alpine` image. The integration tests ran locally on Docker and k3d (amd64).

### Design assumptions {#premise-methods}

We checked the simulation against removals from public images and used Sensor records from the production environment to check why observation needs to start at container startup.

| What to check | Method |
| --- | --- |
| Whether two files are enough for the simulation | Place `installed` and `world` in an empty root directory and run apk as a non-root user with no network access and a read-only root filesystem |
| Whether the simulation matches actual removal | Pass the same names to `apk del` on `nginx:1.30-alpine` and compare which packages were removed and which remained |
| Whether the command keeps a data-only package | Pass `ca-certificates-bundle` to `apk add` before removing `apk-tools` and check whether the certificate file remains |
| Whether `apk del` runs in a non-root stage | Run `apk del` with `USER node` still in effect and check the exit code |
| How a program used only at startup appears in observations | Compare executions immediately after startup with package usage status in Sensor records from the production environment |

### Unit tests

- Select names for removal using `installed` and `world` from public images and compare the names and versions of all packages removed together with actual apk output
- Distinguish the three package kinds by their files and check that a certificate package containing symbolic links whose permissions are recorded as `777` is classified as data only
- Check that the simulation result is rejected if the output includes an unexpected operation or the removed names or versions differ from the prediction
- Check that the Dockerfile edit preserves existing lines, appends instructions at the end of the target build stage, and restores the original user if it switched users
- Simulate GitHub responses to check PR creation, handling of closed PRs, comments reporting recheck results, and decisions after a merge

### Integration tests {#integration-methods}

- Remove `apk-tools` in a root stage based on `node:24-alpine` and access the certificate file from Node.js in the rebuilt image
- Remove `apk-tools` in a stage ending with `USER node` and check that Node.js runs as a non-root user in the rebuilt image
- Install and use `curl` during a build based on `alpine:3.22` with apk-tools series 2, remove it at the end, and check that `curl` is absent and `apk --version` runs
- Remove `apk-tools` and the `wolfi-base` package from `wolfi-base` and check that the shell in the rebuilt image cannot find `apk`
- Select an intermediate stage as the `target`, use `jq` during the build, and check that it can be removed at the end of that stage
- Remove `curl` and three nginx modules from `nginx:1.30-alpine`, keep `ncurses-terminfo-base`, and run `nginx -t`
- Simulate removals using records from `node:24-alpine`, `alpine:3.22`, and `wolfi-base` in a Docker work container and a k3d work Pod and compare the names and versions to be removed

## Verification results

### Design assumptions {#premise-results}

The simulation ran with just `installed` and `world` from the image in an empty root directory. The `alpine:3.23` container (apk-tools 3.0.9) ran as a non-root user with no network access and a read-only root filesystem.

We compared the simulation with actual removals on public images and checked both the operation that keeps the certificates and the permissions needed for removal.

| Operation checked | Result |
| --- | --- |
| Remove `curl` and five modules from `nginx:1.30-alpine` | The simulation predicted 49 packages removed and 22 remaining, matching the actual removal in the container |
| Remove `apk-tools` from `node:24-alpine` | Along with `libapk`, `ssl_client`, `zlib`, `libssl3`, and `libcrypto3`, apk removed `ca-certificates-bundle`, which holds only certificate files |
| Run `apk add --no-network ca-certificates-bundle && apk del --no-network apk-tools` | The command succeeded without network access on `node:24-alpine`, `alpine:3.18`, and `wolfi-base`, and the certificate file remained |
| Run `apk del` with `USER node` still in effect | The command failed with exit code 99 |

The `installed` record listed symbolic link permissions as `777`. Using permissions alone to identify executable files would incorrectly classify `ca-certificates-bundle` as a package with executable content.

Over about two days in the production environment, the Sensor observed no use of 62 of 71 packages in an nginx-based image and 15 of 19 packages in each of two Node.js application images.

In two images in the same environment, `apk` ran just once, immediately after startup, and the Sensor recorded `apk-tools` as in use.

### Integration tests {#integration-results}

- All six edited test Dockerfiles built successfully, and comparing the original and rebuilt images showed that the names and versions of the removed packages matched the list KestreLynx predicted
- The packages selected to stay, `ca-certificates-bundle` and `ncurses-terminfo-base`, remained in their respective images and were listed in `world`
- The specified command succeeded in all six rebuilt images, including the Node.js certificate access check as root, the Node.js runtime user check as a non-root user, and the nginx configuration check with `nginx -t`
- Simulations using records from all three public images passed in both the Docker work container and the k3d work Pod, and the package names and versions apk reported for removal matched the prediction

## Unverified areas and next steps

- In the production environment and on the validation host, verify the sequence from displaying candidates through opening a PR to checking the rebuilt image after merge
- Verify that the work container runs on arm64
- Add support for apt and yum packages

## Update history

### December 11, 2026

- Design and implementation
- Verification on Docker and Kubernetes

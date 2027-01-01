---
title: Selecting base image update candidates
description: "Follow Dockerfile FROM inheritance to see how KestreLynx finds the base image, selects pinned tags for PRs, and matches layers to assess floating-tag rebuilds."
---

# Selecting base image update candidates

For pinned tags, KestreLynx selects candidates for PRs that change the tag in `FROM`.
For floating tags, it provides rebuild guidance.

This page explains how KestreLynx selects the `FROM` to update, matches base layers, and estimates the effect of rebuilding.
See [Terms](index.md#terms) for the terminology used on this page.

## Identifying the base image {#base-image-selection}

KestreLynx follows `FROM` inheritance from the selected build stage to identify the external image to update.
It obtains the Dockerfile location and stage selection from the following information.

- When using a Dockerfile mapping, use its `target` to select the stage
- When Compose's `build:` identifies the location to change, use its context, Dockerfile, and `build.target`
- When a Dockerfile mapping and Compose's `build:` use the same repository and base branch, check that the Dockerfile path and `target` agree
- On Kubernetes, use a `dockerfile` mapping to specify the target and check that the image name in the Pod spec matches the running image

KestreLynx uses the stage named by the resulting `target`, or the last stage when it is omitted.

The following Dockerfile excerpt shows the difference between inheritance through `FROM build` and copying through `COPY --from=build`.

```dockerfile
FROM golang:1.22.1 AS build
FROM build AS test
FROM debian:12.5.1-slim AS runtime
COPY --from=build /out /out
```

The selected stage determines which `FROM` is considered for a tag change.

| `target` | Path followed | `FROM` considered for a tag change |
| --- | --- | --- |
| `test` | `test` → `build` → external image | `FROM golang:1.22.1 AS build` |
| Omitted or `runtime` | `runtime` → external image | `FROM debian:12.5.1-slim AS runtime` |

References in `COPY --from` are not followed when identifying the base.

The tag determines whether KestreLynx compares update candidates or provides guidance.
Here, the “current base” is the image that the tag in the current Dockerfile's `FROM` points to in the registry now.

| Base tag | Processing |
| --- | --- |
| Pinned tag | Compare the latest patch in the same series |
| Floating tag | Match the layers of the base currently referenced by the tag against the running image |

Adopting a pinned-tag candidate requires it to resolve at least one base fix target without introducing new findings.
See [Verification scope by target](remediation-logic.md#verification-scope) for the decision conditions and what is verified.

If the candidate in the same series does not resolve the findings, KestreLynx also checks whether it can proceed to [Checking newer series](remediation-image-logic.md#newer-series-check).

For floating tags, KestreLynx does not create tag update PRs or compare vulnerability counts before and after an update.
A commit tag in `FROM` is also treated as a floating tag, and if its content has not changed since the image was built, the [card action line](slack-package-display.md#action-base-floating) advises changing to a newer tag.
See [Dockerfile input requirements](remediation-source-formats.md#dockerfile-formats) for inputs that allow KestreLynx to locate the change.

## Matching base layers {#base-layer-matching}

KestreLynx checks the layer sequence to determine whether the current base image forms the foundation of the running image.
It matches the base's layer sequence against the first layers of the running image, including their order.

The matching result determines what happens next.

| Matching result | Processing |
| --- | --- |
| Match with a pinned tag | Proceed to selecting base fix targets and comparing candidates |
| Mismatch | Do not treat a comparison of that base as representative of the running image |
| Empty or unusable layer information | Treat as “Not comparable” |
| Match with a floating tag | Determine that no update is visible from the base currently referenced by the tag and record fix targets in the base layers without comparing candidates |

A mismatch with a floating tag also does not qualify as a candidate with confirmed improvements.
See [Rebuild estimates for floating tags](#rebuild-check) for estimates included in rebuild guidance.

!!! note "Layer matching and build provenance"

    A match establishes correspondence between filesystem layers.
    Even if a later instruction reinstalls a package with the same name and version, Trivy may report it as belonging to a base layer.

### Selecting base findings {#base-findings}

KestreLynx selects which findings to use as base fix targets.
It treats findings according to the layers reported by the Trivy scanner.

| Layer containing the finding | Treatment as a base fix target |
| --- | --- |
| A matched base layer | Include as a target |
| A layer after the base | Do not include as a target |
| No layer information | Do not include unless the language runtime conditions are met |
| The same layer ID appears both inside and outside the base and cannot be distinguished | Do not include unless the language runtime conditions are met |

### Handling language runtime findings {#base-runtime-findings}

For findings from a JDK `release` file, KestreLynx determines whether they come from the base solely by matching layers, as it does for Trivy findings.

For Node.js, Python, and Java runtime findings based on an environment variable, KestreLynx also uses the version environment variable to determine whether they come from the base.
This determines how findings are attributed to the base; it does not prove build provenance.

For pinned tags, KestreLynx checks all of the following conditions when using environment variables to attribute findings to the base.

1. The current base's layer sequence matches the first layers of the running image
2. Both the running image's configuration and the current base's configuration contain the runtime's version environment variable
3. The environment variable has the same value in the running image and the current base
4. For Java, `JAVA_HOME` is the same absolute path in the running image and the current base

The version environment variables are `NODE_VERSION` for Node.js, `PYTHON_VERSION` for Python, and `JAVA_VERSION` for Java.
If an environment variable occurs more than once, KestreLynx uses its last value.

When all conditions are met, runtime findings that could not be assigned to a layer are included as base fix targets.
The comparison between the current base and the candidate also checks runtimes, and the candidate is rejected as undetermined if a runtime being compared cannot be checked on either side.

## Rebuild estimates for floating tags {#rebuild-check}

KestreLynx checks the current base against the running image to estimate the effect of rebuilding for rebuild guidance.
This is separate from the normal candidate comparison used to decide whether to propose a PR, and no image is built.

The check applies when a floating tag is used in `FROM` and the current base's layers do not match the first layers of the running image.
This layer mismatch is recorded as `floating_base_unconfirmed`.

KestreLynx matches package locations and CVEs and records the result in `rebuild_check`.

One fix plan item targets one `FROM` in one Dockerfile.
Results from multiple running images built using that `FROM` are combined in that item.

For language runtimes themselves, KestreLynx estimates the effect of rebuilding when the following conditions are met.

1. The running image has findings in the language runtime itself
2. The runtime version can be checked from the current base's image configuration
3. For Java, `JAVA_HOME` is the same absolute path in the running image and the current base
4. For findings from a `release` file, the estimate includes only findings for the JDK that `JAVA_HOME` points to in the running image

When these conditions are met, KestreLynx estimates how many findings would disappear if a rebuild inherited the base's version and records the result in `rebuild_runtimes`.
It considers only CVEs currently detected in that runtime and does not count CVEs introduced by the new version.

Because this is not a comparison of finished images, the classification remains `not_comparable` (“Not comparable”).

An estimate for the entire item is included only when every target running image has the reason `floating_base_unconfirmed`.

For example, suppose two running images use the same `FROM`, with one image's layers mismatching the current base and the other's matching it.
The mismatching image retains its individual `rebuild_runtimes` record, but no estimate is included for the entire item.

!!! note "Known limitations for language runtimes"

    - If a later layer replaces only the `node` or `python` executable, KestreLynx cannot distinguish it when the version environment variable is unchanged
    - The rebuild estimate may be inaccurate if the Dockerfile reinstalls the runtime or overrides the version through `ENV`
    - KestreLynx does not propose updates to pinned Temurin tags such as `21.0.13.1_2-jre`

Scan preparation checks the comparison conditions and scan limits.

| Preparation | Processing |
| --- | --- |
| Current base | Scan the content currently referenced by the tag from the registry under the [scan comparison conditions](remediation-logic.md#comparison-conditions) |
| Running image | Rescan if its scan conditions differ from those used for comparison |
| Scan count | Use the remaining `baseline_rescans_per_cycle` allowance |
| Identical base content | Scan only once per cycle |

The check runs after planning, language package updates, and newer series checks, but before the plan is saved.
It reserves time and registry requests for PR processing through the same mechanism as the [Limits and reserving capacity for PR processing](remediation-image-logic.md#newer-series-limits).

If the check stops to preserve capacity for PR processing, it records `newer_series_reserved`.

### Matching method {#rebuild-check-matching}

For a package in the same location, KestreLynx checks whether the current base still has the target CVE.

A package's `status` is the vulnerability fix status reported by Trivy.
`fixed` indicates that a fixed version has been released, not that the vulnerability has been resolved in the running image.

The findings used for this check are selected as follows.

| Target | Findings used |
| --- | --- |
| Running image | Findings within the severity range whose status is `fixed` and that have a fixed version |
| Current base | All findings within the severity range, including those without a fixed version |
| Language runtimes themselves | Findings in `rebuild_runtimes` determined by [Rebuild estimates for floating tags](#rebuild-check) |

KestreLynx matches packages by type, class (OS or language package), and name, and also uses the location for some package types.
`PkgPath` and `Target` are package location information reported by the Trivy scanner.

The table shows the location used for each package type and when a finding is left undetermined because the package cannot be matched.

| Package type | Location used for matching | When matching is not possible |
| --- | --- | --- |
| OS package | Match by package name without using a path | The base's OS cannot be identified |
| `node-pkg` | Use `PkgPath` as reported | The running image contains at least two versions of a package with the same name and an empty `PkgPath` |
| `python-pkg` | Use `PkgPath` with the package's own version removed from `.dist-info` or `.egg-info` components | The running image contains at least two versions of a package with the same name and an empty `PkgPath` |
| `jar` | Use `PkgPath` with the package's own version removed when the filename ends in `-<version>.jar` | The running image contains at least two versions of a package with the same name and an empty `PkgPath` |
| Other types | Use `PkgPath`, or a `Target` containing `/` as a path when `PkgPath` is empty | `PkgPath` is empty and `Target` contains no `/` |

For example, the following paths differ only in pip's own version and are matched as the same location.

| pip version | `PkgPath` reported by Trivy |
| --- | --- |
| `25.0.1` | `usr/local/lib/python3.12/site-packages/pip-25.0.1.dist-info/METADATA` |
| `25.3` | `usr/local/lib/python3.12/site-packages/pip-25.3.dist-info/METADATA` |

In the official Python image, Trivy reports a `PkgPath` for pip itself but omits it for packages bundled with pip, such as certifi, msgpack, and urllib3.

For `node-pkg`, `python-pkg`, and `jar` packages with an empty `PkgPath`, KestreLynx matches by type, class, and name alone if the running image contains exactly one version with that name and an empty `PkgPath`.
KestreLynx treats packages with the same name as being in different locations if one has a `PkgPath` and the other has an empty `PkgPath`.

KestreLynx applies the following rules when checking packages with an empty `PkgPath` against the current base.

- If the current base contains two or more versions with the same name and an empty `PkgPath`, KestreLynx leaves the finding undetermined, as it does for multiple versions at the same location in the base.
- If the current base has no package with the same name and an empty `PkgPath`, KestreLynx counts the package in `other_not_in_base`.
- If the running image contains at most one version with the same name and an empty `PkgPath`, KestreLynx includes fixable findings unique to the current base in `only_in_base`.

For example, KestreLynx matches certifi `2026.6.17` in the running image and certifi `2026.10.19` in the current base by name if neither has a `PkgPath`.
If the current base does not have the target CVE, KestreLynx includes the finding in `gone`.

A finding is also left undetermined when any of the following applies.

- The base contains multiple versions at the same location
- The base contains the same version at the same location but does not report the CVE
- A language runtime finding is not included in `rebuild_runtimes` for the version where it was detected

For types other than OS packages, `node-pkg`, `python-pkg`, and `jar`, KestreLynx checks other locations only when neither the matching package nor the target CVE is found at the same location in the base.
If another location contains a package with the same type, class, and name, the finding is left undetermined.

### Matching results {#rebuild-check-results}

`rebuild_check` describes findings expected to disappear, findings that remain, undetermined counts, and related results.
The fields used in the Webhook's [Check against the current base](webhook-remediation-dockerfile-reference.md#dockerfile-rebuild-check) are listed below.

| Field | Meaning |
| --- | --- |
| `gone` | Package records where the base has a different version at the same location without the target CVE |
| `remaining` | Package records where the base has the same CVE at the same location |
| `not_in_base` | Records of OS packages or packages in global `node_modules` that are absent from the same location in the base |
| `other_not_in_base` | Number of other packages absent from the same location in the base, such as application dependencies outside the scope of `not_in_base` |
| `only_in_base` | Package records with base findings within the severity range whose status is `fixed` and that have a fixed version, with no matching finding at the same location in the running image |
| `undetermined` | Number of findings that could not be determined |

The check's status is recorded in `rebuild_check.status`.
When there are multiple running images, their individual statuses determine the status of the entire item.

| Status | Meaning | Condition for the entire item |
| --- | --- | --- |
| `checked` | All target findings have been determined | Every running image is `checked` |
| `partial` | Some findings are undetermined | None is `not_checked` and at least one is `partial` |
| `not_checked` | No comparison was made, with an explanation recorded in `reason` and `detail` | At least one is `not_checked` |

The following example has two running images using the same `FROM`, both with the reason `floating_base_unconfirmed`.

| Running image A's status | Running image B's status | Status of the entire item |
| --- | --- | --- |
| `checked` | `partial` | `partial` |

The following rules also apply when combining results from multiple running images for the entire item.

- The item's `rebuild_check` is included only when every running image has the reason `floating_base_unconfirmed`
- `gone` includes a finding only when it disappears from every running image that has it
- If the base version differs by platform, each version has a separate record

### Notification contents {#rebuild-check-notification}

In Slack and email, the check status and findings expected to disappear determine whether floating tag rebuild guidance is shown.
When CI rebuilds are enabled, items with a completed check and findings expected to disappear are eligible for a rebuild.

The following table shows how the check against the current base determines whether to show manual rebuild guidance and whether to start the workflow.

| Check status | Manual rebuild guidance | Text appended to the guidance | Eligibility to start a workflow to pull the current base again |
| --- | --- | --- | --- |
| `checked`, with findings expected to disappear | Shown | None | Eligible |
| `checked`, with no findings expected to disappear | Not shown | None | Not eligible |
| `partial` | Shown | ` (some findings could not be confirmed)` | Not eligible |
| `not_checked` | Shown | ` (which findings disappear could not be confirmed)` | Not eligible |
| No check result was recorded | Shown | ` (which findings disappear could not be confirmed)` | Not eligible |

Findings are expected to disappear when package results in `rebuild_check.gone` or runtime estimates in `rebuild_runtimes` include disappearing findings.
Even when the check is partial, [OS package upgrades in the Dockerfile](#package-upgrades) may be a reason to start the workflow.

The workflow start result appears on the “Rebuild” line.
See [Rebuild command guidance](#rebuild-commands) for when manual rebuild guidance is omitted.

Items with a rebuild line count toward “rebuild” in the opening summary.
If the notification includes a PR number, the opening summary instead counts PRs by status and does not count rebuilds.

Even when no rebuild line is shown, the webhook's `rebuild_check` records the matching results.

A runtime estimate line appears only when the rebuild line is shown and the runtime has findings expected to disappear or remain.
The Python runtime itself is displayed as `Python runtime` and the Java runtime as `Java runtime`.

Package lists use the following display rules.

- Show package names and versions without CVE IDs
- Group packages in global `node_modules` listed under “not in the current base” by their outer package
- Show at most 10 entries per line after grouping, with a count for the rest

The following example has `undici` inside a globally installed `npm`.

```text
/usr/local/lib/node_modules/
`-- npm/
    `-- node_modules/
        `-- undici/package.json
```

When listed under “not in the current base”, `undici` contributes to the count of packages bundled with `npm` instead of appearing by name.

### Limitations of the estimates {#rebuild-check-limits}

Rebuild estimates have the following limitations because changes to the finished image caused by Dockerfile instructions are not checked.

- The comparison with the current base excludes the effects of `RUN` instructions and assesses [OS package upgrades in the Dockerfile](#package-upgrades) separately
- If the Dockerfile reinstalls an older version at the location of the current base's package, findings listed as “gone if the current base's version carries over” may remain
- “not in the current base” does not distinguish packages removed from the base from packages added by the Dockerfile
- “new in the current base” includes findings that Dockerfile instructions remove from the finished image

The webhook's `dockerfile_items[].final_image_verified` is `false`, indicating that the finished image after rebuilding has not been verified.

This value remains `false` even when the workflow run succeeds.
KestreLynx separately checks whether findings have disappeared after image replacement as described in [Run results and checks of running images](remediation-rebuild-logic.md#rebuild-follow-up).

## OS package upgrades in the Dockerfile {#package-upgrades}

KestreLynx reads the mapped Dockerfile and looks for commands that upgrade all OS packages, such as `apk upgrade`.
It records only commands that match the patterns described in this section.
It does not build the image.

- KestreLynx reads `RUN` instructions in the stage that builds the running image and in stages that it inherits from through `FROM` in the same Dockerfile
- It skips `RUN` instructions in build stages that the finished image does not inherit from
- When multiple build targets share a `FROM` instruction, it records only upgrades that all targets run
- When workloads running the same image have mappings to different Dockerfiles, it does not record an upgrade

KestreLynx reads from the start of a `RUN` instruction up to the command that upgrades all packages.
The following commands may precede the upgrade, joined by `&&` or `;`.

- Shell settings such as `set -e`, as well as `export DEBIAN_FRONTEND=noninteractive`, `echo`, `cd`, `:`, and `true`
- Package manager commands that add, update, or remove packages, fetch package lists, or clean the cache

The following table lists the commands that count as an upgrade of all OS packages and the operating systems they target.

| Package manager | Command | Target OS | Condition |
| --- | --- | --- | --- |
| apk | `apk upgrade` | Alpine, Wolfi, Chainguard | None |
| apt | `upgrade`, `dist-upgrade`, or `full-upgrade` with `apt-get` or `apt` | Debian, Ubuntu | `apt-get update` or `apt update` runs earlier in the same `RUN` |
| dnf family | `upgrade` or `update` with `dnf`, `dnf5`, `yum`, or `microdnf` | RHEL, CentOS, CentOS Stream, Rocky Linux, AlmaLinux, Fedora, Oracle Linux, Amazon Linux | None |

Each of the following lines counts as an upgrade of all packages.

```dockerfile
RUN apk upgrade --no-cache && npm ci
RUN set -eux; apt-get update; apt-get upgrade -y
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y dist-upgrade
```

Other commands may follow the upgrade, but a single `&` for background execution anywhere after it prevents the upgrade from counting.
For JSON-form `RUN` instructions such as `RUN ["apk", "upgrade"]`, only apk and dnf-family upgrades count.

To avoid counting upgrades that may never run, KestreLynx excludes the following forms.

- A command other than those listed above precedes the upgrade
- The commands leading up to or including the upgrade use variables (`$`), redirections, pipes, `||`, parentheses, or control statements such as `if` or `for`
- The upgrade appears in a here-document, in `sh -c`, in a script brought in with `COPY`, or in an `ONBUILD` instruction
- The upgrade names a package, as in `apk upgrade libssl3`
- An option such as `--simulate`, `--ignore`, `-x`, or `--security` changes the scope or behavior of the upgrade
- The program is specified by path, as in `/sbin/apk upgrade`
- The Dockerfile contains a `SHELL` instruction or an `escape` directive

Only options that preserve the upgrade of all packages count, such as `--no-cache` or `-y`.

If any of the following appears anywhere in the Dockerfile, KestreLynx excludes upgrades for the corresponding package manager.
These entries can configure download-only updates or pin the version installed.

| Package manager | Entry |
| --- | --- |
| apk | Files under `/etc/apk` except `/etc/apk/repositories` and `/etc/apk/keys` |
| apt | Files under `/etc/apt` except `/etc/apt/sources.list`, `/etc/apt/sources.list.d`, `/etc/apt/keyrings`, and `/etc/apt/trusted.gpg`, or any mention of `apt.conf`, `APT_CONFIG`, `apt-mark`, or `dpkg --set-selections` |
| dnf family | Files under `/etc/dnf`, paths starting with `/etc/yum` except `/etc/yum.repos.d`, or any mention of `dnf.conf`, `yum.conf`, `versionlock`, or `config-manager` |
| apk, apt, dnf family | A filename ending in `.apk`, `.deb`, or `.rpm`, respectively (installing the file directly installs the version it contains) |
| All three | A version specification with a variable for the package name, such as `"$PKG=$VERSION"` |

If the name of an OS package in the running image appears anywhere in the Dockerfile in a version specification like the ones below, the rebuild line is omitted from that package's card.

```dockerfile
RUN apk add openssl=3.5.1-r0
RUN apt-get install libssl3=3.0.11-1~deb12u2
RUN dnf install jq-1.6-15.el9
ENV SSL_SPEC=libssl3=3.5.1-r0
```

For packages whose versions are specified in the Dockerfile and packages installed at the same specified version even under a different name, KestreLynx omits the rebuild line for an upgrade of all OS packages from the card and excludes their findings as reasons to start the workflow.
For example, if the Dockerfile specifies a version for `curl` and `libcurl4` is installed at the same version, KestreLynx also omits the rebuild line from the `libcurl4` card and excludes `libcurl4` findings as reasons to start the workflow.

KestreLynx matches the form of the word without interpreting the command, so `npm install -g tar@7` can also suppress the line for the OS package `tar`.

The [card action line for a rebuild](slack-package-display.md#action-package-upgrade) uses the recorded upgrade command.

- This line appears on an OS package's card when the package has an available fix and the upgrade command targets its OS
- This line replaces a line about waiting for a base image update or being unable to confirm a newer version
- If a scan confirms that a newer base image version, the current content of the same tag, or pulling the image again resolves all or some of the findings, the card keeps the line showing that result
- If a merged PR is waiting for the image to be rebuilt, the card also keeps the line showing the rebuild wait

When CI rebuilds are enabled, findings in packages for an OS targeted by the upgrade command are reasons to start the workflow if a fixed version is available and the package version is not pinned.
This also applies when the findings remain in the current base or the card shows a different action line.

The webhook records the upgrade commands in [`dockerfile_items[].package_upgrades`](webhook-remediation-dockerfile-reference.md#dockerfile-package-upgrade-fields).

### Limitations of reading the Dockerfile {#package-upgrade-limits}

The rebuild estimate is based on the upgrade command in the Dockerfile.
The following limitations apply to reading the upgrade command and determining which package versions are actually installed.

- KestreLynx does not build the image, so it cannot confirm whether the command succeeds or which version it installs
- If the build cache reuses the layer that runs the upgrade, the old version remains after the rebuild
- KestreLynx cannot read settings or version pins inside the base image (such as `/etc/apk/world`), the contents of files copied from the build context with `COPY`, or argument values passed at build time
- If the fixed version has not yet reached the distributor's repository, rebuilding does not resolve the findings
- When the Dockerfile cannot be mapped to the running image, such as when `FROM` specifies a digest or contains a variable, the webhook records the upgrade command but KestreLynx omits the action line from the card and does not start the workflow for an upgrade of all OS packages

KestreLynx may fail to recognize a version pin and start the workflow once, for example when the pinned version comes from outside the Dockerfile.
If findings remain after image replacement, the result of the check of the running images reports that they remain.

For inputs to build without the cache, see [Inputs passed to the workflow](remediation-rebuild-logic.md#rebuild-workflow-inputs).

## Items eligible for CI rebuilds {#rebuild-eligible-items}

KestreLynx separately checks which findings are expected to disappear when pulling the current base again and when upgrading all OS packages.

The following findings are reasons to start a rebuild.

| What the rebuild does | Findings that are reasons to start a rebuild |
| --- | --- |
| Pull the current base referenced by the floating tag again | Findings expected to disappear if the current base's version carries over, provided the [matching result](#rebuild-check-results) for the entire item is `checked` |
| Run [OS package upgrades in the Dockerfile](#package-upgrades) | Findings in OS packages covered by the upgrade of all OS packages that have a fixed version available and whose versions are not pinned |

If the same repository, workflow, and branch can be used both to pull the current base again and to perform an upgrade of all OS packages, KestreLynx starts the workflow only once.

For workload selection, see [Eligible items](remediation-rebuild-logic.md#rebuild-eligibility), and for examples of decisions after earlier rebuild requests, see [Avoiding repeated rebuilds for the same targets](remediation-rebuild-logic.md#rebuild-deduplication).

## When a merged PR has not been deployed {#base-update-not-deployed}

This check identifies cases where a base update PR has been merged but the running images were still built from the old base.
Because it uses PR processing records, it runs only when PR processing is enabled through `pull_requests`.

For an item with the reason `base_layers_mismatch`, KestreLynx checks all five conditions below.

- The repository was verified through GitHub during the latest fix plan processing, and its ID matches the repository ID in the record
- A Dockerfile PR created by KestreLynx has been merged and targets the same repository, base branch, file, and stage
- Nobody has changed the PR's branch or base, and its contents remain as created by KestreLynx
- The `FROM` after the PR's change and the `FROM` in the current Dockerfile specify the same image and tag
- Every running image's image ID matches an ID recorded for the running images when the PR was created

Image names are matched allowing equivalent names such as `python` and `docker.io/library/python`.

If all conditions are met, the item's reason changes to `base_update_not_deployed`.
If multiple PRs qualify, KestreLynx uses the one with the highest number.

The item's category remains `not_comparable`, and each running image's result remains `base_layers_mismatch`.

Waiting for a rebuild after a merge alone is not a reason to start the workflow.
If the same Dockerfile includes an [upgrade of all OS packages](#package-upgrades), KestreLynx separately checks which findings are expected to disappear with that upgrade.

## Rebuild command guidance {#rebuild-commands}

Rebuild guidance shows operations according to how the Dockerfile was located.
The guidance for each source is listed below.

| How the Dockerfile was located | Suggested operation |
| --- | --- |
| Compose `build` | Pull the current base and rebuild with `docker compose build --pull`, then recreate the containers |
| Configuration mapping only | Pull the current base, rebuild with a command such as `docker build --pull`, and redeploy |
| Compose `build` combined with a `container/<name>` mapping | Rebuild Compose services with `docker compose build --pull` and `docker run` containers with a command such as `docker build --pull`, then recreate each container |

Guidance based on configuration mappings also applies to images built in CI or other build systems.
`docker build --pull` illustrates the option for retrieving the base again and is not a complete command ready to run.

The notification guidance alone does not determine the Dockerfile, build context, or name of the image to create.

For floating tag rebuilds, KestreLynx omits manual rebuild guidance when GitHub accepts rebuild requests for all workloads in the item.
It keeps the manual rebuild guidance if any workload is ineligible or if it is unknown whether the workflow started.

If the run fails or is cancelled, KestreLynx shows manual rebuild guidance again.
It also shows the guidance if the plan still contains items that need it after KestreLynx has checked which findings have disappeared or remain, or after 14 days have passed since the rebuild request.

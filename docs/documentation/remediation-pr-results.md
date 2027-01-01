---
title: Fix pull request contents
description: "Read a KestreLynx remediation PR using a Compose example. See resolved, remaining, and introduced findings and what PRs in public repositories omit."
---

# Fix pull request contents

This page explains what the bodies of pull requests created by KestreLynx contain.
For Slack notifications, see [Remediation plans in Slack](remediation-results.md#reading-results-in-slack-and-webhooks); for terminology, see [Terms](index.md#terms).

## Pull request contents {#pr-body-and-checks}

In private repositories, the three sections of a pull request body are “What”, “Change”, and “Verification”.
Kubernetes pull requests also include the “What this change relies on” and “After merging” sections described in [Kubernetes pull requests](#kubernetes-pr-results) (only “After merging” for Dockerfile pull requests).

PRs in public repositories use a different format. See [PRs in public repositories](#public-repository-pr).

The example below shows a Compose pull request body.

> **What**
>
> KestreLynx proposes a new image tag for 2 Compose service(s) in `compose.yml` of `example/app`.
>
> - Running image: `nginx:1.25.3`
> - Services edited: `web`, `worker`
> - Workloads running them: `compose/app/web`, `compose/app/worker`
> - Also running this image, not edited (no Compose mapping): `app/extra (app-extra-1)`, `loose`
>
> **Change**
>
> - `services.web.image`: `nginx:1.25.3` to `nginx:1.25.4`
> - `services.worker.image`: `nginx:1.25.3` to `nginx:1.25.4`
>
> **Verification**
>
> - Running: `nginx:1.25.3`
>     - Config digest: `sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
>     - Platform: `linux/amd64`
>     - The running digest comes from the container runtime; whether it is the image config digest or an index or manifest digest is not confirmed.
> - Candidate: `nginx:1.25.4`
>     - Tag digest: `sha256:1111111111111111111111111111111111111111111111111111111111111111`
>     - Platform manifest: `sha256:2222222222222222222222222222222222222222222222222222222222222222`
>     - Config digest: `sha256:3333333333333333333333333333333333333333333333333333333333333333`
>     - Platform: `linux/amd64`
> - Locations: `services.web.image`, `services.worker.image`
> - Verification record
>     - Plan generated at: 2026-10-09T04:00:00Z
>     - Baseline scan: `scan-base-1`
>     - Candidate scan: `scan-cand-1`
> - Findings this update targets (fixed findings of the running image)
>     - Resolved: 2
>     - Remaining: 1
> - Other findings of the running image, outside this update's targets (such as findings with no fixed version)
>     - No longer reported for the candidate image: 1
>     - Remaining in the candidate image: 1
> - Findings introduced by the candidate image: 0
>
> **Resolved (2)**
>
> - `CVE-2026-0001` in `libc6` (`debian`, `os`), severity `CRITICAL`, in the CISA KEV catalog, priority `act_now`
> - `CVE-2026-0002` in `openssl` (`debian`, `os`), severity `HIGH`
>
> **Remaining among the targeted findings (1)**
>
> - `CVE-2026-0003` in `zlib1g` (`debian`, `os`), severity `HIGH`
>
> **Other findings the candidate image no longer reports (1)**
>
> - `CVE-2026-0005` in `libheif1` (`debian`, `os`), severity `HIGH`
>
> **Other findings that remain in the candidate image (1)**
>
> - `CVE-2026-0004` in `tar` (`debian`, `os`)
>
> **Introduced (0)**
>
> - none
>
> Both images were scanned under these conditions:
>
> - Trivy: `0.71.2`
> - Vulnerability database built at: 2026-10-09T01:02:03Z
> - Severity range: `CRITICAL`, `HIGH`
> - Scope: `os packages`

Each section contains the following information.

| Section | Contents |
| --- | --- |
| What | Files to change, running or base image, edited targets, and workloads |
| Change | Image tags or package versions before and after, and locations changed |
| Verification | Compared images or dependency files, scan results, and commands to run in CI before merging language package updates |

For language packages, major version changes (minor version changes for 0.x) appear as bold warnings in “What”.
Version specifier edits that switch the allowed major version also appear as bold warnings.

For pull requests containing only some of the planned updates, see [Partial PRs](remediation-update-results.md#partial-pull-requests).

When dependent packages are also updated, “Packages updated along with the fix” lists the direct dependencies whose versions changed, their versions before and after, and the requirements that blocked the update.
For example, updating `mkdirp` to bring `minimist` to a fixed version produces the entry “`mkdirp`: `0.5.1` to `0.5.6` (it required `minimist` `0.0.8`)”.

If vulnerabilities are carried after the update, the body includes their count and one example ([Carried vulnerabilities](remediation-reresolution-logic.md#dependent-reresolution-carried-findings)).

### Kubernetes pull requests {#kubernetes-pr-results}

Kubernetes pull requests only change repository files; they do not apply changes to the cluster.
“What this change relies on” and “After merging” describe what KestreLynx has not verified.

The body contains the following information for each pull request type.

| Pull request type | Contents of the body |
| --- | --- |
| All (including Dockerfile) | Automatic synchronization or CI may deploy the change on merge |
| Manifest, Kustomize, and Helm values | Use of the changed file for deployment is unverified |
| Manifest, Kustomize, and Helm values (when CronJob or Job workloads are included) | Changes do not affect existing Jobs |
| Manifest | Workloads and containers that use the target’s image but are not changed |
| Kustomize | Kustomization is not rendered, and effects on containers outside the list are unverified |
| Helm values | The chart is not rendered, and the changed key supplying the final value is unverified |
| Helm values (when double quotes are added) | The new tag is written in double quotes so that it is read as a string |

Management tools listed in the body (Argo CD, Flux, and Helm) are [inferred from labels or annotations](remediation-kubernetes-logic.md#management-markers).

For Kustomize and Helm values, the body lists the containers named in the configuration’s `workload` and `affects`.

The containers updated by pull requests can be selected through KestreLynx’s configuration.

- To have KestreLynx also update regular containers and native sidecars listed as unchanged in a manifest pull request, add their [mappings](remediation-setup-kubernetes-tags.md#kubernetes-pull-requests)
- In manifest pull requests, KestreLynx does not edit ordinary init containers, even when mappings are added ([Manifest formats](remediation-source-formats.md#manifest-formats))
- For [Kustomize](remediation-setup-kubernetes-tags.md#kustomize-pull-requests) and [Helm values](remediation-setup-kubernetes-tags.md#helm-values-pull-requests), add containers to `affects` if the change also affects containers outside the list

For the scope of checks, see [Kustomize PRs](remediation-kubernetes-logic.md#kustomize-prs) and [Helm values PRs](remediation-kubernetes-logic.md#helm-values-prs).

### Go pull requests {#go-pull-requests}

Go pull requests propose updates to `go.mod` and `go.sum`.
“Verification” includes the following information.

- “Go module update”
    - Version checks against `proxy.golang.org` and hash verification against `sum.golang.org`
    - Changes to `go` and `toolchain`, and possible changes to language features or `GODEBUG` defaults
- “Modules the update also moved, which the targets' new versions require”
    - Modules upgraded or added along with the targets (only when present)
- “go.sum lines of the versions the update moved to, added from the checksum database”
    - Lines added from `sum.golang.org` records (only when present)
- “Before merging, run a CI job that builds and tests with go.mod as it is”
    - The example command `go build -mod=readonly ./... && go test -mod=readonly ./...`
    - Instructions not to run `go get`, `go mod tidy`, or a build with `-mod=mod` before the build and tests
    - Checks based on the Go command’s default behavior of stopping the build when `go.mod` lacks a required module

KestreLynx compares findings for the versions written in `go.mod`, but does not verify application builds, tests, or operation.
For acceptance conditions, see [Go update validation](remediation-go-logic.md#go-update-validation).

### Maven pull requests {#maven-pull-requests}

Maven pull requests propose updates to `pom.xml`.
“Verification” includes the following information.

- “Maven update”
    - Edits to versions and properties, parent property overrides, and `dependencyManagement` pins made without running Maven
    - Version checks against Maven Central, and Trivy dependency resolution and scans
    - Instructions to remove property overrides and `dependencyManagement` pins when upgrading the parent to a release with the fixes
- “Packages whose resolved version also changed”
    - Packages outside the targets whose versions changed, or that were added or removed (only when present)
- “Before merging, check what Maven resolves and run the build”
    - The example command `mvn -B dependency:tree && mvn -B verify`
    - The checks used Trivy’s resolution of the POM files rather than Maven’s

KestreLynx checks dependencies and findings from Trivy’s resolution of the POM files, but does not verify Maven builds, verification, or application operation.
For acceptance conditions, see [Maven update validation](remediation-maven-logic.md#maven-update-validation).

### Gradle pull requests {#gradle-pull-requests}

Gradle pull requests propose updates to version declarations and `gradle.lockfile`.
“Verification” includes the following information.

- “Gradle update”
    - Edits to catalogs, dependency declarations, and properties, and added constraints
    - The Gradle version in the work container
    - No removed lockfile entries or changed configurations
    - Targets at or above the selected published versions in each configuration, with a `.pom` on Maven Central for each added or changed version
    - Instructions to remove BOM property overrides when upgrading the Spring Boot plugin to a release with the fixes
    - Instructions to remove constraints when the dependency that brings the package is upgraded to a release requiring the fixed version
- “Packages whose version the same value sets, confirmed on Maven Central”
    - Packages sharing the edited property or catalog value whose versions were confirmed on Maven Central (only when present)
- “Packages whose locked version also changed, or that were added”
    - Packages outside the targets whose locked versions changed, or that were added (only when present)
- “Before merging, run a CI job that prints the dependencies and builds and tests with gradle.lockfile as it is”
    - The example command `./gradlew dependencies && ./gradlew build`
    - Instructions not to run `--write-locks` or `--update-locks` before builds and tests
    - `--write-locks` and `--update-locks` replace the `gradle.lockfile` that KestreLynx checked

KestreLynx checks versions in the updated lockfile and findings before and after the update, but does not verify application builds, tests, or operation.
For acceptance conditions, see [Gradle update validation](remediation-gradle-logic.md#gradle-update-validation).

### Rust pull requests {#cargo-pull-requests}

Rust pull requests update only `Cargo.lock` and show the affected crate versions in “Change”. Along with the path, the title gives version information for a single target or the first crate name and the number of additional targets for multiple targets.
The following examples show titles and body text for a single target.

| Title | Line in “Change” |
| --- | --- |
| `Update rand 0.8.5 to 0.8.6 in rustrand/Cargo.lock` | `rand`: `0.8.5` to `0.8.6` (direct dependency) |
| `Update protobuf 3.7.1 to 3.7.2 in rustpb/Cargo.lock` | `protobuf` `3.7.1` → `3.7.2` (with `protobuf-codegen` `3.7.1` → `3.7.2`) |
| `Stop using remove_dir_all 0.5.3 in rusttf/Cargo.lock` | `remove_dir_all` `0.5.3` is no longer used (with `tempfile` `3.3.0` → `3.27.0`) |

The body of a Rust pull request includes each of the following lists when it has matching crates.

| List heading | PR body section | What it lists |
| --- | --- | --- |
| “Packages updated along with the fix” | Change | Direct dependencies updated for the fix (`protobuf-codegen` in PR #49) |
| “Other versions of these crates that this pull request does not update” | Change | Other versions of a target crate that the PR leaves unchanged and the reason for each |
| “Crates fixed only in other series that this pull request does not count among its fixes” | Change | Crates outside the PR’s scope with fixes only in other series, and the reason for each |
| “Other crates whose version changed, or that were added or removed” | Verification | Version changes, additions, and removals for crates outside the update targets |

“Remaining” lists crate names, versions, and vulnerabilities found in both the original and updated `Cargo.lock`, whether or not they were reported in the running image.

The “Verification” section lists the following details.

- The PR lists the Rust version, official image, and exit code of `cargo.update` or `cargo.unlock`.
- Empty files supplied as build targets so that only `cargo update` ran, without building
- It confirms that all `Cargo.toml` files and packages in the workspace stayed the same and that every target reached its target version when target versions were specified.
- For a run that also updated dependents, it lists the adopted versions, versions no longer used, and targets that stayed at their original versions.
- Publication, checksum, and yank checks against the crates.io index for each newly introduced version
- The old and new `Cargo.lock` format numbers if the format changed
- The highest readable `rust-version` for newly introduced versions and the count of versions without a readable requirement, if any
- The old and new versions of target crates and a list of other crates that changed version, were added, or were removed
- Resolved, remaining, and introduced findings from scans of `Cargo.lock` before and after the update

Before merging, run `cargo build --locked && cargo test --locked` in CI.
For acceptance conditions, see [Rust update validation](remediation-cargo-logic.md#cargo-update-validation).

### Ruby pull requests {#bundler-pull-requests}

Ruby pull requests update only `Gemfile.lock`.
The title gives the lockfile path and either the name and versions of a single target or the first gem’s name and the number of other targets.

“Change” gives one line per updated gem with its old and new versions and whether it is a direct or transitive dependency.
If the PR updates more than 50 gems, it shows only a count for those beyond the 50th.

These examples show the actual titles and lines in “Change” from a PR that updated one gem and a PR that updated two.

| Title | Line in “Change” |
| --- | --- |
| `Update rexml 3.3.8 to 3.4.2 in rubycool/Gemfile.lock` | `rexml`: `3.3.8` to `3.4.2` (direct dependency) |
| `Update rack and 1 more packages in rubyapp/Gemfile.lock` | `rack`: `3.1.8` to `3.1.24` (direct dependency)<br>`rexml`: `3.2.5` to `3.4.2` (direct dependency) |

The body includes each of the following lists when it has matching gems.

| List heading | PR body section | What it lists |
| --- | --- | --- |
| “Gems this pull request does not update, because no version that fixes them was chosen (the reason is in parentheses):” | Change | Names and reason codes for gems without a selected target version |
| “Gems the update was asked to move” | Verification | Target gem names and their old and new versions (gems beyond the 20th are counted only) |
| “Other gems whose version changed, or that were added or removed” | Verification | Changes, additions, and removals outside the targets |
| “Gems also bundled with Ruby” | Verification | Names and versions of bundled gems with the same name as an updated gem and findings that remain in the image |

The “Verification” section includes the following details.

- It lists the Ruby version used in the work container, the Bundler version, and the exit codes of `bundler.pin` and `bundler.relock`.
- It describes the checks KestreLynx performed during [Ruby update validation](remediation-bundler-logic.md#bundler-update-validation).
- When applicable, it gives the cooldown in days set by the `Gemfile` and the highest RubyGems lower bound required by newly introduced versions.
- It lists resolved, remaining, and introduced findings from scans of the entire `Gemfile.lock` before and after the update.
- “Before merging, run a CI job that installs from Gemfile.lock as it is” includes example commands.

KestreLynx does not verify installation with the project’s `Gemfile` or build, test, or run the application.

### PHP pull requests {#composer-pull-requests}

PHP pull requests update only `composer.lock`.
The title gives the lockfile path and either the name and versions of a single target or the first package’s name and the number of other targets.

“Change” gives one line per package with its old and new versions and whether it is a direct or transitive dependency, or the name and version no longer used if the package was removed.
If there are more than 50 targets, it shows only a count for those beyond the 50th.

| Title | Lines in “Change” |
| --- | --- |
| `Update laminas/laminas-diactoros 2.8.0 to 2.18.1 in phpcool/composer.lock` | `laminas/laminas-diactoros`: `2.8.0` to `2.18.1` (direct dependency) |
| `Update guzzlehttp/guzzle and 2 more packages in phpapp/composer.lock` | `guzzlehttp/guzzle`: `7.4.0` to `7.15.2` (direct dependency)<br>`guzzlehttp/psr7`: `2.1.0` to `2.13.0` (transitive dependency)<br>`laminas/laminas-diactoros`: `2.8.0` to `2.18.1` (direct dependency) |

The body includes each list when it has matching entries.
Each “Verification” list in the table below shows only a count for entries beyond the 20th.

| List heading | PR body section | What it lists |
| --- | --- | --- |
| “Packages whose vulnerabilities this pull request is not shown to clear (the reason is in parentheses):” | Change | Names and reason codes for packages left for manual handling |
| “Packages the update was asked to move” | Verification | Names and old and new versions of packages with specified target versions |
| “Other packages whose version changed, or that were added or removed” | Verification | Old and new versions for other packages that changed version, and names and versions of packages added or removed |
| “PHP extensions and libraries newly required” | Verification | Extension and library names previously required by neither `composer.json` nor any locked package |
| “What the packages added or updated ask of Composer” | Verification | Package names and versions and their new or changed constraints on Composer or its APIs |
| “The same version in other places” | Verification | Names and running versions of targets with findings reported for that name and version from different `installed.json` files in one image |

The “Verification” section includes the following details.

- It lists the runtime used in the work container, the Composer version, and the exit code of `composer.update`.
- It gives the PHP version used for resolution and its source.
- It describes the checks KestreLynx performed during [PHP update validation](remediation-composer-logic.md#composer-checks).
- When applicable, it notes the `repositories` setting, the cooldown period, and changes to `plugin-api-version`.
- It gives the before and after hashes of the files passed to Trivy and of the full `composer.lock`, along with resolved, remaining, and introduced findings from the scans.
- “Before merging, run a CI job that checks composer.lock” includes example commands.

KestreLynx has not checked whether the project image can install the dependencies, has the required PHP extensions and libraries, or can build, test, and run the application.

### Package removal pull requests {#removal-pull-requests}

The PR’s only change is to add package removal instructions at the end of the target build stage in the Dockerfile.
The title gives the number of packages removed and the Dockerfile path.

The following headings in the PR body describe the removal and the scope of the checks.

| PR body heading | Contents |
| --- | --- |
| “What” | Target build stage, workloads, and observation period |
| “Change” | Dockerfile instructions and the line number where they are added |
| “Packages removed” | Names and versions of all packages removed together, including dependencies |
| “Findings expected to go” | Findings identified from the running image scan |
| “Verification” | Sensor observations and apk removal simulation results |
| “Not verified” | Image build and startup, uses outside Sensor coverage, and other unchecked behavior |
| “Before merging” | Checks for you to perform before merging |
| “After merging” | Possible automatic deployment by external tools (Kubernetes) |
| “Keeping a package” | Syntax for `remediation.package_removal.keep` |

KestreLynx does not build the changed image, so the expected findings are predictions without a scan of the rebuilt image.
For what remains unverified and what to check before merging, see [Checks before merging](remediation-removal.md#removal-before-merge).

On each scan, KestreLynx checks open removal PRs against the images currently running and the Sensor’s observations.
KestreLynx adds a comment if it finds any of the following after opening the PR.

- The Sensor saw a container use a package the PR would remove.
- The removal no longer meets the conditions it met when the PR was opened (for example, a package the PR would remove was added to `remediation.package_removal.keep`).
- Repeating the calculation on the current running images gives a different list of packages to remove or different Dockerfile instructions from those in the PR.

The comment leaves the PR open and unchanged, so read it before deciding whether to merge.

## PRs in public repositories {#public-repository-pr}

PRs in public repositories have shorter bodies that omit information about the runtime environment.
This applies both to automatic fix targets and to fix targets specified in `remediation.mappings`.

### Information omitted from the PR body {#public-pr-omitted-information}

Service names and image references in the file being edited appear as locations of changes or as values before and after the change.
The PR body omits the following information from the runtime environment.

- Workload names, namespaces, and container names
- Running image references and digests
- Tools that manage Kubernetes workloads
- Baseline and candidate scan IDs
- Sensor observation targets and times

If you later make a private repository public, KestreLynx leaves the bodies of existing PRs unchanged.

### Example PR body {#public-pr-body-example}

The following example shows the body of a PR that updates a Compose image tag in a public repository.

> **What this changes**
>
> - File: `compose.yml` (branch `main` at `0123456789abcdef0123456789abcdef01234567`)
> - `services.web.image`: `nginx:1.25.3` → `nginx:1.25.4`
> - `services.worker.image`: `nginx:1.25.3` → `nginx:1.25.4`
> - Candidate: `1.25.4` (`sha256:1111111111111111111111111111111111111111111111111111111111111111`)
>
> **Vulnerabilities**
>
> Resolved by this change (2):
>
> - `CVE-2026-0001`: `libc6` (`CRITICAL`)
> - `CVE-2026-0002`: `openssl` (`HIGH`)
>
> Remaining after this change (1):
>
> - `CVE-2026-0003`: `zlib1g` (`MEDIUM`)
>
> **Scan**
>
> - Trivy: `0.70.0`
> - Vulnerability database built at: 2026-10-09T00:00:00Z

### Differences by PR type {#public-pr-kinds}

The table compares “What this changes” and “Scan” for each PR type with the Compose tag update above.

| PR type | Changes listed in “What this changes” | Candidate tag and digest line | “Scan” section |
| --- | --- | --- | --- |
| Compose tag update (example above) | Locations in the file, such as `services.web.image` | Yes | Yes |
| Dockerfile base image update | Dockerfile line numbers, such as `line 3` | Yes | Yes |
| Language package update | One line per package in the form `package name`: `current version` → `updated version` | No | Yes |
| Package removal | “Adds these instructions:” followed by the instructions added to the Dockerfile and a line for each package removed in the form `package name`: `version` → removed | No | No |

For some PR types, “Vulnerabilities” includes the following additional text.

| PR type | Text added to “Vulnerabilities” |
| --- | --- |
| Package removal | A sentence at the end of “Vulnerabilities” giving the number of days without observed use, for example, “The packages this change removes were not seen in use during at least 14 days of observation.” |
| Jobs and CronJobs in Kubernetes manifests | A note that the change does not affect existing Jobs |

### Branch names, PR titles, and commit messages {#public-pr-names}

KestreLynx also uses information from the file being edited for branch names, PR titles, and commit messages.
The table shows how KestreLynx constructs each item in public repositories.

| Item | How KestreLynx constructs it in public repositories |
| --- | --- |
| Descriptive part of the branch name | Derived from the path of the file being edited (from service or workload names in private repositories) |
| `kestrelynx/…/` prefix and final 12 characters of the branch name | Generated in the same way as in private repositories |
| Image name in the PR title and commit message | Taken from the edited file |

## Resolved, remaining, and introduced findings, and what KestreLynx has not verified {#verification-results}

Resolved, Remaining, and Introduced in pull request bodies, and resolution counts in Slack remediation plans, describe scan comparisons as shown in the following table.

| Label | Meaning |
| --- | --- |
| `Resolved` | Findings detected before the update but not after it |
| `Remaining` | Findings still present after the update |
| `Introduced` | Findings absent before the update but detected after it |

The images or files scanned for comparison depend on the update type.

| Update type | Scanned as the state before the update | Scanned as the state after the update |
| --- | --- | --- |
| Published image | The running image | The image retrieved from the registry at the candidate tag |
| Base image (Dockerfile `FROM`) | The image retrieved from the registry that the current `FROM` tag points to | The base image retrieved from the registry at the candidate tag |
| Language package | Dependency files retrieved from the repository before the update | Updated dependency files proposed in the pull request |
| [Package removal](#removal-pull-requests) | The running image | No scan of the changed image; the PR lists findings expected to disappear. |

For comparison methods, see [Scan comparison conditions](remediation-logic.md#comparison-conditions); for when Dockerfile updates include Node.js, Python, and Java runtime findings, see [Handling language runtime findings](remediation-base-image-logic.md#base-runtime-findings).

The example in [Pull request contents](#pr-body-and-checks) includes the finding entries from “Verification”.

For Compose, Kubernetes manifest, Kustomize, and Helm values pull requests, “Verification” separates findings into the following entries.
The table omits parenthetical explanations and counts from the entry names.

| Entry in the body | Contents | Finding list headings |
| --- | --- | --- |
| Findings this update targets | Resolved and remaining findings with reported fixed versions that the update aims to resolve | Resolved, Remaining among the targeted findings |
| Other findings of the running image, outside this update's targets | Counts of findings outside the targets, including those without reported fixed versions, that disappear or remain in the candidate | Other findings the candidate image no longer reports, Other findings that remain in the candidate image |
| Findings introduced by the candidate image | Findings absent before the update but detected in the candidate | Introduced |

Finding lists follow the counts, and “Other findings the candidate image no longer reports” appears only when such findings exist.
For Dockerfile updates, “Other findings of the compared base images” gives remaining and introduced counts for the candidate base.

Language package updates show resolved, remaining, and introduced findings across all packages in the dependency files.

KestreLynx has not verified the following results.

- Resolution of findings in the completed image built from the changed Dockerfile
- Resolution of findings in running containers after deployment
- Actual dependency installation using the updated dependency files
- Successful application builds, tests, or operation

For the conditions under which findings are classified as resolved in scans after deployment, see [Resolution decisions](diff-logic.md#resolved-findings).

For the checks and acceptance conditions, see [Verification scope by target](remediation-logic.md#verification-scope).

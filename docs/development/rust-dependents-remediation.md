---
description: "KestreLynx tests updates to dependent crates. We verified Cargo.lock PRs for specific crate versions and notifications when Cargo.toml requirements must change."
---

# Rust remediation with updates to dependent crates

- **Status:** Implemented (PRs and a notification verified with a validation repository, updates verified on Docker and K3s)
- **Started:** November 29, 2026
- **Last updated:** December 3, 2026

## Purpose

We distinguish versions of the same crate and open a PR updating only `Cargo.lock` when the original requirements allow a fix, as in [previous Rust remediation PRs](rust-remediation.md).
When a fix requires changes to `Cargo.toml` requirements, we report the changes verified by the trial only in notifications.

## Preliminary survey

Trivy reported 95 findings when we scanned the release `Cargo.lock` files from 17 public repositories.
We used the dependency requirements that crates.io publishes for each crate version to estimate how many findings each method could fix.

| Expected fix | Findings |
| --- | ---: |
| Update only `Cargo.lock` (previous method) | 22 |
| Distinguish versions of the same crate | 11 |
| Rewrite a requirement | 11 (4 also needed versions distinguished) |
| Update dependents | 43 (41 needed a major version update) |
| Cannot fix (no dependent release allows the fixed version) | 1 |
| Out of scope (finding in the workspace package itself) | 7 |

## Decisions

### Multiple versions of the same crate

When one `Cargo.lock` contained multiple versions of the same crate, such as rand 0.8.5 and 0.9.5, the previous method used only the crate name and could not identify the version that needed a fix.
We distinguish crates by name and version and choose a [target version](../documentation/remediation-cargo-logic.md#cargo-target-versions) from the same series for each version with a finding.

### Trials of direct dependency updates

When a direct dependency brought in a crate whose fix existed only in another series, the previous method could leave the finding unresolved because it updated only `Cargo.lock` under the existing `Cargo.toml` requirements.
If no package in the project directly uses the vulnerable version, we [try raising the requirements for the direct dependencies that bring it in](../documentation/remediation-cargo-logic.md#cargo-other-series-trials).

In each trial, we choose which versions of the direct dependencies to try and check whether raising the requirements clears the target finding.
For example, the lldap release `Cargo.lock` shows two dependency paths from packages such as server to the vulnerable rustls 0.21.12.

```mermaid
flowchart LR
    L["lldap packages<br/>(such as server)"] -->|"directly use"| R["reqwest<br/>0.11.27"]
    L -->|"directly use"| G["graphql_client<br/>0.11.0"]
    G -->|"requires ^0.11"| R
    R -->|"brings in"| T["rustls<br/>0.21.12<br/>vulnerable"]
```

To choose a version, we check the Cargo features that crates.io lists for each release and select the latest release with all the features the project uses.

None of the reqwest 0.13 releases had the `rustls-tls`, `rustls-tls-webpki-roots`, and `rustls-tls-native-roots` features that lldap used, so we chose 0.12.28, the latest release with all three.
For graphql_client, we chose 0.16.0, the latest release at the time of the survey.

The reqwest requirement `>=0.11, <=0.12` in graphql_client 0.16.0 allows both 0.11 and 0.12 releases, so that requirement alone does not determine which reqwest version cargo will use.
When we raised both requirements but left reqwest locked to 0.11.27 in `Cargo.lock`, cargo kept reqwest 0.11.27 for graphql_client, so rustls 0.21.12 remained.

We therefore let cargo resolve the dependencies in a worker container and scan the resulting `Cargo.lock` with Trivy.
In lldap, the rustls finding cleared when we raised both requirements and unlocked reqwest 0.11.27.

If the target finding is gone, we include the verified direct dependency versions and the `cargo update` command in the [notification](../documentation/remediation-fix-hints.md#fix-hints-cargo) and do not open a PR because the change requires editing `Cargo.toml`.

### PRs that update dependents

When a dependent's current requirement blocks the target version, or updating the dependent drops the vulnerable crate, we update the dependent under the project's original `Cargo.toml` requirements.
We open a [dependent update PR](../documentation/remediation-cargo-logic.md#cargo-dependents-update) changing only `Cargo.lock` if the lockfile diff passes validation and Trivy scans before and after the update confirm that the target finding is gone and no new findings appeared.

- We accept that crates used by the updated dependents can move to the latest release in the series their requirements allow.
- Lockfiles that need only dependent updates take turns using the update job slot across scan cycles.

## Verification method

The table lists what we check in this implementation and how we check it.
After the table, we describe the test environment and then each method.

| What we check | Method |
| --- | --- |
| Whether KestreLynx updates the target version, selects trial requirements, classifies findings, and allocates job slots correctly | Unit tests |
| Whether updates and rescans run in worker containers | Run integration tests |
| Whether raising direct dependency requirements allows a fixed release and whether Trivy confirms the trial outcome | Run trials for 11 cases from public projects and rescan each resulting `Cargo.lock` |
| Whether KestreLynx can open PRs changing only `Cargo.lock` when distinguishing crate versions or updating dependents | Inspect diffs in PRs that KestreLynx opens |
| Whether the notification reports the changes that the trial verifies | Check the webhook notification |

### Test environment

We use the following applications in the validation repository to check PRs and the notification.

| Application | Dependency pattern |
| --- | --- |
| rustrand | rand 0.8.5 and 0.9.5 coexist, and only 0.8.5 needs a fix |
| rustpb | protobuf-codegen and protobuf-parse pin protobuf to `=3.7.1` |
| rusttf | tempfile 3.3.0 uses remove_dir_all 0.5.3 and tempfile 3.27.0 drops it |
| rusthint | Raising both the reqwest and graphql_client requirements resolves the rustls finding |

- On local Docker, the integration tests start worker containers, and we run KestreLynx to verify PRs and notifications.
- We also run integration tests in K3s worker Pods on the validation host.
- We use Trivy 0.76.2 to survey public projects and Trivy 0.71.2 for the rescan after each trial.
- We use cargo 1.100.0 in the official `rust:1.100.0-slim-trixie` image for trials that raise direct dependency requirements.

### Unit tests

- We check that updating one version of a crate preserves dependencies on another version of the same name.
- We test the selection of releases with the required features and check whether the fix still works when we restore each direct dependency requirement in turn.
- We check that the trial examines every version of the target name, distinguishes a resolved finding from a persistent finding or removal of the crate, and gives no guidance if the scan is incomplete.
- We verify that lockfiles needing dependent updates each get a turn in the update job slot.

### Integration tests

- We use files that reproduce the dependency patterns of rustrand, rustpb, and rusttf to test three cases.
    - We update only one of two versions of the same crate.
    - A dependent pins the target crate to its vulnerable version.
    - A dependent drops the target crate when we update the dependent.
- We follow each case from the remediation plan through the `Cargo.lock` update and Trivy rescan.

### Trials for 11 cases from public projects

- For each of the 11 cases, we start with the project's release requirements and locked versions and try raising direct dependency requirements with cargo.
- We try unlocking only the direct dependencies whose requirements we raise and the vulnerable versions of the target crate, and we also try unlocking the crates on the paths from those dependencies to the target.
- We also run trials that restore each raised direct dependency requirement in turn.
- After each trial, we rescan `Cargo.lock` with Trivy and compare the scan with the trial's assessment of whether the target finding remains.

### PRs and notification

- We use KestreLynx to open PRs for rustrand, rustpb, and rusttf and check each diff for the intended updates to `Cargo.lock` alone.
- We check that the rusthint webhook notification includes both items.
    - The direct dependency versions that the trial verifies.
    - The `cargo update` command to run.

## Verification results

### Integration tests

- All three integration tests passed on both local Docker and K3s on the validation host.
    - Only one of two versions of the same crate was updated.
    - A dependent pinned the target crate to its vulnerable version.
    - Updating a dependent dropped the target crate.

### Trials for 11 cases from public projects

For the 11 cases where direct dependencies brought in a crate whose fix existed only in another series, we recorded the outcome of raising the direct dependency requirements in the table below.

| Repository | Target | KestreLynx scope | Outcome |
| --- | --- | --- | --- |
| lldap | rustls 0.21.12 (also checked 0.23.40) | Out of scope (Git dependency) | Reached a fixed release |
| lldap | idna 0.2.3 | Out of scope (Git dependency) | Finding persisted |
| kanidm | zip 3.0.0 | In scope | Reached a fixed release |
| kanidm | rpassword 5.0.1 | In scope | Finding persisted |
| meilisearch | zip 7.2.0 (also checked 6.0.0) | Out of scope (Git dependency) | Reached a fixed release |
| rustdesk-server | ring 0.16.20 | Out of scope (Git dependency) | Reached a fixed release (paths unlocked) |
| rustdesk-server | idna 0.2.3 | Out of scope (Git dependency) | Reached a fixed release |
| rustdesk-server | lexical-core 0.7.6 | Out of scope (Git dependency) | Crate removed |
| rustdesk-server | libsqlite3-sys 0.24.2 | Out of scope (Git dependency) | Reached a fixed release |
| rustdesk-server | rustls 0.20.4 | Out of scope (Git dependency) | Finding persisted |
| helix | gix-date 0.10.1 | In scope | Reached a fixed release |

The values in the “KestreLynx scope” and “Outcome” columns have the following meanings.

- The eight cases marked “Out of scope (Git dependency)” fell outside the scope of KestreLynx updates, so we used them only for cargo trials.
- In the six cases marked “Reached a fixed release”, we passed only the direct dependencies whose requirements we raised and the vulnerable versions of the target crate to `cargo update -p`.
- For ring, marked “Reached a fixed release (paths unlocked)”, we also had to unlock crates on the paths from the direct dependencies to the target.
- In the three cases marked “Finding persisted”, the target finding remained even after we unlocked crates on those paths.
- In the one case marked “Crate removed”, no version of the target crate remained a dependency.
- For both outcomes where cargo reached a fixed release, the target crate remained a dependency and Trivy found no target vulnerability in any remaining version.

The trial assessments and run times were as follows.

- In all 58 trials across the 11 cases, the Trivy rescan of the resulting `Cargo.lock` agreed with the trial assessment of whether the target finding remained.
- With the cargo cache reused between trials, each cargo run took 0.7–3.3 seconds.

### PRs and notification

KestreLynx opened the three [remediation PRs](../documentation/remediation-pr-results.md#cargo-pull-requests) listed below in the validation repository on December 2–3, and each changed only `Cargo.lock`.

| PR | Application | Change in `Cargo.lock` |
| --- | --- | --- |
| #49 | rustpb | protobuf and protobuf-codegen both moved from 3.7.1 to 3.7.2 |
| #50 | rustrand | rand moved from 0.8.5 to 0.8.6 alongside the existing 0.9.5 |
| #51 | rusttf | Updating tempfile from 3.3.0 to 3.27.0 removed remove_dir_all 0.5.3 |

- In PR #49, the dependents' `=3.7.1` requirement blocked an update to protobuf alone, and unlocking protobuf-codegen and protobuf-parse let cargo update protobuf to 3.7.2.
- KestreLynx opened PR #51 on the second scan cycle because lockfiles that needed only dependent updates took turns using the update job slot.
- All three PR branches passed `cargo build --locked && cargo test --locked`.
- The rusthint webhook notification recommended updates to reqwest 0.11 and graphql_client 0.11, which had brought in rustls 0.21.12.
    - It reported that raising reqwest to 0.12.28 and graphql_client to 0.16.1 had allowed cargo to select a fixed rustls release.
    - It included the `cargo update` command to run.

## Remaining limitations

- Trials verify dependency resolution, and API changes still need a build and tests.
- The latest release with the required features can be newer than the minimum needed for a fix.
- Findings reflect the vulnerability data available in Trivy's database.
- Running a worker container each time trial guidance is prepared adds scan time and traffic to crates.io.
- Projects with dependencies fetched from Git remain outside the scope of these updates.
- Updating a dependent can move its dependencies to the latest release in the series its updated requirements allow, even if that series differs from the previous one.
- Changes to `Cargo.toml` requirements appear only in notifications and are excluded from PRs.

## Unverified areas and next steps

- Unit tests verified the notification text, and its appearance in Slack still needs a visual check.
- Verify that the worker container runs on arm64.

## Update history

### December 3, 2026

- Verified dependent updates and notifications.

---

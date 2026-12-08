---
title: Rust updates
description: "For Rust crates, KestreLynx matches running versions to Cargo.lock, checks publication and yank status on crates.io, and validates updates involving dependents."
---

# Rust updates

KestreLynx proposes PRs that update only `Cargo.lock` to fix vulnerabilities found in Rust dependency packages (crates) in running images.
To apply an update to a running image, rebuild the binary with the updated `Cargo.lock` and deploy an image containing the rebuilt binary.

Updates proceed in this order.

1. Match running-image findings to names and versions in `Cargo.lock` and plan separately for each version of the same name.
2. Select a fixed version in the same series as the running version and check publication and yank status on crates.io.
3. Use the [selected Rust runtime](#cargo-runtime-selection) to update the target to its target version or to update its [dependents](#cargo-dependents-update) (crates that use the target in `Cargo.lock`) along with it.
4. [Check](#cargo-update-validation) the `Cargo.lock` changes and the findings before and after the update, and include the fixed targets in the PR.
5. For crates that have fixes in other series and still require manual handling, report the results of [trials that raise dependents](#cargo-other-series-trials) when applicable.

For terms used on this page, see [Terms](index.md#terms).

## Rust candidate selection {#cargo-package-selection}

Update targets are crates.io crates that Trivy detects in binaries built with cargo-auditable (`rustbinary`) or in files such as `Cargo.lock` in the image (`cargo`).

KestreLynx matches the binary’s root package against the `Cargo.toml` of a standalone package or a package in a workspace (member).

| Finding | Comparison | Handling |
| --- | --- | --- |
| `rustbinary` | The root name and version match a member, and every other embedded crate is reachable from that member through dependencies in `Cargo.lock` | Proceed to candidate selection |
| `rustbinary` | The root is identified, but its name and version match no member | Exclude the binary’s findings from the plan |
| `rustbinary` | No unique root can be identified, or the binary’s package list is missing, duplicated, or truncated | Require manual handling with `rust_binary_not_from_source` |
| `rustbinary` | An embedded crate cannot be reached from the matching member | Require manual handling with `rust_binary_not_from_source` |
| `cargo` | The repository’s `Cargo.lock` contains the name and running version from the finding | Check the crates.io crate as an update candidate |
| `cargo` or `rustbinary` | The finding is for a member itself | Require manual handling with `non_registry_source` |
| `cargo` | `Cargo.lock` has no entry matching the name and running version from the finding | Require manual handling with `not_found_in_source` |

For required files and inputs that require manual handling, see [Rust dependency files](remediation-dependency-formats.md#cargo-inputs).

### Target crate versions {#cargo-target-versions}

KestreLynx selects the target crate version from fixed versions in the same series as the running version.
The running version number determines which series to search for a fix.

| Running version | Components that define the series | Example |
| --- | --- | --- |
| `1.x.y` and later | Major version | `1.18.0` is in the 1 series |
| `0.x.y` where `x > 0` | Major and minor versions | `0.21.12` is in the 0.21 series |
| `0.0.y` | Major, minor, and patch versions | `0.0.4` is in the 0.0.4 series |

1. For each vulnerability, select the lowest fixed version in the same series that is newer than the running version.
2. Use the highest selected version as the update lower bound and check whether member dependency declarations that refer to the target’s running version allow the lower bound.
3. From the stable releases in the same series in the crates.io index, select the lowest release at or above the lower bound that has not been yanked.

The following conditions require manual handling for the target version during planning or updating.

| Situation | Reason code |
| --- | --- |
| For at least one target vulnerability, the listed fixes newer than the running version are all in other series | `cargo_fix_in_other_series` |
| A member declaration refers to the target’s running version and excludes the lower bound | `range_excludes_fix` |
| KestreLynx cannot determine whether a member declaration refers to the target version or whether it allows the lower bound | `range_not_evaluable` |
| The index has no qualifying release, or the release chosen for `--precise` has build metadata beginning with `+` | `cargo_release_not_found` |
| A `--precise` update moves a target to its specified version and retains or adds a same-name crates.io version outside the cases below | `multiple_versions` |
| All targets of that name are update candidates for which KestreLynx found no requirement from a direct dependent blocking the target version, and `cargo.unlock` adds a same-name crates.io version that replaces none of them | `multiple_versions` |

- For each crate name, `--precise` allows the specified destination versions and any version already in `Cargo.lock` that was not an old version of any target of that name.

If `Cargo.lock` contains `rand 0.8.5` and `rand 0.9.5`, the update can raise just `0.8.5` to `0.8.6`.
The plan gives a reason for manual handling of `0.9.5` only if the running image has a finding for that version and the plan marks it for manual handling.

[“Remaining” in the PR](remediation-pr-results.md#cargo-pull-requests) lists vulnerabilities reported for the same crate and version in both scans of `Cargo.lock`, before and after the update.

Among the versions in other series listed in the vulnerability data, the hint shows the lowest version that meets the fix conditions for every target vulnerability.
If there is no common version and each vulnerability has a known fix in another series, the hint shows the lowest such version for each vulnerability.

## Trials for crates with fixes only in other series {#cargo-other-series-trials}

KestreLynx tries raising dependents when a crate remains in the plan with `cargo_fix_in_other_series`, no member uses it directly, and a common fix or a fix for each vulnerability is known.
The requirements it considers raising are for dependencies declared in members’ `Cargo.toml` files (direct dependencies).

Each trial starts from the original `Cargo.lock` and rewrites requirements only in the copy of `Cargo.toml` sent to the work container. Trials leave repository files unchanged and do not create PRs.

1. Scan the original `Cargo.lock` with Trivy to confirm that it reports every target vulnerability for the running version and identify all versions of the same crate with any of those vulnerabilities.
2. For every direct dependency on a path to the target or matching a vulnerable version of the same name, raise its requirement if it can be rewritten, choosing the newest non-yanked stable release newer than the current version that provides the required features.
3. Pass all versions of the same crate with a reported target vulnerability and the direct dependencies whose requirements were raised to `cargo update`, extending the selection to crates.io crates on paths to the target if the fix cannot be confirmed.
4. Once a trial fixes the target, retest each pair of direct dependency name and original version separately, restoring all member declarations for that pair together.
5. Restore all candidates that could be restored separately and report that combination of changes if it still fixes the target, or the first successful combination otherwise.

KestreLynx scans the trial’s `Cargo.lock` under the same conditions as the original and reports the result across all remaining crates.io versions of the target name.

| Result | What Trivy and `Cargo.lock` confirm | Example notification text |
| --- | --- | --- |
| Fixed | Trivy detects no target vulnerability in any remaining version | “brings in a fixed rustls” |
| No longer used | No crates.io version of the same name remains | “drops remove_dir_all” |
| Not fixed | A version with a target vulnerability remains even after unlocking the crates on the path | “after unlocking the dependencies, a vulnerable version is still used” |
| Unknown | Dependencies could not be resolved or not all crates could be checked under the same conditions | No trial hint is added |

“brings in a fixed rustls” means that Cargo could resolve the dependencies with the displayed Rust version. Users run the build and tests.

- Trials are limited to 24 per update unit (one `Cargo.lock`) and 60 per plan.
- Each `cargo update` accepts up to 64 package specifications, and selecting versions to raise uses up to 40 index lookups per plan.
- After earlier updates and image checks, KestreLynx reserves one third of the cycle time limit for PR processing and adds no hint for a target whose trial could not finish within the limits or deadline.
- If two or more hints fix targets individually in the same update unit, KestreLynx tries them together.
    - For targets with a target vulnerability still reported for any same-name crates.io version after the combined trial, the [notification note](remediation-fix-hints.md#fix-hints-cargo) lists up to three targets in order, with their names and original running versions, and gives a count for the rest.
    - If the display limit hides even one item whose hint fixes its target individually, the notification omits the note for that unit.

## Rust runtime selection {#cargo-runtime-selection}

KestreLynx selects a Rust runtime to update the dependency files.
From the `rust` entries in the [runtime table](remediation-reference.md#supported-runtimes), it uses the newest version with an official image verified on the execution platform.

| Check | Handling |
| --- | --- |
| No runtime version qualifies | Require manual handling with `cargo_runtime_unavailable` |
| Member `rust-version` declarations | Use the lowest declared version, including values inherited from the workspace, as the Rust version the project supports |
| A newly introduced crate version requires a newer Rust version than the project declares | Require manual handling with `cargo_rust_version_too_new` |
| The project has no declaration | Skip the comparison with the crate’s Rust version requirement |

KestreLynx supports `Cargo.lock` formats 3 and 4. It accepts a change from format 3 to 4 only when both conditions hold.

- The project’s `rust-version` is undeclared or at least 1.78
- Every `rust-toolchain` or `rust-toolchain.toml` file in the mapped directory or its ancestors specifies `stable` or a release that can be identified as 1.78 or later

A change from format 3 to 4 that fails these conditions, or any change from format 4 to 3, requires manual handling with `lockfile_format_changed`.

## Rust execution settings {#cargo-worker-settings}

Updates run in a work container (a work Pod on Kubernetes).
Cargo receives the following fixed environment variables.

| Environment variable | Value or handling |
| --- | --- |
| `CARGO_HOME` | `/home/worker/cargo-home`, an empty directory in memory-backed temporary storage for the index cache |
| `RUSTC` | Absolute path to the compiler for the selected Rust version |
| `PATH` | The selected Rust version’s command directory, followed by `/usr/bin` and `/bin` |
| `CARGO_REGISTRIES_CRATES_IO_PROTOCOL` | `sparse` |
| `CARGO_TERM_COLOR` | `never` |

- Supply empty files at the build target paths so Cargo can find the targets without receiving source contents
- When a target version is specified, run `cargo update --manifest-path Cargo.toml -p <name>@<running-version> --precise <target-version>` for each target in turn with Cargo from the official image.
- Run as a non-root user with a read-only root filesystem on Docker and Kubernetes

For shared restrictions, see [Work container restrictions](remediation-worker-logic.md#worker-restrictions). For network destinations, see [Dependency downloads](outbound-communication.md#dependency-downloads).

## Updates that include dependents {#cargo-dependents-update}

KestreLynx unlocks crates.io crates on paths to the target and includes targets it can fix without changing `Cargo.toml` requirements in the PR.
Two types of targets qualify for updates that include dependents.

| Target | Condition |
| --- | --- |
| Crate with a fix in another series | Meets the [conditions for trials that raise dependents](#cargo-other-series-trials) |
| Update candidate held back by a dependent | A direct dependent’s requirement excludes the target version |

This section calls an update candidate that no dependent holds back an “ordinary candidate.”

KestreLynx checks whether a dependent’s requirement holds back the update as follows.

- For each dependent crate on crates.io that directly uses the target’s running version, check its dependency declarations, excluding development and `optional` dependencies.
- Treat a declaration as referring to the target’s running version if it allows that version and no other version of the same name used by that dependent.
- If the declaration excludes the target version, classify the candidate as held back by a dependent.

The member uses `protobuf` directly, but `protobuf-codegen 3.7.1` pins its version on the other path, so `protobuf` alone cannot be raised to `3.7.2`.

```mermaid
flowchart LR
    M["Member"] --> P["protobuf 3.7.1"]
    M --> C["protobuf-codegen 3.7.1"]
    C -->|"=3.7.1"| P
```

Updating the member’s `tempfile` dependency removes the dependency on `remove_dir_all 0.5.3`.

```mermaid
flowchart LR
    M["Member"] -->|"Before the update"| T["tempfile 3.3.0"]
    T --> R["remove_dir_all 0.5.3"]
    M -->|"After the update"| U["tempfile 3.27.0<br/>No dependency on remove_dir_all"]
```

Targets with fixes only in other series require manual handling at planning time.
They appear as PR targets only in the cycle that fixes them and includes them in a PR or in a cycle matched to an existing PR containing the fix.

- These updates share the `dependency_jobs_per_cycle` slots with other updates, and units with update candidates run first.
- Units with no update candidates and at least one target that requires a dependent update to reach a fixed version in another series use one slot each, with never-assigned units first, followed by those whose last assignment was oldest.
- Exclude a target’s path if the original scan is incomplete, any target vulnerability is missing from the scan of the original version, a version on the path has build metadata beginning with `+`, or the selection exceeds 64 package specifications.

In the work container, KestreLynx runs `cargo update --manifest-path Cargo.toml` once, specifying each crate on the paths to the targets and each ordinary candidate with `-p name@version`.
This run omits `--precise`. For each ordinary candidate, KestreLynx checks that the version Cargo selects within the requirements is in the same series and reaches the lower bound for the fix.

If the target disappears from its original series, KestreLynx checks that none of the dependents that used that version before the update still needs a version in the original series.

- If the dependent remains in the same series, check its updated requirements, including `optional` dependencies but excluding development dependencies, for any that allow the target’s original series.
- Even if a non-`optional` declaration allows the original series, treat the dependent as using a version in another series if that version is the only dependency in the updated `Cargo.lock` matching the declaration for that dependent.
- If the path to the dependent was itself removed, trace it back to the crates that used the dependent before the update and check in the same way that they no longer need the dependent’s original series.

For each target, KestreLynx takes the first result below that matches the updated `Cargo.lock` and Trivy findings.

| Result | Condition |
| --- | --- |
| Moved to a vulnerable version | A finding for a newly introduced version of the same name applies to this target |
| Not fixed | The original version remains |
| Updated to a version | A successor in the same series exists and Trivy detects no target vulnerability in it |
| Removed from the dependencies | No successor in the same series exists, and there is evidence that the original path was removed |
| Removal without supporting evidence | No successor in the same series exists, and KestreLynx cannot confirm that the original path was removed |

In addition to checking newly introduced vulnerable versions of the same name, KestreLynx checks whether a changed crate can reach a vulnerable version of that name that was already present.
If a member’s dependency changes, the check starts from the new dependency, and redirecting a reference from the target’s old version to its successor alone does not count as a path change.

KestreLynx assigns findings for newly introduced versions and for vulnerable versions reachable from changed crates to targets as follows.

- If a newly introduced version is a target’s successor and has one of that target’s vulnerabilities, assign the finding only to that target.
- If a version retained from before the update is a target’s original version and has one of that target’s vulnerabilities, assign the finding only to that target.
- If no target matches both the version and vulnerability, assign the finding to every target with that crate name and vulnerability.

A problem with an ordinary candidate fails the run.
For a target whose dependents are also updated, a move to a vulnerable version, a path to a remaining vulnerable version, or a removal without supporting evidence prevents adoption of the run.

A second run for the same unit uses the same job slot. KestreLynx selects the `Cargo.lock` to adopt as follows.

| First run | Second run and result to adopt |
| --- | --- |
| Passes the checks and fixes all targets | Adopt the first run |
| Passes the checks but leaves some targets at their original versions | Rerun without those targets and use the second result if it can be adopted and includes all fixes from the first run, otherwise use the first result |
| Moves to a vulnerable version, has a path problem, or removes a target without supporting evidence | Exclude both the targets with problems and the unfixed targets, and adopt only the second result if it passes the checks and fixes a target |
| Execution or validation fails, or an ordinary candidate falls short of its lower bound | Retry just the ordinary candidates with their target versions specified and use that result if it can be adopted |
| Fixes nothing, is deferred, or has scans that cannot be compared | Skip the second run |

If there are no targets to specify for a second run, KestreLynx skips it. If only ordinary candidates are specified, it uses `--precise`.
It assesses even the excluded targets on the second run, counts any fixed by a change to a shared dependent, and rejects the second run if a problem remains.

Targets with fixes only in other series keep their `cargo_fix_in_other_series` hints if they are left out of the PR.

If a direct dependent’s requirement excludes the target version and the candidate is ultimately left out of the PR, the candidate needs manual handling with `cargo_fix_held_by_dependents`.
[Slack and email](remediation-fix-hints.md#fix-hints-cargo) show that dependent’s name, version, and requirement.

## Rust update validation {#cargo-update-validation}

KestreLynx accepts an update only if it passes all checks on file changes, dependency requirements, the crates.io index, and scan results.
For the scope of changes, per-target checks, and retries when dependents are also updated, see [Updates that include dependents](#cargo-dependents-update).

### File and dependency changes

KestreLynx checks the updated `Cargo.lock` against the following conditions.

| Check | Acceptance condition |
| --- | --- |
| Changed files | Only `Cargo.lock` has changed among the inputs collected after each operation and at the end |
| Packages and versions | Member names and versions are unchanged, and for each target with a specified target version, the original version is gone and the specified version is present |
| Crates added, removed, or changed in version | Each is a crates.io crate within reach of the specified crates and targets before the update or of newly introduced versions of those names after the update, following dependencies |
| Dependencies outside that scope | A reference may change only from a removed version to an in-scope successor with the same name and source in the same series |
| New or redirected dependencies | Each satisfies the dependent package’s version requirement in its `Cargo.toml` or the index |
| Index dependency declarations and dependencies in `Cargo.lock` | Excluding development dependencies, each dependency matches a declaration that allows its version, with at most one dependency per declaration and exactly one for each non-`optional` declaration |
| Scope of declaration matching | Check every dependency name for newly introduced versions and every added, removed, or changed dependency name for versions that stay the same |
| Cycles | No dependency path returns to its starting point through crates.io crates alone |
| All dependencies after the update | Every crate is reachable from at least one member |
| Crates whose versions stayed the same | The source and checksum are unchanged |
| Existing series | No version is downgraded within a series |
| Addition of a lower series | No existing version can satisfy the in-scope dependent’s requirement, and the higher-series version and its dependencies are unchanged |

If an update specifies a target version and another version of the same name is present, KestreLynx also checks the following conditions and requires manual handling with `unexplained_dependency_diff` if any fails.

- Each crate that directly depended on the original version remains at the same version and depends directly on the target version.
- Each version kept in place retains its direct dependents and direct dependencies, apart from references redirected from the target’s old version to its target version.
- No added crate or crate whose dependencies changed can reach a version of the same name kept in place, disregarding changes that only redirect references to the target version.

For each crates.io version absent before the update, KestreLynx checks publication and yank status in the index and compares the `checksum` in `Cargo.lock` with the index checksum.
It compares the Rust requirement from the index with the [project’s declared version](#cargo-runtime-selection).

### Scanning and user builds

KestreLynx scans only the original and updated `Cargo.lock` using the same Trivy, vulnerability database, and severities.

1. Check that each scan’s package list includes the name and version of every crates.io crate in the corresponding `Cargo.lock`
2. Check that the findings for the name and running version being fixed are resolved and that no combination of crate name, version, and vulnerability ID is newly reported.

Before merging, run `cargo build --locked && cargo test --locked` in the target workspace with the PR’s `Cargo.lock` as supplied.
With `--locked`, Cargo stops if the build would require a change to `Cargo.lock`, for example because a required dependency is missing.

For the contents of the PR body, see [Rust pull requests](remediation-pr-results.md#cargo-pull-requests).

---
title: Update, PR processing, and rebuild reason codes
description: "Look up KestreLynx reason codes for dependency updates, PR processing, storage, CI rebuilds, and follow-up checks. Find the settings and records to check when a GitHub Actions workflow fails to start."
---

# Update, PR processing, and rebuild reason codes

Look up reason codes for dependency update runtimes, tool retrieval, validation, PR processing, storage, CI rebuilds, and follow-up checks.
See [Result values](remediation-reason-codes.md#result-values) and [Reason codes](remediation-reason-codes.md#reason-codes) for result values and reason categories.

KEV is CISA's Known Exploited Vulnerabilities catalog of vulnerabilities confirmed to have been exploited.

Choose a subsection for the target or processing stage you want to check.

| Reference |
| --- |
| [Runtime reasons](#runtime-reasons) |
| [Tool retrieval reasons](#tool-reasons) |
| [Candidate selection](#update-selection-reasons) |
| [Go](#update-go-reasons) |
| [Maven and Gradle](#update-java-reasons) |
| [Rust](#update-cargo-reasons) |
| [Ruby](#update-bundler-reasons) |
| [PHP](#composer-update-reasons) |
| [Update execution](#update-execution-reasons) |
| [Post-update validation](#update-validation-reasons) |
| [Scan comparison](#update-scan-reasons) |
| [Re-resolution through dependents](#update-reresolution-reasons) |
| [PR processing reasons](#pr-reasons) |
| [Storage reasons](#storage-reasons) |
| [Reasons for CI rebuilds and follow-up checks](#rebuild-reasons) |

See [Terms](index.md#terms) for the terminology used on this page.

## Runtime reasons {#runtime-reasons}

Runtime reasons describe whether a language runtime and work container can be selected and used for the update.

The following codes distinguish version-declaration and execution-environment results.

| Code | Meaning | Details |
| --- | --- | --- |
| `node_spec_invalid` | The declared Node.js version cannot be parsed | [Node.js selection](remediation-node-python-logic.md#node-selection) |
| `python_spec_invalid` | The declared Python version cannot be parsed | [Python selection for uv](remediation-node-python-logic.md#uv-python-selection) |
| `manager_spec_invalid` | The declared package manager version cannot be parsed | [Tool version selection](remediation-node-python-logic.md#tool-version-selection) |
| `node_spec_conflict` | No Node.js version satisfies the declarations in `.node-version`, `.nvmrc`, and `package.json` fields `engines.node`, `devEngines.runtime`, and `engines.runtime` together | [Node.js selection](remediation-node-python-logic.md#node-selection) |
| `python_spec_conflict` | No Python version satisfies both `.python-version` and `requires-python` in `pyproject.toml` | [Python selection for uv](remediation-node-python-logic.md#uv-python-selection) |
| `manager_spec_conflict` | A package manager name or version declared in `package.json` conflicts with the lockfile's manager or another declaration | [Tool version selection](remediation-node-python-logic.md#tool-version-selection) |
| `node_spec_unsupported` | The declared Node.js version is unsupported | [Node.js selection](remediation-node-python-logic.md#node-selection) |
| `python_spec_unsupported` | The declared Python version is unsupported | [Python selection for uv](remediation-node-python-logic.md#uv-python-selection) |
| `manager_spec_unsupported` | The declared package manager version is unsupported | [Tool version selection](remediation-node-python-logic.md#tool-version-selection) |
| `work_program_mismatch` | The program in the work container differs from the one shipped with the running KestreLynx | [Update failures](remediation-troubleshooting.md#check-update-failure) |
| `work_environment_rejected` | The work container does not meet the program's execution requirements | [Execution restrictions](remediation-worker-logic.md#worker-restrictions) |
| `go_version_too_old` | `go.mod` has no `go` version declaration, or it is older than 1.21 | [Go dependency files](remediation-dependency-formats.md#go-inputs) |
| `go_toolchain_unsupported` | The `toolchain` line in `go.mod` is not a released Go version | [Go dependency files](remediation-dependency-formats.md#go-inputs) |
| `go_runtime_unavailable` | The Go version required for the update cannot be read, or no supported Go release is new enough | [Go runtime selection](remediation-go-logic.md#go-runtime-selection) · [Overview of the hints](remediation-fix-hints.md#fix-hints) |
| `gradle_version_unsupported` | The build uses an unsupported Gradle version | [Gradle dependency files](remediation-dependency-formats.md#gradle-inputs) |
| `gradle_toolchain_unsupported` | The build requests an unsupported Java toolchain | [Gradle worker settings](remediation-gradle-logic.md#gradle-worker-settings) |
| `cargo_runtime_unavailable` | No Rust image verified on the execution platform can be selected | [Rust runtime selection](remediation-cargo-logic.md#cargo-runtime-selection) |
| `ruby_runtime_unavailable` | No work image with a RubyGems version is available for the project’s Ruby series | [Ruby and Bundler selection](remediation-bundler-logic.md#bundler-runtime-selection) |
| `php_version_unknown` | A single PHP version for dependency resolution cannot be determined | [PHP version for dependency resolution](remediation-composer-logic.md#composer-php-version) |
| `php_version_mismatch` | The project’s PHP version does not meet the requirements of the manifest or a locked package | [PHP version for dependency resolution](remediation-composer-logic.md#composer-php-version) |
| `composer_runtime_unavailable` | No Composer image tested on the execution platform can be selected | [Composer work image](remediation-composer-logic.md#composer-runtime-selection) |
| `runtime_eol` | The runtime selected for updates from project declarations or other inputs, or the running image's Python checked by pip, is past end of support | [Runtime selection](remediation-package-logic.md#runtime-and-tool-versions) |
| `runtime_engines_mismatch` | An updated dependency does not support the minimum Node.js version declared by the project, or its support cannot be read | [Node.js compatibility](remediation-node-python-logic.md#node-compatibility) |
| `requires_python_unsupported` | Required Python version conditions cannot be met, are missing, or cannot be parsed | [Python selection for uv](remediation-node-python-logic.md#uv-python-selection) |
| `pip_target_undecidable` | Running-image scan information and package discovery paths do not establish a validation target with a known Python version and OS/CPU platform | [pip target environment](remediation-node-python-logic.md#pip-target-environment) |
| `pip_target_mismatch` | Validation environments derived from package origins disagree on the Python version, implementation, platform tags, or ABI | [pip target environment](remediation-node-python-logic.md#pip-target-environment) |
| `work_image_not_configured` | No work environment is prepared for updates | [Update failures](remediation-troubleshooting.md#check-update-failure) |
| `work_namespace_not_configured` | The work namespace required for non-Maven language-package updates on Kubernetes is unset, requiring manual handling | [Kubernetes work Pod configuration](configuration-remediation.md#remediation-worker-kubernetes) |
| `work_runtime_class_unsupported` | An unsupported RuntimeClass is configured for work Pods, requiring manual handling | [Kubernetes work Pod configuration](configuration-remediation.md#remediation-worker-kubernetes) |
| `work_cluster_too_old` | The cluster is older than Kubernetes 1.30 required by the work Pod policy, requiring manual handling | [Preparing work Pods](remediation-setup-work-pods.md#kubernetes-language-updates) |
| `work_pod_limit` | The work Pod count or namespace quota is at its limit, so the update is deferred to the next cycle | [Kubernetes work Pod configuration](configuration-remediation.md#remediation-worker-kubernetes) |
| `work_admission_unverified` | The work namespace's Pod creation policy cannot be confirmed as enforced, so no work Pod is started | [Work Pod execution](remediation-worker-logic.md#kubernetes-work-pods) |
| `work_priority_class_missing` | The PriorityClass configured for work Pods is absent or does not match required settings, requiring manual handling | [Preparing work Pods](remediation-setup-work-pods.md#kubernetes-language-updates) |
| `work_pod_not_started` | The work Pod did not start in time, so the update is deferred to the next cycle | [Checking update failures](remediation-troubleshooting.md#check-update-failure) |
| `work_image_unavailable` | The work image could not be prepared | [Pinned official images](remediation-worker-logic.md#worker-images) |

The following examples show conflicting version declarations.
For package managers, declarations in `packageManager`, `devEngines.packageManager`, and `engines` are checked against each other.

| Target | Example of conflicting declarations |
| --- | --- |
| Node.js | `.nvmrc` containing `22` and `package.json` declaring `engines.node: ">=24"` cannot both be satisfied |
| Python | `.python-version` containing `3.11` and `pyproject.toml` declaring `requires-python = ">=3.12"` cannot both be satisfied |
| Package manager | `packageManager: "pnpm@10.34.4"` and `devEngines.packageManager` declaring `name: "pnpm"` with `version: "^11"` cannot both be satisfied |

## Tool retrieval reasons {#tool-reasons}

Tool retrieval reasons describe whether a package manager distribution can be retrieved, verified, and used.
The following codes cover retrieval settings, artifact verification, waiting periods, and caching.

| Code | Meaning | Details |
| --- | --- | --- |
| `tool_fetch_config_unsupported` | Settings require the manager to fetch tools itself or use unsupported dependency-resolution settings | [pnpm dependency files](remediation-dependency-formats.md#pnpm-inputs) · [uv dependency files](remediation-dependency-formats.md#uv-inputs) |
| `tool_version_unsupported` | The package manager version is unsupported | [Tool version selection](remediation-node-python-logic.md#tool-version-selection) |
| `tool_version_not_found` | The specified package manager version was not found | [Tool retrieval and verification](remediation-node-python-logic.md#tool-verification) |
| `tool_hash_mismatch` | The tool artifact does not match its checksum | [Tool retrieval and verification](remediation-node-python-logic.md#tool-verification) |
| `tool_hash_unsupported` | The tool artifact's checksum cannot be verified | [Tool retrieval and verification](remediation-node-python-logic.md#tool-verification) |
| `tool_artifact_invalid` | The tool artifact is invalid | [Tool retrieval and verification](remediation-node-python-logic.md#tool-verification) |
| `tool_metadata_invalid` | The tool release metadata is invalid | [Tool retrieval and verification](remediation-node-python-logic.md#tool-verification) |
| `tool_too_new` | The tool was published less than 72 hours ago, or an unknown publication time prevents confirming that 72 hours have elapsed | [Tool release waiting period](remediation-node-python-logic.md#tool-release-age) |
| `tool_fetch_failed` | Tool retrieval failed | [Tool retrieval and verification](remediation-node-python-logic.md#tool-verification) |
| `tool_fetch_budget` | The tool retrieval limit was reached | — |
| `tool_cache_full` | Space cannot be made available in the tool cache | [Tool cache reuse](remediation-node-python-logic.md#tool-cache) |
| `tool_file_mismatch` | A cached tool artifact differs from its record | [Tool cache reuse](remediation-node-python-logic.md#tool-cache) |

The following examples show unsupported retrieval settings.

| File | Example setting |
| --- | --- |
| `package.json` | Specifies `pnpm.configDependencies`, `pnpm.executionEnv`, or `resolutions` |
| `package.json` | Specifies `onFail: "download"` in `devEngines.runtime` or `engines.runtime` |
| `pnpm-lock.yaml` | Contains a runtime download specification using `runtime:` |
| `uv.toml` | Makes uv read source or runtime settings from a separate file |
| `pyproject.toml` | Contains unsupported retrieval or dependency-resolution settings in `[tool.uv]` |

## Update result reasons {#update-reasons}

Update result reasons describe decisions from package candidate selection, update execution, and post-update validation.

### Candidate selection {#update-selection-reasons}

These codes describe whether a fixed version can be selected and whether dependency constraints allow it.

| Code | Meaning | Details |
| --- | --- | --- |
| `update_candidate_in_source` | A fixed-version update candidate exists for a package in the source | [Fixed-version lower bound](remediation-package-logic.md#fix-lower-bound) |
| `range_allows_fix` | The dependency range allows a fixed version expected to be installed on rebuild | [Direct dependency declarations](remediation-node-python-logic.md#direct-dependencies) |
| `no_fixed_version_above_installed` | No fixed version is newer than the installed version, or there is nothing to fix | [Fixed-version lower bound](remediation-package-logic.md#fix-lower-bound) |
| `constraint_excludes_fix` | The candidate or updated version does not satisfy dependency constraints | [Direct dependency declarations](remediation-node-python-logic.md#direct-dependencies) · [Transitive dependency scope](remediation-node-python-logic.md#transitive-dependencies) |
| `constraint_not_evaluable` | The version constraint cannot be evaluated, or the fixed version is a prerelease that pip does not select | [Direct dependency declarations](remediation-node-python-logic.md#direct-dependencies) |
| `packages_need_manual_update` | No packages can be updated automatically | — |

### Go {#update-go-reasons}

These codes describe Go module updates and checks on the Go version required after updating.

| Code | Meaning | Details |
| --- | --- | --- |
| `go_stdlib_needs_newer_go` | The Go standard-library vulnerability is fixed by rebuilding with a newer Go, not by updating `go.mod` | [Go package selection](remediation-go-logic.md#go-package-selection) |
| `fix_in_other_major_version` | The fix is in another major version, which Go identifies by a different module path | [Go package selection](remediation-go-logic.md#go-package-selection) · [Overview of the hints](remediation-fix-hints.md#fix-hints) |
| `go_release_retracted` | The target version is retracted with no alternative fixed version available, or dependency requirements selected a retracted target-package version above the target | [Go package selection](remediation-go-logic.md#go-package-selection) · [Go update validation](remediation-go-logic.md#go-update-validation) |
| `go_line_raised_too_far` | The update raises the `go` or `toolchain` version in `go.mod` above the lowest Go version used to build the target module's running binaries, or changes it while the build version is unknown | [Go update validation](remediation-go-logic.md#go-update-validation) · [Overview of the hints](remediation-fix-hints.md#fix-hints) |
| `go_dependencies_uncheckable` | Too many module versions must be traversed to verify updated dependency requirements | [Go update validation](remediation-go-logic.md#go-update-validation) |

The line-change check uses running binaries built from the target `go.mod` module, whether or not they have findings.
The rejection condition depends on whether their build Go versions are known.

| Build-version result | Condition that rejects a line change |
| --- | --- |
| Known for all target binaries | The updated `go` or `toolchain` version exceeds the lowest build Go version |
| Unknown for any target binary | The `go` or `toolchain` version changes while the build Go version is unknown |

### Maven and Gradle {#update-java-reasons}

These codes describe Maven and Gradle version sources, update targets, and lockfile validation.

| Code | Meaning | Details |
| --- | --- | --- |
| `maven_fix_in_other_major` | The fix is available only in another major version | [Maven package selection](remediation-maven-logic.md#maven-package-selection) · [Gradle target versions](remediation-gradle-logic.md#gradle-target-versions) · [Overview of the hints](remediation-fix-hints.md#fix-hints) |
| `maven_version_source_unsupported` | The place in the project's pom files that determines the version cannot be rewritten automatically | [Version sources and edits](remediation-maven-logic.md#maven-version-sources) · [Overview of the hints](remediation-fix-hints.md#fix-hints) |
| `maven_release_not_found` | Maven Central has no release usable for the update | [Target versions and Maven Central releases](remediation-maven-logic.md#maven-target-versions) · [Gradle target versions](remediation-gradle-logic.md#gradle-target-versions) · [Overview of the hints](remediation-fix-hints.md#fix-hints) |
| `maven_bom_series_unreached` | No qualifying version is found after checking up to 20 newer stable releases within the imported BOM's current major and minor version | [Version sources and edits](remediation-maven-logic.md#maven-version-sources) · [Gradle version declarations and edits](remediation-gradle-logic.md#gradle-version-sources) |
| `maven_dependency_held_back` | After updating, a dependency required by the new release remains below the version the release declares, or the declared version cannot be read | [Maven update validation](remediation-maven-logic.md#maven-update-validation) |
| `gradle_version_source_unsupported` | The place in the project's files that determines the version cannot be rewritten automatically | [Version declarations and edits](remediation-gradle-logic.md#gradle-version-sources) · [Overview of the hints](remediation-fix-hints.md#fix-hints) |
| `gradle_lock_entry_removed` | The update removed an entry from `gradle.lockfile` | [Gradle update validation](remediation-gradle-logic.md#gradle-update-validation) |
| `gradle_lock_configurations_changed` | The update changed the configurations locked by `gradle.lockfile` | [Gradle update validation](remediation-gradle-logic.md#gradle-update-validation) |
| `gradle_lock_version_unsupported` | The updated `gradle.lockfile` contains a snapshot version | [Gradle update validation](remediation-gradle-logic.md#gradle-update-validation) |

### Rust {#update-cargo-reasons}

The following conditions require manual handling during Rust planning or updating.

| Code | Meaning | Details |
| --- | --- | --- |
| `cargo_fix_in_other_series` | For at least one target vulnerability, the listed fixes newer than the running version are all in other series | [Rust hints](remediation-fix-hints.md#fix-hints-cargo) |
| `cargo_fix_held_by_dependents` | A dependent’s requirement excludes the target version, and the candidate was left out of the update that includes dependents | [Updates that include dependents](remediation-cargo-logic.md#cargo-dependents-update) |
| `multiple_versions` | A `--precise` update moves a target to its specified version and retains or adds a same-name crates.io version outside the cases below | [Target crate versions](remediation-cargo-logic.md#cargo-target-versions) |
| `multiple_versions` | All targets of that name are update candidates for which KestreLynx found no requirement from a direct dependent blocking the target version, and `cargo.unlock` adds a same-name crates.io version that replaces none of them | [Target crate versions](remediation-cargo-logic.md#cargo-target-versions) |
| `cargo_release_not_found` | The crates.io index has no qualifying release in the running version’s series, or the release chosen for `--precise` has build metadata beginning with `+` | [Target crate versions](remediation-cargo-logic.md#cargo-target-versions) |
| `cargo_rust_version_too_new` | A newly introduced crate version requires a newer Rust version than the project declares | [Rust runtime selection](remediation-cargo-logic.md#cargo-runtime-selection) |

- For each crate name, `--precise` allows the specified destination versions and any version already in `Cargo.lock` that was not an old version of any target of that name.

### Ruby {#update-bundler-reasons}

The following codes explain why KestreLynx could not select a target gem version or accept a Ruby update.

| Code | Meaning | Details |
| --- | --- | --- |
| `gem_fix_in_other_series` | Only a newer series has a qualifying version | [Target gem versions](remediation-bundler-logic.md#bundler-target-versions) |
| `gem_fix_not_found` | All candidates in the running series were checked and every candidate checked failed the conditions, even if the limit left later series unfinished | [Target gem versions](remediation-bundler-logic.md#bundler-target-versions) |
| `gem_fix_search_incomplete` | The limit left unchecked candidates in the running series, or scan evidence was inconclusive, including when later series yielded no passing candidate and at least one inconclusive scan | [Target gem versions](remediation-bundler-logic.md#bundler-target-versions) |
| `gem_release_unverifiable` | The index lacks the target gem during selection, a positive `cooldown` requires an unavailable publication time, or a previously locked distribution missing from the index has no withdrawal entry or its entry cannot be checked within the read limit | [Target gem versions](remediation-bundler-logic.md#bundler-target-versions), [Ruby update validation](remediation-bundler-logic.md#bundler-update-validation) |
| `distribution_lookup_failed` | A network failure prevents fetching distribution information such as the list of withdrawals | [Ruby update validation](remediation-bundler-logic.md#bundler-update-validation) |
| `distribution_mismatch` | A newly introduced distribution is missing from the index, or the lockfile’s dependency requirements or a newly introduced distribution’s checksum do not match the index | [Ruby update validation](remediation-bundler-logic.md#bundler-update-validation) |
| `gem_ruby_requirement_unmet` | The project’s Ruby or the work image’s RubyGems does not meet a newly introduced distribution’s requirements | [Ruby update validation](remediation-bundler-logic.md#bundler-update-validation) |
| `release_too_new` | A version introduced by the update has not reached the age specified in `Gemfile` | [Release cooldown](remediation-bundler-logic.md#bundler-cooldown) |

### PHP {#composer-update-reasons}

| Code | Meaning | Details |
| --- | --- | --- |
| `composer_fix_outside_requirement` | The fix falls outside the project’s requirements or `extra.symfony.require` | [Target package versions](remediation-composer-logic.md#composer-target-versions) |
| `composer_fix_conflicts_with_package` | The fix conflicts with another package’s version or requirements | [Target package versions](remediation-composer-logic.md#composer-target-versions) |
| `composer_fix_php_unsatisfied` | The project’s PHP version does not meet the requirement, or KestreLynx cannot determine whether a newly required PHP feature such as `php-64bit` is available | [Target package versions](remediation-composer-logic.md#composer-target-versions) |
| `composer_fix_in_other_series` | No version in the running series qualifies and a newer series contains a fix | [Target package versions](remediation-composer-logic.md#composer-target-versions) |
| `composer_fix_not_found` | No fix was found among the versions checked | [Target package versions](remediation-composer-logic.md#composer-target-versions) |
| `composer_fix_search_incomplete` | The search is inconclusive, for example because it reached the candidate limit or could not reproduce the target findings at the running version | [Target package versions](remediation-composer-logic.md#composer-target-versions) |
| `composer_release_unverifiable` | KestreLynx cannot confirm that dependency declarations match Packagist or verify a publication time needed for cooldown | [PHP update validation](remediation-composer-logic.md#composer-update-validation) |
| `composer_plugin_added` | A new plugin has no explicit permission or denial by name in `config.allow-plugins` | [PHP update validation](remediation-composer-logic.md#composer-update-validation) |
| `distribution_mismatch` | A newly introduced version’s lockfile entry differs from the entry published on Packagist | [PHP update validation](remediation-composer-logic.md#composer-update-validation) |
| `release_too_new` | A newly introduced version has not reached the project’s cooldown age | [Release cooldown](remediation-composer-logic.md#composer-cooldown) |

### Update execution {#update-execution-reasons}

These codes describe starting and running dependency-file updates and collecting their results.

| Code | Meaning | Details |
| --- | --- | --- |
| `update_job_limit` | The limit on dependency-file updates in one cycle was reached | [Update failures](remediation-troubleshooting.md#check-update-failure) |
| `update_input_limit` | Update input files exceed the size limit | [Container inputs](remediation-worker-logic.md#worker-inputs) |
| `update_job_failed` | Update execution failed | [Update failures](remediation-troubleshooting.md#check-update-failure) |
| `update_result_invalid` | The update result is invalid | [Result collection](remediation-worker-logic.md#worker-results) |
| `update_job_timed_out` | Update execution timed out | [Execution restrictions](remediation-worker-logic.md#worker-restrictions) |
| `distribution_lookup_failed` | Reading package information from a registry such as npm or PyPI failed | [Collateral change validation](remediation-node-python-logic.md#change-validation) |
| `update_input_invalid` | KestreLynx detected invalid target versions, file records, runtime configuration, or execution data for the work container while preparing or validating the update | [Container inputs](remediation-worker-logic.md#worker-inputs) |
| `update_job_input_rejected` | The program inside the work container rejected update input while checking execution instructions, input files, or other inputs | [Container inputs](remediation-worker-logic.md#worker-inputs) |
| `manifest_edit_required` | Dependency declarations in `package.json` or `pyproject.toml` require changes, such as version specifications that cannot be edited automatically | [Direct dependency declarations](remediation-node-python-logic.md#direct-dependencies) |
| `input_modified` | A settings file that should only be read was modified | [Collateral change validation](remediation-node-python-logic.md#change-validation) |
| `lockfile_inconsistent` | The lockfile is inconsistent with the project | [Manager update methods](remediation-package-logic.md#manager-update-methods) |
| `no_wheel_for_version` | The version has no wheel the target environment can use | [Manager update methods](remediation-package-logic.md#manager-update-methods) |
| `release_yanked` | The target release was yanked | [Collateral change validation](remediation-node-python-logic.md#change-validation) |
| `requirements_rewrite_unsupported` | The remediation update method cannot rewrite the requirements | [Manager update methods](remediation-package-logic.md#manager-update-methods) |
| `update_set_not_applied` | Another package being updated together with the target could not be updated | [Partial PR conditions](remediation-package-logic.md#partial-pr-selection) |
| `target_not_in_lockfile` | The target package is missing from the lockfile | [Manager update methods](remediation-package-logic.md#manager-update-methods) |
| `no_reresolve_trigger` | No direct dependency can be temporarily removed from `importers['.']` in `pnpm-lock.yaml` to make pnpm resolve dependency versions again | [Manager update methods](remediation-package-logic.md#manager-update-methods) |
| `pnpm12_removal_unsupported` | pnpm 12 releases before 12.10.0 cannot use the current update method | [Manager update methods](remediation-package-logic.md#manager-update-methods) |
| `update_step_failed` | A step during the update failed | [Manager update methods](remediation-package-logic.md#manager-update-methods) |
| `registry_check_limit` | The update reached its limit on registry lookups such as npm or PyPI requests | — |
| `update_package_limit` | The number of packages to update exceeds the limit | — |

### Post-update validation {#update-validation-reasons}

These codes describe whether output files and dependency changes stay within the permitted scope.

| Code | Meaning | Details |
| --- | --- | --- |
| `post_update_check_failed` | Post-update validation failed | [Collateral change validation](remediation-node-python-logic.md#change-validation) |
| `unexpected_files` | The update modified unexpected files | [Collateral change validation](remediation-node-python-logic.md#change-validation) |
| `release_age_violation` | A dependency release does not meet the project's minimum release age | [Collateral change validation](remediation-node-python-logic.md#change-validation) |
| `manifest_changed` | The update made unauthorized changes to a dependency declaration file such as `package.json` | [Collateral change validation](remediation-node-python-logic.md#change-validation) |
| `output_files_invalid` | Output files are invalid or unreadable | [Result collection](remediation-worker-logic.md#worker-results) |
| `lockfile_format_changed` | The update changed the lockfile format | [Collateral change validation](remediation-node-python-logic.md#change-validation) |
| `target_not_updated` | The updated version does not reach the version required by validation, such as the Maven Central release selected for Maven or Gradle | [Partial PR conditions](remediation-package-logic.md#partial-pr-selection) · [Overview of the hints](remediation-fix-hints.md#fix-hints) |
| `target_removed` | The target package disappeared after updating or became unreachable through dependencies | [Partial PR conditions](remediation-package-logic.md#partial-pr-selection) |
| `fix_condition_not_met` | The updated version does not satisfy the vulnerability's fix conditions | [Partial PR conditions](remediation-package-logic.md#partial-pr-selection) |
| `unexplained_dependency_diff` | A dependency change cannot be explained by the update, or a raised Go `go` line does not match updated module requirements | [Collateral change validation](remediation-node-python-logic.md#change-validation) · [Go update validation](remediation-go-logic.md#go-update-validation) |
| `distribution_mismatch` | A package differs from registry contents or pip resolution results, or the match cannot be confirmed | [Collateral change validation](remediation-node-python-logic.md#change-validation) |
| `resolved_source_changed` | A package's source changed | [Collateral change validation](remediation-node-python-logic.md#change-validation) |
| `post_update_lockfile_unstable` | Regenerating the lockfile changes its contents again | [Manager update methods](remediation-package-logic.md#manager-update-methods) |
| `drop_side_effect` | A dependency temporarily removed for re-resolution did not return to its original state | [Manager update methods](remediation-package-logic.md#manager-update-methods) |

When a Go update raises the `go` line, it must exactly match the highest Go version required by modules whose versions increased or that were added.
For example, if the highest requirement is Go `1.25.0`, an updated `go 1.23.0` does not match.

### Scan comparison {#update-scan-reasons}

These codes describe comparing dependency files before and after updating to check whether target findings were resolved.

| Code | Meaning | Details |
| --- | --- | --- |
| `source_scan_failed` | Scanning dependency files failed | [Comparison conditions](remediation-logic.md#comparison-conditions) |
| `source_target_not_detected_before` | The target vulnerability was not detected in dependency files before updating | [Comparison conditions](remediation-logic.md#comparison-conditions) |
| `source_target_not_analysed_after` | The target could not be analysed in dependency files after updating | [Comparison conditions](remediation-logic.md#comparison-conditions) |
| `source_target_still_detected` | The target vulnerability is still detected after updating | [Verification scope](remediation-logic.md#verification-scope) |
| `source_introduced_findings` | The dependency-file update was rejected for new findings, more records of vulnerable packages or more dependents using them, or disallowed dependency-path splits, merges, or similar changes | [Comparison conditions](remediation-logic.md#comparison-conditions) · [Rejected changes](remediation-reresolution-logic.md#dependent-reresolution-rules) |
| `source_introduced_kev` | The update was rejected because KEV-listed vulnerabilities were involved in new findings, more records of vulnerable packages or more dependents using them, or disallowed dependency-path splits, merges, or similar changes | [Comparison conditions](remediation-logic.md#comparison-conditions) · [Rejected changes](remediation-reresolution-logic.md#dependent-reresolution-rules) |
| `source_scan_incomplete` | The dependency-file scan was incomplete | [Comparison conditions](remediation-logic.md#comparison-conditions) |
| `update_verified` | Update-result checks and before-and-after dependency-file scans passed, confirming resolution of the adopted update targets' findings | [Verification scope](remediation-logic.md#verification-scope) |

Vulnerable-package record counts refer to records in the lockfile; growth in dependents refers to the number of dependency requirements on vulnerable versions.
For one old version splitting into multiple vulnerable new versions, or merged paths that prevent choosing one old version for comparison, see the diagrams in [Rejected changes](remediation-reresolution-logic.md#dependent-reresolution-rules).

Completed dependency-file verification does not confirm an application build or vulnerability resolution in an updated running image.

### Re-resolution through dependents {#update-reresolution-reasons}

These codes describe re-resolving dependencies while also updating packages that depend on the target.
In webhooks, check the per-package `language_items[].packages[].reason` together with the overall re-resolution reason in `language_items[].update.chain.reason`.

| Code | Meaning | Details |
| --- | --- | --- |
| `dependents_update_not_fixed` | Re-resolving dependent packages did not reach the fixed version this time | [Re-resolution through dependents](remediation-reresolution-logic.md#dependent-reresolution) |
| `no_resolution` | Re-resolution requesting the fixed version found no solution | [Re-resolution through dependents](remediation-reresolution-logic.md#dependent-reresolution) |
| `dependents_update_rejected` | The dependent update failed validation, or re-resolution stopped after three consecutive release-age waits | [Rejected changes](remediation-reresolution-logic.md#dependent-reresolution-rules) |
| `dependents_update_unsupported` | Dependent packages cannot be updated with the tool in use | [Re-resolution scope and limits](remediation-reresolution-logic.md#dependent-reresolution-limits) |
| `dependents_update_limit` | The dependent update stopped because of a limit, repeated deferral for the same limit, or failure to save a waiting record | [Re-resolution scope and limits](remediation-reresolution-logic.md#dependent-reresolution-limits) |
| `dependents_hold_back` | A dependent package constrains the target package's version | [Manager update methods](remediation-package-logic.md#manager-update-methods) · [Overview of the hints](remediation-fix-hints.md#fix-hints) |
| `release_too_new` | A version introduced by the update was published less than 72 hours ago | [Release-age waits and retries](remediation-reresolution-logic.md#dependent-reresolution-waits) |
| `chain_downgrade` | The update lowers a package version, or packages and versions before and after the update cannot be matched along dependency paths | [Rejected changes](remediation-reresolution-logic.md#dependent-reresolution-rules) |
| `chain_move_limit` | The number of packages changed by the update exceeds the limit | [Re-resolution scope and limits](remediation-reresolution-logic.md#dependent-reresolution-limits) |
| `chain_item_budget` | The update requires more work than one plan item is allowed | [Release-age waits and retries](remediation-reresolution-logic.md#dependent-reresolution-waits) |

The following conditions distinguish limits from failures to save waiting records for dependent updates.

| Cause | Trigger |
| --- | --- |
| Re-resolution limit | The number of dependent packages, required lookups, or other work exceeds a limit |
| Repeated deferral for the same limit | The same inputs are deferred for the same kind of processing limit in three consecutive cycles |
| Failure to save a waiting record | A waiting record required to defer processing to a later cycle cannot be saved |

Check `language_items[].update.chain.reason` and `language_items[].update.chain.detail` for the specific limit or stop reason, and `language_items[].packages[].detail` for a failure to save a waiting record.

Failures during re-resolution execution or retrieval can also use failure codes shared with ordinary updates.

## PR processing reasons {#pr-reasons}

PR processing reasons describe whether PRs can be created, reconciled, or replaced and why GitHub writes stopped.
The following codes distinguish processing limits, candidate or file changes, and relationships to existing PRs.

`dependency_update_not_verified` is used only on the card's `Action:` line and does not appear in webhook `pr_items[]`.

| Code | Meaning | Details |
| --- | --- | --- |
| `source_mapping_missing` | No source mapping edits the image tag for the target workload | [PR processing results by item](webhook-remediation-pr-reference.md#pr-item-fields) |
| `container_image_tag_unsupported` | The container was started with `docker run`, and no repository file declares its image tag | [PR processing results by item](webhook-remediation-pr-reference.md#pr-item-fields) |
| `pr_unit_unavailable` | A mapping exists, but the plan item is not included in a PR update target | [PR processing results by item](webhook-remediation-pr-reference.md#pr-item-fields) |
| `dependency_update_not_verified` | The dependency-file update has not yet been run, so its result has not been verified | [Language package updates through dependency files](slack-package-display.md#action-dependency-files) |
| `pr_limit` | The limit on PRs created per cycle, `new_prs_per_cycle`, was reached | [Missing PRs](remediation-troubleshooting.md#check-missing-pr) |
| `open_pr_limit` | The limit on open KestreLynx PRs across configured repositories, `open_prs`, was reached | [Missing PRs](remediation-troubleshooting.md#check-missing-pr) |
| `candidate_changed` | The same candidate tag pointed to different content during a pre-PR recheck or a Dockerfile newer-series check | [Newer series check](remediation-image-logic.md#newer-series-check) |
| `base_moved` | The base branch advanced during PR preparation | — |
| `github_rate_limited` | The GitHub rate limit was reached | — |
| `write_outcome_unknown` | The result of a GitHub write cannot be confirmed | [Write stops](remediation-pr-logic.md#write-stops) |
| `reconciliation_failed` | Reconciling existing PRs failed | [Existing PR matching](remediation-pr-logic.md#existing-pr-matching) |
| `repository_mismatch` | The repository differs from the PR processing record | [Write stops](remediation-pr-logic.md#write-stops) |
| `attempt_unsettled` | A previous PR creation result is not yet settled | [Existing PR matching](remediation-pr-logic.md#existing-pr-matching) |
| `branch_not_ours` | A branch with the same name exists and was not created by KestreLynx | [Write stops](remediation-pr-logic.md#write-stops) |
| `pull_request_not_as_created` | A defined code for a PR differing from its creation state, which current PR processing does not set | [Write stops](remediation-pr-logic.md#write-stops) |
| `github_refused` | GitHub refused the write | [Missing PRs](remediation-troubleshooting.md#check-missing-pr) |
| `github_error` | GitHub returned an error | — |
| `candidate_recheck_failed` | The candidate could not be rechecked before PR creation | — |
| `source_changed` | A file used to create the plan changed | — |
| `artifact_content_missing` | Updated file contents are no longer retained | — |
| `artifacts_unusable` | Updated files cannot be written to a PR as they are | — |
| `open_pr_not_inherited` | The new update proposal does not fix some findings fixed by an existing PR for the same file | [Replacing older PRs](remediation-pr-logic.md#pr-replacement) |
| `language_set_too_large` | Too many packages are updated to fit in the PR record | — |
| `update_already_proposed` | A PR already proposes the target update | [Existing PR matching](remediation-pr-logic.md#existing-pr-matching) |

The content compared when checking a candidate tag for changes depends on the processing stage.

| Processing stage | Content compared |
| --- | --- |
| PR preparation | Compares the candidate digest verified by the plan with the candidate digest retrieved again before PR creation |
| Dockerfile newer-series check | Compares content retrieved for the same candidate tag across running images, using the top-level digest and manifest digests for matching platforms |

## Storage reasons {#storage-reasons}

Storage reasons describe whether PR processing records in `prs.json` can be read and whether new records can be saved.
The following codes distinguish locks, write failures, record limits, and records that cannot be verified.

| Code | Meaning | Details |
| --- | --- | --- |
| `store_locked` | Another process has locked the PR processing records | [Record verification failures](remediation-troubleshooting.md#check-record-failure) |
| `storage_failed` | PR processing records could not be saved | [Record ordering](remediation-pr-logic.md#record-order) |
| `storage_full` | Space for new events cannot be made within the operation-event count limit in `prs.json` | [Write stops](remediation-pr-logic.md#write-stops) |
| `records_unverified` | Existing PR records could not be verified | [Record recovery](remediation-pr-logic.md#record-recovery) |
| `proposal_not_found` | The record of the PR proposing the target update could not be found | [Existing PR matching](remediation-pr-logic.md#existing-pr-matching) |

## Reasons for CI rebuilds and follow-up checks {#rebuild-reasons}

Rebuild reason codes explain why KestreLynx could not start the specified workflow or what problems are preventing rebuilds from starting.
In webhooks, check `rebuilds[].reason` for each target and `rebuild_problems[].reason` for problems preventing rebuilds from starting.

The “Meaning” column in each table gives the wording used for reasons in English notifications.
See [Rebuild status values](remediation-reason-codes.md#rebuild-status-values) for distinguishing start results from run results.

### Correcting workflow settings {#rebuild-workflow-reasons}

For automatic fix targets, KestreLynx checks for `workflow_dispatch`, the `no_cache` input, and `pull: true`, in that order, before sending a rebuild request.
If more than one is missing, only the first applicable reason appears in the notification and in the webhook's `rebuilds[].reason`.

For manual mappings, `rebuild_no_dispatch_trigger` appears when GitHub rejects the rebuild request because the workflow lacks `workflow_dispatch`.

The following table lists reasons related to workflow settings and how to correct them.

| Code | Meaning | Details |
| --- | --- | --- |
| `rebuild_no_dispatch_trigger` | ``the workflow has no `workflow_dispatch` trigger`` | Add `workflow_dispatch` to `on` in the target workflow |
| `rebuild_no_cache_input` | ``the workflow's `workflow_dispatch` does not declare the `no_cache` input`` | Declare `no_cache` under `on.workflow_dispatch.inputs` and omit `type` or set it to `boolean` or `string` |
| `rebuild_no_base_pull` | ``the build step of the workflow has no `pull: true` `` | Add `pull: true` to `with` in the `docker/build-push-action` build step |
| `rebuild_unexpected_input` | ``the workflow's `workflow_dispatch` does not declare an input the request carries`` | Check the `on.workflow_dispatch.inputs.no_cache` declaration in the workflow on `base_branch` |
| `rebuild_required_input` | ``the workflow's `workflow_dispatch` has a required input the request does not carry`` | Review the required inputs so that the workflow can start without inputs |

GitHub validates inputs against the workflow declarations on the branch specified by `base_branch`.
KestreLynx also checks the `no_cache` declaration in the workflow at the `base_branch` commit used for the remediation plan.

To start the workflow with `workflow_dispatch`, the workflow file must also be present on the default branch.
See [Allowing builds without the cache](remediation-setup-rebuild.md#configure-rebuild-no-cache) for an example of configuring `no_cache`.

### Checking the token and target {#rebuild-access-reasons}

The following reasons apply when GitHub does not accept the token or the specified workflow or branch is unavailable.

| Code | Meaning | Details |
| --- | --- | --- |
| `rebuild_token_rejected` | `GitHub did not accept the token` | Check the configuration and expiration date of the token used for the target repository owner |
| `rebuild_forbidden` | `the token is not allowed to start workflows (it needs read and write access to Actions)` | Set the Actions permission for the target repository to Read and write |
| `rebuild_workflow_not_found` | `the workflow file was not found on the default branch, or the token cannot see the repository` | Check the file name under `.github/workflows/` on the default branch, the `rebuild_workflow` setting, and which repositories the token can access |
| `rebuild_ref_not_found` | ``the branch named by `base_branch` was not found`` | Set `base_branch` in the mapping to the name of a branch in the target repository |

The token also needs read access to Contents in the target repository.
See [Preparing GitHub access](remediation-setup.md#prepare-github-access) for GitHub App registration and token permissions and [Specifying the workflow in the Dockerfile mapping](remediation-setup-rebuild.md#map-rebuild-workflow) for a mapping example.

### Requests GitHub did not accept {#rebuild-refusal-reasons}

If GitHub refuses a rebuild request for one of the following reasons, KestreLynx tries to start the workflow again in the next cycle if the target remains eligible.

| Code | Meaning | Details |
| --- | --- | --- |
| `rebuild_rejected` | `GitHub did not accept the request` | Check GitHub's response in `rebuilds[].detail` or the logs from the same cycle |
| `rebuild_rate_limited` | `GitHub's rate limit was reached` | Check the start result in a cycle after the rate limit is lifted |

### Reconsidering whether to start a rebuild in the next cycle {#rebuild-recheck-reasons}

If KestreLynx did not start the workflow because it could not verify the branch or workflow for one of the following reasons, it makes the decision again when preparing the next cycle's remediation plan.

| Code | Meaning | Details |
| --- | --- | --- |
| `rebuild_commits_differ` | `the Dockerfiles this workflow builds were read at different commits` | Check the remediation plan after updates to the branch settle down |
| `rebuild_head_moved` | `the branch was updated after the fix plan was made` | Check the next cycle's remediation plan based on the updated branch |
| `rebuild_head_unconfirmed` | `the latest commit of the branch could not be read` | Check the branch name in `base_branch`, the token's read permissions, and connectivity to GitHub |
| `rebuild_workflow_unread` | `the workflow file could not be read` | Check `rebuilds[].detail` for the reason retrieval failed, then check read access to Contents and connectivity to GitHub |

`rebuild_workflow_unread` means that file retrieval failed while KestreLynx was checking whether it could pass `no_cache` for an OS package upgrade.
If the file is readable but does not declare `no_cache`, KestreLynx requests a rebuild without inputs.

### Rebuilds deferred to the next cycle {#rebuild-deferred-reasons}

When KestreLynx cannot send a rebuild request and defers it to the next cycle, the webhook field `rebuilds[].status` contains `deferred`.
Slack and email notifications omit the CI line for the deferred workflow.

The following table lists the reasons for deferral and where to check.

| Code | Meaning | Details |
| --- | --- | --- |
| `rebuild_cycle_limit` | `the number of rebuilds started at one time was reached` | KestreLynx sends at most five rebuild requests per cycle, so check the results in the next or a later cycle |
| `rebuild_not_sent` | `the request could not be sent` | Check `detail` or the logs from the same cycle for processing timeouts, GitHub rate limits, failures to save records, or similar problems |

If `rebuild_problems[].reason` contains `rebuild_not_sent`, KestreLynx could not complete the preparations needed to start a rebuild, so check the logs from the same cycle.

### Checking the plan and rebuild request records {#rebuild-storage-reasons}

The following reasons explain why CI rebuilds have stopped because the remediation plan or rebuild request records are unavailable.

| Code | Meaning | Details |
| --- | --- | --- |
| `rebuild_records_unreadable` | `the records of earlier rebuild requests cannot be read` | Check read permissions on `rebuilds.json` and whether another instance of KestreLynx is running with the same storage directory |
| `rebuild_records_unsaved` | `the records of rebuild requests cannot be saved` | Check write permissions and free space in the directory containing `rebuilds.json` |
| `rebuild_plan_unsaved` | `the fix plan could not be saved` | Check write permissions and free space in the directory containing `plan.json` |

The storage directory is specified by `remediation.storage_dir`.
Losing rebuild request records can cause KestreLynx to start the workflow again for the same request, so check the GitHub Actions run history before deleting records.

See [Stored files](remediation-pr-logic.md#stored-records) for file locations and [Collecting diagnostics](remediation-troubleshooting.md#collect-diagnostics) for information to gather during investigation.

### Checking runs in GitHub Actions {#rebuild-unknown-reasons}

If KestreLynx sends a rebuild request but cannot confirm whether GitHub accepted it, it does not automatically start the workflow again for the same request.

The following table gives the reason code and where to check.

| Code | Meaning | Details |
| --- | --- | --- |
| `rebuild_outcome_unknown` | `whether the workflow started is not known` | Check GitHub Actions for a run matching the workflow name, branch, and request time |

You can find the request time in the webhook field `rebuilds[].requested_at` or in `rebuilds.json`.
Check whether a run exists before deciding whether to rebuild manually.

KestreLynx also checks the running images when it is unknown whether the workflow started.
See [Workflow start and follow-up results](remediation-update-results.md#workflow-results) for how to read the check results.

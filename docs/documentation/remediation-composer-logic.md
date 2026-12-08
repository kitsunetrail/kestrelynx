---
title: PHP updates
description: "For PHP dependencies, KestreLynx matches installed.json findings to composer.lock, checks releases against Packagist, and compares scans before proposing a PR."
---

# PHP updates

KestreLynx proposes PRs that update only `composer.lock` to fix vulnerabilities found in PHP dependencies in running images.
To apply an update, install the dependencies using the updated `composer.lock`, rebuild the image, and deploy it.

1. Match [findings in the running image](#composer-package-selection) to names and versions in `composer.lock`.
2. Determine the [PHP version for dependency resolution](#composer-php-version) and [scan candidate versions](#composer-target-versions) to select a target version.
3. Check the [release cooldown](#composer-cooldown) and [update the targets together](#composer-worker-settings) using the [Composer work image](#composer-runtime-selection).
4. [Check the proposed lockfile changes and the findings before and after the update](#composer-update-validation) and propose a PR for changes that pass.

For terms used on this page, see [Terms](index.md#terms).

## PHP candidate selection {#composer-package-selection}

KestreLynx considers `fixed` findings with fixed-version information that Trivy reports as `composer-vendor` from `composer/installed.json` under the running image’s `config.vendor-dir` (by default, `vendor/composer/installed.json`).
It matches those findings against the repository’s `composer.lock` when the scan identified the image it examined as the running image.

| Input | Handling |
| --- | --- |
| `packages` and `packages-dev` in `composer.lock` | Match the name and running version against both lists and require manual handling with `not_found_in_source` if neither matches |
| `source` and `dist` in `composer.lock` | Require manual handling with `composer_package_not_from_packagist` for a branch version such as `dev-main` or a URL or reference that differs from Packagist’s record for that name and version, including a fork, custom mirror, or old URL |
| `require`, `conflict`, `replace`, and `provide` on Packagist | Require manual handling with `composer_release_unverifiable` if these declarations differ even when the URLs and references match |
| Findings for the same name and version reported from different `installed.json` files in one image | A PR is possible, with a note in the notification and PR body that it is unclear which copy the update fixes |

Even when a finding matches the lockfile, the following project inputs require manual handling with the corresponding reason code.

| Input requiring manual handling | Reason code |
| --- | --- |
| The repository’s vendor directory contains `composer/installed.json` or the target package’s directory | `composer_vendor_in_repository` |
| The target has a type other than `library`, `metapackage`, `composer-plugin`, or `project`, or it matches `extra.installer-paths` | `composer_install_location_unknown` |
| In `extra.merge-plugin`, `require` has entries, an `include` pattern matches a file, or KestreLynx cannot read the settings or determine within the search limits whether any file matches an `include` pattern | `composer_plugin_changes_dependencies` |
| The `content-hash` computed using Composer’s algorithm differs from the lockfile value | `composer_lock_out_of_date` |
| KestreLynx cannot reproduce `content-hash` to confirm that the lockfile matches `composer.json` | `composer_lock_unverifiable` |
| A Composer 1 lockfile, nonempty `aliases`, or `config.lock` set to `false` | `unsupported_lockfile` |
| `config.platform` or the lockfile’s `platform-overrides` specifies more than the PHP version | `composer_platform_unsupported` |
| `repositories` disables Packagist | `unsupported_source_settings` |
| A [setting the Composer work image cannot reproduce](#composer-cooldown), such as `config.policy.abandoned.block` set to `true` | `composer_policy_unsupported` |

KestreLynx treats packages named in `require` or `require-dev` in `composer.json` as direct dependencies and other packages as transitive dependencies.
For the required files, see [PHP dependency files](remediation-dependency-formats.md#composer-inputs).

### Target package versions {#composer-target-versions}

KestreLynx selects a fix in the same series as the running version.
Versions from 1.0 onward use the major version (`2.8.0` is in the `2` series), and 0.x versions use the major and minor versions (`0.3.2` is in the `0.3` series).

1. Find stable releases on Packagist newer than the running version and exclude versions covered by vulnerability reports or flagged as malware.
2. Filter candidates in the running series by the project’s `composer.json` requirements, the versions and requirements of unchanged packages outside the targets, the PHP version for resolution, and `extra.symfony.require` for applicable Symfony packages.
3. Scan lockfiles containing only that package with Trivy, confirm that the running version reproduces the target findings, and select the lowest candidate with no findings.
4. If the selected version of one target does not meet a requirement of another target’s new version, select a higher candidate that meets the requirement if one is available.
5. If a `conflict` applies between selected versions, leave the target that declares the `conflict` for manual handling.

When KestreLynx finds a fix outside the automatic update conditions, `language_items[].packages[].detail` in the webhook gives the fixed version and the specific condition blocking the update.

| Condition preventing target selection | Reason code |
| --- | --- |
| The fix is outside the requirements in `composer.json` or `extra.symfony.require` | `composer_fix_outside_requirement` |
| The fix conflicts with another package’s version or requirements | `composer_fix_conflicts_with_package` |
| The project’s PHP version does not meet the requirement, or KestreLynx cannot determine whether a newly required PHP feature such as `php-64bit` is available | `composer_fix_php_unsatisfied` |
| No version in the running series qualifies and a newer series contains a fix | `composer_fix_in_other_series` |
| No fix was found among the versions checked | `composer_fix_not_found` |
| The search is inconclusive, for example because it reached the candidate limit or the scan could not reproduce the target findings at the running version | `composer_fix_search_incomplete` |

## PHP version for dependency resolution {#composer-php-version}

1. Read `config.platform.php` from `composer.json`.
2. If it is absent, read `platform-overrides.php` from `composer.lock`.
3. If both are absent, use the `PHP_VERSION` environment variable from running images with findings matched to the lockfile.

If these sources do not establish a PHP version or the version conflicts with a setting or requirement, KestreLynx leaves the update for manual handling with the corresponding reason code.

| Version check | Reason code |
| --- | --- |
| The version in `config.platform.php` is missing from the lockfile or differs from the recorded version | `composer_lock_out_of_date` |
| The version cannot be identified or differs between the images consulted | `php_version_unknown` |
| The selected version does not meet the PHP requirements of `composer.json` or a locked package | `php_version_mismatch` |

## Composer work image {#composer-runtime-selection}

KestreLynx uses the official `composer` image for the Composer 2 version recorded in the `composer2` row of the [runtime table](remediation-reference.md#supported-runtimes) in use.
If it cannot select an image tested on the execution platform, it requires manual handling with `composer_runtime_unavailable`.

The selected Composer version can differ from the one that wrote the lockfile, so `plugin-api-version` may change.
The work image’s PHP version is not used to resolve the project’s dependencies.

## PHP execution settings {#composer-worker-settings}

The work container receives the repository’s `composer.lock` and a `composer.json` written by KestreLynx.
Composer resolves dependencies from Packagist without running project or package scripts or plugins.

| Handling in the work container’s `composer.json` | Fields |
| --- | --- |
| Copied from the project | `name`, `version`, `require`, `require-dev`, `conflict`, `replace`, `provide`, `minimum-stability`, and `prefer-stable` |
| Set by KestreLynx | `config.platform.php` for resolution and `config.policy.cooldown.period` when the period is positive |
| Omitted | `repositories`, `scripts`, `extra`, and other `config` settings, among others |

When the project leaves Packagist enabled and specifies at least one source in `repositories`, KestreLynx updates packages from Packagist if their lockfile entries match Packagist.
In that case, adding a new package name to the lockfile requires manual handling.

Composer runs the following command once with each target’s name and version.
The update leaves the project’s `composer.json` unchanged and does not use [re-resolution through dependent packages](remediation-reresolution-logic.md).

```text
composer update <name>:<target-version> ... --with-dependencies --minimal-changes --no-install --no-scripts --no-plugins --no-interaction --no-audit --no-progress --ignore-platform-req=ext-*
```

| Environment variable | Value |
| --- | --- |
| `PATH` | `/usr/local/bin:/usr/bin:/bin` |
| `COMPOSER_HOME` | Empty configuration directory in temporary storage |
| `COMPOSER_CACHE_DIR` | Empty cache directory in temporary storage |
| `COMPOSER_ROOT_VERSION` | `dev-main` |
| `COMPOSER_NO_INTERACTION` | `1` |

The root filesystem is read-only on both Docker and Kubernetes.
See [Runtime restrictions](remediation-worker-logic.md#worker-restrictions) and [Downloads by work containers](outbound-communication.md#dependency-workers).

### Release cooldown {#composer-cooldown}

KestreLynx reads `config.policy.cooldown.period` from the repository’s `composer.json`.
It does not read the user’s environment variables or global settings.

| Setting or publication time | Handling |
| --- | --- |
| `cooldown.block` is `false` or `cooldown.ignore` names the target | Enforce the specified period without copying the exception |
| `config.policy.abandoned.block` is `true` or the project sets a custom policy | Require manual handling with `composer_policy_unsupported` for a setting the update cannot reproduce |
| A target version or a version introduced by the update has been on Packagist for less than the specified period | Defer the entire lockfile with `release_too_new` and retry once all versions have reached the required age |

## PHP update validation {#composer-update-validation}

### Lockfile assembly for the PR {#composer-lock-assembly}

KestreLynx assembles the PR’s `composer.lock` from the original lockfile and the work container’s result, using the source shown for each part.

| Part of `composer.lock` | Contents in the PR |
| --- | --- |
| Packages updated or added | Entries returned by the work container that match the published Packagist entries for those names and versions |
| Packages removed | Omit entries that have dropped out of the targets’ dependencies |
| Packages at unchanged versions | Original entries |
| `plugin-api-version` | Original value or the value written by the Composer version used |
| Other non-package fields, including `content-hash` and `platform-overrides` | Original lockfile contents |

### Acceptance conditions {#composer-checks}

The assembled lockfile must pass the following checks before KestreLynx uses it in a PR.

| Check | Acceptance condition |
| --- | --- |
| Files and target versions | Only `composer.lock` changed and every target moved to its specified version |
| Scope | Changes are limited to targets and their dependencies before or after the update, with no changes to other direct dependencies and no downgrades |
| Packagist | Original versions changed or removed come from Packagist, and each entire updated or added entry matches the published entry for that name and version |
| Requirements and conflicts between packages | All requirements that can be evaluated are met, no conflict that can be evaluated applies, and the update adds no requirement or conflict that cannot be evaluated |
| Newly introduced versions | Each is stable, has no applicable Packagist vulnerability report or malware flag, and has reached the configured cooldown age |
| PHP and Composer | The project’s PHP version and the selected Composer version and its plugin and runtime API versions meet the new releases’ requirements |
| Newly introduced Composer plugins | `config.allow-plugins` explicitly allows or denies each plugin by name, otherwise the reason is `composer_plugin_added` |

KestreLynx does not check PHP extension (`ext-*`) or library (`lib-*`) requirements.
The PR body lists names that were not required before the update.

### Before-and-after scans {#composer-scans}

1. From the original and proposed lockfiles, copy only the names and versions in `packages` and `packages-dev` into scan lockfiles, omitting branches and other development versions.
2. Pass both lockfiles to Trivy under the same conditions and confirm that each scan reports all packages copied into its lockfile.
3. Compare findings by package name, version, and vulnerability ID and confirm that the target findings were present before the update, the targeted vulnerabilities are gone afterward, and no new findings appeared.

Updating other targets can remove or change the version of a package left for manual handling because no target version could be selected.
KestreLynx counts that package as fixed by the PR only if all its target findings appeared in the original lockfile scan and none remain in the updated lockfile scan.

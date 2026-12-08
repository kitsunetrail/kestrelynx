---
description: "KestreLynx selects PHP package versions with Packagist and Trivy, then updates only composer.lock. We verified installation and scanned the rebuilt images."
---

# PHP remediation pull request development

- **Status:** Implemented (verified PR creation in a validation repository, installation using `composer.lock` on the PR branches, scans of the rebuilt images, and updates in Kubernetes worker Pods)
- **Started:** December 6, 2026
- **Last updated:** December 7, 2026

## Purpose

Create remediation PRs that update only `composer.lock` in the mapped repository to fix vulnerabilities that Trivy finds in Composer packages in running images.

For supported inputs, see [PHP dependency files](../documentation/remediation-dependency-formats.md#composer-inputs). For the update rules, see [PHP updates](../documentation/remediation-composer-logic.md).

## Approach

- Match findings for packages installed in the running image against `composer.lock` by name and running version
- Select target versions using Packagist records and Trivy scans of each candidate version, and check requirements between targets
- Keep the project’s `composer.json` out of the work container and run Composer with a `composer.json` written by KestreLynx
- Rebuild `composer.lock` from the original lockfile and the returned changes, then check the dependency requirements and compare findings before and after the update

## Decisions

### Eligible findings

Remediation PRs cover `composer-vendor` findings that Trivy reports from `composer/installed.json` in the running image’s dependency directory. Each finding must have `fixed` status and fixed-version information.

| Selection condition | Why it matters |
|---|---|
| The package name and running version in the finding appear in the repository’s `composer.lock` | This ties a package actually installed in the image to its lockfile entry |
| The original entry’s URLs, references, and dependency declarations match the Packagist record for the same name and version | Matching on name and version alone could replace a package from another source with the Packagist distribution |

For the basis of the source check, see the [comparison of public application lockfiles with Packagist](#premise-results).

### Updating versions

KestreLynx selects the lowest candidate with no findings for each target, then adjusts the target versions to meet each other’s requirements and updates them together.

1. Reproduce the target findings at the running version
2. Use Packagist records to select stable candidates in the same series that meet the project’s requirements, work with unchanged packages and the project’s PHP version, and have no applicable vulnerability report or malware flag
3. Scan the candidates with Trivy and select the lowest version with no findings
4. Use Packagist records to adjust the [target versions](../documentation/remediation-composer-logic.md#composer-target-versions) to meet each other’s requirements
5. Run `composer update` once with the names and versions of the targets that can be updated together

Independently selected versions can fail to resolve together, so KestreLynx checks requirements between targets before running the update. See the [comparison of target selection methods](#premise-results).

Once the target versions are selected, KestreLynx applies the project’s [release cooldown](../documentation/remediation-composer-logic.md#composer-cooldown) to the combined update as follows.

- The specified period applies to both target versions and dependency versions introduced by the update
- If any of those versions has been on Packagist for less than the specified period, KestreLynx defers the entire lockfile update

### Keeping the project’s `composer.json` out of the update

KestreLynx copies the fields needed for dependency resolution from the project’s `composer.json` and writes a work `composer.json` that uses the project’s PHP version.

| Handling | Fields |
|---|---|
| Copy from the project | Project name and version, dependency declarations (`require`, `require-dev`, `conflict`, `replace`, and `provide`), and stability settings (`minimum-stability` and `prefer-stable`) |
| Set in the work file | `config` contains only the PHP version for resolution and the cooldown period if the project specifies a positive value |
| Omit | `repositories`, `scripts`, and `extra` |

Omitting the project’s source settings keeps Packagist as the only source while preserving the project’s dependency requirements.

KestreLynx checks these sources in the following order when choosing the PHP version for dependency resolution.

1. Read `config.platform.php` from `composer.json`
2. If it is absent, read `platform-overrides.php` from the lockfile
3. If neither specifies a version, use `PHP_VERSION` from the running image whose findings matched the lockfile

For updates using the work file, see the [comparison with the project’s `composer.json`](#premise-results).

### Worker containers

KestreLynx uses a single official `composer` image from [the runtime table](../documentation/remediation-reference.md#supported-runtimes) regardless of which Composer version wrote the original lockfile.

- PHP and Composer versions for the update
    - Passing the PHP version for resolution through `config.platform.php` allows the work image and the project to use different PHP series
    - Use a Composer version that supports `--minimal-changes` to limit dependency changes during targeted updates and can exclude versions covered by vulnerability reports during resolution
- Because `plugin-api-version` can change across Composer versions, KestreLynx accepts the original value or the value written by the Composer version used for the update
- Execution limits in the work container
    - The root filesystem is read-only on both Docker and Kubernetes
    - Composer only needs to resolve dependencies and write the lockfile, so it skips package installation and does not run project or package scripts or plugins

For the lockfile written by the work container, see the [checks with older Composer versions](#premise-results).

### Checking the returned results

KestreLynx rebuilds the PR’s `composer.lock` from the original lockfile, using only the checked parts of the lockfile returned by the work container.

| Source | What goes into the PR |
|---|---|
| Original lockfile | Entries at unchanged versions and fields such as the `content-hash` for the project’s `composer.json` and `platform-overrides` |
| Returned lockfile | For each updated or added version, KestreLynx checks the entire entry against Packagist before using it |
| Original lockfile or the Composer version used for the update | Either value of `plugin-api-version` is accepted |

Composer can rewrite fields even when a package version stays the same, so KestreLynx keeps the original entry in that case. For the basis of the check on updated and added entries, see the [comparison of Composer’s output with Packagist](#premise-results).

KestreLynx runs the checks in this order to decide whether to use the assembled lockfile in the PR.

| Order | What to check | If the check fails |
|---|---|---|
| 1 | Only `composer.lock` changed, the PHP version in the returned lockfile matches the version used for resolution, and `plugin-api-version` is either the original value or the value written by the Composer version used | Reject the result |
| 2 | Each target reached its selected version, no package was downgraded, and no direct dependency outside the targets changed | Reject the result |
| 3 | Original versions changed or removed come from Packagist, and each updated or added entry matches the full entry published on Packagist | Reject the result |
| 4 | Changes stay within the targets and their dependencies, all requirements that can be evaluated are met, no conflict that can be evaluated applies, and the update adds no requirement or conflict that cannot be evaluated | Reject the result |
| 5 | Each newly introduced version is stable, has no applicable vulnerability report or malware flag, meets the release cooldown, and accepts the PHP and Composer versions used | Defer the update until the cooldown expires or reject the result for any other mismatch |
| 6 | Trivy detects every package copied into the scan lockfiles, the target findings present before the update disappear, and no new findings appear | Reject the result |

For the final check, KestreLynx compares the Trivy findings before and after the update as follows.

- For each of the original and rebuilt lockfiles, copy only the names and versions in `packages` and `packages-dev` into a scan lockfile
- Omit branches and other development versions and [compare findings before and after the update under the same conditions](../documentation/remediation-composer-logic.md#composer-update-validation)

### Remaining limitations

Check runtime requirements in the application image and leave an update for manual handling when the lockfile alone cannot determine its source or version.

| Limitation | What happens | Mitigation |
|---|---|---|
| KestreLynx does not check PHP extension and library requirements | An update in the work container can succeed even if the application image lacks a required extension or library | Run `composer check-platform-reqs` in the rebuilt image and add `--no-dev` for a live deployment |
| `repositories` specifies a custom source | Packagist alone cannot establish which source would supply a new package name | Update only existing packages that match Packagist and require manual handling for new names or when Packagist is disabled |
| The fixed version is outside the requirements in `composer.json` | The package cannot reach a fixed version under the original requirements | Check why each package was left for manual handling and decide whether to change the requirements |

## Verification method

We use the following methods to verify each part of the update, from selecting target versions to running KestreLynx again after PR creation.

| What we check | Method |
| --- | --- |
| Does KestreLynx compare versions and requirements, compute `content-hash`, and assemble and validate the PR’s lockfile correctly? | Unit tests |
| Does the work `composer.json` give the same update result? | Compare exit codes and lockfiles with those from updates using each public application’s `composer.json` |
| Can Composer resolve the selected target versions together? | Run Composer with two sets of target versions, one selected independently for each target and the other selected using Packagist records so the targets meet each other’s requirements |
| Does the planned update pass validation and scans? | Run integration tests in Docker work containers and k3d worker Pods |
| Does the assembled lockfile work with the project’s `composer.json`? | Run `composer validate --no-check-publish` and `composer install --dry-run` on lockfiles from public applications |
| Do the PR changes clear the findings from the running image? | Rebuild the image from the PR branch and scan it |
| Does the next run avoid repeating the update when a PR already exists? | Check the next run |

### Test environment

We use the following two applications from the validation repository to verify the PRs.

| Application | Dependency relationships reproduced |
| --- | --- |
| phpapp | guzzlehttp/guzzle 7.4.0 and its dependency guzzlehttp/psr7 2.1.0, plus laminas/laminas-diactoros 2.8.0 and twig/twig v2.15.0 |
| phpcool | laminas/laminas-diactoros 2.8.0 with `config.platform.php` set to 8.1.0 and a 3-day cooldown |

We use the following environments to check the design assumptions, run the integration tests, and verify PRs for these applications.

- For the December 6, 2026 checks of the design assumptions, use `composer.json` and `composer.lock` from public applications, Composer 2.11.3 and PHP 8.5.13 from the official `composer` image, and Trivy 0.77.0
- For the December 7 integration tests, use the official amd64 `composer` image with Composer 2.11.3 on local Docker and Kubernetes (k3d)
- To verify the PRs, start KestreLynx on local Docker and use the 2 applications in the validation repository
- Use the official `php` image with PHP 8.1 for phpapp’s running image

### Design assumptions {#premise-methods}

We use dependency files from public applications to check the assumptions behind matching findings, selecting updates, and assembling the PR’s lockfile.

| What we check | Method |
|---|---|
| Whether original entries match Packagist | Compare the `source` reference and the `require`, `conflict`, and `provide` declarations for stable releases with the Packagist record for the same name and version |
| Whether target versions resolve together | Run updates with the lowest version that clears the Trivy findings for each target, then with target versions adjusted to meet each other’s requirements using Packagist records |
| Whether the work `composer.json` gives the same update result | Run the same single-package updates with the work and project files and compare exit codes and the lockfiles from successful updates |
| Whether older Composer versions can read the work container’s lockfile | Write the lockfile with a version that supports `--minimal-changes` (introduced in 2.7) and exclusion of versions covered by vulnerability reports (introduced in 2.9), then validate it and run a dry-run install with older versions |
| Which parts of the returned lockfile can be used | Compare entries at unchanged versions with the original lockfile and compare updated and added entries with the corresponding Packagist records as JSON values |

### Unit tests

- Check that version and requirement comparisons on about 8,000 inputs match the results from `composer/semver` in the official `composer` image
- Check that `content-hash` matches Composer’s value for `composer.json` files from 13 public applications and for 105 inputs that exercise PHP’s `json_encode` output formats
- Check that the PR’s lockfile preserves the original bytes of entries at unchanged versions and does not copy other parts of the lockfile returned by the work container
- Check that KestreLynx accepts no update with out-of-scope changes, downgrades, entries that differ from Packagist, unmet requirements, combinations covered by a `conflict`, versions covered by vulnerability reports or flagged as malware, or versions still within the cooldown

### Integration tests

- On Docker, run a single-package update, 3 cases with targets that cannot be resolved, and a combined update of 2 packages
- On Docker and k3d, run an update of laminas/laminas-diactoros in a small project from planning through validation and before-and-after scans

### Lockfiles from public applications

- On December 7, use a Docker work container and the live Packagist service to check findings of all severities in lockfiles from 6 applications, validate the updates, and run before-and-after scans with Trivy 0.77.0 without creating PRs
- Validate each assembled lockfile with the project’s `composer.json` and compare entries at unchanged versions with the original lockfile byte for byte

### PR

- For both PRs, check the diffs and the resolved, remaining, and introduced findings from Trivy 0.77.0 scans at severity MEDIUM or higher
- On each PR branch, run `composer validate --no-check-publish` and `composer install` and check `composer.lock` after installation
- Run `composer check-platform-reqs --no-dev` in the rebuilt application images and scan them with Trivy to check the findings
- Check whether the next run matches each existing PR and whether it repeats the lockfile update

## Verification results

### Design assumptions {#premise-results}

Across 2,288 stable-version entries in 13 lockfiles from public applications, the `source` references and the `require`, `conflict`, and `provide` declarations matched Packagist.

When we independently selected the lowest version that cleared the Trivy findings for each target and updated those targets together, Composer failed in 4 of 7 applications. The following conditions blocked updates with targets chosen this way.

| What blocked the update | What we observed |
|---|---|
| Packagist vulnerability reports | In 6 of 80 single-package updates, the version that cleared the Trivy findings was still covered by a report |
| Requirements between targets | A selected version did not meet another target’s requirements |
| Packages whose versions would stay unchanged | A target’s new version required a higher version of such a package or declared a `conflict` that applied to it |
| PHP version | The PHP version was too low for the target’s new version |

After we accounted for these constraints when selecting target versions, all 6 applications updated in one run each, covering 48 target packages in total.

Across 7 applications with findings, each of the 80 single-package updates returned the same exit code with the work and project `composer.json` files.
For the 54 successful updates, the lockfiles matched byte for byte apart from the `content-hash` that ties each lockfile to its `composer.json`.

On December 6, 2026, Composer 2.2, 2.6, and 2.9 each ran `composer validate` and `composer install --dry-run --ignore-platform-reqs` on a lockfile written by Composer 2.11.3 without reporting a lockfile warning.

To check which entries to use in the PR, we compared Composer’s output with the original lockfile and with Packagist records.

- When Composer 2.11.3 updated a lockfile written before Composer 2.11, it added `published-time` to 71 entries whose versions stayed the same in one application
- For all 341 entries written by Composer 2.11.3 (67 distinct name and version pairs), removing `version_normalized` and empty fields from the corresponding Packagist record and adding `notification-url` gave the same JSON value as the lockfile entry, apart from the order of `keywords`

### Integration tests

- On Docker, the single-package update and the combined update of 2 packages in one run passed, and all 3 updates with unresolvable targets failed and left the lockfile unchanged
- On Docker, the update of laminas/laminas-diactoros from 2.8.0 to 2.18.1 passed from planning through validation and before-and-after scans
- The same update passed validation and before-and-after scans in a k3d worker Pod

### Lockfiles from public applications

For each public application’s lockfile, we counted the targets updated and those left for manual handling, then checked for new findings after the update.

| Application | Targets updated | Targets left for manual handling with a reason | New findings after the update |
| --- | --- | --- | --- |
| BookStack | 4 packages | 0 packages | 0 |
| Snipe-IT | 5 packages | 0 packages | 0 |
| Leantime | 12 packages | 2 packages | 0 |
| Monica | 20 packages | 8 packages | 0 |
| wallabag | 2 packages | 24 packages | 0 |
| Nextcloud 3rdparty | 4 packages | 1 package | 0 |

For the applications that updated successfully, we also checked whether the assembled lockfile worked with the original project and preserved entries at unchanged versions.

- For all 6 applications, `composer validate --no-check-publish` and `composer install --dry-run` succeeded with the assembled lockfile and the project’s `composer.json`
- Entries at unchanged versions matched the original lockfile byte for byte

For most wallabag targets left for manual handling, the fixed version fell outside the requirements in `composer.json` or `extra.symfony.require` (the `4.4` series).

### PR

On December 7, 2026, KestreLynx created two [remediation PRs](../documentation/remediation-pr-results.md#composer-pull-requests) in the validation repository. Each changed only `composer.lock`.

| PR | Application | Main changes | Findings before and after the update (resolved/remaining/introduced) |
| --- | --- | --- | --- |
| #56 | phpapp | guzzlehttp/guzzle 7.4.0 → 7.15.2, guzzlehttp/psr7 2.1.0 → 2.13.0 (transitive dependency), and laminas/laminas-diactoros 2.8.0 → 2.18.1 | 22/17/0 |
| #57 | phpcool | laminas/laminas-diactoros 2.8.0 → 2.18.1 | 2/0/0 |

For each PR, we examined how the application’s settings and dependencies accounted for the changes and the remaining findings.

- phpapp had no `config.platform` setting in `composer.json`, so Composer resolved its dependencies using `PHP_VERSION` (8.1.34) from the running image
- twig/twig v2.15.0 remained for manual handling because the fixed version fell outside the `^2.15` requirement (`composer_fix_outside_requirement`), and all 17 remaining findings were for twig/twig
- Besides updating the targets in phpapp, Composer updated guzzlehttp/promises from 1.5.3 to 2.6.2 and added symfony/polyfill-php80 v1.43.0
- phpcool resolved its dependencies with `config.platform.php` set to 8.1.0 and had a cooldown period of 3 days

We verified the updates by installing dependencies from both PR branches and rebuilding the application images.

- On both PR branches, `composer validate --no-check-publish` and `composer install` succeeded and installation left `composer.lock` unchanged
- `composer check-platform-reqs --no-dev` succeeded in the application images rebuilt from both branches
- Trivy scans of the rebuilt images showed that the findings for all 3 target packages in phpapp had disappeared, leaving only twig/twig findings, and that phpcool had no remaining findings

On the next run, both applications matched their existing PRs and KestreLynx neither created a new PR nor repeated the `composer.lock` update.

## Unverified areas and next steps

- Verify work container execution on arm64
- Deploy KestreLynx to the test hosts and check startup and scans of existing targets
- Support updates that require changing requirements in `composer.json` or updating dependent packages and resolving again

## Update history

### December 7, 2026

- Design and implementation
- Verification on Docker and Kubernetes

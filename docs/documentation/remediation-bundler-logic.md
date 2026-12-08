---
title: Ruby updates
description: "For Ruby, KestreLynx identifies application gems by gemspec path, matches them to Gemfile.lock, and checks Bundler updates with Trivy before proposing a PR."
---

# Ruby updates

KestreLynx proposes PRs that update only `Gemfile.lock` to fix vulnerabilities found in Ruby dependency packages (gems) in running images.
To apply an update, install the gems using the updated `Gemfile.lock`, rebuild the image, and deploy it.

Updates proceed in this order.

1. Check [where Trivy found each gem](#bundler-package-selection) and match application gems to names and versions in `Gemfile.lock`.
2. [Scan candidate versions with Trivy](#bundler-target-versions) and select a target in the same series as the running version.
3. Check the target version’s [cooldown](#bundler-cooldown) and [resolve dependencies again](#bundler-worker-settings) with the [selected Ruby and Bundler versions](#bundler-runtime-selection).
4. [Check the file changes and findings before and after the update](#bundler-update-validation) and propose a PR for changes that pass.

For terms used on this page, see [Terms](index.md#terms).

## Ruby candidate selection {#bundler-package-selection}

KestreLynx considers `fixed` findings with fixed-version information that Trivy detects in specification files for gems installed in the running image (`gemspec`).
A scan of the repository’s `Gemfile.lock` alone does not trigger a PR.

KestreLynx classifies findings by location only when the scan confirmed which image content it examined. It skips the match against `Gemfile.lock` for unverified findings.
It records those findings under `#unverified` with `scan_not_pinned` only if it can list the mapped directory and find `Gemfile`, `Gemfile.lock`, `gems.rb`, or `gems.locked` there.

KestreLynx checks the gemspec path against the table from top to bottom. The first matching row determines the gem’s location and how to handle it.

| Gemspec path | Gem location | Handling |
| --- | --- | --- |
| The path is empty, contains characters outside printable ASCII, starts or ends with `/`, contains `//`, or has a `.` or `..` segment | Unknown | Manual handling with `gem_location_unknown` |
| Under `specifications/default/`, including `usr/share/gems/specifications/default/` | Ruby itself | Manual handling with `ruby_bundled_gem` |
| Inside a `rubygems-integration/` directory or under `usr/share/gems/` or `usr/lib64/gems/` | Unknown | Manual handling with `gem_location_unknown` |
| Directly under `lib/ruby/gems/<ABI>/specifications/`, with an untruncated package list confirming a default gem for the same Ruby installation | Ruby itself | Manual handling with `ruby_bundled_gem` |
| The path has the same form, but the list is truncated or does not confirm a default gem for that Ruby installation | Unknown | Manual handling with `gem_location_unknown` |
| Under a `specifications/` directory such as `usr/local/bundle/…/specifications/` | Application | Match against the dependency files |
| No condition above applies | Unknown | Manual handling with `gem_location_unknown` |

Updating `Gemfile.lock` leaves gems bundled with Ruby in the image. Upgrade to a Ruby release that includes the fixed gem.
If an application copy has replaced the bundled gem, you can remove the duplicate from the image. [Zammad’s issue](https://github.com/zammad/zammad/issues/6258) describes the duplicate gems, and its [Dockerfile](https://github.com/zammad/zammad/blob/3e64b7146c7f5284eba35b75fd130ed023358eca/Dockerfile#L120-L123) runs the removal script.

For application gems, KestreLynx matches the name and version in the finding against `Gemfile.lock` to select update candidates.

| Application finding matched against `Gemfile.lock` | Handling |
| --- | --- |
| The rubygems.org `GEM` section contains the name and running version | Treat the gem as a direct update candidate if its name appears in `DEPENDENCIES`, or as a transitive candidate otherwise |
| The name is absent or the version differs | Require manual handling with `not_found_in_source` |
| A `GIT` or `PATH` section contains the same name and version | Require manual handling with `non_registry_source` |

For required files and inputs that require manual handling, see [Ruby dependency files](remediation-dependency-formats.md#bundler-inputs).

### Target gem versions {#bundler-target-versions}

KestreLynx selects a fix in the same series as the running version.
Versions from 1.0 onward use the major version (`3.1.8` is in the `3` series), and 0.x versions use the major and minor versions (`0.3.2` is in the `0.3` series).

1. From the rubygems.org index, collect stable releases newer than the running version that have a distribution under an ordinary version number for every original platform and support the project’s Ruby and the work image’s RubyGems.
2. For the running version and each candidate checked, scan a small `Gemfile.lock` containing only that gem with Trivy.
3. Confirm that the running version reproduces every target vulnerability and check candidates in the same series from lowest to highest.
4. Select the lowest version with no target vulnerability and no vulnerability that was absent from the running version.

KestreLynx does not derive the target from Trivy’s fixed-version strings. A gem for which it cannot select a target requires manual handling.

| Target selection result | Reason code |
| --- | --- |
| The rubygems.org index has no entry for the target gem | `gem_release_unverifiable` |
| Only a newer series has a qualifying version | `gem_fix_in_other_series` |
| All candidates in the running series were checked, and every candidate checked across all series failed the conditions | `gem_fix_not_found` |
| The running version did not reproduce all target findings, or the available evidence was insufficient to decide | `gem_fix_search_incomplete` |

At the search limit, unchecked candidates in the running series yield `gem_fix_search_incomplete`.
If only later series remain to be searched, the result is `gem_fix_not_found` unless a candidate already scanned in a later series could not be judged, in which case it is `gem_fix_search_incomplete`.

## Ruby and Bundler selection {#bundler-runtime-selection}

To run dependency updates, KestreLynx selects a `ruby` row in the [runtime table](remediation-reference.md#supported-runtimes) with the project’s major and minor version, an official image, and a RubyGems version.

1. Read the project’s Ruby version from `RUBY VERSION` in `Gemfile.lock`, falling back to `.ruby-version` in the same directory if the section is absent.
2. Look up the exact Bundler version in `BUNDLED WITH` and check that the work image’s Ruby and RubyGems meet its requirements.
3. Verify the Bundler `.gem` downloaded from rubygems.org against the SHA-256 for that version in the index.

The table lists reason codes recorded when selecting Ruby and Bundler for the update or verifying the Bundler download.

| Selection or verification result | Reason code |
| --- | --- |
| No usable row for the project’s series | `ruby_runtime_unavailable` |
| The index lacks the specified Bundler version | `tool_version_not_found` |
| The work image’s Ruby or RubyGems does not meet Bundler’s requirements | `tool_version_unsupported` |
| The Bundler checksum is missing or does not match the distribution | `tool_hash_unsupported` or `tool_hash_mismatch` |

## Ruby worker settings {#bundler-worker-settings}

Updates run in a work container (a work Pod on Kubernetes).
Because Bundler executes a `Gemfile` as Ruby code, KestreLynx builds a work `Gemfile` from the requirements in `Gemfile.lock` and keeps the project’s `Gemfile` out of the container.

KestreLynx substitutes code-free stand-ins for `GIT` and `PATH` gems, preserving their names, versions, and dependency requirements.
Bundler reads their specifications from the work directory without fetching the original Git repositories or installing gems.

1. Run `bundle lock --update <target gem names…> --conservative` with `Gemfile.pin`, which pins the targets to their selected versions.
2. Starting from that result, run `bundle lock` with the work `Gemfile`, which omits the added pins.

The work container sets the following environment variables for both `bundle lock` runs.

| Environment variable | Value or handling |
| --- | --- |
| `HOME` and `GEM_HOME` | Separate empty directories in memory-backed temporary storage |
| `GEM_PATH` | `GEM_HOME` followed by the image’s default Ruby gem directory |
| `BUNDLE_USER_HOME` and `BUNDLE_APP_CONFIG` | Separate empty directories for Bundler’s cache and configuration |
| `GEMRC` | `/dev/null` |
| `BUNDLE_SILENCE_ROOT_WARNING` | `1` |
| `BUNDLE_GEMFILE` | Absolute path to `Gemfile.pin` or `Gemfile` for the operation |

Both Docker and Kubernetes run the update as a non-root user with a read-only root filesystem.
See [Work container restrictions](remediation-worker-logic.md#worker-restrictions) and [Dependency downloads](outbound-communication.md#dependency-downloads).

### Release cooldown {#bundler-cooldown}

If the first statement in `Gemfile` is `source "https://rubygems.org", cooldown: 3`, KestreLynx itself accepts only versions published at least three days ago.

| Setting | Handling |
| --- | --- |
| First statement | Skip blank lines and comment lines, then read a single line with a single- or double-quoted source |
| Days | Integer from 0 to 365 without leading zeros, with 0 disabling the wait |
| Bundler version | Specifying days requires `BUNDLED WITH` of 4.0.13 or later |
| Files checked | Files in the same directory whose names start with `Gemfile` (except `Gemfile.lock`) and files named directly by string literals in `eval_gemfile` |
| Manual handling | An unsupported Bundler version for the setting, other forms or multiple occurrences of `cooldown`, or the word `lockfile` yield `unsupported_source_settings`, including occurrences in comments and strings |
| Settings ignored | Environment variables such as `BUNDLE_COOLDOWN` and `eval_gemfile` paths selected by variables or expressions |

Only a positive `cooldown` requires publication times. For the selected target and each newly introduced version, KestreLynx counts from the latest publication time among that version’s distributions and reports `gem_release_unverifiable` if a required time is unavailable.
If any wait is still in effect, it defers the entire lockfile update with `release_too_new` and retries at or after the time when all waits have expired.

## Ruby update validation {#bundler-update-validation}

KestreLynx accepts an update only if its file changes, dependency requirements, rubygems.org index checks, and scans meet all the conditions below.

### File and dependency changes

| Check | Acceptance condition |
| --- | --- |
| Changed files | All inputs remain after each operation and at the end, and only `Gemfile.lock` changes |
| Stand-in sources | Restore the original `GIT` and `PATH` sections in order after confirming that no stand-in section is missing, extra, or duplicated and that all gem specification and dependency lines match the originals |
| Section changes | Preserve section count and order and change only `GEM` and an existing `CHECKSUMS` section |
| Versions and distributions | Every target reaches its selected version, no remaining gem is downgraded, and rows for retained versions stay unchanged |
| Index | Every resulting `GEM` row matches the index in name, version, platform, and dependency requirements, and the index also lists old distributions that changed or were removed |
| Checksums | If `CHECKSUMS` exists, SHA-256 values for newly introduced distributions match the index and retained rows keep their values |
| Dependency requirements | Direct dependencies with a recorded version and dependencies of each platform row meet their version requirements, with no cycles or gems unreachable from direct dependencies |
| Scope of changes | Changed gems are reachable before or after the update from a target or a dependent whose exact pin moves with it |
| Dependents with exact pins | If an exact pin to the old target would block the update, the dependent on the same platform must pin the new version exactly |
| Platforms | Each remaining gem keeps its set of platforms, and each dependency of an added or changed row except Bundler has a row for the same platform or the generic `ruby` platform |
| Ruby and RubyGems | The project’s Ruby and the work image’s RubyGems meet their respective requirements for each newly introduced distribution |

If a direct dependency other than `bundler` appeared only in `DEPENDENCIES` and `PLATFORMS` lists no Windows or Java platform, it must remain absent from all sources and its version requirement is skipped.
For `bundler` in `DEPENDENCIES`, KestreLynx checks the version in `BUNDLED WITH` and reports `unsupported_lockfile` if it does not meet the requirement.

KestreLynx reports `distribution_mismatch` if the index lacks a newly introduced distribution, or if the lockfile’s dependency requirements or a newly introduced distribution’s checksum differ from the index.
If a previously locked distribution is missing from the index, KestreLynx checks the rubygems.org list of withdrawals.

| Withdrawal lookup result | Reason code |
| --- | --- |
| The list confirms withdrawal of every missing distribution | `release_yanked` |
| At least one missing distribution has no withdrawal entry, or a read limit prevents checking the list | `gem_release_unverifiable` |
| A network failure prevents fetching the list | `distribution_lookup_failed` |

### Scans and the user’s build

KestreLynx scans only the original and updated `Gemfile.lock` with the same Trivy version, vulnerability database, and severity settings.

1. Confirm that each file’s `bundler` scan result contains gem names and versions from every source, including `GIT` and `PATH`.
2. Confirm that the target vulnerabilities found before the update are gone and that no new combination of gem name, version, and vulnerability ID appears anywhere in the file.

For the pre-merge installation guidance in the PR body, see [Ruby pull requests](remediation-pr-results.md#bundler-pull-requests).

---
description: "KestreLynx runs Bundler with a Gemfile generated from Gemfile.lock to update vulnerable gems. We verified installation with the updated lockfile on PR branches."
---

# Ruby remediation pull request development

- **Status:** Implemented (verified PR creation in a validation repository, installation using `Gemfile.lock` unchanged on the PR branches, and updates in Kubernetes worker Pods)
- **Started:** December 4, 2026
- **Last updated:** December 6, 2026

## Purpose

Create remediation PRs that update only `Gemfile.lock` in the mapped repository to fix gem vulnerabilities that Trivy finds in running images.

For supported inputs, see [Ruby dependency files](../documentation/remediation-dependency-formats.md#bundler-inputs). For the update rules, see [Ruby updates](../documentation/remediation-bundler-logic.md).

## Approach

- Match findings from the running image against `Gemfile.lock` by name and version to update gems installed for the application
- Scan the running version and each candidate version with Trivy and compare the findings to select a target version
- Keep the project’s `Gemfile` out of the work container and run Bundler with a `Gemfile` generated from `Gemfile.lock`
- Have KestreLynx check the returned `Gemfile.lock` changes, the dependency requirements, and the findings before and after the update

## Decisions

### Eligible findings

Remediation PRs cover findings that Trivy detects in specification files for gems installed in the running image (type `gemspec`). Scanning the repository’s `Gemfile.lock` alone does not trigger a PR.

Even for gems with the same name and version, the location of the gemspec determines whether updating `Gemfile.lock` can fix the finding.

| Gem location | Handling |
|---|---|
| Application | Treat the gem as an update candidate if its name and running version appear in the `GEM` section of `Gemfile.lock` |
| Bundled with Ruby | Updating the application gem leaves the bundled gem in the image, so KestreLynx does not create a PR to fix this finding |
| Location cannot be identified | Require manual handling because KestreLynx cannot confirm that `Gemfile.lock` manages the gem |

### Updating versions

For the running version and each candidate version, scan a `Gemfile.lock` containing only that gem with Trivy. Once the scan reproduces all target vulnerabilities in the running version, check candidates in the same series from lowest to highest and select the first that clears all target vulnerabilities without introducing one absent from the running version.

A new finding in the post-update scan prevents PR creation even if the target findings disappear, so KestreLynx compares the candidate’s findings with those at the running version. See the [comparison of rexml candidates](#premise-results).

`bundle lock --update` has no option for specifying a target version, so updating to the version selected with Trivy takes two steps.

1. In `bundler.pin`, run `bundle lock --update <target gem names…> --conservative` with `Gemfile.pin`, which pins each target to its selected version
2. In `bundler.relock`, start from that result, run `bundle lock` with the work `Gemfile` without the added pins, and check that each target stays at its selected version and `DEPENDENCIES` matches the original section

Read the cooldown only when the first statement in `Gemfile` specifies an integer number of days, as in `source "https://rubygems.org", cooldown: 3`. KestreLynx checks publication times in the rubygems.org index and defers the entire `Gemfile.lock` update if a target version or any version introduced during resolution is too recent. See [Release cooldown](../documentation/remediation-bundler-logic.md#bundler-cooldown).

### Keeping the project’s `Gemfile` out of the update

Generate a work `Gemfile` from the dependency requirements recorded in `Gemfile.lock`. Bundler executes a `Gemfile` as Ruby code, so passing it the project’s file would run project code during dependency resolution.

Replace gems from `GIT` and `PATH` sections with stand-in gems that preserve their names, versions, and dependency requirements. This gives Bundler the versions those gems require of other gems without fetching the original Git repositories or executing the project’s gemspecs.

For the check that the work `Gemfile` preserves the original dependencies, see the [comparison with lockfiles from public applications](#premise-results).

### Worker containers

Select an official `ruby` image from the runtime table with the same major and minor version as the project’s Ruby, and pin it by digest. Read the project’s version from `RUBY VERSION` in `Gemfile.lock`, falling back to `.ruby-version` in the same directory if that section is absent.

A different Bundler version can change `BUNDLED WITH` or the lockfile format. KestreLynx downloads the exact version in `BUNDLED WITH` from rubygems.org and verifies the distribution’s SHA-256 against the index before unpacking it.

On both Docker and Kubernetes, Bundler runs as a non-root user with a read-only root filesystem. The update runs `bundle lock` without installing gems or executing project code.

### Checking the returned results

KestreLynx checks the files returned by the work container in the following order. Before creating a PR, it scans the original and updated `Gemfile.lock` under the same conditions.

| Order | What to check | If the check fails |
|---|---|---|
| 1 | Only `Gemfile.lock` changed, and restoring the original `GIT` and `PATH` sections in place of the stand-ins leaves changes only in `GEM` and an existing `CHECKSUMS` section | Reject the result |
| 2 | Each target reached its selected version, no gem was downgraded, and new distributions and dependency requirements match the index, including SHA-256 values when `CHECKSUMS` is present | Reject the result |
| 3 | Changes stay within the scope of the targets and the dependencies that move with them, and dependency requirements are met on each platform | Reject the result |
| 4 | The project’s Ruby and the work image’s RubyGems meet the new distributions’ requirements, and each release has met its `cooldown` | Require manual handling for an unmet version requirement or defer the update until the cooldown expires |
| 5 | Trivy detects gem names and versions from all sources before and after the update, all target findings disappear, and no new findings appear | Reject the result |

For acceptance conditions, see [Ruby update validation](../documentation/remediation-bundler-logic.md#bundler-update-validation).

### Remaining limitations

Installation with the project’s actual `Gemfile` is checked on the PR branch. CI covers the following limitations.

| Limitation | What happens | Mitigation |
|---|---|---|
| `Gemfile.lock` does not capture every conditional in the `Gemfile` | The work `Gemfile` cannot establish whether the same dependencies will install in the user’s environment | Set `BUNDLE_FROZEN=true` before Bundler first starts and run `bundle install` with the project’s `Gemfile` |
| `BUNDLE_GEMFILE` or a setting in the `Gemfile` can select another lockfile | A successful installation alone does not establish that Bundler used the PR’s `Gemfile.lock` | Check the absolute path of the lockfile used by the same Bundler and confirm that the PR’s `Gemfile.lock` is unchanged |

## Verification method

The following table lists what we verify.

| What we check | Method |
| --- | --- |
| Are gem locations classified correctly, target versions selected correctly, the work `Gemfile` generated correctly, and the returned results validated correctly? | Unit tests |
| Can Bundler update the lockfile in a work container? | Run integration tests in Docker work containers and Kubernetes worker Pods |
| Can KestreLynx create a PR from a remediation plan that changes only `Gemfile.lock`? | Inspect the diff in the PR that KestreLynx creates |
| Can the application install its dependencies using the PR’s `Gemfile.lock` unchanged? | Run the CI example from the PR body on its branch |
| Does the next run reuse an existing PR without creating another or repeating the update? | Check the next run |
| Does KestreLynx start and scan existing targets on the test hosts? | Deploy to both test hosts |

### Test environment

We use the following applications in the validation repository to check the PRs.

| Application | Dependency relationships reproduced |
| --- | --- |
| rubyapp | The app directly uses rack 3.1.8 and rexml 3.2.5, and its `PATH` gem localgem also requires rack |
| rubycool | The app directly uses rexml 3.3.8 and sets `cooldown: 3` in its `Gemfile` |

The following list gives each application’s runtime and the tools and hosts used for verification.

- rubyapp uses Ruby 3.4.13 and Bundler 2.6.9 as recorded in `Gemfile.lock`
- rubycool uses Ruby 4.0.10 as specified in `.ruby-version` and Bundler 4.0.24
- Use local Docker for work container integration tests and start KestreLynx there to verify PRs
- Run Kubernetes integration tests in worker Pods on a local k3d cluster
- Neither the Docker test host nor the K3s test host has Ruby images
- Use Trivy 0.77.0 for scans
- Use official `ruby` images on amd64 for the work containers

### Design assumptions {#premise-methods}

We check the assumptions behind target selection and the generated `Gemfile` in two ways.

- Scan lockfiles containing only rexml at the running version or a candidate version with Trivy and identify the lowest candidate that clears the target findings without introducing any absent from the running version
- Generate a `Gemfile` from each public application’s `Gemfile.lock`, run `bundle lock` without requesting a version update, restore the original sections in place of the stand-ins, and compare the result byte for byte with the original lockfile

### Unit tests

- Check gemspec location classification and matching against gem names and versions in `Gemfile.lock`
- Check target selection from scans of the running and candidate versions, and the wait required by `cooldown`
- Check generation of the work `Gemfile` and stand-in gems, and restoration of the original `GIT` and `PATH` sections
- Check that KestreLynx rejects updates containing downgrades, mismatched dependency requirements or checksums, or missing platform rows

### Integration tests

- On Docker, check `Gemfile.lock` updates with Ruby 3.3 and 3.4 each paired with Bundler 2.6.9, Ruby 4.0 with Bundler 4.0.24, and Ruby 3.4 with Bundler 4.1.1
- In k3d worker Pods, run `bundler.pin` and `bundler.relock` on Ruby 3.3, 3.4, and 4.0 and check that each returned `Gemfile.lock` passes validation

### PR

- Have KestreLynx create PRs from the remediation plans for rubyapp and rubycool, then check each diff to confirm that only `Gemfile.lock` changes and that the target gems reach their selected versions
- Check the PR body for counts of resolved, remaining, and introduced findings from scans of the entire `Gemfile.lock` before and after the update
- Run the CI example from each PR body in the application’s official `ruby` image and check that installation uses the PR’s `Gemfile.lock` and leaves it unchanged
- Run KestreLynx again after PR creation and check that each application’s remediation plan matches its existing PR without creating another PR or repeating the dependency-file update

### Test hosts

Deploy KestreLynx to the Docker and K3s test hosts and check startup, scans of existing targets, and notifications on both.

## Verification results

### Design assumptions {#premise-results}

All six target findings in rexml 3.2.5 disappeared in 3.3.9, but Trivy detected CVE-2025-58767 in 3.3.9 and had not detected it in 3.2.5. The lowest version that cleared those six findings without introducing a new one was 3.4.2.

For 11 public Ruby applications, we ran `bundle lock` with the generated `Gemfile` without requesting a version update. After restoring the original sections in place of the stand-ins, all 11 `Gemfile.lock` files matched their originals byte for byte.

### Integration tests

- Updates passed on Docker with all four combinations: Ruby 3.3 with Bundler 2.6.9, Ruby 3.4 with Bundler 2.6.9, Ruby 4.0 with Bundler 4.0.24, and Ruby 3.4 with Bundler 4.1.1
- In k3d worker Pods, `bundler.pin` and `bundler.relock` completed on Ruby 3.3, 3.4, and 4.0, and each returned `Gemfile.lock` passed validation

### PR

On December 5, 2026, KestreLynx created the two [remediation PRs](../documentation/remediation-pr-results.md#bundler-pull-requests) below in the validation repository. Each changed only `Gemfile.lock`, and the before-and-after scans with Trivy 0.77.0 showed no remaining or introduced findings.

| PR | Application | Main changes | Findings before and after the update (resolved/remaining/introduced) |
| --- | --- | --- | --- |
| #52 | rubyapp | rack 3.1.8 → 3.1.24 and rexml 3.2.5 → 3.4.2 | 44/0/0 |
| #53 | rubycool | rexml 3.3.8 → 3.4.2 (met the three-day release cooldown) | 2/0/0 |

All three checks passed on both PR branches in the official `ruby` image for each application.

- With `BUNDLE_FROZEN=true` set, `bundle install` completed in the application directory
- `test "$(bundle exec ruby -e 'puts Bundler.definition.lockfile')" = "$PWD/Gemfile.lock"` confirmed that Bundler used the PR’s lockfile
- `git diff --exit-code -- Gemfile.lock` confirmed that installation left `Gemfile.lock` unchanged

On the next run, each application’s remediation plan matched its existing PR, and KestreLynx neither created new PRs nor repeated the dependency-file updates.

### Test hosts

KestreLynx started on both the Docker and K3s test hosts, and scans of existing targets and notifications completed without errors.

## Unverified areas and next steps

- Verify work container execution on arm64
- Support updates that require changing requirements in `Gemfile` or updating dependent gems and resolving again
- The effect of settings specified only in `Gemfile`, such as `force_ruby_platform`, on dependency resolution remains unverified

## Update history

### December 6, 2026

- Design and implementation
- Verification on Docker and Kubernetes

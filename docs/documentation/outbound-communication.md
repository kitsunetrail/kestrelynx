---
description: "See where KestreLynx and Trivy connect, where GitHub App credentials, GitHub tokens, and image registry credentials go, and how work containers use the network."
---

# Outbound communication

This page explains KestreLynx's destinations, information sent outside your environment, credential destinations, and work container networking.

The programs that communicate, their roles, and their locations are listed below.

| Program making the connection | Role | Location |
| --- | --- | --- |
| KestreLynx | Manage scans, retrieve public data, create [remediation plans](remediation.md#overview), and send notifications | Main KestreLynx container |
| Trivy | Check images and dependency files for vulnerabilities | Same container as the main KestreLynx program |
| Work container | Update dependency files using package managers | Monitored Docker host or a Kubernetes work Pod |
| Container runtime (Docker Engine, or containerd on a Kubernetes node, for example) | Download the images that work containers need | Docker host or Kubernetes node |

The default URLs for public data sources and the GitHub and Slack APIs use HTTPS (TCP port 443).
Destinations and ports for mirrors, webhooks, registries, and email depend on configuration.

## Communication destinations {#outbound-communication}

KEV is CISA's catalog of vulnerabilities with confirmed exploitation.
EPSS estimates the probability that exploitation activity for a vulnerability will be observed in the next 30 days.

The table lists communication conditions based on enabled features and work needed in each cycle, along with information sent about your environment.

| Communication | When communication occurs | Information sent about your environment |
| --- | --- | --- |
| [KEV downloads](#kev-download) | [`triage.enabled`](configuration.md#triage) is enabled (default: enabled) | None |
| [EPSS downloads](#epss-download) | [`triage.enabled`](configuration.md#triage) is enabled (default: enabled) | None |
| [Node.js advisories](#node-runtime-download) | [`scan.node_runtime.enabled`](configuration.md#scan) is enabled (default: enabled) | None |
| [Python advisories](#python-runtime-download) | [`scan.python_runtime.enabled`](configuration.md#scan) is enabled (default: enabled) | None |
| [Java advisories](#java-runtime-download) | [`scan.java_runtime.enabled`](configuration.md#scan) is enabled (default: enabled) | None |
| [Image layers for Java runtime checks](#java-runtime-download) | Java runtime checks and [`scan.java_runtime.read_images`](configuration.md#scan) are enabled (both enabled by default) and layers need to be fetched | Image repository name and digests to the registry, or image ID to Docker Engine |
| [CVE record downloads](#cve-record-download) | Only when [`scan.cve_record_severity.enabled`](configuration.md#scan) is enabled (default: enabled) and Trivy reports CVEs with `UNKNOWN` severity during a scan | CVE IDs with UNKNOWN severity |
| [Matching Kubernetes image names](#kubernetes-image-lookup) | The image name in the Pod spec differs from the one determined from the container status and a registry lookup is needed | Image repository name, tag, and digest |
| [Trivy downloads](#trivy-downloads) | [Every time a scan runs](configuration.md#schedule) | Names, tags, and digests of requested images |
| [GitHub communication](#github-communication) | Reads require [remediation planning](configuration-remediation.md#remediation-basics), and writes require remediation PRs or [CI rebuilds](configuration-remediation.md#remediation-rebuild-workflow) (each disabled by default) | Repository and source identifiers, PR contents, workflow filename, branch, inputs, and run ID |
| [Image candidate downloads](#candidate-registry-communication) | [Remediation planning](configuration-remediation.md#remediation-basics) is enabled (default: disabled) | Image names, tags, and digests |
| [Runtime table downloads](#runtime-table-download) | At startup and at the start of each scan cycle when [remediation planning](configuration-remediation.md#remediation-basics) (disabled by default) and [table fetching](configuration-remediation.md#remediation-worker) (enabled by default) are enabled | None |
| [Work image downloads](#worker-image-downloads) | Dependency updates run with [both remediation planning and PRs](configuration-remediation.md#remediation-basics) enabled (each disabled by default) | Work image names and digests |
| [Tool downloads](#tool-downloads) | Dependency updates run with [both remediation planning and PRs](configuration-remediation.md#remediation-basics) enabled (each disabled by default) | Tool names and versions |
| [Dependency downloads](#dependency-downloads) | Dependency updates run with [both remediation planning and PRs](configuration-remediation.md#remediation-basics) enabled (each disabled by default) | Package names and versions |
| [Notification delivery](#notification-delivery) | [Destinations are configured](configuration-notifications.md#notify-destinations) and delivery conditions are met (no default destinations) | Vulnerability findings, remediation plans, PR information, and rebuild start and follow-up results |
| [Checking for new releases](#release-check-download) | At the start of a scan when [`release_check.enabled`](configuration.md#release-check) is enabled (default: enabled), the KestreLynx image you are running has a recorded version number, and KestreLynx cannot read a saved copy of the release information fetched less than 20 hours ago | None |

### KEV downloads {#kev-download}

Triage uses exploitation intelligence and severity to assign response priorities.

When triage is enabled and the feed needs downloading or refreshing, KestreLynx downloads the KEV feed in bulk.
The default source is `www.cisa.gov`.

Detected CVEs are matched locally, and the list of detected CVEs is not sent to the source.
See [Triage settings](configuration.md#triage) for the source, and [Threat intelligence updates](scan-logic.md#intel-cache) and [Unavailable threat intelligence](scan-logic.md#degraded-triage) for updates and failure handling.

### EPSS downloads {#epss-download}

When triage is enabled and the feed needs downloading or refreshing, KestreLynx downloads the EPSS feed in bulk.
The default source is `epss.empiricalsecurity.com`.

Detected CVEs are matched locally, and the list of detected CVEs is not sent to the source.
See [Triage settings](configuration.md#triage) for the source, and [Threat intelligence updates](scan-logic.md#intel-cache) and [Unavailable threat intelligence](scan-logic.md#degraded-triage) for updates and failure handling.

### Node.js advisory downloads {#node-runtime-download}

When Node.js runtime checks are enabled and data needs downloading or refreshing, KestreLynx retrieves the following public data.
A release line in the table means versions sharing a major version, such as `22.x`.

| Program making the connection | Destination | Information retrieved |
| --- | --- | --- |
| KestreLynx | `raw.githubusercontent.com` | Complete `nodejs/security-wg` Node.js runtime vulnerability index, including CVEs, severities, affected ranges, and fixed ranges |
| KestreLynx | `nodejs.org` | RSS listing of security blog posts |
| KestreLynx | `raw.githubusercontent.com` | Post bodies as Markdown from `nodejs/nodejs.org` |
| KestreLynx | `nodejs.org` | Complete `dist/index.json`, including release dates |
| KestreLynx | `raw.githubusercontent.com` | Complete `nodejs/Release` `schedule.json`, including end-of-support dates for each release line |

Index updates can lag releases by several weeks or longer, so security blog posts supplement the index under the conditions in [Node.js runtime findings](scan-logic.md#node-runtime).

Public data is matched locally, and image information and detected CVEs are not sent to the sources.
See [Scanning settings](configuration.md#scan) to enable or disable checks, [Threat intelligence updates](scan-logic.md#intel-cache) for refresh rules, and [Unavailable language runtime advisory data](scan-logic.md#node-runtime-unavailable) for failure handling.

### Python advisory downloads {#python-runtime-download}

When Python runtime checks are enabled, KestreLynx retrieves public data from the Python Software Foundation (PSF) and other sources listed below.

| Program making the connection | Destination | Information retrieved |
| --- | --- | --- |
| KestreLynx | `codeload.github.com` | Complete `tar.gz` archive of the PSF `advisory-database`, including its advisory list |
| KestreLynx | `raw.githubusercontent.com` | Official records for every CVE in the PSF list, from `CVEProject/cvelistV5` |
| KestreLynx | `www.python.org` | Complete release list from the API, including final versions in each release line |
| KestreLynx | `peps.python.org` | Complete release-cycle data, including each release line's end-of-support status |

Connections occur when data needs downloading or refreshing, or when CVE records need downloading or revalidation.
Official records provide PSF-authored CPython version ranges and target OS information, severity, and `REJECTED` status.

Public datasets are retrieved in full and matched locally, and image information and detected CVEs are not sent to the sources.
CVE IDs in record requests come from the PSF list, rather than being selected from image findings.

See [Scanning settings](configuration.md#scan) to enable or disable checks, [Threat intelligence updates](scan-logic.md#intel-cache) for refresh rules, and [Unavailable language runtime advisory data](scan-logic.md#node-runtime-unavailable) for failure handling.

### Java advisory downloads {#java-runtime-download}

When Java runtime checks are enabled, KestreLynx retrieves the following public data from OpenJDK and Adoptium.

| Program making the connection | Destination | Information retrieved |
| --- | --- | --- |
| KestreLynx | `openjdk.org` | OpenJDK Vulnerability Group advisory list and all advisory pages published since 2019 |
| KestreLynx | `api.adoptium.net` | Temurin release list and Adoptium's list of release lines identifying the LTS lines and the latest line |

KestreLynx caches the lists and individual pages in `java/` alongside the state file.
It refreshes the advisory list, release list, and release-line list after 20 hours and uses a cached copy downloaded within the last 7 days if a refresh fails.
It refreshes each advisory page on the same schedule for the first 180 days after publication and uses the cached copy once the page is at least 180 days old.
If a page refresh fails, KestreLynx uses a readable cached copy regardless of when it was downloaded.
If a page has no readable cached copy, KestreLynx attempts to download it regardless of when it was published.

KestreLynx downloads the public datasets in full and matches them locally. It does not send image information or detected CVEs to the sources.

KestreLynx keeps the previous cache and logs the reason if a download contains any of the following changes.

- A previously listed date disappears from the advisory list.
- A CVE disappears from an advisory, or the advisory no longer marks a previously affected line for a CVE.
- The last affected version for a release line disappears or is lower than before.
- A previously listed version disappears from the Temurin release list.
- An LTS line disappears from the release-line list, or the latest line is older than before.

In these cases, KestreLynx uses the previous cache if it is usable.
To accept an upstream correction, delete the `java/` directory alongside the state file.
KestreLynx rebuilds the Java cache on the next download.

KestreLynx itself fetches image layers from the following sources to read JDK `release` files.

| Image | Source |
| --- | --- |
| Running Kubernetes images and remediation plan candidates | The same registry that Trivy uses, with the credentials in `registries` |
| Running Docker images | Docker Engine |

KestreLynx reads the fetched layers locally and caches only information needed to identify and check JDKs.

See [Scanning](configuration.md#scan) for settings, [Java runtime findings](scan-logic.md#java-runtime) for matching rules, and [Unavailable language runtime advisory data](scan-logic.md#node-runtime-unavailable) for how a scan handles unavailable data.

### CVE record downloads {#cve-record-download}

When `scan.cve_record_severity.enabled` is enabled (default: `true`), only CVEs that Trivy reports with `UNKNOWN` severity in scans during that scan cycle are eligible for retrieval.
Connections occur only if an eligible CVE's record has not been retrieved or at least 20 hours have passed since its last retrieval.

KestreLynx retrieves the eligible CVE records one at a time from `CVEProject/cvelistV5` on `raw.githubusercontent.com`.
The request URL includes the CVE ID, so part of the scan findings is sent to the source.

Setting `scan.cve_record_severity.enabled` to `false` disables retrieval and severity replacement.

See [Severity](scan-logic.md#severity) for scoring rules and retrieval failure handling, and [Threat intelligence updates](scan-logic.md#intel-cache) for refresh rules.

### Matching Kubernetes image names {#kubernetes-image-lookup}

During Kubernetes scans, KestreLynx itself checks with the registry whether the image name in the Pod spec and the name determined from the container status refer to the same image.

This communication occurs only if the two names differ for at least one container.
It can occur even when remediation plans are disabled.

The following table lists the destinations used to match image names, when communication occurs, and what KestreLynx retrieves.

| Destination | When communication occurs | Information retrieved |
| --- | --- | --- |
| Registry specified by the image name (`registry-1.docker.io` for Docker Hub) | A registry lookup is needed | Image manifest and image configuration (config) |
| Token service specified by the registry (`auth.docker.io` for Docker Hub) | Only when the registry requires authentication | Temporary token for reading from the registry |
| Redirect destination returned by the registry | Only when the registry returns an HTTPS redirect | Information requested from the registry |

Requests include the image repository name, tag, and digest.

KestreLynx uses the credentials in `registries` for authentication.
The restrictions in [Credential destinations](#registry-credential-targets) and [When KestreLynx reads registries](#registry-credential-kestrelynx) apply to credential destinations and the addresses KestreLynx can connect to.

See [Determining the running image name](remediation-kubernetes-logic.md#kubernetes-running-image-name) for registry lookup conditions and limits.

### Trivy downloads {#trivy-downloads}

Trivy retrieves the following data for ordinary scans and scans that compare states before and after updates in remediation plans.
Comparison scans recheck updated images or dependency files.

| Information retrieved | Destination | When communication occurs |
| --- | --- | --- |
| [Vulnerability database](scan-logic.md#vulnerability-db-refresh) | Trivy's database download sources | At the start of each scan cycle (skipped if downloaded within the last hour) |
| Images for scanning or comparison | Registry determined by the image name and destinations serving layers and other image content | Required images must be downloaded from a registry |

Trivy's `db.repository` and `db.java-repository` settings determine the database sources.
The defaults are `mirror.gcr.io` and `ghcr.io`; see [Trivy database configuration](https://trivy.dev/docs/latest/guide/configuration/db/) to change them.

Image download requests include repository names, tags, and digests.
Registry responses determine where layers and other content are downloaded, and Trivy's registry mirror settings also apply when using mirrors.

See [Scan comparison conditions](remediation-logic.md#comparison-conditions) for comparisons and [Environment variables used by Trivy](#trivy-environment-credentials) for credentials.

### GitHub communication {#github-communication}

A remediation plan proposes updates to resolve vulnerabilities.
[Source mappings](configuration-remediation.md#remediation-mappings) associate running containers with GitHub repositories and files.

The main KestreLynx program and the GitHub App registration command make the following read and write requests to `api.github.com`.

| Operation | Information retrieved or sent | When communication occurs |
| --- | --- | --- |
| Read | Whether the owner is a user or an organization (`GET /users/{owner}`, anonymously) | GitHub App registration starts |
| Write | Code exchanged for the app credentials (`POST /app-manifests/{code}/conversions`, anonymously) | The registration command retrieves the app ID and private key during GitHub App registration |
| Read | List of app installations (`GET /app/installations`) | KestreLynx checks whether the app is installed for the owner during registration or app authentication |
| Write | Request for an installation access token (`POST /app/installations/{id}/access_tokens`) | KestreLynx accesses a repository through the installed app |
| Read | App name and permissions (`GET /app`) | KestreLynx checks the permissions configured for the app |
| Read | Account name of the token user (`GET /user`) | KestreLynx authenticates with a token and checks the author before posting a recheck comment on a package removal PR |
| Read | Configured repositories, branches, and source files | Remediation planning checks sources |
| Read | Information used to match existing PRs and past operation results | PR processing is enabled |
| Write | Create commits, branches, and PRs, and replace older PRs | PR processing is enabled and write conditions are met |
| Read | Commit at the tip of `base_branch` | Before starting a rebuild, KestreLynx checks whether the commit matches the one used for the plan |
| Read | Specified workflow file under `.github/workflows/` at the commit used for the plan | KestreLynx checks the `no_cache` declaration for an upgrade of all OS packages |
| Write | Repository name, workflow filename, `base_branch`, a request to return run information, and the value of `no_cache` if needed | KestreLynx requests a rebuild |
| Read | Run status and result retrieved by run ID | KestreLynx obtained the run ID at startup and checks the run result in the next cycle or a later cycle |

During [GitHub App registration](remediation-setup.md#register-github-app), your browser opens `kestrelynx.dev` (the start, callback, and completion pages) and `github.com`.
The KestreLynx host does not connect to `kestrelynx.dev` or `github.com` for registration.

Enabling [CI rebuilds](configuration-remediation.md#remediation-rebuild-workflow) causes writes to GitHub even when remediation PRs are disabled.
A rebuild request sends the string `"true"` as a workflow input only when `no_cache` is specified.

A rebuild request does not send the targeted findings, package names, image names, or workload names as inputs.
The workflow you specify determines which connections it makes after it starts.

Replacing an older PR creates a comment explaining the replacement and closes the older PR when the conditions are met.
PR contents may include the following information.

- Image names and digests, and workload names
- Repository names, source paths, and changes
- Package names and versions, vulnerability IDs, comparison results, and processing reasons

Re-resolution updates dependent packages that require an old version so that the target package can reach a fixed version.
To explain why those dependents need updates, re-resolution PRs also send their names, versions before and after the update, and the blocking version requirements.

If a package between the dependent and the package held at an old version requires an older version, its name is also included.

See [PR management](remediation-pr-logic.md#pr-management) for management conditions and [PR creation prerequisites and cautions](remediation-setup.md#enable-pr-creation) for workflows triggered by PRs.

### Image candidate downloads {#candidate-registry-communication}

Remediation planning looks for updates to ready-to-run images published in registries and base images used as the foundation of builds.
KestreLynx specifies image names, tags, and digests in requests and retrieves tag lists, manifests, configs, and other information used to verify digests.

The destination is the public registry or registry with configured authentication specified by the image name.
For Docker Hub, KestreLynx connects to `registry-1.docker.io`.

See [Image registry authentication](configuration.md#registries) for authentication and [Image candidate selection](remediation-image-logic.md#image-selection) for discovery.

### Runtime table downloads {#runtime-table-download}

The runtime table records the execution version, official image pinned by digest, and end-of-support date for each Node.js, Python, Go, Gradle, Rust, Ruby, and Composer series used for language package updates.
When remediation planning and fetching the runtime table are enabled, KestreLynx fetches the table at startup and at the start of each scan cycle.

| Program making the connection | Destination | Information retrieved |
| --- | --- | --- |
| KestreLynx | `ghcr.io` | Information needed to fetch the table referenced by tag `1` of `kitsunetrail/kestrelynx-runtimes` |
| KestreLynx | `pkg-containers.githubusercontent.com` | Contents of the runtime table |

The table contents are fetched from `pkg-containers.githubusercontent.com` through a redirect from `ghcr.io`.
If a mirror is configured, KestreLynx connects to the specified repository.

Fetch requests contain only the repository name, tag, and digest, with no information about your environment.

Credentials are not sent to the default source, even if `registries` contains credentials for `ghcr.io`.
When a different repository is specified, KestreLynx uses the [`registries` credentials](configuration.md#registries) for that host.

See [Work container configuration](configuration-remediation.md#remediation-worker) to enable or disable fetching or change the source, and [Updating the runtime table](remediation-worker-logic.md#runtime-table-updates) for handling after fetching and on failure.

### Work image downloads {#worker-image-downloads}

A work Pod uses a container for dependency updates and a container based on the KestreLynx image to receive input files.

When an image needed for a language-package update is unavailable locally, the container runtime downloads it from the sources below.
Requests include work image names and digests.

| Program making the connection | Destination | Image retrieved |
| --- | --- | --- |
| Docker or the Kubernetes node's container runtime | Docker Hub or the configured mirror | Official Node.js, Python, Go (`golang`), Gradle (`gradle`), Rust (`rust`), Ruby (`ruby`), and Composer (`composer`) images |
| Kubernetes node's container runtime | Registry specified by the KestreLynx image name | Image for the container receiving input files in the work Pod |

See [Pinning official images](remediation-worker-logic.md#worker-images) for pinning and handling unavailable images.

The official-image mirror is set through [`remediation.worker.registry`](configuration-remediation.md#remediation-worker), and container runtime mirror settings also affect actual destinations.
The input container image is set through [`remediation.worker.kubernetes.receiver_image`](configuration-remediation.md#remediation-worker-kubernetes), or taken from KestreLynx's own Pod when unset.

### Tool downloads {#tool-downloads}

KestreLynx specifies tool names or versions in requests and makes the following connections when it needs to check version information or download distributions.

| Program making the connection | Destination | Information retrieved |
| --- | --- | --- |
| KestreLynx | `registry.npmjs.org` | npm and pnpm version information and distributions |
| KestreLynx | `pypi.org` and `files.pythonhosted.org` | uv version information and distributions |
| KestreLynx | `index.rubygems.org` and `rubygems.org` | Bundler version information, checksums, and the corresponding `.gem` |

Tool download requests and redirects are restricted to HTTPS (TCP port 443) on the hosts in the table.
See [Tool downloads and verification](remediation-node-python-logic.md#tool-verification) for retrieval and verification, and [Tool cache reuse](remediation-node-python-logic.md#tool-cache) for reuse.

### Dependency downloads {#dependency-downloads}

Dependency download requests include package names and versions.
Names are module paths for Go, and the package identifiers `groupId` and `artifactId` for Maven and Gradle.

Dependency files are read locally, and their contents are not uploaded as part of download requests.

#### Downloads by KestreLynx {#dependency-kestrelynx}

KestreLynx retrieves the following information to check versions and dependencies needed for updates, and to verify update results.

| Target | Destination | Information retrieved | Purpose |
| --- | --- | --- | --- |
| npm and pnpm | `registry.npmjs.org` | Versions, dependencies, dependency version requirements, and publication timestamps | Check Node.js compatibility, update results, and re-resolution conditions |
| pip and uv | `pypi.org` | Package metadata, distribution metadata such as URLs and hashes, dependency version requirements, and upload timestamps | Check Python update results and uv re-resolution conditions |
| Go | `proxy.golang.org` | Version information, `go.mod`, latest versions, and version lists | Check target versions, retractions, required Go versions, and dependency requirements |
| Go | `sum.golang.org` | Hashes of module zip files and `go.mod` | Verify update results and complete `go.sum` |
| Maven | `repo.maven.apache.org` | Published version lists and parent, BOM, and dependency POMs | Check version sources, dependency requirements, and resolution results before and after updates |
| Gradle | `repo.maven.apache.org` | Published version lists and POMs | Check published versions, BOM properties, and identifiers of added or changed packages |
| Rust | `index.crates.io` | Published versions, yank status, checksums, dependency requirements, required Rust versions, and features provided by each crate | Select target versions, check dependents’ requirements and update results, and run [trials for hints](remediation-cargo-logic.md#cargo-other-series-trials) |
| Ruby | `index.rubygems.org` | Dependencies, checksums, version requirements, publication times, and yank records by version and platform | Select target versions and verify update results |
| PHP | `repo.packagist.org` | Versions, dependencies, publication times, vulnerability reports, and malware flags | Select target versions and verify update results |

The following details explain retrieval conditions and how the information is used.

- npm, pnpm, and uv re-resolution check blocking version requirements and the [72-hour wait after publication](remediation-reresolution-logic.md#dependent-reresolution-waits) for newly introduced versions
- Go also retrieves version information when finding alternatives to versions the publisher has retracted from use
- Go retrieves version information from `.info`, `go.mod` from `.mod`, the latest version from `@latest`, version lists from `@v/list`, and hashes from `lookup`
- Maven and Gradle read published versions from `maven-metadata.xml` and dependency and version requirements from `.pom` files
- When checking Maven or Gradle versions and POMs, KestreLynx includes `kestrelynx` in the `User-Agent` of requests to Maven Central

npm re-resolution may retrieve information about dependent packages in addition to the target package.
For example, if updating `minimist` requires updating `mkdirp`, KestreLynx also retrieves information about `mkdirp` and newly introduced versions.

A BOM manages versions for multiple dependency packages.
For Gradle, the retrieved POMs include the Spring Boot BOM, its parent POMs, other BOMs imported by the Spring Boot BOM, and dependency POMs.

When a package cannot reach a fixed version, KestreLynx performs additional checks to suggest updates.
It checks target package versions specified by published Maven parent or BOM releases, or Spring Boot BOM releases.

See [Update processing by package manager](remediation-package-logic.md#manager-update-methods) for update methods and [Re-resolution support and limits](remediation-reresolution-logic.md#dependent-reresolution-limits) for transfer and other limits.

#### Downloads by work containers {#dependency-workers}

Work containers make the following connections to resolve dependencies, generate or update lockfiles, and perform checks.

| Target | Destination | Information retrieved | When communication occurs |
| --- | --- | --- | --- |
| npm, pnpm, pip, and uv | `registry.npmjs.org`, `pypi.org`, and `files.pythonhosted.org` | Metadata and distributions needed for dependency resolution, lockfile generation, and checks | Dependency updates run |
| Go | `proxy.golang.org` and `sum.golang.org` | Module metadata, distributions, and information needed to verify hashes | Go dependency updates run |
| Go | `storage.googleapis.com` | Module zip files | The Go proxy redirects a distribution download |
| Gradle | Maven Central (`repo.maven.apache.org`) | Metadata and distributions needed for dependency resolution and lockfile updates | Gradle dependency updates run |
| Gradle plugins | `plugins.gradle.org`, `plugins-artifacts.gradle.org`, and `repo.maven.apache.org` | Metadata and distributions for allowed plugins and their dependencies | Build scripts apply plugins |
| Rust | `index.crates.io` | crates.io index used to resolve dependency versions | `cargo update` updates `Cargo.lock` |
| Ruby | `rubygems.org` and `index.rubygems.org` | Index used by Bundler to resolve dependency versions | `bundle lock` updates `Gemfile.lock` |
| PHP | `repo.packagist.org` | Packagist metadata for dependency resolution | `composer update` updates `composer.lock` |
| PHP | `packagist.org` | Vulnerability reports and related information | Composer may query this host when resolution fails |

Gradle connects to the [download destination for `mavenCentral()`](https://docs.gradle.org/current/dsl/org.gradle.api.artifacts.dsl.RepositoryHandler.html).
Gradle Plugin Portal distributions are retrieved through [redirects to `plugins-artifacts.gradle.org`](https://plugins.gradle.org/docs/mirroring).

Only plugin types and versions listed under KestreLynx's [Plugin allowlist](remediation-dependency-formats.md#gradle-plugins) can be used.

#### Downloads by Trivy {#dependency-trivy}

In KestreLynx's dependency file scans, Trivy makes network requests to retrieve dependency information only for Maven.
Maven requires additional `.pom` files to inspect parent POMs and packages used by dependencies.

Files such as `package-lock.json` and `gradle.lockfile` record package names and versions, so no network requests are needed to retrieve dependency information.

When Trivy checks Maven dependency files before and after updates, KestreLynx provides a relay to Maven Central inside the main KestreLynx container.
Trivy connects over HTTP to an available port on `127.0.0.1` and requests `.pom` files using `groupId`, `artifactId`, and version.

For Maven dependency resolution, Trivy connects only to the local relay, without connecting directly to Maven Central.
KestreLynx relays requests to `repo.maven.apache.org` and includes `kestrelynx` in the `User-Agent`.

Requests for `.pom` files of modules read from the project are not forwarded to Maven Central.

### Notification delivery {#notification-delivery}

When delivery conditions are met, KestreLynx sends vulnerability findings, remediation plans, decision reasons, PR links and operation results, and rebuild start and follow-up results.
Destinations depend on the notification method as follows.

| Notification method | Destination |
| --- | --- |
| Slack Incoming Webhook | URL configured in `notify.slack_webhook_url` |
| Slack Bot | API on `slack.com` |
| Generic webhook | URL configured in `notify.generic_webhook_url` |
| Email | SMTP server configured in `notify.email.host` and `notify.email.port` |

Email uses SMTP with required TLS (`starttls` or implicit `tls`).
Each send has a total limit of 30 seconds from connection through `QUIT`, and communication is cut off when the deadline is reached.

Notifications may contain the following information.
Re-resolution notifications include the re-resolution outcomes.

| Destination | Content type | Information included |
| --- | --- | --- |
| All notification methods | Environment and source | Image names and digests, workload names, repository names, and source paths |
| All notification methods | Vulnerabilities and update comparisons | Package names and versions, vulnerability IDs, and comparison results |
| All notification methods | Re-resolution outcomes | Dependents updated with the target, update adoption, skipped updates, waiting periods, and reasons |
| All notification methods | CI rebuilds and follow-up checks | Workflow filename, branch, start result, link to the run, run result, and result of the check of the running images |
| Generic webhook | Rebuild targets and follow-up progress | Target workloads, image identifiers, targeted findings, and results of checks for image replacement and findings |
| Generic webhook | Re-resolution details | Version requirements, change lists, processing usage, and the earliest retry timestamp |
| Generic webhook | Remaining vulnerabilities and reasons for rejecting updates | Package names, versions, dependents, vulnerability IDs, occurrence counts, and KEV listing information |

See [Webhook rebuild fields](webhook-remediation-rebuild-reference.md) for details of the information sent about rebuilds.

Configure notification destinations according to the information you can share.
See [Notification destinations](configuration-notifications.md#notify-destinations) for settings, [Notification conditions](notification-conditions.md#notification-conditions) for delivery rules, and [Webhook field reference](webhook-reference.md#generic-webhook) for JSON contents.

### Checking for new releases {#release-check-download}

The following table shows where KestreLynx connects to check for a new release and what it retrieves.

| Program making the connection | Destination | Information retrieved |
| --- | --- | --- |
| KestreLynx | `ghcr.io` | Information referenced by tag `1` of `kitsunetrail/kestrelynx-release` (a small JSON document containing the version number and commit of the latest release) |

KestreLynx saves the release information in `release-check/` alongside the state file.
At the start of a scan, if KestreLynx can read a saved copy of the release information fetched less than 20 hours ago, it uses that copy without making a connection. Otherwise, it fetches the release information.

KestreLynx does not download the image contents. It sends no information about your environment or credentials configured for `ghcr.io` in `registries`.

If the KestreLynx image has no recorded version number, as can happen with an image you build yourself, KestreLynx makes no connection to check for a new release.
If the fetch fails, KestreLynx logs a warning and continues with the scan and notification.
It uses the saved information for the release notice if available. Otherwise, it omits the release notice from the notification for that cycle.

See [Checking for new releases](configuration.md#release-check) for the setting and [New release notice](slack-display.md#new-release) for how the notice appears in notifications.

## Credential destinations {#credential-destinations}

This section explains credential destinations and the restrictions applied by each program.

### GitHub credentials {#github-token-destinations}

This section explains where KestreLynx sends GitHub App credentials and GitHub tokens from `config.yml`.

The following table lists the destination for each type of credential.

| Credential | Destination |
| --- | --- |
| GitHub App private key | Never sent outside the KestreLynx host |
| Short-lived JWT signed with the private key | Only `api.github.com` over HTTPS |
| Issued installation access token | Only `api.github.com` over HTTPS |
| GitHub tokens in `config.yml` (`remediation.github.tokens` and `remediation.github.token`) | Only `api.github.com` over HTTPS |

KestreLynx does not include any of these credentials in the inputs of workflows it starts for rebuilds.

See [Credential checks](remediation-logic.md#credential-check) for the credentials used for each owner.
See [GitHub tokens](configuration-remediation.md#remediation-github) for required token permissions.

The owner is the `owner` part of the repository name `owner/name`.
The following table shows how KestreLynx handles redirects for each type of GitHub request.

| Request | Redirect destination | Credential settings | Redirect handling |
| --- | --- | --- | --- |
| All requests | Another host or a non-HTTPS URL | — | Reject |
| Requests authenticated as a GitHub App (requests with a JWT) and write requests | Within `api.github.com` | — | Do not follow |
| Read requests | URL on `api.github.com` containing an owner | — | Follow and select credentials again for the owner at the redirect destination |
| Read requests | URL on `api.github.com` without an owner | The redirected request carries credentials and either a GitHub App is registered or per-owner tokens (`remediation.github.tokens`) are configured | Reject |
| Read requests | URL on `api.github.com` without an owner | No GitHub App is registered and only the default token (`remediation.github.token`) is configured | Follow |

### Image registry credentials {#registry-credential-destinations}

This section covers the usernames and passwords specified in `registries` under [Image registry authentication settings](configuration.md#registries).
It explains when KestreLynx itself and Trivy use them and how their destinations are restricted.

The programs that use the credentials and their purposes are listed below.

| Program using credentials | When they are used | How destinations are restricted |
| --- | --- | --- |
| KestreLynx | Matching Kubernetes image names or reading update candidate tags and image information for remediation plans | Sends requests itself and restricts destinations |
| Trivy | Downloading images to scan | KestreLynx checks destinations before passing credentials to Trivy |

#### Credential destinations {#registry-credential-targets}

`host` specifies the registry host that uses the credentials.
A token service issues temporary tokens for accessing the registry.

A token service may be on a different host from the registry.
For example, Docker Hub uses `host: docker.io` with `token_hosts: [auth.docker.io]`.

Allowed token services are on the registry's host or hosts listed in `token_hosts`.
KestreLynx uses the same destination rules for its own requests and for checks before passing credentials to Trivy.

Credentials are sent over HTTPS.
Credentials may be used even for public images if a configured registry requires a login.

#### When KestreLynx reads registries {#registry-credential-kestrelynx}

KestreLynx handles credentials as follows when reading registries itself.

| Registry state | Credential handling |
| --- | --- |
| Not configured in `registries` | Not used (anonymous access) |
| Configured, and the registry does not require a login | Not used |
| Configured and requires a login at the registry itself | Sent to the registry |
| Configured and requires authentication at an allowed token service | Sent to the specified token service |
| Configured and requires authentication at a token service that is not allowed | Not sent |

Once the registry itself requests a login, KestreLynx includes credentials from the start in subsequent requests to that registry.

KestreLynx does not forward credentials to redirect destinations.

Allowed addresses depend on the host configuration.

| Destination host | Allowed addresses |
| --- | --- |
| Listed in `host` or `token_hosts` | Public, private, loopback, and shared carrier addresses (CGNAT, `100.64.0.0/10`) |
| Listed in neither `host` nor `token_hosts` | Public addresses only |

KestreLynx does not connect to link-local addresses.

#### When Trivy scans images {#registry-credential-trivy}

Trivy downloads images using configured credentials through the following steps.

1. Before scanning, KestreLynx sends requests without credentials to the registry to check where authentication is required
2. Only after confirming that every authentication destination is allowed, KestreLynx passes the credentials for that registry to Trivy
3. Trivy downloads the image and sends the necessary credentials itself

Credentials passed to Trivy are determined by the checks before scanning.

| Registry state | Credential handling |
| --- | --- |
| Not configured in `registries` | Not passed |
| Every checked authentication requirement specifies an allowed destination | Only the credentials for the target registry are passed |
| A response requires no login | Not passed |
| A response specifies a disallowed destination | Not passed |
| The authentication requirement cannot be checked | Not passed |

The preliminary checks and Trivy's image downloads are separate requests, and Trivy chooses where credentials are actually sent.
As a result, the following limitations apply.

- KestreLynx cannot detect changes in the registry's responses after the checks
- Trivy may include credentials in redirects within the same registry host, but does not forward them to other hosts
- The address restrictions for KestreLynx's own registry reads do not apply to Trivy's connections

Credentials may be sent to destinations that differ from those checked.
KestreLynx does not control where Trivy actually sends credentials.

The `TRIVY_USERNAME`, `TRIVY_PASSWORD`, and `GITHUB_TOKEN` variables read by Trivy are outside the credential destination restrictions for `registries` and are explained in [Environment variables used by Trivy](#trivy-environment-credentials).

### Environment variables used by Trivy {#trivy-environment-credentials}

Trivy may use the following environment variables set in the main KestreLynx container.

| Environment variables | When Trivy uses them and where they may be sent |
| --- | --- |
| `TRIVY_USERNAME` and `TRIVY_PASSWORD` | Registries and authentication endpoints contacted when downloading images or databases |
| `GITHUB_TOKEN` | Authentication endpoints used when downloading images or databases from `ghcr.io` |

[Destinations for `TRIVY_USERNAME` and `TRIVY_PASSWORD` are not limited to a specific registry](https://trivy.dev/docs/latest/guide/advanced/private-registries/#passing-credentials).
`GITHUB_TOKEN` is also used for authentication when downloading databases from `ghcr.io`; see [Trivy's explanation of database authentication errors](https://trivy.dev/docs/latest/references/troubleshooting/#denied).

When remediation planning is enabled, Trivy's vulnerability and Java databases are prepared before scanning.
Database preparation does not remove `TRIVY_*` variables from the environment.

After successful preparation, the ordinary scans of running images that follow and the subsequent comparison scans for the remediation plan use the same databases.
Environment variable handling for ordinary and comparison scans depends on the state before scanning.

| State before scanning | `TRIVY_*` in ordinary scans | `TRIVY_*` in comparison scans |
| --- | --- | --- |
| Database preparation succeeds | Removed | Removed |
| Database preparation fails | Retained | No comparison scans run |
| Remediation planning is disabled | Retained | No comparison scans run |

`GITHUB_TOKEN` remains in the environment under all these conditions.

### Work containers {#worker-credentials}

GitHub tokens and image registry credentials are not passed to work containers.

## Work container network {#worker-network}

Docker work containers use bridge networking.
Destinations are not restricted by a network allowlist.

For Kubernetes work Pods, the user applies a NetworkPolicy.
The example NetworkPolicy `kestrelynx-work` in `kubernetes-work.yaml` denies ingress and limits egress to DNS (UDP and TCP port 53) and TCP port 443 to IPv4 addresses outside specified ranges.

The TCP port 443 rule excludes private addresses (`10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`), link-local addresses (`169.254.0.0/16`), and CGNAT (`100.64.0.0/10`).
The example permits public HTTPS sites generally, rather than only npm and PyPI.

A networking implementation (CNI) that enforces NetworkPolicy is required, and standard NetworkPolicy does not block communication between a Pod and its execution node.
Until the CNI finishes applying restrictions to a new Pod, egress may be unrestricted for a few seconds (observed with the default K3s CNI).

See [Kubernetes language-package updates](remediation-setup-work-pods.md#kubernetes-language-updates) for installation adjustments and [Runtime restrictions](remediation-worker-logic.md#worker-restrictions) for restrictions other than networking.

package remediation

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/kitsunetrail/kestrelynx/internal/inventory"
	"github.com/kitsunetrail/kestrelynx/internal/scanner"
)

// upgradesOf reads the updates of the build target of a Dockerfile, packages
// being the OS packages of its running image.
func upgradesOf(t *testing.T, content, target string, packages ...string) []DockerfileUpgrade {
	t.Helper()
	d, prob := ParseDockerfile([]byte(content))
	if prob != nil {
		t.Fatalf("parse: %v", prob)
	}
	b, prob := d.ResolveBase(target)
	if prob != nil {
		t.Fatalf("resolve: %v", prob)
	}
	return d.packageUpgrades(b.Chain, packageSet(packages...))
}

// packageSet are packages by their names; one given as name@version is
// installed at that version.
func packageSet(names ...string) osPackages {
	set := osPackages{}
	for _, n := range names {
		name, version, _ := strings.Cut(n, "@")
		set.add(name, version)
	}
	return set
}

// commandsOf are the updates without the words taken for pinned packages.
func commandsOf(us []DockerfileUpgrade) []DockerfileUpgrade {
	var out []DockerfileUpgrade
	for _, u := range us {
		u.Pinned = nil
		out = append(out, u)
	}
	return out
}

func TestPackageUpgradesFound(t *testing.T) {
	cases := []struct {
		name    string
		file    string
		manager string
		command string
		line    int
	}{
		{"apk plain", "FROM node:24-alpine\nRUN apk upgrade --no-cache\n", "apk", "apk upgrade", 2},
		{"apk option first", "FROM alpine:3.22\nRUN apk -U upgrade\n", "apk", "apk upgrade", 2},
		{"apk without options", "FROM alpine:3.22\nRUN apk upgrade\n", "apk", "apk upgrade", 2},
		{"apk after update", "FROM alpine:3.22\nRUN apk update && apk upgrade && rm -rf /var/cache/apk/*\n", "apk", "apk upgrade", 2},
		{"apk short options joined", "FROM alpine:3.22\nRUN apk upgrade -Ua\n", "apk", "apk upgrade", 2},
		{"apk with a repository", "FROM alpine:3.22\nRUN apk upgrade --no-cache -X https://example.com/alpine/edge/main\n", "apk", "apk upgrade", 2},
		{"apk continued lines", "FROM alpine:3.22\nWORKDIR /app\nRUN set -eux; \\\n    apk upgrade --no-cache; \\\n    apk add --no-cache curl\n", "apk", "apk upgrade", 3},
		{"apk json form", "FROM alpine:3.22\nRUN [\"apk\", \"upgrade\", \"--no-cache\"]\n", "apk", "apk upgrade", 2},
		{"apk with a mount", "FROM alpine:3.22\nRUN --mount=type=cache,target=/var/cache/apk apk upgrade\n", "apk", "apk upgrade", 2},
		{"apt-get", "FROM ubuntu:24.04\nRUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*\n", "apt", "apt-get upgrade", 2},
		{"apt-get with a variable", "FROM debian:12\nRUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=\"--force-confold\" dist-upgrade\n", "apt", "apt-get dist-upgrade", 2},
		{"dnf", "FROM rockylinux:9\nRUN dnf -y upgrade --refresh && dnf clean all\n", "dnf", "dnf upgrade", 2},
		{"yum", "FROM amazonlinux:2\nRUN yum update -y\n", "dnf", "yum update", 2},
		{"microdnf", "FROM redhat/ubi9-minimal\nRUN microdnf upgrade -y --nodocs --setopt=install_weak_deps=0\n", "dnf", "microdnf upgrade", 2},
		{"apk json form with a mount", "FROM alpine:3.22\nRUN --mount=type=cache,target=/var/cache/apk [\"apk\", \"upgrade\"]\n", "apk", "apk upgrade", 2},
		{"apt with a dpkg option given in one word", "FROM debian:12\nRUN apt-get update -qq && apt-get -y -oDpkg::Options::=--force-confdef upgrade\n", "apt", "apt-get upgrade", 2},
		{"apt", "FROM debian:12\nRUN apt update && apt full-upgrade -qqy --no-install-recommends\n", "apt", "apt full-upgrade", 2},
		{"apt lists removed after the update", "FROM debian:12\nRUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*\nRUN apt-get update && rm -rf /var/lib/apt/lists/*\n", "apt", "apt-get upgrade", 2},
		{"dnf without docs", "FROM rockylinux:9\nRUN dnf -y upgrade --setopt=tsflags=nodocs --setopt install_weak_deps=False\n", "dnf", "dnf upgrade", 2},
		{"after commands that test nothing", "FROM alpine:3.22\nRUN set -eux && cd /tmp && echo start && apk add --no-cache curl && apk upgrade\n", "apk", "apk upgrade", 2},
		{"followed by a redirection of both outputs", "FROM alpine:3.22\nRUN apk upgrade --no-cache && npm ci > /dev/null 2>&1\n", "apk", "apk upgrade", 2},
		{"apk with apt configured in the same stage", "FROM alpine:3.22\nCOPY apt.conf /etc/apt/apt.conf\nRUN apk upgrade\n", "apk", "apk upgrade", 3},
		{"apt with a repository added", "FROM debian:12\nCOPY node.list /etc/apt/sources.list.d/node.list\nCOPY node.gpg /etc/apt/keyrings/node.gpg\nRUN apt-get update && apt-get -y upgrade\n", "apt", "apt-get upgrade", 4},
		{"apk with a repository added", "FROM alpine:3.22\nRUN echo https://example.com/alpine/edge/community >> /etc/apk/repositories\nRUN apk upgrade\n", "apk", "apk upgrade", 3},
		{"dnf with a repository added", "FROM rockylinux:9\nCOPY extra.repo /etc/yum.repos.d/extra.repo\nRUN dnf -y upgrade\n", "dnf", "dnf upgrade", 3},
		{"apk adding a package with a variable in its name and no version", "FROM alpine:3.22\nARG PHP=83\nRUN apk upgrade --no-cache && apk add --no-cache \"php${PHP}-fpm\" php${PHP}-pecl-redis\n", "apk", "apk upgrade", 3},
		{"apk beside a file named with variables", "FROM alpine:3.22\nARG V=1.2.3\nARG TARGETARCH\nRUN apk upgrade --no-cache && tar xzf tool-${V}-linux-${TARGETARCH}.tar.gz\n", "apk", "apk upgrade", 4},
		{"in the stage the target builds on", "FROM node:24-alpine AS base\nRUN apk upgrade --no-cache\nFROM base AS build\nRUN npm ci\nFROM base\nCOPY --from=build /app /app\n", "apk", "apk upgrade", 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := commandsOf(upgradesOf(t, c.file, ""))
			want := []DockerfileUpgrade{{Manager: c.manager, Command: c.command, Line: c.line}}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}
}

func TestPackageUpgradesNotFound(t *testing.T) {
	cases := []struct{ name, file string }{
		{"no update", "FROM alpine:3.22\nRUN apk add --no-cache curl\n"},
		{"packages named", "FROM alpine:3.22\nRUN apk upgrade --no-cache libssl3 libcrypto3\n"},
		{"simulated", "FROM alpine:3.22\nRUN apk upgrade --simulate\n"},
		{"some packages left out", "FROM alpine:3.22\nRUN apk upgrade --ignore busybox\n"},
		{"only the package manager", "FROM alpine:3.22\nRUN apk upgrade --self-upgrade-only\n"},
		{"apk add --upgrade", "FROM alpine:3.22\nRUN apk add --no-cache --upgrade openssl\n"},
		{"apt without the lists", "FROM ubuntu:24.04\nRUN apt-get upgrade -y\n"},
		{"apt dry run", "FROM ubuntu:24.04\nRUN apt-get update && apt-get upgrade -s\n"},
		{"apt download only", "FROM ubuntu:24.04\nRUN apt-get update && apt-get -dy upgrade\n"},
		{"apt from another release", "FROM debian:12\nRUN apt-get update && apt-get upgrade -y -t bookworm-backports\n"},
		{"apt install only", "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y --only-upgrade openssl\n"},
		{"dnf with packages", "FROM rockylinux:9\nRUN dnf -y upgrade openssl-libs\n"},
		{"dnf with an exclusion", "FROM rockylinux:9\nRUN dnf -y upgrade -x kernel\n"},
		{"dnf with an option not known", "FROM rockylinux:9\nRUN dnf -y upgrade --downloadonly\n"},
		{"in a comment", "FROM alpine:3.22\n# RUN apk upgrade --no-cache\nRUN echo ok\n"},
		{"in a quoted argument", "FROM alpine:3.22\nRUN echo 'apk upgrade --no-cache'\n"},
		{"in a file written by a here-document", "FROM alpine:3.22\nRUN cat <<EOF > /usr/local/bin/refresh\napk upgrade --no-cache\nEOF\n"},
		{"behind a variable", "FROM alpine:3.22\nARG PKG=apk\nRUN $PKG upgrade --no-cache\n"},
		{"in a build stage the target does not build on", "FROM alpine:3.22 AS build\nRUN apk upgrade --no-cache\nFROM alpine:3.22\nCOPY --from=build /out /out\n"},
		{"in a branch", "FROM alpine:3.22\nARG PATCH_OS=0\nRUN if [ \"$PATCH_OS\" = 1 ]; then apk upgrade; fi\n"},
		{"in the other branch", "FROM alpine:3.22\nRUN if [ -f /skip ]; then echo skip; else apk upgrade; fi\n"},
		{"behind a test", "FROM alpine:3.22\nARG PATCH_OS=0\nRUN [ \"$PATCH_OS\" = 1 ] && apk upgrade --no-cache\n"},
		{"behind a failure", "FROM alpine:3.22\nRUN apk add --no-cache curl || apk upgrade --no-cache\n"},
		{"in a loop with a condition", "FROM alpine:3.22\nRUN while [ -f /again ]; do apk upgrade; done\n"},
		{"in a case", "FROM alpine:3.22\nARG MODE=fast\nRUN case \"$MODE\" in full) apk upgrade ;; esac\n"},
		{"in a function that is defined", "FROM alpine:3.22\nRUN refresh() { apk upgrade; }; echo ok\n"},
		{"in a branch of a script given to sh", "FROM alpine:3.22\nRUN [\"sh\", \"-c\", \"if [ -f /x ]; then apk upgrade; fi\"]\n"},
		{"in a script given to sh in a branch", "FROM alpine:3.22\nRUN if [ -f /x ]; then sh -c 'apk upgrade'; fi\n"},
		{"in a file a here-document script writes", "FROM alpine:3.22\nRUN <<'BUILD'\ncat >/usr/local/bin/refresh <<'SCRIPT'\napk upgrade\nSCRIPT\nBUILD\n"},
		{"apt download only by an option value", "FROM debian:12\nRUN apt-get update && apt-get -y -o APT::Get::Download-Only=true upgrade\n"},
		{"apt simulated by an option value in one word", "FROM debian:12\nRUN apt-get update && apt-get -y -oAPT::Get::Simulate=1 upgrade\n"},
		{"apt option without a value", "FROM debian:12\nRUN apt-get update && apt-get -y upgrade -o\n"},
		{"apt lists removed before the update", "FROM debian:12\nRUN apt-get update && rm -rf /var/lib/apt/lists/*\nRUN apt-get -y upgrade\n"},
		{"apt lists fetched after the update", "FROM debian:12\nRUN apt-get -y upgrade\nRUN apt-get update\n"},
		{"apt lists only printed", "FROM debian:12\nRUN apt-get --print-uris update && apt-get -y upgrade\n"},
		{"apt lists fetched in a branch", "FROM debian:12\nRUN if [ -f /x ]; then apt-get update; fi; apt-get -y upgrade\n"},
		{"dnf excluding by an option value", "FROM rockylinux:9\nRUN dnf -y --setopt=exclude=openssl-libs upgrade\n"},
		{"dnf test transaction", "FROM rockylinux:9\nRUN dnf -y --setopt=tsflags=test upgrade\n"},
		{"dnf security updates only", "FROM rockylinux:9\nRUN dnf -y upgrade --security\n"},
		{"dnf from chosen repositories", "FROM rockylinux:9\nRUN dnf -y upgrade --disablerepo=* --enablerepo=baseos\n"},
		{"apk in a subshell", "FROM alpine:3.22\nRUN (apk upgrade --no-cache)\n"},
		{"apt lists fetched in a stage it builds on", "FROM debian:12 AS base\nRUN apt-get update\nFROM base\nRUN apt-get upgrade -y\n"},
		{"apk in a group", "FROM alpine:3.22\nRUN { apk upgrade --no-cache; apk add --no-cache curl; }\n"},
		{"after an unrelated test", "FROM alpine:3.22\nRUN [ -d /app ] || mkdir /app; apk upgrade --no-cache\n"},
		{"after a here-document that writes a file", "FROM alpine:3.22\nRUN <<'BUILD'\ncat >/etc/motd <<'TEXT'\nhello\nTEXT\napk upgrade --no-cache\nBUILD\n"},
		{"in a group behind a test", "FROM alpine:3.22\nARG PATCH_OS=0\nRUN [ \"$PATCH_OS\" = 1 ] && { echo patching; apk upgrade; } || true\n"},
		{"behind a test with a redirection", "FROM alpine:3.22\nRUN grep -q enabled /etc/patch-mode 2>&1 && apk upgrade || true\n"},
		{"after an early exit", "FROM alpine:3.22\nARG PATCH_OS=0\nRUN [ \"$PATCH_OS\" = 1 ] || exit 0; apk upgrade\n"},
		{"after an early exit behind a test", "FROM alpine:3.22\nRUN test -f /skip && exit 0; apk upgrade\n"},
		{"in a loop over words that are not literal", "FROM alpine:3.22\nARG RETRIES=0\nRUN for i in $(seq 1 \"$RETRIES\"); do apk upgrade && break; done\n"},
		{"in a loop over a variable", "FROM alpine:3.22\nARG TRIES=\nRUN for i in $TRIES; do apk upgrade; done\n"},
		{"behind a command that may fail by design", "FROM alpine:3.22\nRUN rm /tmp/patch-flag && apk upgrade\n"},
		{"behind a pipe", "FROM debian:12\nRUN apt-get update && yes | apt-get upgrade\n"},
		{"in the background", "FROM alpine:3.22\nRUN apk upgrade & wait\n"},
		{"in a here-document another command reads", "FROM alpine:3.22\nRUN <<'SCRIPT' cat > /usr/local/bin/refresh\napk upgrade\nSCRIPT\n"},
		{"in a here-document another interpreter runs", "FROM alpine:3.22\nRUN <<EOF\n#!/usr/bin/env python3\napk upgrade\nEOF\n"},
		{"apt lists fetched into a cache mount of another instruction", "FROM debian:12\nRUN --mount=type=cache,target=/var/lib/apt/lists apt-get update\nRUN apt-get -y upgrade\n"},
		{"apt lists deleted by another command", "FROM debian:12\nRUN apt-get update && find /var/lib/apt/lists -type f -delete && apt-get -y upgrade\n"},
		{"apt holding back what it cannot fetch", "FROM debian:12\nRUN apt-get update && apt-get -y --fix-missing upgrade\n"},
		{"apt holding back what it cannot fetch, short", "FROM debian:12\nRUN apt-get update && apt-get -ym upgrade\n"},
		{"dnf skipping what it cannot resolve", "FROM rockylinux:9\nRUN dnf -y upgrade --skip-broken\n"},
		{"dnf not limited to the best candidates", "FROM rockylinux:9\nRUN dnf -y upgrade --nobest\n"},
		{"an unterminated quote", "FROM alpine:3.22\nRUN echo 'x && apk upgrade\n"},
		{"apk full path", "FROM alpine:3.22\nRUN /sbin/apk upgrade --no-cache\n"},
		{"apk redirected", "FROM alpine:3.22\nRUN apk upgrade --no-cache > /dev/null 2>&1\n"},
		{"apk in a here-document", "FROM alpine:3.22\nRUN <<EOF\nset -e\n# refresh the packages\napk upgrade --no-cache\nEOF\n"},
		{"apk through sh -c", "FROM alpine:3.22\nRUN [\"sh\", \"-c\", \"apk update && apk upgrade\"]\n"},
		{"apk in a loop that always runs", "FROM alpine:3.22\nRUN sed -i 's/=.*$//' /etc/apk/world \\\n && for i in 1 2 3; do apk upgrade --no-cache && exit 0; sleep 5; done; exit 1\n"},
		{"after a failure that is ignored", "FROM alpine:3.22\nRUN apk del .build-deps || true; apk upgrade --no-cache\n"},
		{"after an ignored failure in the same chain", "FROM alpine:3.22\nRUN apk del .build-deps || : && apk upgrade --no-cache\n"},
		{"continued inside a here-document", "FROM alpine:3.22\nRUN <<EOF\n#!/bin/sh\nset -eu\napk upgrade \\\n    --no-cache\nEOF\n"},
		{"after a command that reads a script", "FROM alpine:3.22\nRUN . /opt/build-platform.sh; apk upgrade\n"},
		{"after eval", "FROM alpine:3.22\nARG PRE_BUILD=\nRUN eval \"$PRE_BUILD\"; apk upgrade\n"},
		{"behind sed", "FROM debian:12\nRUN apt-get update && sed -n '/^skip$/Q1' /etc/patch-mode && apt-get -y upgrade || true\n"},
		{"behind a test in front of a loop", "FROM alpine:3.22\nARG PATCH_OS=0\nRUN [ \"$PATCH_OS\" = 1 ] && for i in 1 2 3; do apk upgrade && break; done || true\n"},
		{"in a here-document joined to a redirection", "FROM alpine:3.22\nRUN <<'BUILD'\ncat >/usr/local/bin/refresh<<'SCRIPT'\napk upgrade\nSCRIPT\nBUILD\n"},
		{"in a string a command substitution builds", "FROM alpine:3.22\nRUN printf 'HOOK=%s\\n' \"$(printf '%s' \"set -e; apk upgrade; exit 0\" | base64)\" > /etc/hooks.env\n"},
		{"given to a script a shell runs", "FROM alpine:3.22\nRUN sh /opt/write-hook.sh -c 'apk upgrade'\n"},
		{"sent to the background by the default shell", "FROM debian:12\nRUN apt-get update && apt-get -y upgrade &>/tmp/apt.log\n"},
		{"under another shell", "FROM debian:12\nSHELL [\"pwsh\", \"-NoProfile\", \"-Command\"]\nRUN apt-get update; apt-get -y upgrade\n"},
		{"apt with a configuration file by a variable", "FROM debian:12\nRUN apt-get update && APT_CONFIG=/opt/prefetch.conf apt-get -y upgrade\n"},
		{"apt with a configuration file by ENV", "FROM debian:12\nENV APT_CONFIG=/opt/prefetch.conf\nRUN apt-get update && apt-get -y upgrade\n"},
		{"apt in the JSON form", "FROM debian:12\nRUN apt-get update\nRUN [\"apt-get\", \"-y\", \"upgrade\"]\n"},
		{"a shell checking the syntax only", "FROM alpine:3.22\nRUN [\"sh\", \"-nc\", \"apk upgrade\"]\n"},
		{"with a variable in an option", "FROM alpine:3.22\nARG REPO\nRUN apk upgrade --repository=$REPO\n"},
		{"after a comment in the line", "FROM alpine:3.22\nRUN echo ok # then\\\n  ; apk upgrade\n"},
		{"in a list sent to the background", "FROM debian:12\nRUN apt-get update && apt-get -y upgrade && echo patched & make assets\n"},
		{"apt configured by a file the Dockerfile writes", "FROM debian:12\nARG PREFETCH=false\nRUN printf 'APT::Get::Download-Only \"%s\";\\n' \"$PREFETCH\" > /etc/apt/apt.conf.d/99-prefetch\nRUN apt-get update && apt-get -y upgrade\n"},
		{"apt configured by a file a mount brings", "FROM debian:12\nRUN --mount=type=bind,source=prefetch.conf,target=/etc/apt/apt.conf.d/99-prefetch apt-get update && apt-get -y upgrade\n"},
		{"apt with preferences copied in", "FROM debian:12\nCOPY pins /etc/apt/preferences.d/pins\nRUN apt-get update && apt-get -y upgrade\n"},
		{"apk with the world file rewritten", "FROM alpine:3.22\nRUN echo libssl3=3.5.1-r0 >> /etc/apk/world\nRUN apk upgrade\n"},
		{"dnf with its configuration copied in", "FROM rockylinux:9\nCOPY dnf.conf /etc/dnf/dnf.conf\nRUN dnf -y upgrade\n"},
		{"apt configured by a directory copied in", "FROM debian:12\nARG PROFILE=prefetch\nCOPY apt/${PROFILE}/ /etc/apt/\nRUN apt-get update && apt-get -y upgrade\n"},
		{"apt holding packages", "FROM debian:12\nRUN apt-mark hold libssl3:amd64 openssl\nRUN apt-get update && apt-get upgrade -y\n"},
		{"apt holding a package named by a variable", "FROM debian:12\nARG HOLD_PACKAGE=libc6\nRUN apt-mark hold \"$HOLD_PACKAGE\"\nRUN apt-get update && apt-get -y upgrade\n"},
		{"apt holding with a redirection", "FROM debian:12\nRUN apt-mark hold libc6>/dev/null\nRUN apt-get update && apt-get -y upgrade\n"},
		{"apt holding by dpkg", "FROM debian:12\nRUN echo libc6 hold | dpkg --set-selections\nRUN apt-get update && apt-get -y upgrade\n"},
		{"apt installing a package named by a variable at a version", "FROM debian:12\nARG PKG=libssl3\nRUN apt-get update && apt-get install -y \"$PKG=3.0.11-1~deb12u2\"\nRUN apt-get update && apt-get -y upgrade\n"},
		{"apk adding a package named by a variable at a version", "FROM alpine:3.22\nARG PKG=libssl3\nRUN apk add \"${PKG}=3.5.1-r0\"\nRUN apk upgrade\n"},
		{"apk adding at a version a package with a variable in its name", "FROM alpine:3.22\nARG PG_MAJOR=17\nARG PG_VERSION=17.11-r0\nRUN apk upgrade --no-cache\nRUN apk add --no-cache \\\n    \"postgresql${PG_MAJOR}-client=${PG_VERSION}\" \\\n    \"libpq=${PG_VERSION}\"\n"},
		{"apt installing at a version a package with a variable in its name", "FROM debian:12\nARG PG_MAJOR=17\nRUN apt-get update && apt-get -y upgrade && apt-get install -y postgresql-client-$PG_MAJOR=17.5-1.pgdg120+1\n"},
		{"apk adding below a version a package with a variable in its name", "FROM alpine:3.22\nARG PY=3\nRUN apk upgrade && apk add \"python${PY}<3.13\"\n"},
		{"dnf installing at a version a package with a variable in its name", "FROM rockylinux:9\nARG PG_MAJOR=16\nARG PG_VERSION=16.4-1PGDG.rhel9\nRUN dnf -y upgrade && dnf -y install postgresql${PG_MAJOR}-server-${PG_VERSION}\n"},
		{"dnf locking versions", "FROM rockylinux:9\nRUN dnf versionlock add 'openssl*'\nRUN dnf -y upgrade\n"},
		{"dnf locking a version with a redirection", "FROM rockylinux:9\nRUN dnf versionlock add openssl-libs>/dev/null\nRUN dnf -y upgrade\n"},
		{"dnf with its directory written", "FROM rockylinux:9\nCOPY conf/ /etc/dnf/\nRUN dnf -y upgrade\n"},
		{"apt configured in a stage another stage copies from", "FROM debian:12 AS cfg\nRUN mkdir -p /out/etc/apt/apt.conf.d && echo 'APT::Get::Download-Only \"true\";' > /out/etc/apt/apt.conf.d/99prefetch\nFROM debian:12\nCOPY --from=cfg /out/ /\nRUN apt-get update && apt-get -y upgrade\n"},
		{"dnf with a setting saved by a command", "FROM rockylinux:9\nRUN dnf -y install dnf-plugins-core\nRUN dnf config-manager --save --setopt=tsflags=test\nRUN dnf -y upgrade\n"},
		{"a package and its version put together from variables", "FROM alpine:3.22\nENV PKG_NAME=libssl3\nENV PKG_VERSION=3.5.1-r0\nENV PKG_SPEC=${PKG_NAME}=${PKG_VERSION}\nRUN apk add \"$PKG_SPEC\"\nRUN apk upgrade --no-cache\n"},
		{"dnf installs a package with digits in its name at a version", "FROM rockylinux:9\nRUN dnf -y install java-17-openjdk-headless-17.0.12.0.7-2.el9.x86_64 ./rpms/openssl-libs-3.0.7-27.el9.riscv64.rpm\nRUN dnf -y upgrade\n"},
		{"apt with the file of a package", "FROM ubuntu:22.04\nADD https://example.com/packaging/releases/download/0.12.6.1-3/wkhtmltox_0.12.6.1-3.jammy_amd64.deb /tmp/wkhtmltox.deb\nRUN apt-get update && apt-get -y upgrade && apt-get install -y /tmp/wkhtmltox.deb\n"},
		{"apt with the file of a package under another name", "FROM ubuntu:22.04\nCOPY vendor/tool-build7.bin /tmp/pandoc.deb\nRUN apt-get update && apt-get -y upgrade && dpkg -i /tmp/pandoc.deb\n"},
		{"dnf with the file of a package at the end of a long address", "FROM rockylinux:9\nRUN dnf -y upgrade && dnf install -y https://example.com/" + strings.Repeat("releases/", 40) + "jq-1.6-15.el9.x86_64.rpm\n"},
		{"apt with the file of a package whose version is a variable", "FROM debian:bookworm-slim\nENV GH_VERSION=2.88.1\nADD https://example.com/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_amd64.deb /tmp/\nRUN apt-get update && apt-get -y upgrade && apt-get install -y \"/tmp/gh_${GH_VERSION}_linux_amd64.deb\"\n"},
		{"apt with the file of a package named without its version", "FROM ubuntu:22.04\nADD https://example.com/v13.6.0/deb/gitlab-runner_amd64.deb /tmp/\nRUN apt-get update && apt-get -y upgrade && apt-get install -y /tmp/gitlab-runner_amd64.deb\n"},
		{"apt with the file of a package named with its platform", "FROM debian:bookworm-slim\nADD https://example.com/releases/download/2025.2.1/cloudflared-linux-amd64.deb /tmp/\nRUN apt-get update && apt-get -y upgrade && apt-get install -y /tmp/cloudflared-linux-amd64.deb\n"},
		{"apt with the file of a package whose name has many parts", "FROM ubuntu:22.04\nCOPY linux-modules-nvidia-535-server-open-5.15.0-1067-gcp_5.15.0-1067.75+1_amd64.deb /tmp/\nRUN apt-get update && apt-get -y upgrade && apt-get install -y /tmp/linux-modules-nvidia-535-server-open-5.15.0-1067-gcp_5.15.0-1067.75+1_amd64.deb\n"},
		{"apk with the file of a package", "FROM alpine:3.22\nCOPY vendor/tool-1.2.3-r0.apk /tmp/\nRUN apk upgrade && apk add --allow-untrusted /tmp/tool-1.2.3-r0.apk\n"},
		{"apt with the file of a package named in the default of a variable", "FROM debian:bookworm-slim\nRUN apt-get update && apt-get -y upgrade && apt-get install -y curl ca-certificates\nRUN pkg=\"${DEB:-cloudflared-linux-amd64.deb}\"; curl -fsSL \"https://example.com/releases/download/2025.2.1/$pkg\" -o \"/tmp/$pkg\" && apt-get install -y \"/tmp/$pkg\"\n"},
		{"in an ONBUILD", "FROM alpine:3.22\nONBUILD RUN apk upgrade --no-cache\n"},
		{"in a COPY", "FROM alpine:3.22\nCOPY apk upgrade /tmp/\n"},
		{"with the escape directive", "# escape=`\nFROM alpine:3.22\nRUN apk upgrade --no-cache\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, prob := ParseDockerfile([]byte(c.file))
			if prob != nil {
				t.Fatalf("parse: %v", prob)
			}
			b, prob := d.ResolveBase("")
			if prob != nil {
				t.Fatalf("resolve: %v", prob)
			}
			if got := d.packageUpgrades(b.Chain, nil); len(got) != 0 {
				t.Fatalf("got %+v, want none", got)
			}
		})
	}
}

// The words that may name a package the Dockerfile installs at a version are
// taken from the whole file. Other words are among them, which only costs
// the lines of packages of those names.
func TestPackageUpgradesPinned(t *testing.T) {
	cases := []struct {
		name, file string
		command    string
		line       int
		pinned     []string
	}{
		{"apk versions and constraints",
			"FROM alpine:3.22\nRUN apk upgrade --no-cache && apk add --no-cache -t .deps 'openssl=3.5.1-r0' curl ca-certificates~=20250619\n",
			"apk upgrade", 2, []string{"ca-certificates", "openssl"}},
		{"apk repository tags, and a version in a branch",
			"FROM alpine:3.22\nRUN apk add 'libssl3@edge=3.5.1-r0' nginx@edge && if [ -f /x ]; then apk add zlib=1.3.1-r2; fi\nRUN apk upgrade\n",
			"apk upgrade", 3, []string{"libssl3", "nginx", "zlib"}},
		{"apk in the JSON form",
			"FROM alpine:3.22\nRUN [\"apk\", \"add\", \"libssl3=3.5.1-r0\"]\nRUN apk upgrade\n",
			"apk upgrade", 3, []string{"libssl3"}},
		{"apk in a script given to a shell",
			"FROM alpine:3.22\nRUN sh -c 'apk add libssl3=3.5.1-r0'\nRUN apk upgrade\n",
			"apk upgrade", 3, []string{"libssl3"}},
		{"apk over continued lines with a comment between",
			"FROM alpine:3.22\r\nRUN apk add \\\r\n    # the library\r\n    libssl3=3.5.1-r0 \\\r\n    zlib=1.3.1-r2\r\nRUN apk upgrade\r\n",
			"apk upgrade", 6, []string{"libssl3", "zlib"}},
		{"apk in a here-document",
			"FROM alpine:3.22\nRUN <<EOF\napk add /sbin/tini libssl3=3.5.1-r0\nEOF\nRUN apk upgrade\n",
			"apk upgrade", 5, []string{"libssl3"}},
		{"apk behind a cache mount",
			"FROM alpine:3.22\nRUN --mount=type=cache,target=/var/cache/apk apk add libssl3=3.5.1-r0\nRUN apk upgrade\n",
			"apk upgrade", 3, []string{"libssl3"}},
		{"apk after a command substitution",
			"FROM alpine:3.22\nRUN apk add \"curl=$(cat /tmp/curl.version)\" libssl3=3.5.1-r0\nRUN apk upgrade\n",
			"apk upgrade", 3, []string{"curl", "libssl3"}},
		{"apk beside a package of another kind at a version",
			"FROM node:24-alpine\nRUN apk upgrade --no-cache && npm install -g pnpm@10.34.9 @scope/tool@2 && apk add tini@community\n",
			"apk upgrade", 2, []string{"tini"}},
		{"apt versions",
			"FROM debian:12\nRUN apt-get update && apt-get upgrade -y && apt-get install -y libssl3:amd64=3.0.11-1~deb12u2 curl\n",
			"apt-get upgrade", 2, []string{"libssl3"}},
		{"apk with the version quoted apart",
			"FROM alpine:3.22\nARG SSL_VERSION=3.5.1-r0\nRUN apk add libssl3=\"$SSL_VERSION\" zlib\\<1.4 'busybox'=\"1.37.0-r18\"\nRUN apk upgrade --no-cache\n",
			"apk upgrade", 4, []string{"busybox", "libssl3", "zlib"}},
		{"apt with the version quoted apart",
			"FROM debian:12\nARG SSL_VERSION=3.0.11-1~deb12u2\nRUN apt-get update && apt-get install -y libssl3=\"${SSL_VERSION}\"\nRUN apt-get update && apt-get -y upgrade\n",
			"apt-get upgrade", 4, []string{"libssl3"}},
		{"dnf installs at a version",
			"FROM rockylinux:9\nRUN dnf -y install openssl-libs-3.0.7-27.el9.x86_64 zlib\nRUN dnf -y upgrade\n",
			"dnf upgrade", 3, []string{"openssl-libs"}},
		{"apk with the repository tag in a variable",
			"FROM alpine:3.22\nARG REPO=edge\nRUN apk add \"libssl3@${REPO}=3.5.1-r0\"\nRUN apk upgrade\n",
			"apk upgrade", 4, []string{"libssl3"}},
		{"apt with the architecture in a variable",
			"FROM debian:12\nARG DEB_ARCH=amd64\nRUN apt-get update && apt-get install -y \"libssl3:${DEB_ARCH}=3.0.11-1~deb12u2\"\nRUN apt-get update && apt-get -y upgrade\n",
			"apt-get upgrade", 4, []string{"libssl3"}},
		{"apt with a package whose name is a number",
			"FROM ubuntu:24.04\nRUN apt-get update && apt-get -y upgrade && apt-get install -y 2048=1.0.3-1build1\n",
			"apt-get upgrade", 2, []string{"2048"}},
		{"dnf with the version in a variable",
			"FROM rockylinux:9\nARG JQ_VERSION=1.6-15.el9\nRUN dnf -y install \"jq-${JQ_VERSION}\"\nRUN dnf -y upgrade\n",
			"dnf upgrade", 4, []string{"jq"}},
		{"in a script a COPY writes",
			"FROM alpine:3.22\nCOPY <<'EOF' /tmp/deps.sh\napk add libssl3=3.5.1-r0\nEOF\nRUN sh /tmp/deps.sh\nRUN apk upgrade --no-cache\n",
			"apk upgrade", 6, []string{"libssl3"}},
		{"with the package manager in a variable",
			"FROM alpine:3.22\nARG PKG_MGR=apk\nRUN \"$PKG_MGR\" add libssl3=3.5.1-r0\nRUN apk upgrade\n",
			"apk upgrade", 4, []string{"libssl3"}},
		{"apk with the version behind an expansion",
			"FROM alpine:3.22\nARG SSL_VERSION=3.5.1-r0\nRUN apk add \"libssl3${SSL_VERSION:+=$SSL_VERSION}\"\nRUN apk upgrade\n",
			"apk upgrade", 4, []string{"libssl3"}},
		{"apt with the architecture from a command",
			"FROM debian:12\nRUN apt-get update && apt-get install -y \"libssl3:$(dpkg --print-architecture)=3.0.11-1~deb12u2\"\nRUN apt-get update && apt-get -y upgrade\n",
			"apt-get upgrade", 3, []string{"libssl3"}},
		{"dnf with the version behind an expansion",
			"FROM rockylinux:9\nRUN dnf -y install \"jq-${JQ_VERSION:-1.6-15.el9}\"\nRUN dnf -y upgrade\n",
			"dnf upgrade", 3, []string{"jq"}},
		{"dnf with a redirection after the version",
			"FROM rockylinux:9\nRUN dnf -y install jq-1.6-15.el9>/dev/null\nRUN dnf -y upgrade\n",
			"dnf upgrade", 3, []string{"jq"}},
		{"beside a redirection of a file descriptor and a mount",
			"FROM alpine:3.22\nRUN --mount=type=cache,target=/var/cache/apk apk upgrade && apk add libssl3=3.5.1-r0 curl-minimal 2>&1\n",
			"apk upgrade", 2, []string{"libssl3"}},
		{"apk with the package and its version in a variable ENV sets",
			"FROM alpine:3.22\nENV SSL_SPEC=libssl3=3.5.1-r0 TOOLS=\"zlib=1.3.1-r2 musl-utils\"\nRUN apk add \"$SSL_SPEC\" $TOOLS\nRUN apk upgrade --no-cache\n",
			"apk upgrade", 4, []string{"libssl3", "zlib"}},
		{"apt with a package whose name has a version of its own in a variable",
			"FROM ubuntu:24.04\nENV NV_LIBNPP_PACKAGE=libnpp-13-3=13.3.1.5-1\nRUN apt-get update && apt-get -y upgrade && apt-get install -y ${NV_LIBNPP_PACKAGE}\n",
			"apt-get upgrade", 3, []string{"libnpp-13-3"}},
		{"apk with the package and its version as the default of a variable",
			"FROM alpine:3.22\nRUN apk add \"${SSL_DEP:-libssl3=3.5.1-r0}\"\nRUN apk upgrade\n",
			"apk upgrade", 3, []string{"libssl3"}},
		{"apk with the package and its version as the default of a default",
			"FROM alpine:3.22\nRUN apk add \"${SSL_DEP:-${DEFAULT_SSL_DEP:-libssl3=3.5.1-r0}}\"\nRUN apk upgrade\n",
			"apk upgrade", 3, []string{"libssl3"}},
		{"dnf installs a package with digits in its name at a version",
			"FROM rockylinux:9\nRUN dnf -y install java-17-openjdk-headless-17.0.12.0.7-2.el9.x86_64 openssl-libs-3.0.7-27.el9\nRUN dnf -y upgrade\n",
			"dnf upgrade", 3, []string{"java-17-openjdk-headless", "openssl-libs"}},
		{"apt beside the file of a package of another kind",
			"FROM debian:12\nCOPY tools.rpm extra.apk /tmp/\nRUN apt-get update && apt-get -y upgrade && apt-get install -y libssl3=3.0.11-1~deb12u2\n",
			"apt-get upgrade", 3, []string{"libssl3"}},
		{"in a stage the image is not built through",
			"FROM alpine:3.22 AS deps\nRUN apk add libssl3=3.5.1-r0\nFROM alpine:3.22\nCOPY --from=deps / /\nRUN apk upgrade\n",
			"apk upgrade", 5, []string{"libssl3"}},
	}
	// The packages of the image: the ones each case names, and ones no case
	// installs at a version.
	others := []string{"musl", "curl-minimal", "ca-certificates-bundle", "zlib-ng", "null", "apk-tools", "dnf", "apt"}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := upgradesOf(t, c.file, "", append(append([]string(nil), c.pinned...), others...)...)
			if len(got) != 1 || got[0].Command != c.command || got[0].Line != c.line {
				t.Fatalf("got %+v, want %s at line %d", got, c.command, c.line)
			}
			want := append([]string(nil), c.pinned...)
			sort.Strings(want)
			if !reflect.DeepEqual(got[0].Pinned, want) {
				t.Errorf("pinned = %v, want %v", got[0].Pinned, want)
			}
		})
	}
}

// A package of the image is taken for installed at a version when the file
// names the very version it is installed at, whatever name the file asks for
// it by: another package may provide that name, and a package installed at a
// version brings the ones built with it at the same version.
func TestPackageUpgradesPinnedByVersion(t *testing.T) {
	cases := []struct {
		name, file string
		packages   []string
		pinned     []string
	}{
		{"apk by a name another package provides",
			"FROM alpine:3.22\nRUN apk upgrade --no-cache\nRUN apk add --no-cache openssh-client=10.0_p1-r11\n",
			[]string{"openssh-client-default@10.0_p1-r11", "musl@1.2.5-r10"},
			[]string{"openssh-client-default"}},
		{"apk by that name beside the packages it brings",
			"FROM alpine:3.22\nRUN apk upgrade --no-cache\nRUN apk add --no-cache \\\n    openssh-client=10.0_p1-r11 \\\n    openssh-client-common=10.0_p1-r11 \\\n    openssh-keygen=10.0_p1-r11\n",
			[]string{"openssh-client-default@10.0_p1-r11", "openssh-keygen@10.0_p1-r11", "musl@1.2.5-r10"},
			[]string{"openssh-client-default", "openssh-keygen"}},
		{"apk with the version in a variable the file sets",
			"FROM alpine:3.22\nARG OPENSSH_VERSION=10.0_p1-r11\nRUN apk upgrade --no-cache && apk add \"openssh-client=${OPENSSH_VERSION}\"\n",
			[]string{"openssh-client-default@10.0_p1-r11", "musl@1.2.5-r10"},
			[]string{"openssh-client-default"}},
		{"apk with the version as the default of a variable",
			"FROM alpine:3.22\nRUN apk upgrade --no-cache && apk add \"openssh-client=${OPENSSH_VERSION:-10.0_p1-r11}\"\n",
			[]string{"openssh-client-default@10.0_p1-r11", "musl@1.2.5-r10"},
			[]string{"openssh-client-default"}},
		{"apt with a library the package is built with",
			"FROM debian:12\nRUN apt-get update && apt-get -y upgrade && apt-get install -y curl=7.88.1-10+deb12u5\n",
			[]string{"curl@7.88.1-10+deb12u5", "libcurl4@7.88.1-10+deb12u5", "libssl3@3.0.11-1~deb12u2"},
			[]string{"curl", "libcurl4"}},
		{"apt with an epoch in the version",
			"FROM debian:12\nRUN apt-get update && apt-get -y upgrade && apt-get install -y git=1:2.39.2-1.1\n",
			[]string{"git-man@1:2.39.2-1.1", "libssl3@3.0.11-1~deb12u2"},
			[]string{"git-man"}},
		{"another version than the package is installed at",
			"FROM alpine:3.22\nRUN apk upgrade --no-cache\nRUN apk add --no-cache openssh-client=10.0_p1-r11\n",
			[]string{"openssh-client-default@10.0_p1-r12", "musl@1.2.5-r10"},
			nil},
		{"a start of the version, which lets a newer one in",
			"FROM alpine:3.22\nRUN apk upgrade --no-cache\nRUN apk add --no-cache openssh-client=~10\n",
			[]string{"openssh-client-default@10.0_p1-r11", "musl@1.2.5-r10"},
			nil},
		{"no version",
			"FROM alpine:3.22\nRUN apk upgrade --no-cache\nRUN apk add --no-cache openssh-client\n",
			[]string{"openssh-client-default@10.0_p1-r11", "musl@1.2.5-r10"},
			nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := upgradesOf(t, c.file, "", c.packages...)
			if len(got) != 1 {
				t.Fatalf("got %+v, want one update", got)
			}
			if !reflect.DeepEqual(got[0].Pinned, c.pinned) {
				t.Errorf("pinned = %v, want %v", got[0].Pinned, c.pinned)
			}
		})
	}
}

// From the Dockerfile to the findings a rebuild is asked for: the finding of
// a package the file installs at its version, under a name another package
// provides, is none of them, and the finding of a package the update is free
// to bring forward is.
func TestDockerfileItemPinsByVersionKeepFindingsFromARebuild(t *testing.T) {
	e := newDFEnv()
	e.standard()
	e.gh.put("ex/app", ".", "Dockerfile", "FROM python:3.12.3-slim\nRUN apt-get update && apt-get upgrade -y && apt-get install -y curl=7.88.1-10+deb12u5 && rm -rf /var/lib/apt/lists/*\nCOPY . /app\n")
	in := dfInput("myapp:1", 'a', "app", appLayers,
		layered(finding("CVE-C", "libcurl4", "7.88.1-10+deb12u5", "7.88.1-10+deb12u6", scanner.SeverityHigh), 'c'),
		layered(finding("CVE-S", "libssl3", "3.0.11-1~deb12u2", "3.0.13-1~deb12u1", scanner.SeverityHigh), 'a'))
	plan := e.plan(t, bigLimits, []DockerfileMapping{dfMapping("compose/p/app", "Dockerfile", "")}, nil, in)
	it := onlyDockerfile(t, plan)
	want := []DockerfileUpgrade{{Manager: "apt", Command: "apt-get upgrade", Line: 2, Pinned: []string{"libcurl4"}}}
	if !reflect.DeepEqual(it.PackageUpgrades, want) {
		t.Fatalf("package upgrades = %+v, want %+v", it.PackageUpgrades, want)
	}
	var got []string
	for _, f := range upgradeFindings(it, in.Scan.Findings) {
		got = append(got, f.Package)
	}
	if !reflect.DeepEqual(got, []string{"libssl3"}) {
		t.Errorf("findings of %v, want those of libssl3 alone", got)
	}
}

// A word gives a bounded number of names however long it is.
func TestPackageUpgradesPinnedNamesPerWord(t *testing.T) {
	word := "x" + strings.Repeat("-1", 10000)
	d, prob := ParseDockerfile([]byte("FROM rockylinux:9\nRUN dnf -y upgrade\nRUN echo dnf " + word + " >/dev/null\n"))
	if prob != nil {
		t.Fatalf("parse: %v", prob)
	}
	r := d.upgradesRead()
	if r == nil {
		t.Fatal("the file was not read")
	}
	n := 0
	for name := range r.holds.pinned {
		if strings.HasPrefix(name, "x") {
			n++
		}
	}
	if n != maxNameCuts {
		t.Fatalf("the word gave %d names, want %d", n, maxNameCuts)
	}
}

func TestDockerfileUpgradeReaches(t *testing.T) {
	cases := []struct {
		manager string
		eco     inventory.Ecosystem
		want    bool
	}{
		{"apk", inventory.EcosystemAlpine, true},
		{"apk", inventory.EcosystemWolfi, true},
		{"apk", inventory.EcosystemChainguard, true},
		{"apk", inventory.EcosystemDebian, false},
		{"apk", inventory.EcosystemNpm, false},
		{"apt", inventory.EcosystemUbuntu, true},
		{"apt", inventory.EcosystemDebian, true},
		{"apt", inventory.EcosystemAlpine, false},
		{"dnf", inventory.EcosystemRocky, true},
		{"dnf", inventory.EcosystemRedHat, true},
		{"dnf", inventory.EcosystemUbuntu, false},
		{"zypper", inventory.EcosystemSLES, false},
	}
	for _, c := range cases {
		if got := (DockerfileUpgrade{Manager: c.manager}).Reaches(c.eco); got != c.want {
			t.Errorf("%s reaches %s = %v, want %v", c.manager, c.eco, got, c.want)
		}
	}
}

// Every build target of an item has to run the update: an item stands for
// all of them.
func TestSharedUpgrades(t *testing.T) {
	file := strings.Join([]string{
		"FROM node:24-alpine AS base",
		"RUN apk add --no-cache tini",
		"FROM base AS api",
		"RUN apk upgrade --no-cache",
		"FROM base AS worker",
		"RUN apk upgrade --no-cache && apk add --no-cache ffmpeg=7.1-r0",
		"FROM base AS tool",
		"RUN echo no update",
		"",
	}, "\n")
	d, prob := ParseDockerfile([]byte(file))
	if prob != nil {
		t.Fatalf("parse: %v", prob)
	}
	bases := func(targets ...string) map[string]DockerfileBase {
		m := map[string]DockerfileBase{}
		for _, tg := range targets {
			b, prob := d.ResolveBase(tg)
			if prob != nil {
				t.Fatalf("resolve %s: %v", tg, prob)
			}
			m[tg] = b
		}
		return m
	}
	got := sharedUpgrades(d, bases("api", "worker"), packageSet("ffmpeg", "tini"))
	want := []DockerfileUpgrade{{Manager: "apk", Command: "apk upgrade", Line: 4, Pinned: []string{"ffmpeg"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("api and worker: got %+v, want %+v", got, want)
	}
	if got := sharedUpgrades(d, bases("api", "tool"), nil); len(got) != 0 {
		t.Fatalf("api and tool: got %+v, want none", got)
	}
}

// The plan records the update on the item of the Dockerfile, whatever the
// item's own outcome is.
func TestDockerfileItemRecordsPackageUpgrades(t *testing.T) {
	e := newDFEnv()
	e.standard()
	// openssl and libc are OS packages of the running image; the Dockerfile
	// names a version for the first, and for a package the image has not;
	// neither is a version a package of the image is installed at.
	e.gh.put("ex/app", ".", "Dockerfile", "FROM python:3.12.3-slim\nRUN apt-get update && apt-get upgrade -y && apt-get install -y openssl=1.0 libc curl=8 && rm -rf /var/lib/apt/lists/*\nCOPY . /app\n")
	plan := e.plan(t, bigLimits, []DockerfileMapping{dfMapping("compose/p/app", "Dockerfile", "")}, nil,
		dfInput("myapp:1", 'a', "app", appLayers, standardFindings()...))
	it := onlyDockerfile(t, plan)
	want := []DockerfileUpgrade{{Manager: "apt", Command: "apt-get upgrade", Line: 2, Pinned: []string{"openssl"}}}
	if !reflect.DeepEqual(it.PackageUpgrades, want) {
		t.Fatalf("package upgrades = %+v, want %+v", it.PackageUpgrades, want)
	}
	if len(it.Entities) != 1 {
		t.Fatalf("entities = %d", len(it.Entities))
	}

	e = newDFEnv()
	e.standard()
	plan = e.plan(t, bigLimits, []DockerfileMapping{dfMapping("compose/p/app", "Dockerfile", "")}, nil,
		dfInput("myapp:1", 'a', "app", appLayers, standardFindings()...))
	if it := onlyDockerfile(t, plan); it.PackageUpgrades != nil {
		t.Fatalf("package upgrades = %+v, want none", it.PackageUpgrades)
	}
}

// The line of an instruction far down a long file.
func TestPackageUpgradesManyInstructions(t *testing.T) {
	var b strings.Builder
	b.WriteString("FROM alpine:3.22\n")
	for i := 0; i < 50000; i++ {
		b.WriteString("RUN :\n")
	}
	b.WriteString("RUN apk upgrade --no-cache\n")
	got := commandsOf(upgradesOf(t, b.String(), ""))
	want := []DockerfileUpgrade{{Manager: "apk", Command: "apk upgrade", Line: 50002}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// The file is read once, however many build targets build through it.
func TestPackageUpgradesReadsTheFileOnce(t *testing.T) {
	var b strings.Builder
	b.WriteString("FROM alpine:3.22 AS base\nRUN apk upgrade --no-cache\n")
	for i := 0; i < 20; i++ {
		b.WriteString("FROM base AS t" + string(rune('a'+i)) + "\nRUN echo ok\n")
	}
	d, prob := ParseDockerfile([]byte(b.String()))
	if prob != nil {
		t.Fatalf("parse: %v", prob)
	}
	bases := map[string]DockerfileBase{}
	for i := 0; i < 20; i++ {
		name := "t" + string(rune('a'+i))
		base, prob := d.ResolveBase(name)
		if prob != nil {
			t.Fatalf("resolve: %v", prob)
		}
		bases[name] = base
	}
	want := []DockerfileUpgrade{{Manager: "apk", Command: "apk upgrade", Line: 2}}
	for round := 0; round < 2; round++ {
		if got := sharedUpgrades(d, bases, nil); !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
	if d.reads != 1 {
		t.Fatalf("the file was read %d times, want 1", d.reads)
	}
}

// An image the workloads of two Dockerfiles run is not known to be built by
// the one that updates the packages, whatever the other one's outcome is.
func TestDockerfileItemsOfOneImageRecordNoPackageUpgrades(t *testing.T) {
	const upgrading = "FROM python:3.12.3-slim\nRUN apt-get update && apt-get upgrade -y\nCOPY . /app\n"
	maps := []DockerfileMapping{dfMapping("compose/p/app", "Dockerfile", ""), dfMapping("compose/p/worker", "worker/Dockerfile", "")}
	setup := func() *dfEnv {
		e := newDFEnv()
		e.standard()
		e.gh.put("ex/app", ".", "Dockerfile", upgrading)
		e.gh.put("ex/app", "worker", "Dockerfile", "FROM python@sha256:"+hex64('e')+"\nRUN apt-get update && apt-get upgrade -y\nCOPY . /app\n")
		return e
	}
	byPath := func(p Plan) map[string]DockerfileItem {
		t.Helper()
		out := map[string]DockerfileItem{}
		for _, it := range p.DockerfileItems {
			out[it.Source.Path] = it
		}
		if len(out) != 2 {
			t.Fatalf("plan has %d Dockerfile items: %+v", len(p.DockerfileItems), p.DockerfileItems)
		}
		return out
	}

	// Each workload runs its own image.
	items := byPath(setup().plan(t, bigLimits, maps, nil,
		dfInput("myapp:1", 'a', "app", appLayers, standardFindings()...),
		dfInput("myworker:1", 'b', "worker", appLayers, standardFindings()...)))
	for path, it := range items {
		if got := it.PackageUpgrades; len(got) != 1 || got[0].Command != "apt-get upgrade" {
			t.Fatalf("own image, %s: package upgrades = %+v", path, got)
		}
	}

	// Both workloads run the same image, and the worker's Dockerfile has no
	// running image recorded: its base is given by digest.
	shared := dfInput("myapp:1", 'a', "app", appLayers, standardFindings()...)
	shared.Services = append(shared.Services, ServiceRef{Project: "p", Service: "worker"})
	items = byPath(setup().plan(t, bigLimits, maps, nil, shared))
	if len(items["worker/Dockerfile"].Entities) != 0 {
		t.Fatalf("the worker's item has entities: %+v", items["worker/Dockerfile"].Entities)
	}
	for path, it := range items {
		if it.PackageUpgrades != nil {
			t.Errorf("%s: package upgrades = %+v, want none", path, it.PackageUpgrades)
		}
	}
}

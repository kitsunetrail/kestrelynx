package remediation

import (
	"strings"
	"testing"
)

func removalReq(content string) DockerfileRemovalRequest {
	return DockerfileRemovalRequest{
		Content: []byte(content),
		Remove:  []string{"apk-tools"},
		Keep:    []string{"ca-certificates-bundle"},
		ApkPath: "/sbin/apk",
		Paths:   []string{"/lib/apk/db/installed", "/etc/apk/world", "/sbin/apk", "/usr/lib/libapk.so.3.0.0"},
	}
}

const removalRun = "RUN /sbin/apk add --no-network ca-certificates-bundle && /sbin/apk del --no-network apk-tools"

func TestEditDockerfileRemovalAppendsToTheStage(t *testing.T) {
	for _, c := range []struct {
		name    string
		content string
		mut     func(*DockerfileRemovalRequest)
		want    string
		line    int
	}{
		{"root, one stage",
			"FROM node:24-alpine\nWORKDIR /app\nCMD [\"node\", \"main.js\"]\n", nil,
			"FROM node:24-alpine\nWORKDIR /app\nCMD [\"node\", \"main.js\"]\n" + removalRun + "\n", 4},
		{"no line break at the end",
			"FROM node:24-alpine\nCMD [\"node\"]", nil,
			"FROM node:24-alpine\nCMD [\"node\"]\n" + removalRun + "\n", 3},
		{"CRLF",
			"FROM node:24-alpine\r\nCMD [\"node\"]\r\n", nil,
			"FROM node:24-alpine\r\nCMD [\"node\"]\r\n" + removalRun + "\r\n", 3},
		{"CRLF without a line break at the end",
			"FROM node:24-alpine\r\nCMD [\"node\"]", nil,
			"FROM node:24-alpine\r\nCMD [\"node\"]\r\n" + removalRun + "\r\n", 3},
		{"a stage with nothing but FROM",
			"FROM node:24-alpine\n", nil,
			"FROM node:24-alpine\n" + removalRun + "\n", 2},
		{"user switched and restored",
			"FROM node:24-alpine\nUSER node\nCMD [\"node\"]\n",
			func(r *DockerfileRemovalRequest) { r.ImageUser = "node" },
			"FROM node:24-alpine\nUSER node\nCMD [\"node\"]\nUSER 0\n" + removalRun + "\nUSER node\n", 4},
		{"user with a group",
			"FROM node:24-alpine\nUSER 1000:1000\n",
			func(r *DockerfileRemovalRequest) { r.ImageUser = "1000:1000" },
			"FROM node:24-alpine\nUSER 1000:1000\nUSER 0\n" + removalRun + "\nUSER 1000:1000\n", 3},
		{"root written in the stage",
			"FROM node:24-alpine\nUSER node\nRUN true\nUSER root\n",
			func(r *DockerfileRemovalRequest) { r.ImageUser = "root" },
			"FROM node:24-alpine\nUSER node\nRUN true\nUSER root\n" + removalRun + "\n", 5},
		{"nothing to keep",
			"FROM node:24-alpine\n",
			func(r *DockerfileRemovalRequest) { r.Keep = nil; r.Remove = []string{"curl", "jq"} },
			"FROM node:24-alpine\nRUN /sbin/apk del --no-network curl jq\n", 2},
		{"apk elsewhere",
			"FROM cgr.dev/chainguard/wolfi-base\n",
			func(r *DockerfileRemovalRequest) { r.ApkPath = "/usr/bin/apk"; r.Keep = nil },
			"FROM cgr.dev/chainguard/wolfi-base\nRUN /usr/bin/apk del --no-network apk-tools\n", 2},
		{"the last of several stages",
			"FROM golang:1.26 AS build\nRUN go build\n\nFROM alpine:3.23\nCOPY --from=build /app /app\n", nil,
			"FROM golang:1.26 AS build\nRUN go build\n\nFROM alpine:3.23\nCOPY --from=build /app /app\n" + removalRun + "\n", 6},
		{"a named stage in the middle, comments after it left in place",
			"FROM alpine:3.23 AS web\nRUN true\n# next\n\nFROM alpine:3.23 AS other\nRUN true\n",
			func(r *DockerfileRemovalRequest) { r.Target = "web" },
			"FROM alpine:3.23 AS web\nRUN true\n" + removalRun + "\n# next\n\nFROM alpine:3.23 AS other\nRUN true\n", 3},
		{"after a here-document",
			"FROM alpine:3.23\nRUN <<EOF\necho one\nFROM not-a-stage\nEOF\n", nil,
			"FROM alpine:3.23\nRUN <<EOF\necho one\nFROM not-a-stage\nEOF\n" + removalRun + "\n", 6},
		{"after a continued instruction",
			"FROM alpine:3.23\nRUN apk add --no-cache \\\n    curl \\\n    jq\n", nil,
			"FROM alpine:3.23\nRUN apk add --no-cache \\\n    curl \\\n    jq\n" + removalRun + "\n", 5},
		{"a stage built from an earlier one",
			"FROM alpine:3.23 AS base\nRUN true\nFROM base\nRUN true\n", nil,
			"FROM alpine:3.23 AS base\nRUN true\nFROM base\nRUN true\n" + removalRun + "\n", 5},
		{"a volume elsewhere",
			"FROM alpine:3.23\nVOLUME /var/lib/data\n",
			func(r *DockerfileRemovalRequest) { r.ImageVolumes = []string{"/srv"} },
			"FROM alpine:3.23\nVOLUME /var/lib/data\n" + removalRun + "\n", 3},
		{"the stable frontend",
			"# syntax=docker/dockerfile:1\nFROM alpine:3.23\n", nil,
			"# syntax=docker/dockerfile:1\nFROM alpine:3.23\n" + removalRun + "\n", 3},
		{"another stage copies from a third",
			"FROM alpine:3.23 AS a\nFROM alpine:3.23 AS b\nCOPY --from=a /x /x\nFROM alpine:3.23\nRUN --mount=type=bind,from=b,target=/b true\n", nil,
			"FROM alpine:3.23 AS a\nFROM alpine:3.23 AS b\nCOPY --from=a /x /x\nFROM alpine:3.23\nRUN --mount=type=bind,from=b,target=/b true\n" + removalRun + "\n", 6},
		{"a build-time bundle added and deleted",
			"FROM alpine:3.23\nRUN apk add --no-cache --virtual .build-deps gcc make \\\n    && make install \\\n    && apk del .build-deps\n", nil,
			"FROM alpine:3.23\nRUN apk add --no-cache --virtual .build-deps gcc make \\\n    && make install \\\n    && apk del .build-deps\n" + removalRun + "\n", 5},
		{"a platform written with a variable",
			"FROM --platform=$BUILDPLATFORM alpine:3.23\n", nil,
			"FROM --platform=$BUILDPLATFORM alpine:3.23\n" + removalRun + "\n", 2},
		{"a here-document with quotes in its command",
			"FROM alpine:3.23\nRUN sh -e <<'EOF'\necho \"it's\"\nEOF\n", nil,
			"FROM alpine:3.23\nRUN sh -e <<'EOF'\necho \"it's\"\nEOF\n" + removalRun + "\n", 5},
		{"a here-document with an expansion on its first line",
			"FROM alpine:3.23\nARG DIR=/srv\nCOPY <<EOF ${DIR}/note\nhello\nEOF\n", nil,
			"FROM alpine:3.23\nARG DIR=/srv\nCOPY <<EOF ${DIR}/note\nhello\nEOF\n" + removalRun + "\n", 6},
		{"deletes other packages with options",
			"FROM alpine:3.23\nRUN apk --no-cache del --purge --no-network curl jq && rm -rf /tmp/x\n", nil,
			"FROM alpine:3.23\nRUN apk --no-cache del --purge --no-network curl jq && rm -rf /tmp/x\n" + removalRun + "\n", 3},
		{"deletes other packages, a tab after the name of the instruction",
			"FROM alpine:3.23\nRUN\tapk del jq\n", nil,
			"FROM alpine:3.23\nRUN\tapk del jq\n" + removalRun + "\n", 3},
		{"deletes other packages after a flag of RUN",
			"FROM alpine:3.23\nRUN --network=none apk del jq\n", nil,
			"FROM alpine:3.23\nRUN --network=none apk del jq\n" + removalRun + "\n", 3},
		{"a build-time bundle deleted after a command with a substitution",
			"FROM alpine:3.23\nRUN apk add --no-cache --virtual .build-deps gcc make && make -j\"$(nproc || echo 1)\" > /dev/null && apk del .build-deps\n", nil,
			"FROM alpine:3.23\nRUN apk add --no-cache --virtual .build-deps gcc make && make -j\"$(nproc || echo 1)\" > /dev/null && apk del .build-deps\n" + removalRun + "\n", 3},
		{"a build-time bundle deleted after a back-quoted substitution in quotes",
			"FROM alpine:3.23\nRUN apk add --no-cache --virtual .build-deps gcc && echo \"`date`\" && apk del .build-deps\n", nil,
			"FROM alpine:3.23\nRUN apk add --no-cache --virtual .build-deps gcc && echo \"`date`\" && apk del .build-deps\n" + removalRun + "\n", 3},
		{"deletes other packages by the path of apk",
			"FROM alpine:3.23\nRUN /sbin/apk del -q curl; echo done\n", nil,
			"FROM alpine:3.23\nRUN /sbin/apk del -q curl; echo done\n" + removalRun + "\n", 3},
		{"adds a package whose name starts like the word",
			"FROM alpine:3.23\nRUN apk add --no-cache del-tool apk-tools-doc\n", nil,
			"FROM alpine:3.23\nRUN apk add --no-cache del-tool apk-tools-doc\n" + removalRun + "\n", 3},
		{"deletes other packages already",
			"FROM alpine:3.23\nRUN apk del --no-network curl\n", nil,
			"FROM alpine:3.23\nRUN apk del --no-network curl\n" + removalRun + "\n", 3},
	} {
		req := removalReq(c.content)
		if c.mut != nil {
			c.mut(&req)
		}
		got, prob := EditDockerfileRemoval(req)
		if prob != nil {
			t.Errorf("%s: %v", c.name, prob)
			continue
		}
		if string(got.Content) != c.want {
			t.Errorf("%s:\n%q\nwant\n%q", c.name, got.Content, c.want)
		}
		if got.Line != c.line {
			t.Errorf("%s: line %d, want %d", c.name, got.Line, c.line)
		}
	}
}

func TestEditDockerfileRemovalRefuses(t *testing.T) {
	for _, c := range []struct {
		name    string
		content string
		mut     func(*DockerfileRemovalRequest)
		want    Reason
	}{
		{"another stage is built from the stage",
			"FROM alpine:3.23 AS web\nFROM web\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalStageShared},
		{"another stage copies from the stage by name",
			"FROM alpine:3.23 AS web\nFROM alpine:3.23\nCOPY --from=WEB /x /x\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalStageShared},
		{"another stage copies from the stage by index",
			"FROM alpine:3.23 AS web\nFROM alpine:3.23\nCOPY --from=0 /x /x\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalStageShared},
		{"another stage mounts the stage",
			"FROM alpine:3.23 AS web\nFROM alpine:3.23\nRUN --mount=type=bind,from=web,target=/w true\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalStageShared},
		{"another stage copies from a stage named by a variable",
			"FROM alpine:3.23 AS web\nFROM alpine:3.23\nARG S=web\nCOPY --from=$S /x /x\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalStageShared},
		{"ONBUILD in another stage copies from the stage",
			"FROM alpine:3.23 AS web\nFROM alpine:3.23\nONBUILD COPY --from=web /x /x\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalStageShared},
		{"ONBUILD in the stage",
			"FROM alpine:3.23\nONBUILD RUN true\n", nil, ReasonRemovalDockerfileOnBuild},
		{"SHELL in the stage",
			"FROM alpine:3.23\nSHELL [\"/bin/ash\", \"-c\"]\n", nil, ReasonRemovalDockerfileShell},
		{"SHELL in a stage it is built from",
			"FROM alpine:3.23 AS base\nSHELL [\"/bin/ash\", \"-c\"]\nFROM base\n", nil, ReasonRemovalDockerfileShell},
		{"a shell the image sets",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.ImageShell = []string{"/bin/bash", "-c"} }, ReasonRemovalDockerfileShell},
		{"a volume over the package database",
			"FROM alpine:3.23\nVOLUME /lib/apk\n", nil, ReasonRemovalDockerfileVolume},
		{"a volume over the database itself, as JSON",
			"FROM alpine:3.23\nVOLUME [\"/data\", \"/lib/apk/db\"]\n", nil, ReasonRemovalDockerfileVolume},
		{"a volume over the root",
			"FROM alpine:3.23\nVOLUME /\n", nil, ReasonRemovalDockerfileVolume},
		{"a volume over a removed file",
			"FROM alpine:3.23\nVOLUME /usr/lib\n", nil, ReasonRemovalDockerfileVolume},
		{"a volume written with a variable",
			"FROM alpine:3.23\nVOLUME $DATA\n", nil, ReasonRemovalDockerfileVolume},
		{"a volume in a stage it is built from",
			"FROM alpine:3.23 AS base\nVOLUME /etc/apk\nFROM base\n", nil, ReasonRemovalDockerfileVolume},
		{"a volume the image sets",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.ImageVolumes = []string{"/etc"} }, ReasonRemovalDockerfileVolume},
		{"a volume that is not absolute",
			"FROM alpine:3.23\nVOLUME data\n", nil, ReasonRemovalDockerfileVolume},
		{"an inherited user that is not root",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.ImageUser = "nginx" }, ReasonRemovalUserUnresolved},
		{"a user written with a variable",
			"FROM alpine:3.23\nUSER $APP\n", func(r *DockerfileRemovalRequest) { r.ImageUser = "app" }, ReasonRemovalUserUnresolved},
		{"a user the image does not end with",
			"FROM alpine:3.23\nUSER app\n", func(r *DockerfileRemovalRequest) { r.ImageUser = "other" }, ReasonRemovalUserUnresolved},
		{"a user the file sets and the image does not",
			"FROM alpine:3.23\nUSER app\n", nil, ReasonRemovalUserUnresolved},
		{"a user of another form",
			"FROM alpine:3.23\nUSER App.User\n", func(r *DockerfileRemovalRequest) { r.ImageUser = "App.User" }, ReasonRemovalUserUnresolved},
		{"the escape directive",
			"# escape=`\nFROM alpine:3.23\n", nil, ReasonDockerfileEscape},
		{"another frontend",
			"# syntax=example.com/frontend:1\nFROM alpine:3.23\n", nil, ReasonDockerfileFrontend},
		{"the labs frontend",
			"# syntax=docker/dockerfile:1-labs\nFROM alpine:3.23\n", nil, ReasonDockerfileFrontend},
		{"the file ends in a continuation",
			"FROM alpine:3.23\nRUN true \\\n", nil, ReasonRemovalDockerfileUnterminated},
		{"the file ends in a continuation and a comment",
			"FROM alpine:3.23\nRUN true \\\n# done\n", nil, ReasonRemovalDockerfileUnterminated},
		{"the stage already deletes the package",
			"FROM alpine:3.23\nRUN apk del --no-network apk-tools\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package among others",
			"FROM alpine:3.23\nRUN true && /sbin/apk del curl apk-tools; true\n", nil, ReasonRemovalAlreadyInSource},
		{"a here-document operator that stands alone",
			"FROM alpine:3.23 AS web\nRUN true # << 'WORKDIR /app'\nFROM alpine:3.23\nWORKDIR /app\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalDockerfileUnsupported},
		{"a form feed before an instruction",
			"FROM alpine:3.23 AS web\nRUN true\n\fFROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalDockerfileUnsupported},
		{"a vertical tab",
			"FROM alpine:3.23\n\vSHELL [\"/bin/ash\"]\n", nil, ReasonRemovalDockerfileUnsupported},
		{"a carriage return inside a line",
			"FROM alpine:3.23\nRUN true\rSHELL x\n", nil, ReasonRemovalDockerfileUnsupported},
		{"a here-document in a comment of a line that ends inside a quote",
			"FROM alpine:3.23 AS web\nRUN true # <<'WORKDIR /app' \"open\nFROM alpine:3.23\nWORKDIR /app\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalDockerfileUnsupported},
		{"a no-break space after a stage name",
			"FROM alpine:3.23 AS web\nFROM web\u00a0\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalDockerfileUnsupported},
		{"a no-break space inside the frontend comment",
			"#\u00a0syntax=example.com/frontend:1\nFROM alpine:3.23\n", nil, ReasonRemovalDockerfileUnsupported},
		{"another stage built from the stage, quoted",
			"FROM alpine:3.23 AS web\nFROM \"web\"\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalDockerfileUnsupported},
		{"ONBUILD in a stage it is built from",
			"FROM alpine:3.23 AS base\nONBUILD RUN apk del apk-tools\nFROM base\nRUN apk add apk-tools\n", nil, ReasonDockerfileOnBuild},
		{"the stage already deletes the package, quoted in part",
			"FROM alpine:3.23\nRUN apk del apk-to\"ols\"\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, its name continued on the next line",
			"FROM alpine:3.23\nRUN apk del apk-\\\ntools\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, as a JSON array with an escape",
			"FROM alpine:3.23\nRUN [\"apk\",\"del\",\"apk-\\u0074ools\"]\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, its output redirected",
			"FROM alpine:3.23\nRUN apk del --no-network apk-tools>/dev/null\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, as a JSON array after a flag of RUN",
			"FROM alpine:3.23\nRUN --network=none [\"apk\",\"del\",\"--no-network\",\"apk-\\u0074ools\"]\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage deletes a package spelled with an escape",
			"FROM alpine:3.23\nRUN sh -c \"apk del $(printf 'apk-\\\\x74ools')\"\n", nil, ReasonRemovalAlreadyInSource},
		{"a here-document in a comment of a line with an empty expansion",
			"FROM alpine:3.23 AS web\nRUN true # <<'WORKDIR /app' ${}\nFROM alpine:3.23\nWORKDIR /app\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalDockerfileUnsupported},
		{"a here-document in a comment of a line with an open expansion",
			"FROM alpine:3.23 AS web\nRUN true # <<'WORKDIR /app' ${X\nFROM alpine:3.23\nWORKDIR /app\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalDockerfileUnsupported},
		{"the stage deletes other packages, output redirected",
			"FROM alpine:3.23\nRUN apk del curl>/dev/null 2>&1\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage deletes packages by a pattern",
			"FROM nginx:1.30-alpine\nRUN apk del 'nginx-module-*'\n", func(r *DockerfileRemovalRequest) { r.Remove = []string{"nginx-module-njs"}; r.Keep = nil }, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, redirections before its name",
			"FROM alpine:3.23\nRUN apk del >/dev/null 2>&1 apk-tools\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage deletes packages listed in a file",
			"FROM alpine:3.23\nRUN xargs -r apk del < /tmp/build-deps\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage deletes packages another command lists",
			"FROM alpine:3.23\nRUN cat /tmp/build-deps | xargs apk del\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, command and name spelled with escapes after a flag of RUN",
			"FROM alpine:3.23\nRUN --network=none [\"\\u0061pk\",\"d\\u0065l\",\"apk-\\u0074ools\"]\n", nil, ReasonRemovalAlreadyInSource},
		{"a here-document in a comment of a line with one expansion inside another",
			"FROM alpine:3.23 AS web\nRUN true # <<'WORKDIR /app' ${A:-${B}\nFROM alpine:3.23\nWORKDIR /app\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalDockerfileUnsupported},
		{"the stage deletes packages another command lists, besides one written out",
			"FROM alpine:3.23\nRUN cat /tmp/build-deps | xargs -r apk del jq\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, after an option that takes a variable",
			"FROM alpine:3.23\nRUN apk --cache-dir \"${APK_CACHE_DIR}\" del apk-tools\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, a redirection written against del",
			"FROM alpine:3.23\nRUN apk del>/dev/null apk-tools\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage deletes what depends on a package",
			"FROM alpine:3.23\nRUN apk del --rdepends libcurl\n", func(r *DockerfileRemovalRequest) { r.Remove = []string{"curl"}; r.Keep = nil }, ReasonRemovalAlreadyInSource},
		{"the stage deletes what depends on a package, by the short option",
			"FROM alpine:3.23\nRUN apk del -r libcurl\n", func(r *DockerfileRemovalRequest) { r.Remove = []string{"curl"}; r.Keep = nil }, ReasonRemovalAlreadyInSource},
		{"the stage deletes packages through another program",
			"FROM alpine:3.23\nRUN sudo apk del jq\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, after an option with a substitution",
			"FROM alpine:3.23\nRUN apk --arch \"$(uname -m)\" del apk-tools\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, a descriptor copied before del",
			"FROM alpine:3.23\nRUN apk 2>&1 del apk-tools\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage deletes another package in the background",
			"FROM alpine:3.23\nRUN apk del jq & wait\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, after an option with a substitution that holds an operator",
			"FROM alpine:3.23\nRUN apk --arch \"$(cat /etc/apk/arch || uname -m)\" del apk-tools\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, after an option with a back-quoted substitution",
			"FROM alpine:3.23\nRUN apk --arch `cat /etc/apk/arch; true` del apk-tools\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, after a quoted operator",
			"FROM alpine:3.23\nRUN apk --root 'a;b' del apk-tools\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, after an option with a case in a substitution",
			"FROM alpine:3.23\nRUN apk --arch $(case \"$TARGETARCH\" in amd64) echo x86_64 ;; *) uname -m ;; esac) del apk-tools\n", nil, ReasonRemovalAlreadyInSource},
		{"apk in one command and del in another",
			"FROM alpine:3.23\nRUN apk add jq && echo del\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package inside a substitution",
			"FROM alpine:3.23\nRUN echo \"$(apk del apk-tools)\"\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage deletes packages named by a variable",
			"FROM alpine:3.23\nRUN apk del $PACKAGES\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage deletes packages in a subshell",
			"FROM alpine:3.23\nRUN (apk del apk-tools)\n", nil, ReasonRemovalAlreadyInSource},
		{"a line that starts with a wide space",
			"FROM alpine:3.23\n\u3000SHELL [\"/bin/ash\"]\n", nil, ReasonRemovalDockerfileUnsupported},
		{"an interpreter line before the frontend",
			"#!/usr/bin/env docker\n# syntax=example.com/frontend:1\nFROM alpine:3.23\n", nil, ReasonRemovalDockerfileUnsupported},
		{"a frontend comment after another comment",
			"# a note\n# syntax=example.com/frontend:1\nFROM alpine:3.23\n", nil, ReasonRemovalDockerfileUnsupported},
		{"the development frontend",
			"# syntax=docker/dockerfile-upstream:master\nFROM alpine:3.23\n", nil, ReasonDockerfileFrontend},
		{"the frontend without a version",
			"# syntax=docker/dockerfile\nFROM alpine:3.23\n", nil, ReasonDockerfileFrontend},
		{"another stage built from a variable",
			"ARG BASE=web\nFROM alpine:3.23 AS web\nFROM ${BASE}\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonDockerfileVariable},
		{"the stage itself built from a variable",
			"ARG BASE=alpine:3.23\nFROM $BASE\n", nil, ReasonDockerfileVariable},
		{"another stage copies from the stage by a padded index",
			"FROM alpine:3.23 AS web\nFROM alpine:3.23\nCOPY --from=00 /x /x\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalStageShared},
		{"another stage copies with a quoted flag",
			"FROM alpine:3.23 AS web\nFROM alpine:3.23\nCOPY --\"from\"=web /x /x\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalStageShared},
		{"another stage copies with a wholly quoted flag",
			"FROM alpine:3.23 AS web\nFROM alpine:3.23\nCOPY \"--from=web\" /x /x\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalStageShared},
		{"ONBUILD in another stage copies by a padded index",
			"FROM alpine:3.23 AS web\nFROM alpine:3.23\nONBUILD COPY --from=000 /x /x\n", func(r *DockerfileRemovalRequest) { r.Target = "web" }, ReasonRemovalStageShared},
		{"a volume as JSON with a variable",
			"FROM alpine:3.23\nVOLUME [\"/${DATA}\"]\n", nil, ReasonRemovalDockerfileVolume},
		{"a volume of the image with a variable",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.ImageVolumes = []string{"/$DATA"} }, ReasonRemovalDockerfileVolume},
		{"the stage already deletes the package, as a JSON array",
			"FROM alpine:3.23\nRUN [\"apk\",\"del\",\"apk-tools\"]\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, without spaces around the operator",
			"FROM alpine:3.23\nRUN apk del apk-tools&&true\n", nil, ReasonRemovalAlreadyInSource},
		{"the stage already deletes the package, in a here-document",
			"FROM alpine:3.23\nRUN <<EOF\nset -e\napk del apk-tools\nEOF\n", nil, ReasonRemovalAlreadyInSource},
		{"a missing target",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.Target = "nope" }, ReasonDockerfileTargetMissing},
		{"a path of apk that is not known",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.ApkPath = "/opt/apk" }, ReasonRemovalApkPath},
		{"a path of apk with a command in it",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.ApkPath = "/sbin/apk; rm -rf /" }, ReasonRemovalApkPath},
		{"a name that is not a package name",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.Remove = []string{"curl;rm"} }, ReasonDockerfileInvalid},
		{"a kept name with a line break",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.Keep = []string{"a\nRUN evil"} }, ReasonDockerfileInvalid},
		{"a name of a package file",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.Keep = []string{"x.apk"} }, ReasonDockerfileInvalid},
		{"nothing to remove",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.Remove = nil }, ReasonDockerfileInvalid},
		{"a name twice",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.Remove = []string{"curl"}; r.Keep = []string{"curl"} }, ReasonDockerfileInvalid},
		{"a path that is not absolute",
			"FROM alpine:3.23\n", func(r *DockerfileRemovalRequest) { r.Paths = []string{"lib/apk/db/installed"} }, ReasonDockerfileInvalid},
	} {
		req := removalReq(c.content)
		if c.mut != nil {
			c.mut(&req)
		}
		got, prob := EditDockerfileRemoval(req)
		if prob == nil {
			t.Errorf("%s: edited to %q", c.name, got.Content)
			continue
		}
		if prob.Reason != c.want {
			t.Errorf("%s: reason %s (%s), want %s", c.name, prob.Reason, prob.Detail, c.want)
		}
	}
}

func TestEditDockerfileRemovalWritesNamesInOrder(t *testing.T) {
	req := removalReq("FROM alpine:3.23\n")
	req.Remove, req.Keep = []string{"jq", "curl"}, []string{"tzdata", "ca-certificates-bundle"}
	got, prob := EditDockerfileRemoval(req)
	if prob != nil {
		t.Fatal(prob)
	}
	want := "RUN /sbin/apk add --no-network ca-certificates-bundle tzdata && /sbin/apk del --no-network curl jq"
	if len(got.Added) != 1 || got.Added[0] != want {
		t.Fatalf("%q", got.Added)
	}
	if req.Remove[0] != "jq" || req.Keep[0] != "tzdata" {
		t.Error("the request was reordered")
	}
}

func TestApkPathsIsACopy(t *testing.T) {
	p := ApkPaths()
	p[0] = "/opt/apk"
	if ApkPaths()[0] != "/sbin/apk" {
		t.Error("the known paths were changed through the returned slice")
	}
}

func TestStableFrontends(t *testing.T) {
	for _, v := range []string{"docker/dockerfile:1", "docker/dockerfile:1.7", "docker/dockerfile:1.7.1", "docker.io/docker/dockerfile:1", "index.docker.io/docker/dockerfile:1.19"} {
		if !stableFrontendRE.MatchString(v) {
			t.Errorf("%q refused", v)
		}
	}
	for _, v := range []string{"docker/dockerfile", "docker/dockerfile:latest", "docker/dockerfile:1-labs", "docker/dockerfile:labs", "docker/dockerfile:master", "docker/dockerfile-upstream:1", "docker/dockerfile:2", "docker/dockerfile:1@sha256:00", "example.com/docker/dockerfile:1"} {
		if stableFrontendRE.MatchString(v) {
			t.Errorf("%q accepted", v)
		}
	}
}

func TestRootUsers(t *testing.T) {
	for _, u := range []string{"", "0", "root", "0:0", "root:root", "root:0", "0:root", ":0"} {
		if !isRootUser(u) {
			t.Errorf("%q is root", u)
		}
	}
	for _, u := range []string{"node", "1000", "0:1000", "root:node", "00", " root", "root:"} {
		if isRootUser(u) {
			t.Errorf("%q is not root", u)
		}
	}
}

func TestParseDockerfileRecordsArgumentsAndStages(t *testing.T) {
	d, prob := ParseDockerfile([]byte("ARG V=1\nFROM alpine:3.23 AS a\nRUN echo \\\n  one\nFROM a\nuser  node \n"))
	if prob != nil {
		t.Fatal(prob)
	}
	var got []string
	for _, in := range d.instrs {
		got = append(got, in.keyword+"|"+strings.TrimSpace(in.args)+"|"+string(rune('0'+in.stage+1)))
	}
	want := []string{"ARG|V=1|0", "FROM|alpine:3.23 AS a|1", "RUN|echo   one|1", "FROM|a|2", "USER|node|2"}
	if strings.Join(got, ";") != strings.Join(want, ";") {
		t.Fatalf("%v", got)
	}
	if d.openContinuation {
		t.Error("the file is complete")
	}
}

func TestTopLevelCommands(t *testing.T) {
	for _, c := range []struct {
		script string
		want   []string
	}{
		{"a && b || c; d | e\nf", []string{"a ", " b ", " c", " d ", " e", "f"}},
		{"a \"$(b || c)\" d && e", []string{"a \"$(b || c)\" d ", " e"}},
		{"a `b; c` d; e", []string{"a `b; c` d", " e"}},
		{"a \"`b`\" && c", []string{"a \"`b`\" ", " c"}},
		{"a 'b;c' d", []string{"a 'b;c' d"}},
		{"a $(b $(c | d) e) f | g", []string{"a $(b $(c | d) e) f ", " g"}},
		{"a \\; b", []string{"a \\; b"}},
		{"a 2>&1 b & c", []string{"a 2>&1 b & c"}},
		{"a \"unterminated ; b", []string{"a \"unterminated ; b"}},
		{"  ;; \n", nil},
	} {
		got := topLevelCommands(c.script)
		if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
			t.Errorf("%q: %q, want %q", c.script, got, c.want)
		}
	}
}

// A volume mounted on a link to a directory covers what is under that
// directory: it is checked under the path it arrives at too.
func TestEditDockerfileRemovalChecksAVolumeWhereItArrives(t *testing.T) {
	resolve := func(p string) (string, bool) {
		switch p {
		case "/pkg-config":
			return "/etc/apk", true
		case "/data":
			return "/srv/data", true
		}
		return "", false
	}
	for name, c := range map[string]struct {
		content string
		image   []string
		refused bool
	}{
		"an image volume on a link to the directory of the world file": {"FROM alpine:3.23\n", []string{"/pkg-config"}, true},
		"a VOLUME instruction on that link":                            {"FROM alpine:3.23\nVOLUME /pkg-config\n", nil, true},
		"a volume on a link that arrives elsewhere":                    {"FROM alpine:3.23\n", []string{"/data"}, false},
		"a volume the image does not hold":                             {"FROM alpine:3.23\n", []string{"/cache"}, false},
		// A path through a parent directory names what its links decide.
		"an image volume through a parent directory": {"FROM alpine:3.23\n", []string{"/vol/link/.."}, true},
		"a VOLUME instruction through one":           {"FROM alpine:3.23\nVOLUME /vol/link/../x\n", nil, true},
	} {
		req := removalReq(c.content)
		req.ImageVolumes, req.ResolveVolume = c.image, resolve
		_, prob := EditDockerfileRemoval(req)
		if c.refused != (prob != nil && prob.Reason == ReasonRemovalDockerfileVolume) {
			t.Errorf("%s: %+v", name, prob)
		}
	}
}

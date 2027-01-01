---
title: Preparing Kubernetes image-tag updates
description: "Specify which Kubernetes manifests, Kustomize files, or Helm values files to edit for image tag updates and which Dockerfiles to edit for base image updates."
---

# Preparing Kubernetes image-tag updates

This page explains how to use `remediation.mappings` in `config.yml` to specify which files to edit for Kubernetes container image tag updates and which Dockerfiles to edit for base image updates.

Registering a GitHub App enables remediation plans and pull requests starting with the next scan.
For instructions on registering the app and checking fix targets, see [Enabling remediation plans and pull requests](getting-started-kubernetes.md#kubernetes-fix-plans) in the Kubernetes setup guide.

Specify only one of `manifest`, `kustomize`, and `helm_values` for a container's image tag.

## Configure PRs for manifests and Dockerfiles {#kubernetes-pull-requests}

Specify the path to the manifest for image tag updates and the path to the Dockerfile for base image updates.

Edit `remediation.mappings` in `config.yml`.
This example updates the tag for `web/app` in `apps/web.yaml` and the base image for `api/app` in `docker/Dockerfile`.

```yaml
remediation:
  mappings:
    - workload: deployment/example/web/app
      repository: example/deployment
      base_branch: main
      manifest:
        path: apps/web.yaml
    - workload: deployment/example/api/app
      repository: example/application
      base_branch: main
      dockerfile:
        path: docker/Dockerfile
        target: runtime
```

The `runtime` in `target: runtime` is the stage name assigned by `FROM ... AS runtime` in `docker/Dockerfile`.
Replace it with the stage name used to build the target image, or omit `target` when using the last stage.

See [Manifest formats](remediation-source-formats.md#manifest-formats) for editable formats and [Kubernetes manifest PRs](remediation-kubernetes-logic.md#kubernetes-manifest-prs) for PR creation conditions.

## Configure Kustomize PRs {#kustomize-pull-requests}

Set `kustomize.path` to the path to the `kustomization.yaml` file to edit and `kustomize.image` to the `name` of the `images` entry whose tag you want to update.
Changing the tag in that entry changes the tag for every container that uses it, including regular init containers, so list any one of those containers in `workload` and all the others in `kustomize.affects`.

Replace any existing `manifest` or `helm_values` setting with `kustomize`.

1. Check the `images` entry to update in `apps/kustomization.yaml` in the target repository

    This example file manages the tag for `nginx`.

    ```yaml
    apiVersion: kustomize.config.k8s.io/v1beta1
    kind: Kustomization
    resources:
      - web.yaml
      - worker.yaml
    images:
      - name: nginx
        newTag: "1.27.2" # Tag to use
    ```

2. Edit `remediation.mappings` in `config.yml`

    In this example, the `app` containers in `web` and `worker`, and the regular init container `prepare` in `web`, use the same `images` entry.

    ```yaml
    remediation:
      mappings:
        - workload: deployment/example/web/app
          repository: example/deployment
          base_branch: main
          kustomize:
            path: apps/kustomization.yaml
            image: nginx
            affects:
              - deployment/example/worker/app
              - deployment/example/web/prepare
    ```

    If you include a regular init container in a mapping, also list a container running in the same Pod with the same image in `workload` or `affects` of that mapping.

    KestreLynx verifies that the init container and the running container have matching [image names determined using the same method](remediation-kubernetes-logic.md#kubernetes-running-image-name) and matching image content.
    The remediation plan must include the scan result for that running container.

    For detailed checks when these conditions cannot be verified, see [Checking for a missing PR](remediation-troubleshooting.md#check-missing-pr).

    In this example, choose `web/app` for `workload` and list the other two containers in `kustomize.affects` as shown below.

    | Container | Where to specify it |
    | --- | --- |
    | `deployment/example/web/app` | `workload` |
    | `deployment/example/worker/app` | `kustomize.affects` |
    | `deployment/example/web/prepare` (regular init container) | `kustomize.affects` |

3. Verify that `workload` and `affects` list every container whose tag is set by that `images` entry, including regular init containers

    You must verify this because KestreLynx does not render Kustomize.
    Omit `affects` only if you have verified that the container in `workload` is the only one whose tag is set by that `images` entry.

See [Kubernetes mappings](configuration-remediation.md#remediation-mappings-kubernetes) for configuration constraints, [Kustomize formats](remediation-source-formats.md#kustomize-formats) for file formats, and [Kustomize PRs](remediation-kubernetes-logic.md#kustomize-prs) for PR creation conditions.

## Configure Helm values PRs {#helm-values-pull-requests}

To update the tag, set `helm_values.path` to the path to the Helm values file and `helm_values.key` to the path to the key that specifies the image.
Changing the tag specified by that key changes the tag for every container that uses it, including regular init containers, so list any one of those containers in `workload` and all the others in `helm_values.affects`.

Replace any existing `manifest` or `kustomize` setting with `helm_values`.

1. Check the YAML key that specifies the image in `apps/values.yaml` in the target repository

    This example file specifies the image under the `image` key.

    ```yaml
    image:
      registry: docker.io
      repository: library/nginx
      tag: "1.27.2" # Tag to use
    ```

    Set `helm_values.key` to the path to the key containing `repository` and `tag`, rather than to `tag` itself.
    `registry` is optional, and `key: image` also works with a string such as `image: "nginx:1.27.2"`.

    If `apps/values.yaml` uses a nested structure such as `app: {image: "nginx:1.27.2"}`, set `helm_values.key` to `app.image`.

2. Edit `remediation.mappings` in `config.yml`

    In this configuration, the `app` containers in `web` and `worker`, and the regular init container `prepare` in `web`, use the `image` key from the first example.

    ```yaml
    remediation:
      mappings:
        - workload: deployment/example/web/app
          repository: example/deployment
          base_branch: main
          helm_values:
            path: apps/values.yaml
            key: image
            affects:
              - deployment/example/worker/app
              - deployment/example/web/prepare
    ```

    If you include a regular init container in a mapping, also list a container running in the same Pod with the same image in `workload` or `affects` of that mapping.

    KestreLynx verifies that the init container and the running container have matching [image names determined using the same method](remediation-kubernetes-logic.md#kubernetes-running-image-name) and matching image content.
    The remediation plan must include the scan result for that running container.

    For detailed checks when these conditions cannot be verified, see [Checking for a missing PR](remediation-troubleshooting.md#check-missing-pr).

    In this example, choose `web/app` for `workload` and list the other two containers in `helm_values.affects` as shown below.

    | Container | Where to specify it |
    | --- | --- |
    | `deployment/example/web/app` | `workload` |
    | `deployment/example/worker/app` | `helm_values.affects` |
    | `deployment/example/web/prepare` (regular init container) | `helm_values.affects` |

3. Verify that `workload` and `affects` list every container whose tag is set by that key, including regular init containers

    Omit `affects` only if you have verified that the container in `workload` is the only one whose tag is set by that key.

4. Verify that the specified key provides the final image value and is not overridden by other settings

    KestreLynx does not render Helm, so check the following sources of overrides.

    - Flux HelmRelease `spec.values` and `spec.valuesFrom`
    - Argo CD `parameters`, `valuesObject`, `values`, and `valueFiles`
    - CI `--set` options or other values files

See [Kubernetes mappings](configuration-remediation.md#remediation-mappings-kubernetes) for configuration constraints, [Helm values formats](remediation-source-formats.md#helm-values-formats) for file formats, and [Helm values PRs](remediation-kubernetes-logic.md#helm-values-prs) for PR creation conditions.

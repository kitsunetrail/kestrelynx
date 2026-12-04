#!/usr/bin/env bash
# Writes deploy/kubernetes.yaml, the one file the setup steps apply by its URL:
# the manifests of deploy/kubernetes joined in the order a cluster needs them.
# Run it after changing any of them. With --check it writes nothing and fails
# when the file is not what it would write.
set -euo pipefail
cd "$(dirname "$0")/.."

out=deploy/kubernetes.yaml

build() {
  cat <<'EOF'
# Runs KestreLynx inside a Kubernetes cluster: the ServiceAccount, its read-only
# ClusterRole and ClusterRoleBinding, the volume claim for the scan history and
# the Deployment. The setup steps create the namespace and the Secret with
# config.yml first and then apply this file.
#
# It is the files of deploy/kubernetes joined by scripts/kubernetes_manifest.sh.
# In the repository, change those files and run the script; a downloaded copy
# can be edited as it is.
EOF
  local f
  for f in serviceaccount clusterrole clusterrolebinding pvc deployment; do
    echo '---'
    cat "deploy/kubernetes/$f.yaml"
  done
}

if [ "${1:-}" = --check ]; then
  if ! build | cmp -s - "$out"; then
    echo "$out is not the files of deploy/kubernetes joined; run scripts/kubernetes_manifest.sh" >&2
    exit 1
  fi
  exit 0
fi
build >"$out"

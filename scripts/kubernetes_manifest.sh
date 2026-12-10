#!/usr/bin/env bash
# Writes the two files the setup steps apply by their URL, each the manifests
# of a directory joined in the order a cluster needs them:
#   deploy/kubernetes.yaml         from deploy/kubernetes
#   deploy/kubernetes-sensor.yaml  from deploy/kubernetes/sensor
# Run it after changing any of them. With --check it writes nothing and fails
# when a file is not what it would write.
set -euo pipefail
cd "$(dirname "$0")/.."

build_main() {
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

build_sensor() {
  cat <<'EOF'
# Runs the KestreLynx Sensor in a Kubernetes cluster: the namespace of the
# Sensor and the relay, the Job (and the CronJob that renews its result) that
# makes the Secrets the relay and the KestreLynx Pod share with the rights it
# needs, the Sensor and the relay on every node, and the network policy of the
# namespace. Apply it to the cluster as it is; nothing has to be prepared on
# the nodes.
#
# It is the files of deploy/kubernetes/sensor joined in the order of their
# names by scripts/kubernetes_manifest.sh. In the repository, change those
# files and run the script; a downloaded copy can be edited as it is.
EOF
  local f
  for f in deploy/kubernetes/sensor/*.yaml; do
    echo '---'
    cat "$f"
  done
}

check() {
  local out=$1 fn=$2
  if ! "$fn" | cmp -s - "$out"; then
    echo "$out is not the manifests it is made from joined; run scripts/kubernetes_manifest.sh" >&2
    return 1
  fi
}

if [ "${1:-}" = --check ]; then
  rc=0
  check deploy/kubernetes.yaml build_main || rc=1
  check deploy/kubernetes-sensor.yaml build_sensor || rc=1
  exit $rc
fi
build_main >deploy/kubernetes.yaml
build_sensor >deploy/kubernetes-sensor.yaml

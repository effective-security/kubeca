#!/bin/bash
# Build the kubeca, kubecertinit and certmonitor images from bin/ (make
# build build_certmonitor change_log) and load them into minikube. The tag
# is fixed to main: examples/kubeca/minikube.yaml,
# examples/initcontainer/dummy-deployment.yaml and examples/shop/pod.yaml
# reference it.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
IMAGE_TAG=main
IMAGES=(kubeca kubecertinit certmonitor)
for bin in "${IMAGES[@]}"; do
    [[ -x "bin/$bin" ]] || { echo "bin/$bin missing: run make build build_certmonitor" >&2; exit 1; }
done
[[ -f change_log.txt ]] || { echo "change_log.txt missing: run make change_log" >&2; exit 1; }
# minikube image load exits 0 without loading anything when the node's
# kubelet or apiserver is stopped, so check the cluster first.
if ! status=$(minikube status 2>&1); then
    printf 'minikube is not running:\n%s\nstart it with: minikube start\n' "$status" >&2
    exit 1
fi
for name in "${IMAGES[@]}"; do
    image="effectivesecurity/$name:$IMAGE_TAG"
    echo "*** building $image"
    docker build -q -f "Dockerfile.$name" -t "$image" . >/dev/null
    echo "*** loading $image into minikube"
    minikube image load "$image"
done
loaded=$(minikube image ls)
for name in "${IMAGES[@]}"; do
    image="effectivesecurity/$name:$IMAGE_TAG"
    grep -qF "$image" <<<"$loaded" || {
        printf '%s is not in minikube after the load; minikube image ls:\n%s\n' "$image" "$loaded" >&2
        exit 1
    }
    echo "*** $image loaded"
done

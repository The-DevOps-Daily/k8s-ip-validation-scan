#!/usr/bin/env bash
# Download the pinned tools into .work/ and check their sha256 sums.
# .work/ can be a symlink to tmpfs (/dev/shm) to spare a small disk.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .work/bin .work/k8s .work/tmp
ARCH=${ARCH:-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')}
cd .work/tmp

HELM=v4.3.3
curl -sSLO "https://get.helm.sh/helm-$HELM-linux-$ARCH.tar.gz"
curl -sSL "https://get.helm.sh/helm-$HELM-linux-$ARCH.tar.gz.sha256sum" | sha256sum -c
tar -xzf "helm-$HELM-linux-$ARCH.tar.gz" "linux-$ARCH/helm" && mv "linux-$ARCH/helm" ../bin/

K8S=v1.38.0
curl -sSLO "https://dl.k8s.io/release/$K8S/bin/linux/$ARCH/kube-apiserver"
echo "$(curl -sSL "https://dl.k8s.io/release/$K8S/bin/linux/$ARCH/kube-apiserver.sha256")  kube-apiserver" | sha256sum -c
chmod +x kube-apiserver && mv kube-apiserver ../k8s/

ETCD=v3.7.3
curl -sSLO "https://github.com/etcd-io/etcd/releases/download/$ETCD/etcd-$ETCD-linux-$ARCH.tar.gz"
curl -sSL "https://github.com/etcd-io/etcd/releases/download/$ETCD/SHA256SUMS" | grep "linux-$ARCH.tar.gz" | sha256sum -c
tar -xzf "etcd-$ETCD-linux-$ARCH.tar.gz" "etcd-$ETCD-linux-$ARCH/etcd" && mv "etcd-$ETCD-linux-$ARCH/etcd" ../k8s/

rm -rf ./*
cd ../.. && go build -trimpath -o bin/ipscan ./cmd/ipscan
.work/bin/helm version --short && .work/k8s/kube-apiserver --version && bin/ipscan 2>&1 | head -1 || true

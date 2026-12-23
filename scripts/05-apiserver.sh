#!/usr/bin/env bash
# Stage 5: a throwaway kube-apiserver v1.38.0 (plus etcd) on 127.0.0.1.
#   1. feature gates: a locked gate set to false, a removed gate set at all
#   2. every rendered object as a dry-run create (05-apiserver-check.py)
#   3. 1.38 emulating 1.37 with StrictIPCIDRValidation=false, which still accepts
#      the old values; it also stores testdata/ratchet.yaml for real
#   4. plain 1.38 again on the same etcd: updates to those stored objects (06-ratchet.py)
#
# Needs .work/k8s/kube-apiserver and .work/k8s/etcd from scripts/00-tools.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
K=.work/k8s
RUN=$K/run
rm -rf "$RUN" && mkdir -p "$RUN/certs"
openssl genrsa -out "$RUN/sa.key" 2048 2>/dev/null
openssl rsa -in "$RUN/sa.key" -pubout -out "$RUN/sa.pub" 2>/dev/null
# A random throwaway token for a cluster-admin user; it never leaves .work/.
TOKEN=$(openssl rand -hex 24)
echo "$TOKEN,scan-admin,scan-admin,system:masters" > "$RUN/tokens.csv"
echo "Authorization: Bearer $TOKEN" > "$RUN/auth-header"
unset TOKEN

APISERVER=(
  "$K/kube-apiserver"
  --etcd-servers=http://127.0.0.1:23790
  --bind-address=127.0.0.1 --secure-port=16443
  --cert-dir="$RUN/certs"
  --service-account-issuer=https://kubernetes.default.svc
  --service-account-key-file="$RUN/sa.pub"
  --service-account-signing-key-file="$RUN/sa.key"
  --service-cluster-ip-range=10.96.0.0/16
  --token-auth-file="$RUN/tokens.csv" --authorization-mode=RBAC
  --allow-privileged=true
  # No controllers run here, so skip the admission plugin that needs ServiceAccounts to exist.
  --disable-admission-plugins=ServiceAccount
)

# 1. Feature gates. Both should stop the API server before it serves anything.
gate_test() {
  local name=$1 gates=$2
  set +e
  timeout 60 "${APISERVER[@]}" --feature-gates="$gates" >"$RUN/$name.log" 2>&1
  local code=$?
  set -e
  local msg
  msg=$(grep -m1 -E "feature gate|unrecognized" "$RUN/$name.log" | sed 's/"/\\"/g' || true)
  printf '{"test":"%s","featureGates":"%s","exitCode":%d,"message":"%s"}\n' "$name" "$gates" "$code" "$msg"
}
{
  gate_test locked-gate-off StrictIPCIDRValidation=false
  gate_test removed-gate NodeSwap=true
} > results/apiserver-gates.jsonl
cat results/apiserver-gates.jsonl

# 2. Start etcd, then the API server with the given extra flags.
"$K/etcd" --data-dir "$RUN/etcd" --listen-client-urls http://127.0.0.1:23790 \
  --advertise-client-urls http://127.0.0.1:23790 --listen-peer-urls http://127.0.0.1:23800 \
  >"$RUN/etcd.log" 2>&1 &
ETCD=$!
API=""
trap 'kill $API $ETCD 2>/dev/null || true; sleep 3; kill -9 $API $ETCD 2>/dev/null || true' EXIT
CA=$RUN/certs/apiserver.crt

start_api() {
  "${APISERVER[@]}" "$@" >"$RUN/apiserver.log" 2>&1 &
  API=$!
  for _ in $(seq 1 180); do
    [ -f "$CA" ] && curl -sf --cacert "$CA" -H @"$RUN/auth-header" https://127.0.0.1:16443/readyz >/dev/null 2>&1 && break
    sleep 1
  done
  curl -sf --cacert "$CA" -H @"$RUN/auth-header" https://127.0.0.1:16443/version | tr -d '\n '; echo
}
stop_api() {
  kill "$API" 2>/dev/null || true
  wait "$API" 2>/dev/null || true
  API=""
}
check() {
  python3 scripts/05-apiserver-check.py https://127.0.0.1:16443 "$CA" "$RUN/auth-header" "$@"
}

# 3. A plain v1.38.0 API server: defaults, canaries and the known-bad fixtures.
start_api
check results/apiserver-check .work/rendered/defaults/*.yaml .work/rendered/canary/*.yaml testdata/known-bad.yaml
stop_api

# 4. The one way left to turn the rules off on 1.38: emulate 1.37. Also store
#    objects with bad values for real, the way an older cluster would have.
start_api --emulated-version=1.37 --feature-gates=StrictIPCIDRValidation=false
check results/apiserver-emulated-1.37 testdata/known-bad.yaml
python3 scripts/06-ratchet.py https://127.0.0.1:16443 "$CA" "$RUN/auth-header" seed
stop_api

# 5. Back to plain 1.38 on the same etcd: which updates and recreates still work?
start_api
python3 scripts/06-ratchet.py https://127.0.0.1:16443 "$CA" "$RUN/auth-header" check
stop_api

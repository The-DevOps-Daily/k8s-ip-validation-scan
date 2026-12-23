# k8s-ip-validation-scan

Find the IP and CIDR values that the Kubernetes 1.38 API server rejects
(KEP-4858, `StrictIPCIDRValidation`, now locked on) before you upgrade.

```bash
go build -o bin/ipscan ./cmd/ipscan
helm template my-release my-chart -f my-values.yaml > rendered.yaml
bin/ipscan scan rendered.yaml | grep -v '"verdict":"ok"'
```

Each output line is one IP or CIDR value in a field the API server validates.
`rejected-strict` means 1.38 refuses it; `invalid-always` means no version
accepts it; `ok-warning` is a non-canonical IPv6 address that only gets a warning.

`ipscan` calls the upstream validation functions from `k8s.io/apimachinery`
v0.37.4 with `strictValidation=true`, which is what a 1.38 API server does.
`pkg/util/validation/ip.go` in v0.37.4 is byte-for-byte the same as in v1.38.0,
and both pin the same `k8s.io/utils`.

Write-up: [Kubernetes 1.38 IP Validation: Scan Charts Before Upgrading](https://devops-daily.com/posts/kubernetes-1-38-ip-validation)

## What it checks

| Kind | Fields |
| --- | --- |
| Pod and every pod template (Deployment, StatefulSet, DaemonSet, ReplicaSet, ReplicationController, Job, CronJob, PodTemplate) | `dnsConfig.nameservers[]`, `hostAliases[].ip` |
| Service | `clusterIP`, `clusterIPs[]`, `externalIPs[]`, `loadBalancerSourceRanges[]` (trimmed, like the API server), the `service.beta.kubernetes.io/load-balancer-source-ranges` annotation, `status.loadBalancer.ingress[].ip` |
| NetworkPolicy | `ipBlock.cidr`, `ipBlock.except[]` |
| Endpoints, EndpointSlice (IPv4/IPv6) | addresses |
| Ingress, Node, ServiceCIDR | status IPs, pod CIDRs, `spec.cidrs` |
| Any other kind | the same field names anywhere in the object, reported with `"scope":"custom-resource"` (for example `hostAliases` in a Prometheus resource, which the operator copies into a StatefulSet) |

## The measurement

The scripts rebuild everything in `results/`. Each stage reads the previous
stage's files, so you can rerun from the middle.

```bash
scripts/00-tools.sh            # helm v4.3.3, kube-apiserver v1.38.0, etcd v3.7.3 into .work/, sha256-checked
scripts/01-pick-charts.py 50   # top 50 Helm charts on Artifact Hub by stars -> charts.lock.json (already committed)
scripts/02-fetch-charts.py     # download the pinned .tgz files over https, keep only exact sha256 matches -> results/fetch.json
scripts/03-render-defaults.py  # helm template with default values, scan -> results/defaults-*
scripts/04-canary.py           # inject rejected values through each chart's own knobs -> results/canary-*
scripts/05-apiserver.sh        # real kube-apiserver v1.38.0: gates, dry-run of every render, stored objects
scripts/07-summarize.py        # results/summary.md and summary.json, with sha256 of every input
```

- `03` uses the smallest values that make six charts render
  (`values/required/`), and renders Rancher with `--kube-version 1.37.0`
  because Rancher 2.16.0 declares `kubeVersion: < 1.38.0-0`.
- `04` looks for values keys named `dnsConfig`, `hostAliases`,
  `loadBalancerSourceRanges` and `externalIPs` in each chart and its bundled
  subcharts, sets a unique rejected value in each, renders once, and checks where
  each value lands. For `loadBalancerSourceRanges` knobs whose sibling `type` is
  ClusterIP or NodePort it also sets `type: LoadBalancer`. The values it used are in `results/canary-values/`.
- `05` sends every object of a validated kind from both runs to a real
  kube-apiserver v1.38.0 as a dry-run create and compares its errors with
  `ipscan`'s, field by field. It then stores objects with old-style values
  through 1.38 emulating 1.37 with the gate off, restarts as plain 1.38 on the
  same etcd, and tries the updates that people and controllers make
  (`06-ratchet.py`, `results/ratchet.jsonl`).
- `testdata/known-bad.yaml` is the break fixture: `go test ./...` fails if
  `ipscan` misses any value in it, and stage 5 sends it to the real API server.

`.work/` can be a symlink to tmpfs; it holds about 200 MB of tools, charts
and renders.

## Results

See [`results/summary.md`](results/summary.md). In short, for the top 50
charts on 23 Dec 2026:

- Default values: 1,198 objects rendered from 49 charts, one IP value in a
  validated field (`127.0.0.1`), nothing 1.38 rejects.
- 391 values knobs in 42 charts; a rejected value passed straight through to a
  validated field in 41 charts. No chart's values schema blocked one.
- `ipscan` and kube-apiserver v1.38.0 agreed on all 647 objects sent (no
  chart rendered an EndpointSlice, Node or ServiceCIDR).
- On 1.38, a Deployment, DaemonSet or Pod that already holds an old-style
  nameserver or host alias rejected every update we tried, even a label
  change or a `/scale` call, until the value was fixed. Status writes still work. Services
  keep their old values on unrelated updates. A StatefulSet accepted a label
  and a `/scale` call, but a Pod built from its template was still rejected.

## Limits

- Stars are a popularity proxy; Artifact Hub does not publish install counts.
- `istio-official/istiod` could not be fetched (HTTP 403 from both the Helm
  repository and the OCI registry on 23 Dec 2026).
- The kubernetes-dashboard tarball does not match the digest Artifact Hub
  lists. It does match the sha256 GitHub reports for the release asset
  (uploaded with the release, never replaced), so `charts.lock.json` pins that
  reviewed digest with a note.
- Knob discovery only finds the four key names; free-form escape hatches such as
  `extraPodSpec` or raw manifests are not exercised.
- `ipscan` checks the KEP-4858 format rules (leading zeros, IPv4-mapped IPv6,
  host bits in a CIDR, canonical IPv6 where required), not other field rules
  such as loopback addresses in `externalIPs`, the address family of an
  EndpointSlice, or an `except` outside its `ipBlock`.
- Custom resources are scanned by field name only; whether an operator copies the
  value into a core object depends on the operator.

MIT licensed.

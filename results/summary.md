# Results

Charts: top 50 Helm charts on Artifact Hub by stars (picked 2026-12-23T15:09:59Z), 49 fetched, 49 rendered with `helm template` (48 with `--kube-version 1.38.0`).
Not fetched: istio-official/istiod. Rendered at another kube version: {'rancher-stable/rancher': '1.37.0'}.

## Default values

1198 objects rendered; 1 IP/CIDR values in fields the API server validates; verdicts {'ok': 1}.

## Canary values through each chart's own knobs

391 knobs in 42 charts. A canary reached a validated core field in 41 charts (41 counting custom resources).
Values schemas: 17 charts ship one (14 of them with knobs); knobs blocked by a schema: 0. Canaries rewritten to canonical form: 0.

| knob | found | reached core field | reached custom resource | not rendered |
| --- | ---: | ---: | ---: | ---: |
| dnsConfig | 107 | 59 | 2 | 46 |
| externalIPs | 44 | 18 | 0 | 26 |
| hostAliases | 125 | 52 | 2 | 71 |
| loadBalancerSourceRanges | 115 | 42 | 0 | 73 |

## kube-apiserver v1.38.0 dry-run check

| run | objects | accepted | rejected for IP/CIDR | IP/CIDR fields rejected | scanner agrees |
| --- | ---: | ---: | ---: | ---: | ---: |
| defaults | 345 | 345 | 0 | 0 | 345 |
| canary | 294 | 159 | 135 | 186 | 294 |
| testdata | 8 | 1 | 7 | 9 | 8 |

Scanner and API server agree on 647 of 647 objects.

## Feature gates on v1.38.0

- `--feature-gates=StrictIPCIDRValidation=false`: exit 1, `"cannot set feature gate StrictIPCIDRValidation to false, feature is locked to true"`
- `--feature-gates=NodeSwap=true`: exit 1, `"unrecognized feature gate: NodeSwap"`

## Objects stored before the strict rules, then updated on plain 1.38

| step | status |
| --- | ---: |
| seed Deployment on 1.38 emulating 1.37 with the gate off | 201 |
| seed Service on 1.38 emulating 1.37 with the gate off | 201 |
| seed DaemonSet on 1.38 emulating 1.37 with the gate off | 201 |
| seed Pod on 1.38 emulating 1.37 with the gate off | 201 |
| seed StatefulSet on 1.38 emulating 1.37 with the gate off | 201 |
| read the stored Deployment on plain 1.38 | 200 |
| label the Deployment (unrelated change) | 422 |
| rollout restart: change a template annotation, keep the nameserver | 422 |
| scale the Deployment through /scale (what kubectl scale and the HPA do) | 422 |
| write Deployment status (what the Deployment controller does) | 200 |
| change the bad nameserver to another bad one | 422 |
| new ReplicaSet from the stored template (what a rollout creates) | 422 |
| new Pod from the stored template (what a ReplicaSet or DaemonSet creates) | 422 |
| label the DaemonSet (unrelated change) | 422 |
| label the StatefulSet (unrelated change) | 200 |
| scale the StatefulSet through /scale | 200 |
| new Pod from the stored StatefulSet template | 422 |
| label the Pod (unrelated change) | 422 |
| write Pod status (what the scheduler and kubelet do) | 200 |
| label the Service (unrelated change) | 200 |
| add a valid external IP next to the stored bad one | 200 |
| recreate the Service from its stored spec under a new name | 422 |
| fix the nameserver to canonical form | 200 |
| fix the DaemonSet host alias to canonical form | 200 |
| delete the Pod (the only way to fix an immutable Pod field) | 200 |

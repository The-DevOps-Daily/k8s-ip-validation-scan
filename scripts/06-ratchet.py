#!/usr/bin/env python3
"""Stage 6 (called by 05-apiserver.sh): what happens to objects that were stored
before the strict rules applied.

  06-ratchet.py URL CA_FILE AUTH_HEADER_FILE seed    # on 1.38 emulating 1.37, gate off
  06-ratchet.py URL CA_FILE AUTH_HEADER_FILE check   # on plain 1.38, same etcd

`seed` stores testdata/ratchet.yaml for real. `check` then tries the updates and
creates that controllers and people make, and records each status code in
results/ratchet.jsonl. No controllers run here, so a ReplicaSet or Pod built
from the Deployment template stands in for what the Deployment controller and
ReplicaSet controller would send.
"""
import copy, json, ssl, subprocess, sys, urllib.error, urllib.request

BASE, CA, AUTH_FILE, MODE = sys.argv[1:5]
CTX = ssl.create_default_context(cafile=CA)
AUTH = open(AUTH_FILE).read().strip().split(": ", 1)[1]
NS = "ratchet"
DEP = f"apis/apps/v1/namespaces/{NS}/deployments"
SVC = f"api/v1/namespaces/{NS}/services"
DS = f"apis/apps/v1/namespaces/{NS}/daemonsets"
POD = f"api/v1/namespaces/{NS}/pods"
STS = f"apis/apps/v1/namespaces/{NS}/statefulsets"
PATHS = {"Deployment": DEP, "Service": SVC, "DaemonSet": DS, "Pod": POD, "StatefulSet": STS}


def call(method, path, body=None, ctype="application/json", dry=False):
    url = f"{BASE}/{path}" + ("?dryRun=All" if dry else "")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": ctype, "Authorization": AUTH})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
            return r.status, json.load(r), r.headers.get_all("Warning") or []
    except urllib.error.HTTPError as e:
        return e.code, json.load(e), e.headers.get_all("Warning") or []


def record(out, step, expect, res):
    code, body, warnings = res
    causes = [f'{c.get("field")}: {c.get("message")}' for c in (body.get("details") or {}).get("causes") or []]
    rec = {"step": step, "expectedFromBlog": expect, "status": code, "errors": causes, "warnings": warnings}
    out.write(json.dumps(rec) + "\n")
    print(json.dumps(rec)[:300])


if MODE == "seed":
    out = open("results/ratchet.jsonl", "w")
    call("POST", "api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}})
    docs = subprocess.run(["bin/ipscan", "docs", "testdata/ratchet.yaml"], capture_output=True, text=True, check=True)
    for line in docs.stdout.splitlines():
        obj = json.loads(line)
        path = PATHS[obj["kind"]]
        record(out, f"seed {obj['kind']} on 1.38 emulating 1.37 with the gate off", "accepted", call("POST", path, obj))
    sys.exit(0)

out = open("results/ratchet.jsonl", "a")
merge = "application/merge-patch+json"
code, dep, _ = call("GET", f"{DEP}/web")
record(out, "read the stored Deployment on plain 1.38", "200", (code, {}, []))
record(out, "label the Deployment (unrelated change)", "accepted",
       call("PATCH", f"{DEP}/web", {"metadata": {"labels": {"team": "web"}}}, merge))
record(out, "rollout restart: change a template annotation, keep the nameserver", "accepted",
       call("PATCH", f"{DEP}/web", {"spec": {"template": {"metadata": {"annotations": {"restartedAt": "2026-12-28T15:00:00Z"}}}}}, merge))
record(out, "scale the Deployment through /scale (what kubectl scale and the HPA do)", "accepted",
       call("PATCH", f"{DEP}/web/scale", {"spec": {"replicas": 3}}, merge))
code, cur, _ = call("GET", f"{DEP}/web")
cur["status"] = {"observedGeneration": cur["metadata"].get("generation", 1), "replicas": 0}
record(out, "write Deployment status (what the Deployment controller does)", "accepted",
       call("PUT", f"{DEP}/web/status", cur))
record(out, "change the bad nameserver to another bad one", "rejected",
       call("PATCH", f"{DEP}/web", {"spec": {"template": {"spec": {"dnsConfig": {"nameservers": ["010.096.000.011"]}}}}}, merge, dry=True))

tmpl = copy.deepcopy(dep["spec"]["template"])
rs = {"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": {"name": "web-rollout"},
      "spec": {"replicas": 1, "selector": dep["spec"]["selector"], "template": tmpl}}
record(out, "new ReplicaSet from the stored template (what a rollout creates)", "rejected",
       call("POST", f"apis/apps/v1/namespaces/{NS}/replicasets", rs, dry=True))
pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web-replacement", "labels": tmpl["metadata"].get("labels", {})},
       "spec": tmpl["spec"]}
record(out, "new Pod from the stored template (what a ReplicaSet or DaemonSet creates)", "rejected",
       call("POST", f"api/v1/namespaces/{NS}/pods", pod, dry=True))

record(out, "label the DaemonSet (unrelated change)", "accepted",
       call("PATCH", f"{DS}/node-agent", {"metadata": {"labels": {"team": "infra"}}}, merge))
record(out, "label the StatefulSet (unrelated change)", "accepted",
       call("PATCH", f"{STS}/db", {"metadata": {"labels": {"team": "db"}}}, merge))
record(out, "scale the StatefulSet through /scale", "accepted",
       call("PATCH", f"{STS}/db/scale", {"spec": {"replicas": 2}}, merge))
code, sts, _ = call("GET", f"{STS}/db")
sts_pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "db-0", "labels": sts["spec"]["template"]["metadata"].get("labels", {})},
           "spec": sts["spec"]["template"]["spec"]}
record(out, "new Pod from the stored StatefulSet template", "rejected",
       call("POST", POD, sts_pod, dry=True))
record(out, "label the Pod (unrelated change)", "accepted",
       call("PATCH", f"{POD}/standalone", {"metadata": {"labels": {"team": "app"}}}, merge))
code, p, _ = call("GET", f"{POD}/standalone")
p["status"] = {"phase": "Pending", "conditions": [{"type": "PodScheduled", "status": "False", "reason": "Unschedulable"}]}
record(out, "write Pod status (what the scheduler and kubelet do)", "accepted",
       call("PUT", f"{POD}/standalone/status", p))
record(out, "label the Service (unrelated change)", "accepted",
       call("PATCH", f"{SVC}/edge", {"metadata": {"labels": {"team": "web"}}}, merge))
record(out, "add a valid external IP next to the stored bad one", "accepted",
       call("PATCH", f"{SVC}/edge", {"spec": {"externalIPs": ["192.168.001.010", "192.168.1.11"]}}, merge, dry=True))
code, svc, _ = call("GET", f"{SVC}/edge")
svc_copy = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "edge-copy"},
            "spec": {k: v for k, v in svc["spec"].items() if k not in ("clusterIP", "clusterIPs")}}
record(out, "recreate the Service from its stored spec under a new name", "rejected",
       call("POST", SVC, svc_copy, dry=True))
record(out, "fix the nameserver to canonical form", "accepted",
       call("PATCH", f"{DEP}/web", {"spec": {"template": {"spec": {"dnsConfig": {"nameservers": ["10.96.0.10"]}}}}}, merge))
record(out, "fix the DaemonSet host alias to canonical form", "accepted",
       call("PATCH", f"{DS}/node-agent", {"spec": {"template": {"spec": {"hostAliases": [{"ip": "10.0.0.5", "hostnames": ["metrics.internal"]}]}}}}, merge))
record(out, "delete the Pod (the only way to fix an immutable Pod field)", "accepted",
       call("DELETE", f"{POD}/standalone"))

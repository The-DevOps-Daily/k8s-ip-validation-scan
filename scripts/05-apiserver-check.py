#!/usr/bin/env python3
"""Stage 5 (called by 05-apiserver.sh): send every object of a kind the API
server validates for IPs/CIDRs to a real kube-apiserver v1.38.0 as a dry-run
create, and compare its verdict with ipscan's, field by field.

usage: 05-apiserver-check.py URL CA_FILE AUTH_HEADER_FILE OUT_PREFIX FILE...
Writes OUT_PREFIX-objects.jsonl and OUT_PREFIX.json. The run name of each file
is its parent directory (defaults, canary, testdata).
"""
import json, os, ssl, subprocess, sys, urllib.error, urllib.request

BASE = sys.argv[1]
CTX = ssl.create_default_context(cafile=sys.argv[2])  # the API server's own self-signed cert
AUTH = open(sys.argv[3]).read().strip().split(": ", 1)[1]
NS = "scan"
RESOURCES = {
    ("v1", "Pod"): "api/v1/namespaces/{ns}/pods",
    ("v1", "Service"): "api/v1/namespaces/{ns}/services",
    ("v1", "Endpoints"): "api/v1/namespaces/{ns}/endpoints",
    ("v1", "PodTemplate"): "api/v1/namespaces/{ns}/podtemplates",
    ("v1", "ReplicationController"): "api/v1/namespaces/{ns}/replicationcontrollers",
    ("apps/v1", "Deployment"): "apis/apps/v1/namespaces/{ns}/deployments",
    ("apps/v1", "StatefulSet"): "apis/apps/v1/namespaces/{ns}/statefulsets",
    ("apps/v1", "DaemonSet"): "apis/apps/v1/namespaces/{ns}/daemonsets",
    ("apps/v1", "ReplicaSet"): "apis/apps/v1/namespaces/{ns}/replicasets",
    ("batch/v1", "Job"): "apis/batch/v1/namespaces/{ns}/jobs",
    ("batch/v1", "CronJob"): "apis/batch/v1/namespaces/{ns}/cronjobs",
    ("networking.k8s.io/v1", "NetworkPolicy"): "apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies",
    ("networking.k8s.io/v1", "Ingress"): "apis/networking.k8s.io/v1/namespaces/{ns}/ingresses",
    ("discovery.k8s.io/v1", "EndpointSlice"): "apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices",
}
IP_MESSAGES = ("leading 0s", "IPv4-mapped", "bits set beyond", "valid IP address", "valid CIDR", "canonical form")


def post(path, obj, dry=True):
    url = f"{BASE}/{path}" + ("?dryRun=All&fieldValidation=Ignore" if dry else "")
    req = urllib.request.Request(url, data=json.dumps(obj).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": AUTH})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
            return r.status, json.load(r), r.headers.get_all("Warning") or []
    except urllib.error.HTTPError as e:
        return e.code, json.load(e), e.headers.get_all("Warning") or []


def norm(p):
    return p.lower()


post("api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}}, dry=False)

PREFIX, FILES = sys.argv[4], sys.argv[5:]
out = open(f"{PREFIX}-objects.jsonl", "w")
totals = {}
for render in FILES:
    run = render.split("/")[-2]
    chart = os.path.basename(render)[:-5].replace("__", "/")
    scan = subprocess.run(["bin/ipscan", "scan", "-label", chart, render], capture_output=True, text=True, check=True)
    flagged = {}
    for line in scan.stdout.splitlines():
        f = json.loads(line)
        if f["scope"] == "core" and f["verdict"] in ("rejected-strict", "invalid-always"):
            flagged.setdefault((f["kind"], f["name"].split("/")[-1]), set()).add(norm(f["path"]))
    docs = subprocess.run(["bin/ipscan", "docs", render], capture_output=True, text=True, check=True)
    for line in docs.stdout.splitlines():
        obj = json.loads(line)
        key = (obj.get("apiVersion"), obj.get("kind"))
        if key not in RESOURCES:
            continue
        obj.setdefault("metadata", {})["namespace"] = NS
        obj.pop("status", None)
        name = obj["metadata"].get("name", "")
        code, body, warnings = post(RESOURCES[key].format(ns=NS), obj)
        causes = (body.get("details") or {}).get("causes") or [] if code >= 400 else []
        api_ip = {norm(c.get("field", "")) for c in causes if any(m in c.get("message", "") for m in IP_MESSAGES)}
        other = [f'{c.get("field")}: {c.get("message")}' for c in causes
                 if not any(m in c.get("message", "") for m in IP_MESSAGES)]
        if code >= 400 and not causes:
            other = [body.get("message", "")[:300]]
        scanner_ip = flagged.get((obj["kind"], name), set())
        rec = {"run": run, "chart": chart, "kind": obj["kind"], "name": name, "status": code,
               "apiserverIPFields": sorted(api_ip), "scannerIPFields": sorted(scanner_ip),
               "agree": api_ip == scanner_ip, "otherErrors": other, "warnings": warnings}
        out.write(json.dumps(rec) + "\n")
        t = totals.setdefault(run, {"objects": 0, "accepted": 0, "rejectedIP": 0, "rejectedOther": 0,
                                    "ipFieldsRejected": 0, "agree": 0, "disagree": 0})
        t["objects"] += 1
        t["accepted"] += code < 300
        t["rejectedIP"] += bool(api_ip)
        t["rejectedOther"] += code >= 400 and not api_ip
        t["ipFieldsRejected"] += len(api_ip)
        t["agree" if rec["agree"] else "disagree"] += 1

json.dump(totals, open(f"{PREFIX}.json", "w"), indent=2)
print(json.dumps(totals, indent=2))

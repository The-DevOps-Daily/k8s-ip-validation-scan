#!/usr/bin/env python3
"""Stage 4: inject values that Kubernetes 1.38 rejects through each chart's own
values knobs and check whether they reach the rendered manifest.

For every values.yaml key named dnsConfig, hostAliases, loadBalancerSourceRanges
or externalIPs (parent chart and bundled subcharts), we set a canary value with a
unique id, render the chart once with all canaries, and scan the output with
ipscan. A canary that shows up as rejected-strict in the scan is a value the chart
passed through unchanged and the 1.38 API server would refuse.

If the combined render fails, each knob is rendered on its own so one bad knob
does not hide the others. Writes results/canary-knobs.jsonl and
results/canary-charts.json.
"""
import copy, json, os, re, shutil, subprocess, tarfile

HELM = os.environ.get("HELM", ".work/bin/helm")
KUBE = os.environ.get("KUBE_VERSION", "1.38.0")
WORK = ".work/canary"
lock = json.load(open("charts.lock.json"))
fetched = {f["chart"]: f for f in json.load(open("results/fetch.json"))}
overrides = json.load(open("values/render-overrides.json"))
SERVICE_TYPES = {"ClusterIP", "NodePort", "LoadBalancer"}


def canary(key, i):
    """A value the strict rules reject, unique per knob id i (1..250)."""
    return {
        "dnsConfig": f"010.096.{i}.010",          # leading zeros
        "hostAliases": f"::ffff:10.0.{i}.1",       # IPv4-mapped IPv6
        "loadBalancerSourceRanges": f"10.{i}.0.1/16",  # bits beyond the prefix
        "externalIPs": f"192.168.{i}.010",          # leading zeros
    }[key]


def safe_extract(tgz, dest):
    """Extract regular files and dirs only, refusing paths that leave dest."""
    with tarfile.open(tgz) as t:
        members = []
        for m in t.getmembers():
            target = os.path.realpath(os.path.join(dest, m.name))
            if (m.isfile() or m.isdir()) and target.startswith(os.path.realpath(dest) + os.sep):
                members.append(m)
        t.extractall(dest, members=members)


def canonical(key, i):
    """The canary as a chart would write it if it normalised IPs."""
    return {"dnsConfig": f"10.96.{i}.10", "hostAliases": f"10.0.{i}.1",
            "loadBalancerSourceRanges": f"10.{i}.0.0/16", "externalIPs": f"192.168.{i}.10"}[key]


def to_json(path):
    p = subprocess.run(["bin/ipscan", "yaml2json", path], capture_output=True, text=True, check=True)
    return json.loads(p.stdout) or {}


def lookup(tree, path):
    for k in path:
        if not isinstance(tree, dict):
            return None
        tree = tree.get(k)
    return tree


def put(tree, path, value):
    for k in path[:-1]:
        nxt = tree.get(k)
        if not isinstance(nxt, dict):
            nxt = tree[k] = {}
        tree = nxt
    tree[path[-1]] = value


def knob_value(k, i, current):
    v = canary(k["key"], i)
    if k["key"] == "dnsConfig":
        base = copy.deepcopy(current) if isinstance(current, dict) else {}
        base["nameservers"] = [v]
        return base
    if k["key"] == "hostAliases":
        return [{"ip": v, "hostnames": [f"canary-{i}.internal"]}]
    return [v]


def render(chart, tgz, values_file):
    kube = overrides.get(chart, {}).get("kubeVersion", KUBE)
    cmd = [HELM, "template", "scan", tgz, "--namespace", "scan", "--kube-version", kube]
    req = f"values/required/{chart.replace('/', '__')}.yaml"
    if os.path.exists(req):
        cmd += ["-f", req]
    cmd += ["-f", values_file]
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        lines = [l.strip() for l in p.stderr.splitlines() if l.strip()]
        start = next((n for n, l in enumerate(lines) if l.startswith("Error:")), 0)
        return None, " ".join(lines[start:start + 3])[:400]
    return p.stdout, None


def scan(chart, text):
    path = f"{WORK}/rendered.yaml"
    open(path, "w").write(text)
    p = subprocess.run(["bin/ipscan", "scan", "-label", chart, path], capture_output=True, text=True, check=True)
    return [json.loads(l) for l in p.stdout.splitlines() if l]


def classify(knob, text, findings):
    hits = [f for f in findings if f["value"] == knob["canary"]]
    knob["canonicalInText"] = bool(re.search(r"(?<![\d.:])" + re.escape(canonical(knob["key"], knob["id"])) + r"(?![\d/])", text))
    knob["inText"] = knob["canary"] in text
    knob["hits"] = [{k: f[k] for k in ("kind", "name", "path", "scope", "verdict")} for f in hits]
    if any(f["scope"] == "core" and f["verdict"] == "rejected-strict" for f in hits):
        knob["outcome"] = "reaches-core-field"
    elif any(f["verdict"] == "rejected-strict" for f in hits):
        knob["outcome"] = "reaches-custom-resource"
    elif knob["inText"]:
        knob["outcome"] = "reaches-other-text"
    else:
        knob["outcome"] = "not-rendered"


os.makedirs(WORK, exist_ok=True)
os.makedirs("results/canary-values", exist_ok=True)
os.makedirs(".work/rendered/canary", exist_ok=True)
knob_log = open("results/canary-knobs.jsonl", "w")
summary = []
for c in lock["charts"]:
    chart = f"{c['repo']}/{c['name']}"
    f = fetched[chart]
    entry = {"chart": chart, "version": c["version"]}
    if "error" in f:
        entry["error"] = "fetch failed"
        summary.append(entry)
        continue
    shutil.rmtree(f"{WORK}/x", ignore_errors=True)
    safe_extract(f["file"], f"{WORK}/x")
    root = os.path.join(f"{WORK}/x", os.listdir(f"{WORK}/x")[0])
    entry["hasValuesSchema"] = os.path.exists(f"{root}/values.schema.json")

    # Parent values plus bundled subcharts (one level, keyed by alias or name).
    sources = [([], f"{root}/values.yaml")]
    meta = to_json(f"{root}/Chart.yaml")
    alias = {d["name"]: d.get("alias") or d["name"] for d in meta.get("dependencies") or []}
    if os.path.isdir(f"{root}/charts"):
        for packed in [x for x in os.listdir(f"{root}/charts") if x.endswith(".tgz")]:
            safe_extract(f"{root}/charts/{packed}", f"{root}/charts")
        for sub in sorted(os.listdir(f"{root}/charts")):
            sv = f"{root}/charts/{sub}/values.yaml"
            if os.path.exists(sv):
                sub_meta = to_json(f"{root}/charts/{sub}/Chart.yaml")
                sources.append(([alias.get(sub_meta.get("name", sub), sub)], sv))

    knobs, defaults = [], {}
    for prefix, vf in sources:
        if not os.path.exists(vf):
            continue
        vals = to_json(vf)
        p = subprocess.run(["bin/ipscan", "knobs", vf], capture_output=True, text=True, check=True)
        for k in json.loads(p.stdout):
            k["valuesPath"] = prefix + k["path"]
            k["current"] = lookup(vals, k["path"])
            k["parentType"] = lookup(vals, k["path"][:-1] + ["type"]) if k["siblingType"] else None
            knobs.append(k)

    overrides_all = {}
    for i, k in enumerate(knobs, 1):
        k["id"] = i
        k["canary"] = canary(k["key"], i)
        put(overrides_all, k["valuesPath"], knob_value(k, i, k["current"]))
        # A source range only renders on a LoadBalancer Service in most charts.
        if k["key"] == "loadBalancerSourceRanges" and k["parentType"] in SERVICE_TYPES:
            put(overrides_all, k["valuesPath"][:-1] + ["type"], "LoadBalancer")
    entry["knobs"] = len(knobs)

    if knobs:
        vf = f"{WORK}/canary.json"
        json.dump(overrides_all, open(vf, "w"))
        text, err = render(chart, f["file"], vf)
        if err is None:
            entry["mode"] = "combined"
            # Keep the inputs (committed) and the render (for the API server check).
            json.dump(overrides_all, open(f"results/canary-values/{chart.replace('/', '__')}.json", "w"), indent=1)
            open(f".work/rendered/canary/{chart.replace('/', '__')}.yaml", "w").write(text)
            findings = scan(chart, text)
            for k in knobs:
                classify(k, text, findings)
        else:
            entry["mode"] = "per-knob"
            entry["combinedError"] = err
            for k in knobs:
                one = {}
                put(one, k["valuesPath"], knob_value(k, k["id"], k["current"]))
                if k["key"] == "loadBalancerSourceRanges" and k["parentType"] in SERVICE_TYPES:
                    put(one, k["valuesPath"][:-1] + ["type"], "LoadBalancer")
                json.dump(one, open(vf, "w"))
                text, err = render(chart, f["file"], vf)
                if err:
                    k["outcome"] = "render-error"
                    k["error"] = err
                    k["schemaError"] = bool(re.search(r"schema", err, re.I))
                else:
                    classify(k, text, scan(chart, text))

    for k in knobs:
        k.pop("path", None)
        k["current"] = k["current"] if k["current"] in (None, {}, []) else "set"
        knob_log.write(json.dumps({"chart": chart, **k}) + "\n")
    entry["outcomes"] = {}
    for k in knobs:
        entry["outcomes"][k["outcome"]] = entry["outcomes"].get(k["outcome"], 0) + 1
    summary.append(entry)
    print(chart, entry["knobs"], entry.get("mode", "-"), entry["outcomes"], entry.get("combinedError", "")[:100])

shutil.rmtree(f"{WORK}/x", ignore_errors=True)
json.dump(summary, open("results/canary-charts.json", "w"), indent=2)

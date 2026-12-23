#!/usr/bin/env python3
"""Stage 3: render every chart with its default values (helm template) and scan
the output with ipscan. Charts that refuse to render without a required value get
the smallest values file that satisfies them, from values/required/<repo>__<name>.yaml. Writes results/defaults-render.json (one entry per chart)
and results/defaults-findings.jsonl (one line per IP/CIDR value checked)."""
import json, os, subprocess

HELM = os.environ.get("HELM", ".work/bin/helm")
KUBE = os.environ.get("KUBE_VERSION", "1.38.0")
lock = json.load(open("charts.lock.json"))
fetched = {f["chart"]: f for f in json.load(open("results/fetch.json"))}
overrides = json.load(open("values/render-overrides.json"))
os.makedirs(".work/rendered/defaults", exist_ok=True)


def helm_error(stderr):
    lines = [l.strip() for l in stderr.splitlines() if l.strip()]
    start = next((i for i, l in enumerate(lines) if l.startswith("Error:")), 0)
    return " ".join(lines[start:start + 3])[:400] or "no output"


def render(c, tgz, out, extra=()):
    chart = f"{c['repo']}/{c['name']}"
    kube = overrides.get(chart, {}).get("kubeVersion", KUBE)
    cmd = [HELM, "template", "scan", tgz, "--namespace", "scan", "--kube-version", kube]
    req = f"values/required/{c['repo']}__{c['name']}.yaml"
    if os.path.exists(req):
        cmd += ["-f", req]
    cmd += list(extra)
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        return None, helm_error(p.stderr), kube, os.path.exists(req)
    open(out, "w").write(p.stdout)
    return p.stdout, None, kube, os.path.exists(req)
renders, findings = [], open("results/defaults-findings.jsonl", "w")
for c in lock["charts"]:
    chart = f"{c['repo']}/{c['name']}"
    f = fetched[chart]
    entry = {"chart": chart, "version": c["version"]}
    if "error" in f:
        entry["error"] = "fetch: " + f["error"]
        renders.append(entry)
        continue
    out = f".work/rendered/defaults/{c['repo']}__{c['name']}.yaml"
    rendered, err, kube, req = render(c, f["file"], out)
    entry.update(kubeVersion=kube, requiredValues=req)
    if err:
        entry["error"] = err
        renders.append(entry)
        print(chart, "RENDER FAILED:", err[:160])
        continue
    entry["objects"] = sum(1 for l in rendered.splitlines() if l.startswith("kind: "))
    s = subprocess.run(["bin/ipscan", "scan", "-label", chart, out], capture_output=True, text=True)
    if s.returncode != 0:
        entry["error"] = "scan: " + s.stderr.strip()[:400]
    else:
        lines = [l for l in s.stdout.splitlines() if l]
        entry["valuesChecked"] = len(lines)
        entry["verdicts"] = {}
        for l in lines:
            v = json.loads(l)["verdict"]
            entry["verdicts"][v] = entry["verdicts"].get(v, 0) + 1
        findings.write(s.stdout)
    renders.append(entry)
    print(chart, entry.get("objects"), entry.get("verdicts"), entry.get("error", ""))
json.dump(renders, open("results/defaults-render.json", "w"), indent=2)

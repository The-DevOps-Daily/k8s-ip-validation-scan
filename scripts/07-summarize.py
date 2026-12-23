#!/usr/bin/env python3
"""Stage 7: aggregate results/*.json(l) into results/summary.json and
results/summary.md, and stamp the run with sha256 sums of the code and inputs."""
import collections, glob, hashlib, json, subprocess


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def jl(path):
    return [json.loads(l) for l in open(path) if l.strip()]


lock = json.load(open("charts.lock.json"))
fetch = json.load(open("results/fetch.json"))
renders = json.load(open("results/defaults-render.json"))
dfind = jl("results/defaults-findings.jsonl")
ccharts = json.load(open("results/canary-charts.json"))
knobs = jl("results/canary-knobs.jsonl")
api = json.load(open("results/apiserver-check.json"))
emu = jl("results/apiserver-emulated-1.37-objects.jsonl")
gates = jl("results/apiserver-gates.jsonl")
ratchet = jl("results/ratchet.jsonl")

ok = [r for r in renders if "error" not in r]
by_key = collections.defaultdict(collections.Counter)
for k in knobs:
    by_key[k["key"]][k["outcome"]] += 1
charts_with_knobs = [c for c in ccharts if c.get("knobs")]
charts_reached = [c for c in ccharts if c.get("outcomes", {}).get("reaches-core-field")]
charts_reached_any = [c for c in ccharts if c.get("outcomes", {}).get("reaches-core-field")
                      or c.get("outcomes", {}).get("reaches-custom-resource")]
schema = [c for c in ccharts if c.get("hasValuesSchema")]
schema_with_knobs = [c for c in schema if c.get("knobs")]
schema_blocked = [k for k in knobs if k.get("schemaError")]

summary = {
    "charts": {
        "picked": len(lock["charts"]),
        "fetched": sum("error" not in f for f in fetch),
        "fetchFailed": [f["chart"] for f in fetch if "error" in f],
        "checkedAgainstReviewedDigest": [f["chart"] for f in fetch if f.get("expectedFrom") == "reviewed"],
        "rendered": len(ok),
        "neededRequiredValues": [r["chart"] for r in ok if r.get("requiredValues")],
        "renderedAtOtherKubeVersion": {r["chart"]: r["kubeVersion"] for r in ok if r.get("kubeVersion") != "1.38.0"},
    },
    "defaults": {
        "objects": sum(r["objects"] for r in ok),
        "ipValuesChecked": len(dfind),
        "verdicts": dict(collections.Counter(f["verdict"] for f in dfind)),
    },
    "canary": {
        "knobs": len(knobs),
        "chartsWithKnobs": len(charts_with_knobs),
        "chartsWithoutKnobs": [c["chart"] for c in ccharts if "error" not in c and not c.get("knobs")],
        "chartsWhereACanaryReachedACoreField": len(charts_reached),
        "chartsWhereACanaryReachedCoreOrCustomResource": len(charts_reached_any),
        "outcomes": dict(collections.Counter(k["outcome"] for k in knobs)),
        "byKnob": {k: dict(v) for k, v in sorted(by_key.items())},
        "chartsWithValuesSchema": len(schema),
        "chartsWithValuesSchemaAndKnobs": len(schema_with_knobs),
        "knobsBlockedBySchema": len(schema_blocked),
        "knobsRewrittenToCanonical": sum(bool(k.get("canonicalInText")) for k in knobs),
        "customResourceKinds": dict(collections.Counter(h["kind"] for k in knobs for h in k["hits"]
                                                       if h["scope"] == "custom-resource")),
    },
    "apiserver": api,
    "emulated137": [{"kind": r["kind"], "name": r["name"], "status": r["status"],
                     "warnings": len(r["warnings"])} for r in emu],
    "gates": gates,
    "ratchet": [{"step": r["step"], "status": r["status"], "expectedFromBlog": r["expectedFromBlog"]} for r in ratchet],
}

files = sorted(glob.glob("scripts/*") + glob.glob("cmd/ipscan/*.go") + glob.glob("testdata/*")
               + glob.glob("values/**/*", recursive=True) + ["go.mod", "go.sum", "charts.lock.json"])
summary["stamp"] = {
    "files": {f: sha(f) for f in files if not f.endswith("/") and "." in f.split("/")[-1]},
    "helm": subprocess.run([".work/bin/helm", "version", "--short"], capture_output=True, text=True).stdout.strip(),
    "kubeApiserver": subprocess.run([".work/k8s/kube-apiserver", "--version"], capture_output=True, text=True).stdout.strip(),
}
json.dump(summary, open("results/summary.json", "w"), indent=2)

c, d, k, a = summary["charts"], summary["defaults"], summary["canary"], summary["apiserver"]
agree = sum(v["agree"] for v in a.values())
total = sum(v["objects"] for v in a.values())
md = [
    "# Results",
    "",
    f"Charts: top {c['picked']} Helm charts on Artifact Hub by stars (picked {lock['pickedAt']}), "
    f"{c['fetched']} fetched, {c['rendered']} rendered with `helm template` "
    f"({c['rendered'] - len(c['renderedAtOtherKubeVersion'])} with `--kube-version 1.38.0`).",
    f"Not fetched: {', '.join(c['fetchFailed']) or 'none'}. Rendered at another kube version: "
    f"{c['renderedAtOtherKubeVersion'] or 'none'}.",
    "",
    "## Default values",
    "",
    f"{d['objects']} objects rendered; {d['ipValuesChecked']} IP/CIDR values in fields the API server validates; "
    f"verdicts {d['verdicts']}.",
    "",
    "## Canary values through each chart's own knobs",
    "",
    f"{k['knobs']} knobs in {k['chartsWithKnobs']} charts. A canary reached a validated core field in "
    f"{k['chartsWhereACanaryReachedACoreField']} charts ({k['chartsWhereACanaryReachedCoreOrCustomResource']} counting custom resources).",
    f"Values schemas: {k['chartsWithValuesSchema']} charts ship one ({k['chartsWithValuesSchemaAndKnobs']} of them with knobs); "
    f"knobs blocked by a schema: {k['knobsBlockedBySchema']}. Canaries rewritten to canonical form: {k['knobsRewrittenToCanonical']}.",
    "",
    "| knob | found | reached core field | reached custom resource | not rendered |",
    "| --- | ---: | ---: | ---: | ---: |",
]
for key, v in k["byKnob"].items():
    md.append(f"| {key} | {sum(v.values())} | {v.get('reaches-core-field', 0)} | "
              f"{v.get('reaches-custom-resource', 0)} | {v.get('not-rendered', 0)} |")
md += [
    "",
    "## kube-apiserver v1.38.0 dry-run check",
    "",
    "| run | objects | accepted | rejected for IP/CIDR | IP/CIDR fields rejected | scanner agrees |",
    "| --- | ---: | ---: | ---: | ---: | ---: |",
]
for run, v in a.items():
    md.append(f"| {run} | {v['objects']} | {v['accepted']} | {v['rejectedIP']} | {v['ipFieldsRejected']} | {v['agree']} |")
md += ["", f"Scanner and API server agree on {agree} of {total} objects.", "", "## Feature gates on v1.38.0", ""]
for g in gates:
    md.append(f"- `--feature-gates={g['featureGates']}`: exit {g['exitCode']}, `{g['message'].split('err=')[-1]}`")
md += ["", "## Objects stored before the strict rules, then updated on plain 1.38", "",
       "| step | status |", "| --- | ---: |"]
for r in ratchet:
    md.append(f"| {r['step']} | {r['status']} |")
open("results/summary.md", "w").write("\n".join(md) + "\n")
print("\n".join(md))

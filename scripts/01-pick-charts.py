#!/usr/bin/env python3
"""Stage 1: pick the top N Helm charts on Artifact Hub by stars and pin each to
its newest stable version. Writes charts.lock.json (name, version, tgz URL, sha256).

Artifact Hub does not publish install counts, so stars are the popularity proxy.
Run once; later stages only read charts.lock.json, so results stay reproducible.
"""
import json, re, sys, time, urllib.request
from datetime import datetime, timezone

N = int(sys.argv[1]) if len(sys.argv) > 1 else 50
API = "https://artifacthub.io/api/v1"
UA = {"User-Agent": "k8s-ip-validation-scan/1.0"}


def get(url):
    for attempt in range(5):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r:
                return json.load(r)
        except Exception as e:  # rate limits: back off and retry
            if attempt == 4:
                raise
            time.sleep(2 ** attempt)


def semkey(v):
    core = re.split(r"[-+]", v.lstrip("v"), maxsplit=1)[0]
    return tuple(int(x) if x.isdigit() else 0 for x in core.split("."))


def stable(v):
    return "-" not in v.lstrip("v").split("+")[0]


# Keep digests we reviewed by hand (see 02-fetch-charts.py) when re-picking.
try:
    old = {(c["repo"], c["name"], c["version"]): c for c in json.load(open("charts.lock.json"))["charts"]}
except FileNotFoundError:
    old = {}

search = get(f"{API}/packages/search?kind=0&sort=stars&limit={N}&offset=0")["packages"]
charts = []
for rank, p in enumerate(search[:N], 1):
    repo, name = p["repository"]["name"], p["name"]
    detail = get(f"{API}/packages/helm/{repo}/{name}")
    versions = [v["version"] for v in detail["available_versions"] if stable(v["version"])]
    version = max(versions, key=semkey)
    pinned = detail if detail["version"] == version else get(f"{API}/packages/helm/{repo}/{name}/{version}")
    charts.append({
        "rank": rank,
        "stars": p["stars"],
        "repo": repo,
        "name": name,
        "version": version,
        "latestListed": p["version"],
        "repoUrl": p["repository"]["url"],
        "contentUrl": pinned.get("content_url"),
        "sha256": pinned.get("digest"),
        "hasValuesSchema": pinned.get("has_values_schema", False),
    })
    prev = old.get((repo, name, version), {})
    if prev.get("reviewedSha256"):
        charts[-1].update(reviewedSha256=prev["reviewedSha256"], reviewNote=prev.get("reviewNote", ""))
    print(f"{rank:2} {repo}/{name} {version}", file=sys.stderr)
    time.sleep(0.3)

json.dump({"pickedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "source": "artifacthub.io packages/search kind=helm sort=stars",
           "charts": charts}, open("charts.lock.json", "w"), indent=2)
print(f"wrote charts.lock.json with {len(charts)} charts", file=sys.stderr)

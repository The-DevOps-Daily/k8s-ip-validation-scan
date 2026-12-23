#!/usr/bin/env python3
"""Stage 2: download every pinned chart into .work/charts and check its sha256
against the digest Artifact Hub lists. Writes results/fetch.json."""
import hashlib, json, os, subprocess, urllib.request

HELM = os.environ.get("HELM", ".work/bin/helm")
def download(url, dest):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "k8s-ip-validation-scan/1.0"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
    except Exception:
        return False
    open(dest, "wb").write(data)
    return True


lock = json.load(open("charts.lock.json"))
os.makedirs(".work/charts", exist_ok=True)
log = []
for c in lock["charts"]:
    dest = f".work/charts/{c['repo']}__{c['name']}-{c['version']}.tgz"
    entry = {"chart": f"{c['repo']}/{c['name']}", "version": c["version"], "file": dest}
    try:
        url = c["contentUrl"]
        if os.path.exists(dest):
            entry["via"] = "cached"
        elif url and url.startswith("http") and download(url, dest):
            entry["via"] = "contentUrl"
        else:  # OCI, missing URL or a refused download: let helm resolve it from the repo
            entry["via"] = "helm pull"
            tmp = ".work/tmp/pull"
            os.makedirs(tmp, exist_ok=True)
            subprocess.run([HELM, "pull", c["name"], "--repo", c["repoUrl"], "--version", c["version"],
                            "-d", tmp], check=True, capture_output=True, text=True)
            os.rename(os.path.join(tmp, os.listdir(tmp)[0]), dest)
        digest = hashlib.sha256(open(dest, "rb").read()).hexdigest()
        entry.update(size=os.path.getsize(dest), sha256=digest,
                     digestMatches=(digest == c.get("sha256")))
    except Exception as e:
        entry["error"] = str(e)[:300]
    log.append(entry)
    print(entry.get("error") or f"{entry['chart']} {entry['size']} match={entry['digestMatches']}")
json.dump(log, open("results/fetch.json", "w"), indent=2)

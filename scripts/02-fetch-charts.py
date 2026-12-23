#!/usr/bin/env python3
"""Stage 2: download every pinned chart into .work/charts, failing closed.

A chart is kept only if its sha256 equals the expected digest: the
`reviewedSha256` in charts.lock.json when we reviewed a mismatch by hand,
otherwise the digest Artifact Hub lists. Anything else is deleted and recorded
as an error, and later stages skip it. Only https:// sources are used.
Writes results/fetch.json."""
import hashlib, json, os, shutil, subprocess, tempfile, urllib.request

HELM = os.environ.get("HELM", ".work/bin/helm")
UA = {"User-Agent": "k8s-ip-validation-scan/1.0"}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def download(url, tmpdir):
    """Fetch an https URL into tmpdir; return the path or None."""
    if not url.startswith("https://"):
        return None
    path = os.path.join(tmpdir, "chart.tgz")
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
            data = r.read()
    except Exception:
        return None
    with open(path, "wb") as f:
        f.write(data)
    return path


def helm_pull(c, tmpdir):
    """Let helm resolve the chart from its https repository into an empty dir."""
    if not c["repoUrl"].startswith("https://"):
        raise RuntimeError(f"refusing non-https repository {c['repoUrl']}")
    pull = os.path.join(tmpdir, "pull")
    os.mkdir(pull)
    subprocess.run([HELM, "pull", c["name"], "--repo", c["repoUrl"], "--version", c["version"], "-d", pull],
                   check=True, capture_output=True, text=True)
    files = os.listdir(pull)
    if len(files) != 1 or not files[0].endswith(".tgz"):
        raise RuntimeError(f"unexpected helm pull output: {files}")
    return os.path.join(pull, files[0])


lock = json.load(open("charts.lock.json"))
os.makedirs(".work/charts", exist_ok=True)
log = []
for c in lock["charts"]:
    dest = f".work/charts/{c['repo']}__{c['name']}-{c['version']}.tgz"
    expected = c.get("reviewedSha256") or c.get("sha256") or ""
    entry = {"chart": f"{c['repo']}/{c['name']}", "version": c["version"], "file": dest,
             "expectedSha256": expected, "expectedFrom": "reviewed" if c.get("reviewedSha256") else "artifacthub"}
    tmpdir = tempfile.mkdtemp(dir=".work/tmp" if os.path.isdir(".work/tmp") else None)
    try:
        if not expected:
            raise RuntimeError("no expected sha256")
        if os.path.exists(dest):
            got, entry["via"] = dest, "cached"
        else:
            got = download(c["contentUrl"] or "", tmpdir)
            entry["via"] = "contentUrl"
            if got is None:  # OCI, missing URL or a refused download
                entry["via"] = "helm pull"
                got = helm_pull(c, tmpdir)
        digest = sha256(got)
        entry["sha256"] = digest
        if digest != expected:
            os.remove(got)
            raise RuntimeError("sha256 mismatch")
        if got != dest:
            shutil.move(got, dest)
        entry["size"] = os.path.getsize(dest)
    except Exception as e:
        entry["error"] = str(e)[:300]
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    log.append(entry)
    print(entry["chart"], entry.get("via"), entry.get("error") or f"ok {entry['size']}")
json.dump(log, open("results/fetch.json", "w"), indent=2)

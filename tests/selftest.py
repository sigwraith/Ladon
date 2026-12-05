#!/usr/bin/env python3
"""
selftest.py - check a Ladon install end to end without touching the network.
Runs every stage on the bundled sample device and Microsoft patch fixture, in
a temporary folder, and checks the results. Prints PASS or what failed.

    py tests\\selftest.py
"""
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SNAP = os.path.join(ROOT, "sample_data", "DESKTOP-TEST01_20261117T090000.json")
FIX = os.path.join(ROOT, "tests", "fixtures", "msrc")


def step(*args):
    r = subprocess.run([sys.executable, *args], capture_output=True, text=True, cwd=ROOT)
    if r.returncode != 0:
        print(r.stdout, r.stderr)
        raise SystemExit(f"FAIL: {' '.join(args[:1])}")
    return r.stdout


def main():
    t = tempfile.mkdtemp(prefix="ladon-selftest-")
    p = lambda n: os.path.join(t, n)
    step("matcher/cve_matcher.py", SNAP, "--out", p("apps.json"))
    sys.path.insert(0, os.path.join(ROOT, "matcher"))
    import windows_patches as W
    W.CACHE = FIX
    f, s = W.check(json.load(open(SNAP)), 12, offline=True)
    json.dump({"summary": s, "findings": f}, open(p("os.json"), "w"))
    step("matcher/eol_check.py", SNAP, "--out", p("eol.json"))
    step("engine/priority_engine.py", "--snapshot", SNAP, "--findings", p("apps.json"), "--os", p("os.json"),
         "--eol", p("eol.json"), "--offline", "--out", p("enriched.json"))
    step("report/report.py", p("enriched.json"), "--html", p("d.html"), "--md", p("r.md"), "--csv", p("f.csv"))
    d = json.load(open(p("enriched.json")))
    checks = {
        "app CVEs matched": any(x["cve_id"] == "CVE-2021-42013" for x in d["findings"]),
        "no look-alike false positives": not any("everything" in x["software"].lower() for x in d["findings"]),
        "Windows missing patches found": d["os_patches"].get("missing_count") == 4,
        "already-installed patch skipped": not any(x["cve_id"] == "CVE-2023-35628" for x in d["findings"]),
        "KEV tagging": any(x.get("kev") for x in d["findings"]),
        "Metasploit flag": any(x.get("exploit") == "metasploit" for x in d["findings"]),
        "end-of-life detected": any(e["kind"] == "os" for e in d["eol"]),
        "config checks": any(c["id"] == "rdp-nla" for c in d["config"]),
        "fix plan": bool(d.get("plan")),
        "dashboard data embedded": "/*__DATA__*/" not in open(p("d.html"), encoding="utf-8").read(),
    }
    for k, v in checks.items():
        print(f"  {'ok  ' if v else 'FAIL'} {k}")
    if all(checks.values()):
        print(f"PASS · output in {t}")
    else:
        raise SystemExit("FAIL")


if __name__ == "__main__":
    main()

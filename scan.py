#!/usr/bin/env python3
"""
scan.py - run the whole Ladon pipeline in one command.

On the Windows machine you want to scan (elevated PowerShell recommended):
    py scan.py --live --nvd --tag "Client-PC01" --criticality high

Steps: collect -> match apps (offline exploited-CVE DB, or live NVD with --nvd)
-> Windows patch level (Microsoft MSRC) -> end-of-life check -> prioritise
(KEV, EPSS, exploit availability, attack path, exposure, settings) -> dashboard,
Markdown report and CSV in ./output. History in ./history powers "new since
last scan", resolved items and the risk trend.

Other modes:
    py scan.py --snapshot output\\HOST_20261118T101500.json      # re-score a saved snapshot
    py scan.py --live --offline                                  # no internet at all (bundled data)
"""
import argparse
import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HIST = os.path.join(HERE, "history")


def run(script, *args):
    r = subprocess.run([sys.executable, os.path.join(HERE, script), *args])
    if r.returncode != 0:
        print(f"Step failed: {script}", file=sys.stderr)
        sys.exit(r.returncode)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--live", action="store_true", help="collect from this Windows machine first")
    ap.add_argument("--snapshot", help="use an existing snapshot instead of collecting")
    ap.add_argument("--nvd", action="store_true", help="match apps against live NVD (full coverage)")
    ap.add_argument("--offline", action="store_true", help="no network: bundled data and caches only")
    ap.add_argument("--tag", default=None, help="device label, e.g. Client-PC01")
    ap.add_argument("--criticality", default=None, choices=["low", "normal", "high", "critical"])
    ap.add_argument("--months", default="12", help="Patch Tuesdays to check for Windows (default 12)")
    ap.add_argument("--outdir", default=os.path.join(HERE, "output"))
    a = ap.parse_args()
    if a.nvd and a.offline:
        ap.error("--nvd needs the internet; drop --offline")
    os.makedirs(HIST, exist_ok=True)
    os.makedirs(a.outdir, exist_ok=True)

    if a.live:
        args = ["--out", a.outdir] + (["--tag", a.tag] if a.tag else []) + \
               (["--criticality", a.criticality] if a.criticality else [])
        run("collector/inventory.py", *args)
        snaps = [p for p in glob.glob(os.path.join(a.outdir, "*.json"))
                 if re.search(r"_\d{8}T\d{6}\.json$", os.path.basename(p))]
        snapshot = max(snaps, key=os.path.getmtime)
    elif a.snapshot:
        snapshot = a.snapshot
    else:
        ap.error("give --live (on Windows) or --snapshot <file>")

    snap = json.load(open(snapshot))
    device = re.sub(r"[^\w.-]+", "_", snap.get("device_tag") or snap.get("os", {}).get("hostname", "device"))
    base = os.path.join(a.outdir, device)

    run("matcher/cve_matcher.py", snapshot, "--out", base + ".apps.json", *(["--live"] if a.nvd else []))
    run("matcher/windows_patches.py", snapshot, "--out", base + ".os.json", "--months", a.months,
        *(["--offline"] if a.offline else []))
    run("matcher/eol_check.py", snapshot, "--out", base + ".eol.json")

    prev = sorted(glob.glob(os.path.join(HIST, f"{device}_*.enriched.json")))
    eargs = ["--snapshot", snapshot, "--findings", base + ".apps.json", "--os", base + ".os.json",
             "--eol", base + ".eol.json", "--history-dir", HIST, "--out", base + ".enriched.json"]
    if prev:
        eargs += ["--previous", prev[-1]]
    if a.criticality:
        eargs += ["--criticality", a.criticality]
    if a.offline:
        eargs.append("--offline")
    run("engine/priority_engine.py", *eargs)

    run("report/report.py", base + ".enriched.json", "--html", base + ".dashboard.html",
        "--md", base + ".report.md", "--csv", base + ".findings.csv")
    ts = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
    shutil.copy(base + ".enriched.json", os.path.join(HIST, f"{device}_{ts}.enriched.json"))
    print(f"\nOpen the dashboard: {base}.dashboard.html")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
windows_patches.py - find Windows OS vulnerabilities left open because
monthly updates are missing.

How: Microsoft publishes each Patch Tuesday as a CVRF document (MSRC API,
free, no key). For every CVE, each Windows product lists a FixedBuild, the
OS build that contains the fix (e.g. 10.0.19045.5131). If this machine's
build (10.0.<CurrentBuild>.<UBR>, read by the collector) is lower, the fix is
missing. Documents are cached in data/msrc/ so later scans are fast and can
run offline.

    windows_patches.py snapshot.json --out os.json [--months 12] [--offline]
"""
import argparse
import datetime
import json
import os
import re
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import intel  # noqa: E402
import net  # noqa: E402
from cve_matcher import tokenize, vcmp  # noqa: E402

API = "https://api.msrc.microsoft.com/cvrf/v3.0"
CACHE = os.path.join(HERE, "..", "data", "msrc")
HDR = {"User-Agent": "ladon/1.0", "Accept": "application/json"}
MS_SEV = {"critical": "CRITICAL", "important": "HIGH", "moderate": "MEDIUM", "low": "LOW"}


def _get(url, timeout=120):
    with net.urlopen(urllib.request.Request(url, headers=HDR), timeout=timeout) as r:
        return json.loads(r.read())


def msrc_product_name(os_info):
    """The product string MSRC uses, e.g. 'Windows 10 Version 22H2 for x64-based Systems'."""
    product = os_info.get("product") or ""
    arch = {"AMD64": "x64-based Systems", "ARM64": "ARM64-based Systems",
            "x86": "32-bit Systems"}.get(os_info.get("machine"), "x64-based Systems")
    if "server" in product.lower():
        m = re.search(r"Windows Server (20\d\d)( R2)?", product, re.I)
        if not m:
            return None
        name = f"Windows Server {m.group(1)}{' R2' if m.group(2) else ''}"
        if (os_info.get("installation_type") or "").lower() == "server core":
            name += " (Server Core installation)"
        return name
    fr = os_info.get("feature_release")
    try:
        major = "11" if int(os_info.get("build") or 0) >= 22000 else "10"
    except ValueError:
        major = "10"
    return f"Windows {major} Version {fr} for {arch}" if fr else None


def list_docs(offline=False):
    """Newest-first list of (id, release_date). Falls back to cached docs."""
    os.makedirs(CACHE, exist_ok=True)
    if not offline:
        try:
            idx = _get(f"{API}/updates", timeout=60)
            docs = [(d["ID"], (d.get("InitialReleaseDate") or "")[:10]) for d in idx.get("value", [])
                    if re.match(r"^\d{4}-[A-Za-z]{3}$", d.get("ID", ""))]
            json.dump(docs, open(os.path.join(CACHE, "_index.json"), "w"))
            return sorted(docs, key=lambda x: x[1], reverse=True)
        except Exception as e:
            print(f"  ! MSRC index unreachable ({'certificate check failed' if net.is_ssl_error(e) else e}); "
                  "using cached Patch Tuesday data.", file=sys.stderr)
            if net.is_ssl_error(e):
                print('    ' + net.SSL_HELP.replace(chr(10), chr(10) + '    '), file=sys.stderr)
    try:
        return sorted(json.load(open(os.path.join(CACHE, "_index.json"))), key=lambda x: x[1], reverse=True)
    except Exception:
        return []


def get_doc(doc_id, release_date, offline=False):
    path = os.path.join(CACHE, f"{doc_id}.json")
    fresh_needed = False
    if os.path.exists(path):
        age_days = (time.time() - os.path.getmtime(path)) / 86400
        recent = release_date and (datetime.date.today() - datetime.date.fromisoformat(release_date)).days < 45
        fresh_needed = bool(recent and age_days > 3)      # MSRC revises recent months
        if not fresh_needed:
            return json.load(open(path))
    if offline:
        return json.load(open(path)) if os.path.exists(path) else None
    try:
        doc = _get(f"{API}/cvrf/{doc_id}")
        json.dump(doc, open(path, "w"))
        return doc
    except Exception as e:
        print(f"  ! Could not fetch MSRC {doc_id} ({e})", file=sys.stderr)
        return json.load(open(path)) if os.path.exists(path) else None


def _val(x):
    return (x or {}).get("Value") if isinstance(x, dict) else x


def scan_doc(doc, product_name, installed_build, release_date, display=None):
    pids = {p["ProductID"] for p in doc.get("ProductTree", {}).get("FullProductName", [])
            if (p.get("Value") or "").strip().lower() == product_name.lower()}
    if not pids:
        return [], None
    out, latest = [], None
    for v in doc.get("Vulnerability", []):
        rems = [r for r in v.get("Remediations", [])
                if r.get("FixedBuild") and pids & set(r.get("ProductID", []))]
        if not rems:
            continue
        rem = max(rems, key=lambda r: tokenize(r["FixedBuild"]) or [])
        fixed = rem["FixedBuild"]
        kb = re.sub(r"\D", "", str(_val(rem.get("Description")) or ""))
        if latest is None or vcmp(tokenize(fixed), tokenize(latest["build"])) > 0:
            latest = {"build": fixed, "kb": f"KB{kb}" if kb else None, "month": doc.get("DocumentTitle", {}).get("Value") if isinstance(doc.get("DocumentTitle"), dict) else doc.get("DocumentTitle")}
        if vcmp(tokenize(installed_build), tokenize(fixed)) >= 0:
            continue                                   # already patched
        sev = impact = None
        exploited = False
        for t in v.get("Threats", []):
            if t.get("ProductID") and not pids & set(t["ProductID"]):
                continue
            desc = str(_val(t.get("Description")) or "")
            if desc.lower() in MS_SEV:
                sev = desc
            elif "Exploited:" in desc:
                exploited = exploited or "Exploited:Yes" in desc
            elif desc and not impact and t.get("Type") == 0:
                impact = desc
        score = vector = None
        for s in v.get("CVSSScoreSets", []):
            if not s.get("ProductID") or pids & set(s["ProductID"]):
                score, vector = s.get("BaseScore"), s.get("Vector")
                break
        severity = MS_SEV.get((sev or "").lower(), "UNKNOWN")
        if score is not None:
            severity = ("CRITICAL" if score >= 9 else "HIGH" if score >= 7 else
                        "MEDIUM" if score >= 4 else "LOW")
        title = _val(v.get("Title")) or v.get("CVE")
        out.append({
            "kind": "os", "software": display or product_name, "installed_version": installed_build,
            "cve_id": v.get("CVE"), "description": f"{title}.",
            "cvss_score": score, "cvss_severity": severity, "cvss_vector": vector,
            **intel.parse_vector(vector), "weakness": impact, "cwe": [],
            "ms_severity": sev, "ms_exploited": exploited,
            "published": release_date, "exploit_ref": False,
            "kb": f"KB{kb}" if kb else None, "fixed_build": fixed,
            "fix": f"install {('KB' + kb) if kb else 'the update'} or any later cumulative update (build {fixed})",
            "references": [f"https://msrc.microsoft.com/update-guide/vulnerability/{v.get('CVE')}"],
            "source": "msrc",
        })
    return out, latest


def check(snapshot, months=12, offline=False):
    os_info = snapshot.get("os", {})
    installed = os_info.get("full_build")
    product = msrc_product_name(os_info)
    summary = {"product": product, "installed_build": installed, "months_checked": 0,
               "latest_build": None, "latest_kb": None, "status": "ok", "note": None}
    if not installed or not product:
        summary.update(status="skipped", note="OS build not in snapshot (collector v2 needed).")
        return [], summary
    docs = list_docs(offline)[:months]
    if not docs:
        summary.update(status="skipped", note="No Patch Tuesday data available (needs internet once).")
        return [], summary
    findings, seen, months_missing = [], set(), 0
    for doc_id, rel in docs:
        doc = get_doc(doc_id, rel, offline)
        if not doc:
            continue
        summary["months_checked"] += 1
        display = f"{os_info.get('product') or 'Windows'} {os_info.get('feature_release') or ''}".strip()
        found, latest = scan_doc(doc, product, installed, rel, display)
        if latest and summary["latest_build"] is None:
            summary.update(latest_build=latest["build"], latest_kb=latest["kb"], latest_month=doc_id)
        if found:
            months_missing += 1
        for f in found:
            if f["cve_id"] not in seen:
                seen.add(f["cve_id"])
                findings.append(f)
    summary["months_missing"] = months_missing
    summary["missing_count"] = len(findings)
    if summary["latest_build"] is None:
        summary.update(status="unmatched", note=f"MSRC lists no fixes for '{product}' in the last {months} "
                       "months. It may be out of support, or the product name needs mapping.")
    return findings, summary


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("snapshot")
    ap.add_argument("--out", default="os.json")
    ap.add_argument("--months", type=int, default=12)
    ap.add_argument("--offline", action="store_true")
    a = ap.parse_args()
    findings, summary = check(json.load(open(a.snapshot)), a.months, a.offline)
    json.dump({"summary": summary, "findings": findings}, open(a.out, "w"), indent=2)
    print(f"Windows: {summary['status']} · {len(findings)} missing-patch CVEs "
          f"({summary.get('months_missing', 0)} of {summary['months_checked']} months) · "
          f"latest {summary.get('latest_kb') or '-'}")


if __name__ == "__main__":
    main()

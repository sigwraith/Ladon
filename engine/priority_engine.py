#!/usr/bin/env python3
"""
priority_engine.py - Ladon's prioritisation. Turns raw matches into a ranked,
explained remediation list.

Each CVE finding is scored 0-100 from, in order of weight:
  exploited in the wild (CISA KEV, or Microsoft 'Exploited: Yes')
  likely to be exploited soon (FIRST EPSS, 30-day probability)
  a public exploit exists (Metasploit module / NVD exploit reference)
  severity (CVSS) and attack path (network, no login, no click)
  the vulnerable service is listening on the network
then weighted by how critical the device is. The device risk adds unsupported
software and dangerous settings. Every score carries its reasons.

    priority_engine.py --snapshot snap.json --findings apps.json [--os os.json]
                       [--eol eol.json] [--previous prev.enriched.json]
                       [--history-dir history] --out enriched.json [--offline]
"""
import argparse
import datetime
import glob
import json
import math
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, HERE)
import feeds  # noqa: E402
import config_checks  # noqa: E402

CRIT_FACTOR = {"low": 0.85, "normal": 1.0, "high": 1.1, "critical": 1.2}
SLA_DAYS = {"exploited": 7, "CRITICAL": 15, "HIGH": 30, "MEDIUM": 60, "LOW": 90, "UNKNOWN": 60}
SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
# installed app -> process names that mean "this app is listening"
SERVICE_PROCS = {"apache": ["httpd"], "tomcat": ["tomcat"], "teamviewer": ["teamviewer"],
                 "anydesk": ["anydesk"], "filezilla server": ["filezilla"], "mysql": ["mysqld"],
                 "postgresql": ["postgres"], "sql server": ["sqlservr"], "openssh": ["sshd"],
                 "screenconnect": ["screenconnect"], "openvpn": ["openvpn"], "zoom": ["zoom"],
                 "vnc": ["vnc"], "exchange": ["w3wp", "msexchange"]}


def score(f, crit):
    reasons, pts = [], 0.0
    cvss = f.get("cvss_score") or 0
    pts += cvss * 4
    exploited = bool(f.get("kev")) or bool(f.get("ms_exploited"))
    if f.get("kev"):
        pts += 30; reasons.append("Exploited in the wild (CISA KEV)")
        if str(f["kev"].get("ransomware", "")).lower() == "known":
            pts += 5; reasons.append("Used by ransomware groups")
    elif f.get("ms_exploited"):
        pts += 27; reasons.append("Microsoft reports active exploitation")
    e = f.get("epss")
    if e is not None:
        pts += 20 * math.sqrt(e)
        if e >= 0.1:
            reasons.append(f"{e*100:.0f}% chance of exploitation in the next 30 days (EPSS)")
    if f.get("exploit") == "metasploit":
        pts += 8; reasons.append("Public Metasploit module exists")
    elif f.get("exploit") == "public":
        pts += 5; reasons.append("Public proof-of-concept referenced")
    av, pr, ui = f.get("attack_vector"), f.get("privileges"), f.get("user_interaction")
    if av == "Network" and pr == "None" and ui == "None":
        pts += 6; reasons.append("Remotely exploitable without login or user action")
    elif av == "Network":
        pts += 3
    if ui == "Required":
        pts -= 3
    if f.get("exposed"):
        pts += 6; reasons.append("The vulnerable service is listening on the network")
    pts *= CRIT_FACTOR.get(crit, 1.0)
    return round(max(0, min(pts, 100)), 1), reasons, exploited


def band(p):
    return "Critical" if p >= 80 else "High" if p >= 60 else "Medium" if p >= 40 else "Low"


def exposed_procs(snapshot):
    return {(p.get("process") or "").lower() for p in snapshot.get("listening_ports", [])
            if p.get("exposed", True) and p.get("process")}


def is_exposed(name, procs):
    n = name.lower()
    for key, names in SERVICE_PROCS.items():
        if key in n and any(any(x in p for x in names) for p in procs):
            return True
    return False


def device_risk(findings, eol, config, crit):
    """Combine four risk sources like independent probabilities, so the score
    rises steeply at first and approaches (but rarely hits) 100."""
    pr = sorted((f["priority"] for f in findings), reverse=True)[:5]
    vuln = (sum(pr) / len(pr) / 100) if pr else 0
    kev = sum(1 for f in findings if f.get("exploited"))
    eol_pts = sum(12 if e["kind"] == "os" and e["status"] == "eol" else 8 if e["kind"] == "os"
                  else 4 if e["status"] != "ending" else 1 for e in eol)
    cfg_pts = sum(c["weight"] for c in config)
    comps = {"vulnerabilities": 0.70 * vuln, "exploited": 0.45 * min(1, kev / 5),
             "unsupported_software": 0.35 * min(1, eol_pts / 20), "configuration": 0.35 * min(1, cfg_pts / 25)}
    keep = 1.0
    for v in comps.values():
        keep *= (1 - v)
    total = 100 * (1 - keep) * CRIT_FACTOR.get(crit, 1.0)
    return round(min(total, 100), 1), {k: round(v * 100, 1) for k, v in comps.items()}


def plan_fixes(groups, findings, eol, config, crit):
    """Greedy: which 3 updates remove the most risk, and what fixing the
    serious settings adds on top."""
    ranked = sorted(groups, key=lambda g: sum(f["priority"] for f in findings if f["group"] == g["key"]),
                    reverse=True)[:3]
    keys = {g["key"] for g in ranked}
    rest = [f for f in findings if f["group"] not in keys]
    after_updates, _ = device_risk(rest, eol, config, crit)
    serious = [c for c in config if c["severity"] in ("CRITICAL", "HIGH")]
    remaining_cfg = [c for c in config if c["severity"] not in ("CRITICAL", "HIGH")]
    after_both, _ = device_risk(rest, eol, remaining_cfg, crit)
    now, _ = device_risk(findings, eol, config, crit)
    return {"groups": [g["software"] for g in ranked], "removes": len(findings) - len(rest),
            "removes_exploited": sum(1 for f in findings if f["group"] in keys and f.get("exploited")),
            "risk_now": now, "risk_after_updates": after_updates,
            "serious_settings": len(serious), "risk_after_settings": after_both}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--snapshot", required=True)
    ap.add_argument("--findings", required=True)
    ap.add_argument("--os", default=None)
    ap.add_argument("--eol", default=None)
    ap.add_argument("--previous", default=None)
    ap.add_argument("--history-dir", default=None)
    ap.add_argument("--kev-file", default=None)
    ap.add_argument("--criticality", default=None)
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--out", default="enriched.json")
    a = ap.parse_args()

    snap = json.load(open(a.snapshot))
    apps = json.load(open(a.findings))
    osdoc = json.load(open(a.os)) if a.os and os.path.exists(a.os) else {"summary": None, "findings": []}
    eol = (json.load(open(a.eol)) if a.eol and os.path.exists(a.eol) else {}).get("eol", [])
    prev = json.load(open(a.previous)) if a.previous and os.path.exists(a.previous) else None
    crit = a.criticality or snap.get("criticality") or "normal"
    scanned = (snap.get("collected_at") or datetime.datetime.now().isoformat())[:10]
    today = datetime.date.fromisoformat(scanned)

    findings = apps.get("findings", []) + osdoc.get("findings", [])
    kev = feeds.kev_catalog(a.kev_file, a.offline)
    epss = feeds.epss_scores([f["cve_id"] for f in findings], a.offline)
    msf = feeds.msf_index()
    procs = exposed_procs(snap)
    prev_map = {(f["software"], f["cve_id"]): f for f in (prev or {}).get("findings", [])}

    for f in findings:
        k = kev.get(f["cve_id"])
        f["kev"] = k
        ep = epss.get(f["cve_id"])
        f["epss"] = ep["epss"] if ep else None
        f["epss_percentile"] = ep["percentile"] if ep else None
        f["exploit"] = "metasploit" if f["cve_id"] in msf else "public" if f.get("exploit_ref") else None
        f["exposed"] = f.get("kind") == "app" and is_exposed(f["software"], procs)
        f["group"] = f["software"]
        f["priority"], f["reasons"], f["exploited"] = score(f, crit)
        f["band"] = band(f["priority"])
        f["age_days"] = (today - datetime.date.fromisoformat(f["published"][:10])).days if f.get("published") else None
        p = prev_map.get((f["software"], f["cve_id"]))
        f["first_seen"] = (p or {}).get("first_seen") or scanned
        if p is None:
            f["status"] = "new" if prev else "baseline"
        elif f["exploited"] and not p.get("exploited"):
            f["status"] = "escalated"
        else:
            f["status"] = "open"
        sla = SLA_DAYS["exploited"] if f["exploited"] else SLA_DAYS.get(f.get("cvss_severity") or "UNKNOWN", 60)
        due = datetime.date.fromisoformat(f["first_seen"]) + datetime.timedelta(days=sla)
        f["due"] = due.isoformat()
        f["due_in_days"] = (due - today).days
    findings.sort(key=lambda f: f["priority"], reverse=True)

    cur = {(f["software"], f["cve_id"]) for f in findings}
    resolved = [{"software": p["software"], "cve_id": p["cve_id"], "first_seen": p.get("first_seen")}
                for k2, p in prev_map.items() if k2 not in cur]

    # group by software (OS patches form one group)
    groups = {}
    for f in findings:
        g = groups.setdefault(f["group"], {"key": f["group"], "software": f["software"], "kind": f.get("kind"),
                                           "installed_version": f.get("installed_version"), "count": 0,
                                           "exploited": 0, "max_priority": 0, "worst": "UNKNOWN",
                                           "fixes": [], "next_due": None, "exposed": False})
        g["count"] += 1
        g["exploited"] += 1 if f["exploited"] else 0
        g["max_priority"] = max(g["max_priority"], f["priority"])
        if SEV_ORDER.get(f.get("cvss_severity"), 0) > SEV_ORDER.get(g["worst"], 0):
            g["worst"] = f.get("cvss_severity")
        if f.get("fix"):
            g["fixes"].append(f["fix"])
        g["exposed"] = g["exposed"] or f["exposed"]
        g["next_due"] = min(g["next_due"], f["due"]) if g["next_due"] else f["due"]
    osum = osdoc.get("summary") or {}
    for g in groups.values():
        if g["kind"] == "os" and osum.get("latest_kb"):
            g["fix"] = f"Install the latest cumulative update ({osum['latest_kb']} or newer, build {osum['latest_build']}+)"
        elif g["fixes"]:
            def key(t):
                m = re.match(r"([\d.]+)", t or "")
                return [int(x) for x in m.group(1).split(".") if x.isdigit()] if m else []
            best = max(g["fixes"], key=key)
            g["fix"] = f"Update to {best}"
        else:
            g["fix"] = "Update to the latest version from the vendor"
        g["band"] = band(g["max_priority"])
        del g["fixes"]
    glist = sorted(groups.values(), key=lambda g: g["max_priority"], reverse=True)

    config = config_checks.evaluate(snap, osum, today)
    risk, parts = device_risk(findings, eol, config, crit)
    plan = plan_fixes(glist, findings, eol, config, crit) if glist else None

    trend = []
    if a.history_dir:
        dev = snap.get("device_tag") or snap.get("os", {}).get("hostname", "device")
        for p in sorted(glob.glob(os.path.join(a.history_dir, f"{dev}_*.enriched.json")))[-11:]:
            try:
                h = json.load(open(p))
                trend.append({"date": (h.get("scanned_at") or "")[:10], "risk": h.get("device_risk")})
            except Exception:
                pass
    trend.append({"date": scanned, "risk": risk})

    sev_counts = {s: sum(1 for f in findings if f.get("cvss_severity") == s) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    out = {
        "device": snap.get("os", {}).get("hostname"), "device_tag": snap.get("device_tag"),
        "scanned_at": snap.get("collected_at"), "criticality": crit,
        "os": snap.get("os", {}), "software_count": len(snap.get("software", [])),
        "port_count": len(snap.get("listening_ports", [])),
        "exposed_ports": [p for p in snap.get("listening_ports", []) if p.get("exposed", True)],
        "mode": apps.get("mode"), "device_risk": risk, "risk_breakdown": parts,
        "finding_count": len(findings), "exploited_count": sum(1 for f in findings if f["exploited"]),
        "new_count": sum(1 for f in findings if f["status"] in ("new", "escalated")),
        "overdue_count": sum(1 for f in findings if f["due_in_days"] < 0),
        "severity_counts": sev_counts, "findings": findings, "groups": glist,
        "resolved": resolved, "os_patches": osum, "eol": eol, "config": config,
        "plan": plan, "trend": trend,
        "epss_available": any(f.get("epss") is not None for f in findings),
    }
    json.dump(out, open(a.out, "w"), indent=2)
    print(f"Device risk {risk}/100 · {len(findings)} CVEs ({out['exploited_count']} exploited) · "
          f"{len(eol)} unsupported · {len([c for c in config if c['severity'] != 'INFO'])} config issues")


if __name__ == "__main__":
    main()

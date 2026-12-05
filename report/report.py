#!/usr/bin/env python3
"""
report.py - render enriched findings as the Ladon dashboard (self-contained
HTML), a Markdown report and a CSV for ticketing or spreadsheets.

    report.py enriched.json --html dashboard.html --md report.md --csv findings.csv
"""
import argparse
import base64
import csv
import datetime
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "dashboard_template.html")
EMBLEM = os.path.join(HERE, "assets", "emblem.svg")


def write_html(doc, path, csv_name):
    tpl = open(TEMPLATE, encoding="utf-8").read()
    svg = open(EMBLEM, encoding="utf-8").read()
    uri = "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()
    inline = svg.replace("<svg ", '<svg aria-hidden="true" ', 1)
    tpl = tpl.replace("__EMBLEM__", inline, 1).replace("__EMBLEM__", f'<img src="{uri}" alt="" width="24" height="24">')
    tpl = tpl.replace("__FAVICON__", uri).replace("__CSV__", csv_name)
    tpl = tpl.replace("__TITLE__", (doc.get("device_tag") or doc.get("device") or "scan").replace("<", ""))
    # '<' escaped so text inside the data can never close the <script> block
    tpl = tpl.replace("/*__DATA__*/null", json.dumps(doc).replace("<", "\\u003c"))
    open(path, "w", encoding="utf-8").write(tpl)


CSV_COLS = ["priority", "band", "software", "installed_version", "kind", "cve_id", "cvss_score", "cvss_severity",
            "exploited", "kev_due", "ransomware", "epss", "exploit", "attack_vector", "privileges",
            "user_interaction", "weakness", "published", "first_seen", "due", "status", "fix", "kb", "description"]


def write_csv(doc, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(CSV_COLS)
        for f in doc["findings"]:
            kev = f.get("kev") or {}
            row = dict(f, kev_due=kev.get("due_date"), ransomware=kev.get("ransomware"),
                       fix=f.get("fix") or next((g["fix"] for g in doc["groups"] if g["key"] == f["group"]), ""))
            w.writerow([row.get(c, "") if row.get(c) is not None else "" for c in CSV_COLS])


def write_markdown(doc, path):
    L, os_ = [], doc.get("os", {})
    name = doc.get("device_tag") or doc.get("device")
    L.append(f"# Ladon vulnerability report: {name}")
    L.append(f"_{os_.get('product', '')} {os_.get('feature_release') or ''} · build {os_.get('full_build') or '?'} · "
             f"scanned {(doc.get('scanned_at') or '')[:10]} · {doc.get('criticality')} criticality_\n")
    L.append("## Summary\n")
    L.append(f"- **Device risk:** {doc['device_risk']}/100")
    L.append(f"- **CVEs:** {doc['finding_count']} ({doc['exploited_count']} actively exploited, "
             f"{doc['overdue_count']} past due, {doc['new_count']} new)")
    L.append(f"- **Unsupported software:** {len(doc.get('eol', []))}")
    L.append(f"- **Configuration issues:** {len([c for c in doc.get('config', []) if c['severity'] != 'INFO'])}\n")
    p = doc.get("plan")
    if p and p.get("groups"):
        L.append(f"> **Fix first:** {', '.join(p['groups'])}. That removes {p['removes']} of "
                 f"{doc['finding_count']} CVEs ({p['removes_exploited']} exploited) and takes risk from "
                 f"{p['risk_now']} to {p['risk_after_updates']}"
                 + (f", then {p['risk_after_settings']} after the {p['serious_settings']} high-severity settings."
                    if p.get("serious_settings") else ".") + "\n")
    L.append("## Remediate first\n")
    for g in doc["groups"]:
        L.append(f"### {g['software']} ({g['installed_version']}): {g['count']} CVEs, {g['exploited']} exploited\n")
        L.append(f"**Fix:** {g['fix']}  ·  earliest deadline {g['next_due']}\n")
        for f in [x for x in doc["findings"] if x["group"] == g["key"]]:
            tags = []
            if f.get("exploited"): tags.append("EXPLOITED")
            if f.get("exploit"): tags.append("METASPLOIT" if f["exploit"] == "metasploit" else "PUBLIC EXPLOIT")
            if f.get("epss") is not None: tags.append(f"EPSS {f['epss']*100:.0f}%")
            if f.get("attack_vector"): tags.append(f["attack_vector"].upper())
            L.append(f"- **{f['cve_id']}** · CVSS {f.get('cvss_score') or '?'} {f.get('cvss_severity')} · priority "
                     f"{f['priority']} · due {f['due']}" + (f" · `{' · '.join(tags)}`" if tags else ""))
            if f.get("reasons"):
                L.append(f"  - Why: {'; '.join(f['reasons'])}")
        L.append("")
    if doc.get("eol"):
        L.append("## Unsupported software\n")
        for e in doc["eol"]:
            L.append(f"- **{e['software']}** ({e['release']}): {e['note']} Support ended {e.get('eol_date') or '?'}.")
        L.append("")
    if doc.get("config"):
        L.append("## Configuration\n")
        for c in doc["config"]:
            L.append(f"- **[{c['severity']}] {c['title']}**: {c['detail']}  \n  Fix: `{c['fix']}`")
        L.append("")
    L.append("---\n_Ladon · identification only, no exploitation performed. Data: NVD, CISA KEV, FIRST EPSS, "
             "Microsoft MSRC, the Metasploit module index and endoflife.date (CC BY-SA)._")
    open(path, "w", encoding="utf-8").write("\n".join(L))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("enriched")
    ap.add_argument("--html", default="dashboard.html")
    ap.add_argument("--md", default="report.md")
    ap.add_argument("--csv", default="findings.csv")
    a = ap.parse_args()
    doc = json.load(open(a.enriched))
    write_csv(doc, a.csv)
    write_markdown(doc, a.md)
    write_html(doc, a.html, os.path.basename(a.csv))
    print(f"Dashboard: {a.html}\nReport:    {a.md}\nCSV:       {a.csv}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
eol_check.py - flag the OS and software that no longer get security fixes,
using bundled endoflife.date data. Unsupported software is a standing risk:
new vulnerabilities in it will never be patched.

    eol_check.py snapshot.json --out eol.json
"""
import argparse
import datetime
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import feeds  # noqa: E402


def _ver(v, n):
    parts = re.findall(r"\d+", v or "")
    return ".".join(parts[:n]) if len(parts) >= n else None


def _major_minor_if_old(v, cutoff=5):
    parts = re.findall(r"\d+", v or "")
    if not parts:
        return None
    return parts[0] if int(parts[0]) >= cutoff else ".".join(parts[:2])


# (name regex, publisher hint or None, product slug, cycle function(match, item))
RULES = [
    (r"^python (\d+\.\d+)", "python", "python", lambda m, i: m.group(1)),
    (r"^node\.?js", None, "nodejs", lambda m, i: _ver(i["version"], 1)),
    (r"^java\(tm\) se development kit (\d+)|^java (\d+) update", "oracle", "oracle-jdk",
     lambda m, i: m.group(1) or m.group(2)),
    (r"temurin", "adoptium", "eclipse-temurin", lambda m, i: _ver(i["version"], 1)),
    (r"microsoft office .*?(ltsc )?.*?(2010|2013|2016|2019|2021|2024)", "microsoft", "office",
     lambda m, i: m.group(2) + ("-ltsc" if m.group(1) and m.group(2) == "2024" else "")),
    (r"^microsoft \.net (runtime|desktop runtime|sdk|core)", "microsoft", "dotnet",
     lambda m, i: _major_minor_if_old(i["version"])),
    (r"^powershell \d", "microsoft", "powershell", lambda m, i: _ver(i["version"], 2)),
    (r"^microsoft visual studio .*(community|professional|enterprise)", "microsoft", "visual-studio",
     lambda m, i: _ver(i["version"], 2)),
    (r"^microsoft sql server (20\d\d)(?! .*(setup|management|native|odbc|compact|express localdb))", "microsoft",
     "mssqlserver", lambda m, i: (_ver(i["version"], 1) + ".0") if _ver(i["version"], 1) else None),
    (r"^microsoft exchange server (20\d\d)", "microsoft", "msexchange", lambda m, i: m.group(1)),
    (r"^openssl", None, "openssl",
     lambda m, i: _ver(i["version"], 3) if (_ver(i["version"], 1) == "1") else _ver(i["version"], 2)),
    (r"^apache http server", "apache", "apache-http-server", lambda m, i: _ver(i["version"], 2)),
    (r"^apache tomcat", "apache", "tomcat",
     lambda m, i: _ver(i["version"], 2) if int(_ver(i["version"], 1) or 0) >= 8 else _ver(i["version"], 1)),
    (r"^mysql server", "oracle", "mysql", lambda m, i: _ver(i["version"], 2)),
    (r"^postgresql", None, "postgresql", lambda m, i: _ver(i["version"], 1)),
    (r"^mozilla firefox(?!.*esr)", "mozilla", "firefox", lambda m, i: _ver(i["version"], 1)),
    (r"^veeam backup (&|and) replication", "veeam", "veeam-backup-and-replication",
     lambda m, i: _ver(i["version"], 1)),
]


def _status(rel, today):
    def d(x):
        if isinstance(x, bool) or not x:
            return x
        try:
            return datetime.date.fromisoformat(str(x)[:10])
        except ValueError:
            return None
    eol, eoes = d(rel.get("eol")), d(rel.get("eoes"))
    if eol is True or (isinstance(eol, datetime.date) and eol <= today):
        if isinstance(eoes, datetime.date) and eoes > today:
            return "esu", eol, eoes
        return "eol", eol, eoes
    if isinstance(eol, datetime.date) and (eol - today).days <= 180:
        return "ending", eol, eoes
    return "supported", eol, eoes


def _entry(kind, name, version, product, rel, today):
    status, eol, eoes = _status(rel, today)
    if status == "supported":
        return None
    days = (today - eol).days if isinstance(eol, datetime.date) else None
    if status == "eol":
        note = "No longer receives security updates."
    elif status == "esu":
        note = f"Out of support. Paid Extended Security Updates run to {eoes.isoformat()}, only if enrolled."
    else:
        note = f"Support ends on {eol.isoformat()}. Plan the upgrade now."
    return {"kind": kind, "software": name, "installed_version": version, "product": product,
            "release": rel.get("releaseLabel") or rel.get("releaseCycle"), "status": status,
            "eol_date": eol.isoformat() if isinstance(eol, datetime.date) else None,
            "esu_until": eoes.isoformat() if isinstance(eoes, datetime.date) else None,
            "days_past_eol": days if days and days > 0 else 0, "latest": rel.get("latest"), "note": note}


def _windows_cycle(os_info, products):
    product = (os_info.get("product") or "")
    fr = (os_info.get("feature_release") or "").lower()
    edition = (os_info.get("edition") or "").lower()
    if "server" in product.lower():
        m = re.search(r"(20\d\d)( r2)?", product.lower())
        if not m:
            return None, None
        cyc = m.group(1) + ("-r2" if m.group(2) else "")
        return "windows-server", [cyc]
    major = "11" if "windows 11" in product.lower() else "10" if "windows 10" in product.lower() else None
    if not major or not fr:
        return None, None
    ent = any(e in edition for e in ("enterprise", "education"))
    ltsc = edition.endswith("s") and "enterprise" in edition       # EnterpriseS = LTSC
    if ltsc:
        cands = [f"{major}-{fr}-e-lts", f"{major}-{fr}-lts"]
    elif ent:
        cands = [f"{major}-{fr}-e", f"{major}-{fr}"]
    else:
        cands = [f"{major}-{fr}-w", f"{major}-{fr}"]
    return "windows", cands


def check(snapshot, today=None):
    today = today or datetime.date.today()
    data = feeds.eol_data()
    out = []
    os_info = snapshot.get("os", {})
    slug, cands = _windows_cycle(os_info, data)
    if slug and slug in data:
        rels = {r["releaseCycle"]: r for r in data[slug]["releases"]}
        for c in cands:
            if c in rels:
                e = _entry("os", f"{os_info.get('product')} {os_info.get('feature_release') or ''}".strip(),
                           os_info.get("full_build") or os_info.get("build"), data[slug]["title"], rels[c], today)
                if e:
                    out.append(e)
                break
    for item in snapshot.get("software", []):
        name = item["name"].lower()
        for rx, pub, slug, cyc in RULES:
            m = re.search(rx, name)
            if not m:
                continue
            if pub and pub not in (item.get("publisher") or "").lower() and slug != "python":
                continue
            if slug not in data:
                break
            try:
                cycle = cyc(m, item)
            except Exception:
                cycle = None
            rel = next((r for r in data[slug]["releases"] if str(r["releaseCycle"]).lower() == str(cycle).lower()), None)
            if rel:
                e = _entry("app", item["name"], item.get("version"), data[slug]["title"], rel, today)
                if e:
                    out.append(e)
            break
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("snapshot")
    ap.add_argument("--out", default="eol.json")
    a = ap.parse_args()
    res = check(json.load(open(a.snapshot)))
    json.dump({"eol": res}, open(a.out, "w"), indent=2)
    print(f"{len(res)} unsupported or soon-unsupported items written to {a.out}")


if __name__ == "__main__":
    main()

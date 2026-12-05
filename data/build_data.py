#!/usr/bin/env python3
"""
build_data.py - (re)build Ladon's bundled intelligence. Run from the data/
folder whenever you want fresher offline data:

    python build_data.py            # everything
    python build_data.py cves       # offline CVE DB only
    python build_data.py msf        # Metasploit CVE index only
    python build_data.py eol        # end-of-life data only

Sources (all public): CISA KEV (cisagov/kev-data on GitHub), NVD (via the
fkie-cad/nvd-json-data-feeds mirror), the Metasploit module metadata index
(rapid7/metasploit-framework), and endoflife.date product data.

The Metasploit step records only WHICH CVEs have a public module (a yes/no
signal for prioritisation). No exploit code is downloaded or stored.
"""
import concurrent.futures
import datetime
import json
import os
import re
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import intel  # noqa: E402
import net  # noqa: E402

UA = {"User-Agent": "ladon/1.0"}
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
NVD_MIRROR = "https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main"
MSF_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
EOL_URL = "https://raw.githubusercontent.com/endoflife-date/endoflife.date/master/products/{}.md"

# Software likely to be installed on a Windows endpoint or small-office server.
ENDPOINT_PRODUCTS = [
    "chrome", "chromium", "edge", "firefox", "thunderbird", "http server", "tomcat", "openssl",
    "acrobat", "reader", "java", "jre", "jdk", "zoom", "teamviewer", "anydesk", "fortios",
    "forticlient", "7-zip", "winrar", "vlc", "office", "exchange", "outlook", "sharepoint",
    ".net", "visual studio", "putty", "filezilla", "notepad++", "openvpn", "citrix", "vmware",
    "screenconnect", "connectwise", "veeam", "sql server", "powershell", "git", "node",
]
EOL_PRODUCTS = [
    "windows", "windows-server", "office", "mssqlserver", "msexchange", "dotnet", "dotnetfx",
    "powershell", "visual-studio", "python", "nodejs", "php", "oracle-jdk", "eclipse-temurin",
    "firefox", "openssl", "apache-http-server", "tomcat", "mysql", "postgresql",
    "internet-explorer", "veeam-backup-and-replication", "vmware-esxi", "citrix-vad",
]


def get(url, timeout=60):
    with net.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return r.read()


def nvd_path(cve):
    year, num = re.match(r"CVE-(\d{4})-(\d+)", cve).groups()
    return f"{NVD_MIRROR}/CVE-{year}/CVE-{year}-{num[:-2]}xx/{cve}.json"


def build_cves():
    kev_raw = get(KEV_URL)
    open(os.path.join(HERE, "kev_full.json"), "wb").write(kev_raw)
    kev = json.loads(kev_raw)
    kv = {v["cveID"]: v for v in kev["vulnerabilities"]}
    sel = [v["cveID"] for v in kev["vulnerabilities"]
           if any(s in v["product"].lower() for s in ENDPOINT_PRODUCTS)]
    print(f"KEV {kev.get('catalogVersion')}: {len(kv)} CVEs, {len(sel)} endpoint-relevant")

    def one(cve_id):
        try:
            cve = json.loads(get(nvd_path(cve_id), timeout=30))
        except Exception:
            return []
        m = intel.nvd_metrics(cve)
        vec = intel.parse_vector(m["vector"])
        cwes = intel.nvd_cwes(cve)
        exploit_ref, links = intel.nvd_references(cve)
        k = kv.get(cve_id, {})
        rows, seen = [], set()
        for vendor, product, rng in intel.cpe_ranges(cve):
            if product in seen:
                continue
            seen.add(product)
            rows.append({
                "cve_id": cve_id, "vendor": vendor, "product": product.replace("_", " "),
                "cpe_product": product, "version_range": rng,
                "cvss_score": m["score"], "cvss_severity": m["severity"],
                "cvss_vector": m["vector"], **vec,
                "cwe": cwes, "published": (cve.get("published") or "")[:10],
                "description": intel.nvd_description(cve)[:500],
                "kev": True, "ransomware": k.get("knownRansomwareCampaignUse", "Unknown"),
                "kev_date_added": k.get("dateAdded"), "kev_due": k.get("dueDate"),
                "kev_action": k.get("requiredAction"),
                "exploit_ref": exploit_ref,
                "references": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"] + links,
            })
        return rows

    entries = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        for i, rows in enumerate(ex.map(one, sel)):
            entries.extend(rows)
            if (i + 1) % 50 == 0:
                print(f"  {i+1}/{len(sel)}")
    db = {
        "_comment": "Ladon offline CVE DB: actively exploited (KEV) CVEs for endpoint software, "
                    "with NVD CPE version ranges, CVSS vectors, CWE and dates. Identification only.",
        "built": datetime.date.today().isoformat(),
        "built_from_kev_version": kev.get("catalogVersion"),
        "cve_count": len({e["cve_id"] for e in entries}), "entry_count": len(entries),
        "cves": entries,
    }
    json.dump(db, open(os.path.join(HERE, "offline_cve.json"), "w"), indent=1)
    print(f"offline_cve.json: {db['cve_count']} CVEs, {db['entry_count']} product entries")


def build_msf():
    meta = json.loads(get(MSF_URL, timeout=120))
    index = {}
    for mod in meta.values():
        if mod.get("type") not in ("exploit", "auxiliary"):
            continue
        for ref in mod.get("references", []) or []:
            if isinstance(ref, str) and ref.upper().startswith("CVE-"):
                cve = ref.upper()
                index.setdefault(cve, set()).add(mod.get("type"))
    out = {"_comment": "CVE IDs that have a public Metasploit module (exploit or auxiliary). "
                       "Metadata only: used as an 'exploit exists' signal for prioritisation.",
           "built": datetime.date.today().isoformat(),
           "cves": {k: sorted(v) for k, v in sorted(index.items())}}
    json.dump(out, open(os.path.join(HERE, "msf_cves.json"), "w"))
    print(f"msf_cves.json: {len(index)} CVEs with a public module")


def build_eol():
    import yaml
    out = {"_comment": "End-of-life data from endoflife.date (CC BY-SA 4.0).",
           "built": datetime.date.today().isoformat(), "products": {}}
    for slug in EOL_PRODUCTS:
        try:
            txt = get(EOL_URL.format(slug), timeout=30).decode("utf-8")
        except Exception:
            print(f"  skip {slug}")
            continue
        front = txt.split("---")[1]
        meta = yaml.safe_load(front)
        rels = []
        for r in meta.get("releases", []):
            def iso(v):
                return v.isoformat() if hasattr(v, "isoformat") else v
            rels.append({k: iso(r.get(k)) for k in
                         ("releaseCycle", "releaseLabel", "releaseDate", "eoas", "eol", "eoes", "latest", "lts")
                         if r.get(k) is not None})
        out["products"][slug] = {"title": meta.get("title"), "releases": rels}
    json.dump(out, open(os.path.join(HERE, "eol.json"), "w"), indent=1)
    print(f"eol.json: {len(out['products'])} products")


if __name__ == "__main__":
    which = sys.argv[1:] or ["cves", "msf", "eol"]
    if "cves" in which: build_cves()
    if "msf" in which: build_msf()
    if "eol" in which: build_eol()

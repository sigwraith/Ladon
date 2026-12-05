#!/usr/bin/env python3
"""
cve_matcher.py - match installed applications against known CVEs.

Data sources:
  - Offline (default): the bundled DB (data/offline_cve.json): actively
    exploited CVEs for endpoint software, with NVD version ranges. Air-gap safe.
  - Live (--live): the NVD 2.0 API, for every CVE, version-gated against what
    is installed. Put a free NVD key in nvd_key.txt for ~10x speed.

A finding is only reported when the installed version sits inside the CVE's
affected range AND the CPE vendor matches the software's publisher. That
second rule is what stops look-alike names ("Everything" the file-search tool
vs. a WordPress plugin called "Book Everything") from becoming findings.

IDENTIFICATION ONLY: CVE metadata, never exploit code.

    cve_matcher.py snapshot.json --out findings.json
    cve_matcher.py snapshot.json --live --out findings.json
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import intel  # noqa: E402
import net  # noqa: E402

DEFAULT_DB = os.path.join(HERE, "..", "data", "offline_cve.json")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_PATH = os.path.join(HERE, "..", "data", ".nvd_cache.json")
CACHE_TTL_DAYS = 7

# installed name -> (CPE vendor, CPE product)
PRODUCT_HINTS = {
    "google chrome": ("google", "chrome"), "chromium": ("google", "chromium"),
    "microsoft edge": ("microsoft", "edge chromium"), "mozilla firefox": ("mozilla", "firefox"),
    "mozilla thunderbird": ("mozilla", "thunderbird"), "apache http server": ("apache", "http server"),
    "apache tomcat": ("apache", "tomcat"), "openssl": ("openssl", "openssl"),
    "7-zip": ("7-zip", "7-zip"), "winrar": ("rarlab", "winrar"),
    "vlc media player": ("videolan", "vlc media player"), "putty": ("putty", "putty"),
    "zoom workplace": ("zoom", "workplace"), "zoom": ("zoom", "zoom"),
    "teamviewer": ("teamviewer", "teamviewer"), "anydesk": ("anydesk", "anydesk"),
    "adobe acrobat reader": ("adobe", "acrobat reader dc"), "adobe acrobat": ("adobe", "acrobat dc"),
    "forticlient": ("fortinet", "forticlient"), "microsoft office": ("microsoft", "office"),
    "microsoft exchange": ("microsoft", "exchange server"), "sharepoint": ("microsoft", "sharepoint server"),
    "notepad++": ("notepad-plus-plus", "notepad++"), "filezilla": ("filezilla-project", "filezilla client"),
    "git": ("git-scm", "git"), "node.js": ("nodejs", "node.js"), "python": ("python", "python"),
    "openvpn": ("openvpn", "openvpn"), "wireshark": ("wireshark", "wireshark"),
    "screenconnect": ("connectwise", "screenconnect"), "keepass": ("keepass", "keepass"),
}

# publisher text -> CPE vendor
PUBLISHER_VENDOR = {
    "apache software": "apache", "google": "google", "mozilla": "mozilla", "openssl": "openssl",
    "igor pavlov": "7-zip", "win.rar": "rarlab", "rarlab": "rarlab", "videolan": "videolan",
    "simon tatham": "putty", "zoom": "zoom", "teamviewer": "teamviewer", "adobe": "adobe",
    "oracle": "oracle", "fortinet": "fortinet", "microsoft": "microsoft", "notepad++": "notepad-plus-plus",
    "tim kosse": "filezilla-project", "filezilla": "filezilla-project", "git development": "git-scm",
    "node.js": "nodejs", "openjs": "nodejs", "python software": "python", "anydesk": "anydesk",
    "connectwise": "connectwise", "openvpn": "openvpn", "wireshark": "wireshark",
}

STOP = {"inc", "llc", "ltd", "limited", "gmbh", "corporation", "corp", "co", "company", "software",
        "technologies", "technology", "foundation", "the", "project", "team", "group", "systems",
        "community", "development", "sa", "ag", "bv", "plc", "communications", "video", "germany",
        "international", "labs", "and", "of", "s", "srl", "pty", "llp", "holdings"}


# ---------------------------------------------------------------- versions
def tokenize(v):
    if not v or v in ("unknown", "*", "-"):
        return None
    toks = [(0, int(p)) if p.isdigit() else (1, p.lower()) for p in re.findall(r"\d+|[A-Za-z]+", str(v))]
    return toks or None


def vcmp(a, b):
    if a is None or b is None:
        return 0
    for x, y in zip(a, b):
        if x != y:
            return -1 if x < y else 1
    return (len(a) > len(b)) - (len(a) < len(b))


def in_range(version, rng):
    v = tokenize(version)
    if v is None or not rng:
        return False
    if rng.get("exact"):
        return vcmp(v, tokenize(rng["exact"])) == 0
    lo_i, lo_e = tokenize(rng.get("start_incl")), tokenize(rng.get("start_excl"))
    hi_i, hi_e = tokenize(rng.get("end_incl")), tokenize(rng.get("end_excl"))
    if lo_i and vcmp(v, lo_i) < 0: return False
    if lo_e and vcmp(v, lo_e) <= 0: return False
    if hi_i and vcmp(v, hi_i) > 0: return False
    if hi_e and vcmp(v, hi_e) >= 0: return False
    return any([lo_i, lo_e, hi_i, hi_e])     # no bounds at all: don't claim a match


# ---------------------------------------------------------------- names & vendors
def clean_name(name):
    n = name.lower().strip()
    n = re.sub(r"\s+release\s+[\d.]+", "", n)
    n = re.sub(r"\s+v?\d+(\.\d+)+.*$", "", n)
    n = re.sub(r"\s*\((x64|x86|64-bit|32-bit|arm64)\)|\s+(64|32)-bit", "", n)
    return n.strip()


def resolve_hint(name):
    c = clean_name(name)
    for key, vp in PRODUCT_HINTS.items():
        if key in c:
            return vp
    return (None, c)


def publisher_vendor(pub):
    p = (pub or "").lower()
    for key, vendor in PUBLISHER_VENDOR.items():
        if key in p:
            return vendor
    return None


def publisher_tokens(pub):
    if not pub or pub.lower() == "unknown":
        return set()
    return {t for t in intel.norm_token(pub).split() if t not in STOP and len(t) > 1}


def vendor_ok(item, cpe_vendor):
    """True/False when we can judge; None when the publisher is unknown."""
    v = (cpe_vendor or "").lower()
    cands = {c for c in (publisher_vendor(item.get("publisher")), resolve_hint(item["name"])[0]) if c}
    if cands:
        return any(c == v or c in v or v in c for c in cands)
    toks = publisher_tokens(item.get("publisher"))
    if not toks:
        return None
    vt = set(intel.norm_token(v).split())
    compact_pub = re.sub(r"[^a-z0-9]", "", item.get("publisher", "").lower())
    compact_v = re.sub(r"[^a-z0-9]", "", v)
    return bool(vt & toks) or (len(compact_v) >= 4 and compact_v in compact_pub)


def product_ok(product, cpe_product):
    a, b = intel.norm_token(product), intel.norm_token(cpe_product)
    if not a or not b:
        return False
    if a == b:
        return "exact"
    ta, tb = set(a.split()), set(b.split())
    ta.discard("server"); tb.discard("server")
    if ta and tb and (ta <= tb or tb <= ta):
        return "subset"
    return False


def applies(item, cpe_vendor, cpe_product, rng):
    _, product = resolve_hint(item["name"])
    pm = product_ok(product, cpe_product)
    if not pm:
        return False
    vk = vendor_ok(item, cpe_vendor)
    if vk is False or (vk is None and pm != "exact"):
        return False
    return in_range(item.get("version", "unknown"), rng)


# ---------------------------------------------------------------- findings
def finding_from_entry(item, e):
    return {
        "kind": "app", "software": item["name"], "installed_version": item.get("version", "unknown"),
        "publisher": item.get("publisher"),
        "cve_id": e["cve_id"], "description": e.get("description", ""),
        "cvss_score": e.get("cvss_score"), "cvss_severity": e.get("cvss_severity", "UNKNOWN"),
        "cvss_vector": e.get("cvss_vector"), "attack_vector": e.get("attack_vector"),
        "privileges": e.get("privileges"), "user_interaction": e.get("user_interaction"),
        "cwe": e.get("cwe", []), "weakness": intel.cwe_label(e.get("cwe")),
        "published": e.get("published"), "exploit_ref": e.get("exploit_ref", False),
        "fix": intel.fixed_version(e.get("version_range")),
        "references": e.get("references", []), "source": "offline",
    }


def finding_from_nvd(item, cve, rng):
    m = intel.nvd_metrics(cve)
    exploit_ref, links = intel.nvd_references(cve)
    cwes = intel.nvd_cwes(cve)
    return {
        "kind": "app", "software": item["name"], "installed_version": item.get("version", "unknown"),
        "publisher": item.get("publisher"),
        "cve_id": cve.get("id"), "description": intel.nvd_description(cve)[:500],
        "cvss_score": m["score"], "cvss_severity": m["severity"], "cvss_vector": m["vector"],
        **intel.parse_vector(m["vector"]),
        "cwe": cwes, "weakness": intel.cwe_label(cwes),
        "published": (cve.get("published") or "")[:10], "exploit_ref": exploit_ref,
        "fix": intel.fixed_version(rng),
        "references": [f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}"] + links, "source": "nvd",
    }


def match_offline(software, db):
    findings = []
    entries = db.get("cves", [])
    for item in software:
        for e in entries:
            if applies(item, e.get("vendor"), e.get("cpe_product") or e.get("product"), e.get("version_range")):
                findings.append(finding_from_entry(item, e))
    return findings


# ---------------------------------------------------------------- live NVD
class BadApiKey(Exception):
    pass


class CertFailure(Exception):
    pass


def query_nvd(term, api_key=None, pause=6.0):
    url = NVD_URL + "?" + urllib.parse.urlencode({"keywordSearch": term, "resultsPerPage": 200})
    req = urllib.request.Request(url, headers={"User-Agent": "ladon/1.0"})
    if api_key:
        req.add_header("apiKey", api_key)
    try:
        with net.urlopen(req, timeout=40) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        time.sleep(pause)
        return False, f"http{e.code}"
    except Exception as e:
        if net.is_ssl_error(e):
            return False, "ssl"
        print(f"  ! NVD query failed for '{term}': {e}", file=sys.stderr)
        time.sleep(pause)
        return False, "err"
    time.sleep(pause)
    return True, [w["cve"] for w in data.get("vulnerabilities", [])]


def _load_cache():
    try:
        c = json.load(open(CACHE_PATH))
        cutoff = time.time() - CACHE_TTL_DAYS * 86400
        return {k: v for k, v in c.items() if v.get("t", 0) > cutoff}
    except Exception:
        return {}


def match_live(software, api_key):
    pause = 0.8 if api_key else 6.0
    cache = _load_cache()
    term_items = {}
    for item in software:
        _, product = resolve_hint(item["name"])
        term_items.setdefault(product or item["name"], []).append(item)
    todo = [t for t in term_items if t not in cache]
    print(f"  {len(term_items)} unique products ({len(term_items)-len(todo)} cached); "
          f"querying NVD for {len(todo)} (~{len(todo)*pause/60:.0f} min)...", file=sys.stderr)
    queries = http404 = sslfail = 0
    for term in todo:
        ok, res = query_nvd(term, api_key, pause)
        queries += 1
        if not ok:
            if res == "ssl":
                sslfail += 1
                if sslfail >= 3 and sslfail == queries:
                    raise CertFailure(net.SSL_HELP)
            if res == "http404":
                http404 += 1
                if http404 >= 5 and http404 == queries:
                    raise BadApiKey("NVD rejected every request (HTTP 404): the NVD key is invalid. "
                                    "Fix nvd_key.txt or delete it to run key-less.")
            continue
        cache[term] = {"t": time.time(), "cves": res}
    try:
        json.dump(cache, open(CACHE_PATH, "w"))
    except Exception:
        pass
    findings = []
    for term, items in term_items.items():
        for cve in cache.get(term, {}).get("cves", []):
            for item in items:
                for vendor, product, rng in intel.cpe_ranges(cve):
                    if applies(item, vendor, product, rng):
                        findings.append(finding_from_nvd(item, cve, rng))
                        break
    return findings


def resolve_key():
    key = os.environ.get("NVD_API_KEY")
    kf = os.path.join(HERE, "..", "nvd_key.txt")
    if os.path.exists(kf):
        txt = open(kf, encoding="utf-8-sig").read().strip().strip('"')
        if txt:
            key = txt
    if key in ("yourkey", "the-real-key", "yourapikey", "<paste the actual key string>"):
        print(f"! The NVD key is the placeholder {key!r}; running key-less.", file=sys.stderr)
        key = None
    return key


def dedupe(findings):
    seen, out = set(), []
    for f in findings:
        k = (f["software"], f["cve_id"])
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("snapshot")
    ap.add_argument("--out", default="findings.json")
    ap.add_argument("--offline-db", default=None)
    ap.add_argument("--live", action="store_true", help="query live NVD for every CVE")
    a = ap.parse_args()
    snap = json.load(open(a.snapshot))
    if "software" not in snap:
        print(f"! {a.snapshot} is not an inventory snapshot. Point this at the collector's "
              "<host>_<timestamp>.json file.", file=sys.stderr)
        sys.exit(2)
    software = snap["software"]
    print(f"Matching {len(software)} apps ({'live NVD' if a.live else 'offline exploited-CVE DB'})...",
          file=sys.stderr)
    if a.live:
        print(f"  HTTPS trust: {net.backend()}", file=sys.stderr)
    try:
        if a.live:
            findings = match_live(software, resolve_key())
        else:
            findings = match_offline(software, json.load(open(a.offline_db or DEFAULT_DB)))
    except BadApiKey as e:
        print(f"! {e}", file=sys.stderr)
        sys.exit(3)
    except CertFailure as e:
        print(f"! Stopped: {e}", file=sys.stderr)
        sys.exit(4)
    findings = dedupe(findings)
    doc = {"device": snap.get("os", {}).get("hostname", "unknown"), "device_tag": snap.get("device_tag"),
           "scanned_at": snap.get("collected_at"), "mode": "live" if a.live else "offline",
           "finding_count": len(findings), "findings": findings}
    json.dump(doc, open(a.out, "w"), indent=2)
    print(f"{len(findings)} app findings written to {a.out}")


if __name__ == "__main__":
    main()

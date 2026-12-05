"""
feeds.py - threat-intel lookups shared by the engine and matchers.

  epss_scores(cves)  FIRST EPSS: probability of exploitation in the next 30
                     days, plus percentile. Live API, cached for a day.
  msf_index()        CVEs with a public Metasploit module (bundled, yes/no).
  kev_catalog()      CISA KEV: live feed, falling back to the bundled copy.
  eol_data()         endoflife.date lifecycle data (bundled).
"""
import datetime
import json
import os
import sys
import time
import urllib.parse
import urllib.request

import net

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
DATA = os.path.join(ROOT, "data")
UA = {"User-Agent": "ladon/1.0"}
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _get_json(url, timeout=30):
    with net.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return json.loads(r.read())


def _load(name, default=None):
    try:
        return json.load(open(os.path.join(DATA, name)))
    except Exception:
        return default


def _save(name, obj):
    try:
        json.dump(obj, open(os.path.join(DATA, name), "w"))
    except Exception:
        pass


# ------------------------------------------------------------------ EPSS
def epss_scores(cves, offline=False):
    """{cve: {"epss": float, "percentile": float, "date": str}}. Missing CVEs
    are simply absent. Never raises."""
    cache = _load(".epss_cache.json", {}) or {}
    today = datetime.date.today().isoformat()
    want = sorted({c for c in cves if c})
    out = {c: cache[c] for c in want if c in cache and cache[c].get("fetched") == today}
    todo = [c for c in want if c not in out]
    if todo and not offline:
        ok = True
        for i in range(0, len(todo), 80):
            batch = todo[i:i + 80]
            try:
                data = _get_json(EPSS_URL + "?" + urllib.parse.urlencode({"cve": ",".join(batch)}))
            except Exception as e:
                print(f"  ! EPSS lookup failed ({'certificate check failed' if net.is_ssl_error(e) else e}); "
                      "continuing without fresh EPSS.", file=sys.stderr)
                ok = False
                break
            for row in data.get("data", []):
                rec = {"epss": float(row["epss"]), "percentile": float(row["percentile"]),
                       "date": row.get("date"), "fetched": today}
                out[row["cve"]] = rec
                cache[row["cve"]] = rec
            time.sleep(0.2)
        if ok:
            _save(".epss_cache.json", cache)
    # yesterday's (or older) cached values beat nothing at all
    for c in todo:
        if c not in out and c in cache:
            out[c] = cache[c]
    return out


# ------------------------------------------------------------------ Metasploit
_MSF = None


def msf_index():
    global _MSF
    if _MSF is None:
        _MSF = (_load("msf_cves.json", {}) or {}).get("cves", {})
    return _MSF


# ------------------------------------------------------------------ KEV
def kev_catalog(kev_file=None, offline=False):
    data = None
    if kev_file:
        data = json.load(open(kev_file))
    elif not offline:
        try:
            data = _get_json(KEV_URL, timeout=30)
        except Exception:
            data = None
    if data is None:
        data = _load("kev_full.json", {"vulnerabilities": []})
    return {v["cveID"]: {
        "name": v.get("vulnerabilityName", ""), "date_added": v.get("dateAdded", ""),
        "due_date": v.get("dueDate", ""), "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
        "action": v.get("requiredAction", ""),
    } for v in data.get("vulnerabilities", [])}


# ------------------------------------------------------------------ EOL
def eol_data():
    return (_load("eol.json", {}) or {}).get("products", {})

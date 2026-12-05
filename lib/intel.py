"""
intel.py - shared helpers for reading NVD records and describing a CVE in
plain terms. Used by the matcher and by the offline-DB builder.
"""
import datetime
import re

# Common weakness types, in words an admin recognises.
CWE_NAMES = {
    "CWE-20": "Improper input validation", "CWE-22": "Path traversal",
    "CWE-77": "Command injection", "CWE-78": "OS command injection",
    "CWE-79": "Cross-site scripting", "CWE-89": "SQL injection",
    "CWE-94": "Code injection", "CWE-119": "Memory corruption",
    "CWE-120": "Buffer overflow", "CWE-121": "Stack buffer overflow",
    "CWE-122": "Heap buffer overflow", "CWE-125": "Out-of-bounds read",
    "CWE-190": "Integer overflow", "CWE-200": "Information disclosure",
    "CWE-269": "Privilege escalation", "CWE-264": "Permission issue",
    "CWE-284": "Improper access control", "CWE-287": "Authentication bypass",
    "CWE-288": "Authentication bypass", "CWE-290": "Authentication bypass by spoofing",
    "CWE-306": "Missing authentication", "CWE-352": "Cross-site request forgery",
    "CWE-362": "Race condition", "CWE-400": "Resource exhaustion",
    "CWE-416": "Use after free", "CWE-434": "Unrestricted file upload",
    "CWE-476": "Null pointer dereference", "CWE-502": "Unsafe deserialization",
    "CWE-611": "XML external entity", "CWE-693": "Protection mechanism bypass",
    "CWE-732": "Incorrect permissions", "CWE-787": "Out-of-bounds write",
    "CWE-798": "Hard-coded credentials", "CWE-843": "Type confusion",
    "CWE-863": "Incorrect authorization", "CWE-918": "Server-side request forgery",
    "CWE-1321": "Prototype pollution",
}

AV_WORDS = {"N": "Network", "A": "Adjacent network", "L": "Local", "P": "Physical"}


def parse_vector(vector):
    """Pull attack vector, privileges and user interaction out of a CVSS
    v2/v3/v4 vector string. Unknown fields come back as None."""
    out = {"attack_vector": None, "privileges": None, "user_interaction": None}
    if not vector:
        return out
    parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    out["attack_vector"] = AV_WORDS.get(parts.get("AV"))
    pr = parts.get("PR")
    if pr is None and "Au" in parts:                    # CVSS v2
        pr = {"N": "N", "S": "L", "M": "H"}.get(parts["Au"])
    out["privileges"] = {"N": "None", "L": "Low", "H": "High"}.get(pr)
    ui = parts.get("UI")
    out["user_interaction"] = {"N": "None", "R": "Required", "P": "Required", "A": "Required"}.get(ui)
    return out


def nvd_metrics(cve):
    """Best available CVSS from an NVD CVE object: score, severity, vector, version."""
    met = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        rows = met.get(key) or []
        if rows:
            # prefer NVD's own (Primary) scoring when several sources scored it
            row = next((r for r in rows if r.get("type") == "Primary"), rows[0])
            d = row.get("cvssData", {})
            return {
                "score": d.get("baseScore"),
                "severity": (d.get("baseSeverity") or row.get("baseSeverity") or "UNKNOWN").upper(),
                "vector": d.get("vectorString"),
                "version": d.get("version"),
            }
    return {"score": None, "severity": "UNKNOWN", "vector": None, "version": None}


def nvd_cwes(cve):
    out = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in out:
                out.append(v)
    return out


def cwe_label(cwes):
    for c in cwes or []:
        if c in CWE_NAMES:
            return CWE_NAMES[c]
    return None


def nvd_description(cve):
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def nvd_references(cve):
    """(has_public_exploit_reference, best links). NVD tags references that
    point at exploit write-ups or PoCs with 'Exploit'; we only record that the
    reference exists, never fetch it."""
    exploit = False
    advisory, patch, other = [], [], []
    for r in cve.get("references", []):
        tags = r.get("tags") or []
        url = r.get("url")
        if "Exploit" in tags:
            exploit = True
            continue                      # don't surface exploit links in reports
        if "Vendor Advisory" in tags:
            advisory.append(url)
        elif "Patch" in tags or "Release Notes" in tags:
            patch.append(url)
        else:
            other.append(url)
    links = (advisory + patch + other)[:3]
    return exploit, links


def fixed_version(rng):
    """Human 'update to' hint from a CPE version range."""
    if not rng:
        return None
    if rng.get("end_excl"):
        return f"{rng['end_excl']} or later"
    if rng.get("end_incl"):
        return f"later than {rng['end_incl']}"
    return None


def days_since(date_str, today=None):
    if not date_str:
        return None
    try:
        d = datetime.date.fromisoformat(date_str[:10])
    except ValueError:
        return None
    today = today or datetime.date.today()
    return (today - d).days


def cpe_ranges(cve):
    """Yield (vendor, product, range) for every vulnerable application CPE."""
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parts = m.get("criteria", "").split(":")
                if len(parts) < 6 or parts[2] != "a":
                    continue
                yield parts[3], parts[4], {
                    "start_incl": m.get("versionStartIncluding"),
                    "start_excl": m.get("versionStartExcluding"),
                    "end_incl": m.get("versionEndIncluding"),
                    "end_excl": m.get("versionEndExcluding"),
                    "exact": parts[5] if parts[5] not in ("*", "-") else None,
                }


def norm_token(s):
    return re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip()

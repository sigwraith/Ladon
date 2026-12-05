#!/usr/bin/env python3
"""
nettest.py - check that Ladon can reach every data source over verified HTTPS,
and if not, show who is presenting the certificate (e.g. antivirus web shield
or a company proxy). The diagnosis only READS the certificate; it never sends
or receives scan data without verification.

    py tests\\nettest.py
"""
import os
import socket
import ssl
import sys
import tempfile
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
import net  # noqa: E402

TARGETS = [
    ("NVD", "services.nvd.nist.gov", "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1"),
    ("CISA KEV", "www.cisa.gov", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
    ("FIRST EPSS", "api.first.org", "https://api.first.org/data/v1/epss?cve=CVE-2021-44228"),
    ("Microsoft MSRC", "api.msrc.microsoft.com", "https://api.msrc.microsoft.com/cvrf/v3.0/updates"),
]


def presented_issuer(host):
    """Who signed the certificate this machine actually receives."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE           # inspection only, nothing is downloaded
    try:
        with socket.create_connection((host, 443), timeout=15) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            der = t.getpeercert(binary_form=True)
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            fh.write(pem)
        info = ssl._ssl._test_decode_cert(fh.name)
        os.unlink(fh.name)
        return ", ".join("=".join(x) for rdn in info.get("issuer", ()) for x in rdn)
    except Exception as e:
        return f"(could not read: {e})"


def main():
    print(f"Python {sys.version.split()[0]} at {sys.executable}")
    print(f"HTTPS trust: {net.backend()}\n")
    bad = 0
    for name, host, url in TARGETS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "ladon/1.0", "Accept": "application/json"})
            with net.urlopen(req, timeout=30) as r:
                print(f"  ok    {name:15} HTTP {r.status}")
        except Exception as e:
            bad += 1
            if net.is_ssl_error(e):
                print(f"  FAIL  {name:15} certificate not trusted")
                print(f"        certificate issued by: {presented_issuer(host)}")
            else:
                print(f"  FAIL  {name:15} {e}")
    print("\nAll sources reachable." if not bad else
          "\nIf the issuer above is your antivirus (Avast, AVG, Kaspersky, ESET, Bitdefender...) or a proxy, "
          "that product is intercepting HTTPS.")


if __name__ == "__main__":
    main()

# Ladon

**A Windows vulnerability scanner that tells you what to fix first, based on what attackers are actually exploiting.**

Named after Ladon, the sleepless dragon that guarded the golden apples of the Hesperides.

![Ladon dashboard](docs/dashboard.png)

Most scanners give you a long list of CVEs. Ladon ranks them by real world risk: whether a vulnerability is being exploited right now, how likely it is to be exploited soon, whether a public exploit exists, and whether the vulnerable service is reachable on the network. It then tells you the three updates that remove the most risk.

Ladon only **identifies** risk. It never exploits anything, never downloads exploit code, and the collector makes no changes to the machine.

## Features

| Area | What Ladon checks |
| --- | --- |
| Installed apps | Every app in the registry, matched to CVEs using NVD version ranges. A match needs the version in range **and** the vendor to match the publisher, which prevents false positives from look alike names. |
| Windows updates | The exact OS build (for example `10.0.19045.UBR`) compared against Microsoft Patch Tuesday data (MSRC). Lists every CVE you are missing a fix for, with the KB that fixes it. |
| Unsupported software | Windows, Office, Python, Java, .NET, SQL Server, Exchange, OpenSSL, Apache, Firefox and more, checked against endoflife.date. Flags end of life, paid extended support only, and ending soon. |
| Security settings | SMBv1, RDP without NLA, firewall profiles, Defender or third party AV, tamper protection, BitLocker, UAC, extra local admins, Guest account, LLMNR, Secure Boot and password length. Every issue includes the exact command to fix it. |
| Network exposure | Every listening port and the process behind it. Vulnerable apps that are listening on the network rank higher. |

## How prioritisation works

Each CVE gets a priority score from 0 to 100, with the reasons shown next to it:

1. **Exploited in the wild:** listed in CISA KEV, or marked "Exploited: Yes" by Microsoft
2. **Likely to be exploited in the next 30 days:** FIRST EPSS score
3. **Public exploit exists:** a Metasploit module or an NVD exploit reference (a yes or no flag only)
4. **Severity and attack path:** CVSS score, plus whether it is remote, needs no login and needs no user click
5. **Exposure:** the vulnerable service is listening on the network
6. **Device criticality:** set with `--criticality low|normal|high|critical`

The overall device risk combines vulnerabilities, active exploitation, unsupported software and settings.

**Remediation deadlines** are counted from when Ladon first sees a finding:

| Category | Deadline |
| --- | --- |
| Actively exploited | 7 days |
| Critical | 15 days |
| High | 30 days |
| Medium | 60 days |
| Low | 90 days |

The **fix first plan** names the three updates that remove the most risk, and shows the risk score before and after.

## Quick start

Requirements: Windows with Python 3.9 or later. No extra packages are needed; Ladon uses the standard library only.

```powershell
git clone https://github.com/sigwraith/ladon.git C:\Ladon
cd C:\Ladon
py tests\selftest.py                                     # offline check of the install, about 10 seconds
py scan.py --live --nvd --tag "Client-PC01" --criticality high
```

Run it from an **elevated** PowerShell window for full results, because BitLocker and some Defender settings need admin rights.

Use `py` instead of `python` if another program has added its own Python to your PATH.

### Output

Results are saved in the `output` folder:

| File | Use |
| --- | --- |
| `<device>.dashboard.html` | Interactive dashboard. Open it in any browser, or print it to PDF. |
| `<device>.report.md` | Plain English report for tickets or email. |
| `<device>.findings.csv` | One row per CVE, for Excel or a PSA tool. |

Scan the same device again later and the dashboard shows what is new, what has been resolved and how the risk has changed over time.

### Scan modes

```powershell
py scan.py --live --nvd                        # full scan with live NVD matching (most complete)
py scan.py --live                              # fast scan against the bundled exploited CVE database
py scan.py --live --offline                    # no internet at all, bundled data and caches only
py scan.py --snapshot output\HOST_<time>.json  # re score a saved snapshot
```

### NVD API key (recommended)

Request a free key at [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key) and save it in a file named `nvd_key.txt` in the Ladon folder. With a key, a live NVD scan takes about 2 minutes instead of about 15. One key works on any number of machines, but avoid starting many scans at the same moment because they share the rate limit.

`nvd_key.txt` is listed in `.gitignore`, so it will never be committed.

## Data sources

| Source | Used for | Freshness |
| --- | --- | --- |
| NVD | App CVEs, CVSS scores, CWE types | Live with `--nvd`, cached for 7 days |
| CISA KEV | Exploited in the wild | Live on each scan, bundled copy for offline use |
| FIRST EPSS | 30 day exploit probability | Live on each scan, cached for 1 day |
| Microsoft MSRC | Missing Windows patches | Live, Patch Tuesday documents cached locally |
| Metasploit module index | Public exploit flag | Bundled (`data/msf_cves.json`) |
| endoflife.date | Unsupported software | Bundled (`data/eol.json`) |

Refresh the bundled data at any time with `py data\build_data.py`.

## Project structure

```
scan.py                     entry point
collector/inventory.py      Windows collector (read only)
matcher/cve_matcher.py      apps to CVEs (offline database or live NVD)
matcher/windows_patches.py  Windows build to missing Patch Tuesday fixes (MSRC)
matcher/eol_check.py        unsupported OS and software
engine/priority_engine.py   KEV, EPSS, exploits, attack path and exposure to priority, deadlines and plan
engine/config_checks.py     security settings to findings with fix commands
report/report.py            dashboard (HTML), report (Markdown) and CSV
lib/                        shared NVD parsing and feed lookups
data/                       bundled threat intelligence and build_data.py
sample_data/                example snapshots of a demo machine
tests/selftest.py           offline end to end test
```

## Known limits

* **Coverage:** the offline database covers exploited CVEs in common endpoint software. `--nvd` covers every CVE that NVD has a machine readable version range for. Very new CVEs that NVD has not analysed yet are skipped rather than guessed.
* **Version matching** is automated. Unusual builds or vendor backports can occasionally mismatch, so check the linked advisory before acting on a high impact finding.
* **Windows patching** covers the OS only (not Office), for the last 12 Patch Tuesdays (`--months`). Machines further behind than that are flagged as end of life or by update age.
* **Testing status:** matching, prioritisation, end of life detection, reporting and patch logic are tested against real NVD, KEV, Metasploit and endoflife.date data plus Microsoft format fixtures. The live MSRC and EPSS calls and the newest collector checks still need wider testing on real Windows machines.

## Responsible use

Only scan machines you own or have written permission to assess. Ladon is a defensive tool: it reads system information and compares it against public vulnerability data. It does not exploit, modify or attack anything.

## Licence

MIT. See [LICENSE](LICENSE).

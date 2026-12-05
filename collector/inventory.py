#!/usr/bin/env python3
"""
inventory.py - Ladon's Windows collector. Read-only: it changes nothing.

Collects, into one timestamped JSON snapshot:
  - installed software (registry Uninstall keys)
  - exact OS build (build + UBR), edition and feature release
  - installed Windows updates (hotfix KBs)
  - running services, listening ports and the process behind each port
  - security configuration: SMBv1, RDP + NLA, firewall profiles, Defender /
    third-party antivirus, BitLocker, UAC, local administrators, Guest account,
    LLMNR, Secure Boot, password length policy

Run on the target machine, ideally from an elevated (Administrator) prompt so
BitLocker and some Defender fields can be read:
    py inventory.py --out ..\\output --tag "Client-PC01"
Standard library only.
"""
import argparse
import csv
import datetime
import io
import json
import os
import platform
import socket
import subprocess
import sys

try:
    import winreg
except ImportError:          # lets the module import on non-Windows for testing
    winreg = None

UNINSTALL_KEYS = [
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
]


def _hive(name):
    return winreg.HKEY_LOCAL_MACHINE if name == "HKLM" else winreg.HKEY_CURRENT_USER


def _reg(hive, path, name):
    try:
        with winreg.OpenKey(_hive(hive), path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def run(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return r.stdout
    except Exception:
        return ""


def powershell(script, timeout=90):
    out = run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
               "-Command", script], timeout=timeout)
    try:
        return json.loads(out) if out.strip() else None
    except json.JSONDecodeError:
        return None


# ---------------------------------------------------------------- software
def get_installed_software():
    software, seen = [], set()
    for hive, path in UNINSTALL_KEYS:
        try:
            key = winreg.OpenKey(_hive(hive), path)
        except OSError:
            continue
        for i in range(winreg.QueryInfoKey(key)[0]):
            try:
                sub = winreg.OpenKey(key, winreg.EnumKey(key, i))
            except OSError:
                continue
            def val(n):
                try:
                    return winreg.QueryValueEx(sub, n)[0]
                except OSError:
                    return None
            name = val("DisplayName")
            if not name or val("SystemComponent") == 1:
                continue
            version = val("DisplayVersion") or "unknown"
            if (name, version) in seen:
                continue
            seen.add((name, version))
            software.append({"name": str(name).strip(), "version": str(version).strip(),
                             "publisher": (val("Publisher") or "unknown").strip(),
                             "installed": val("InstallDate")})
    return sorted(software, key=lambda s: s["name"].lower())


# ---------------------------------------------------------------- OS
def get_os_info():
    cv = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    build = _reg("HKLM", cv, "CurrentBuild") or _reg("HKLM", cv, "CurrentBuildNumber")
    ubr = _reg("HKLM", cv, "UBR")
    edition = _reg("HKLM", cv, "EditionID") or ""
    display = _reg("HKLM", cv, "DisplayVersion") or _reg("HKLM", cv, "ReleaseId")
    product = _reg("HKLM", cv, "ProductName") or "Windows"
    # ProductName still says "Windows 10" on Windows 11; the build number decides
    try:
        if build and int(build) >= 22000:
            product = product.replace("Windows 10", "Windows 11")
    except ValueError:
        pass
    install_type = _reg("HKLM", cv, "InstallationType") or ""
    return {
        "system": platform.system(), "machine": platform.machine(),
        "hostname": socket.gethostname(),
        "product": product, "edition": edition, "installation_type": install_type,
        "feature_release": display, "build": build, "ubr": ubr,
        "full_build": f"10.0.{build}.{ubr}" if build and ubr is not None else None,
    }


def get_hotfixes():
    data = powershell("Get-HotFix | Select-Object HotFixID,Description,"
                      "@{n='InstalledOn';e={if($_.InstalledOn){$_.InstalledOn.ToString('yyyy-MM-dd')}}} "
                      "| ConvertTo-Json -Compress")
    if isinstance(data, dict):
        data = [data]
    return [{"kb": d.get("HotFixID"), "type": d.get("Description"), "installed_on": d.get("InstalledOn")}
            for d in (data or []) if d.get("HotFixID")]


# ---------------------------------------------------------------- services & ports
def get_services():
    out = run(["sc", "query", "type=", "service", "state=", "all"], timeout=30)
    services, cur = [], {}
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("SERVICE_NAME:"):
            if cur:
                services.append(cur)
            cur = {"name": line.split(":", 1)[1].strip()}
        elif line.startswith("DISPLAY_NAME:"):
            cur["display_name"] = line.split(":", 1)[1].strip()
        elif line.startswith("STATE") and cur is not None:
            cur["state"] = line.split()[-1]
    if cur:
        services.append(cur)
    return [s for s in services if s.get("state") == "RUNNING"]


def get_process_names():
    names = {}
    out = run(["tasklist", "/fo", "csv", "/nh"], timeout=30)
    for row in csv.reader(io.StringIO(out)):
        if len(row) >= 2 and row[1].isdigit():
            names[row[1]] = row[0]
    return names


def get_listening_ports():
    procs = get_process_names()
    ports, seen = [], set()
    for line in run(["netstat", "-ano"], timeout=30).splitlines():
        p = line.split()
        if len(p) < 4 or p[0] not in ("TCP", "UDP"):
            continue
        if p[0] == "TCP" and (len(p) < 5 or p[3] != "LISTENING"):
            continue
        addr, _, port = p[1].rpartition(":")
        if (p[0], port) in seen:
            continue
        seen.add((p[0], port))
        ports.append({"proto": p[0], "address": addr, "port": port, "pid": p[-1],
                      "process": procs.get(p[-1]),
                      "exposed": addr not in ("127.0.0.1", "[::1]")})
    return sorted(ports, key=lambda x: (x["proto"], int(x["port"]) if x["port"].isdigit() else 0))


# ---------------------------------------------------------------- security configuration
SECURITY_PS = r"""
$r = [ordered]@{}
function Chk($name, [scriptblock]$b) { try { $r[$name] = & $b } catch { $r[$name] = $null } }
Chk 'smb1_enabled' { (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol }
Chk 'rdp_enabled'  { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop).fDenyTSConnections -eq 0 }
Chk 'rdp_nla'      { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop).UserAuthentication -eq 1 }
Chk 'firewall'     { @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { [ordered]@{ profile = $_.Name; enabled = [bool]$_.Enabled } }) }
Chk 'defender'     { $m = Get-MpComputerStatus -ErrorAction Stop; [ordered]@{ realtime = $m.RealTimeProtectionEnabled; antivirus = $m.AntivirusEnabled; signature_age_days = $m.AntivirusSignatureAge; tamper = $m.IsTamperProtected } }
Chk 'antivirus'    { @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { [ordered]@{ name = $_.displayName; state = $_.productState } }) }
Chk 'bitlocker_os' { $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop; [string]$v.ProtectionStatus }
Chk 'uac_enabled'  { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop).EnableLUA -eq 1 }
Chk 'local_admins' { @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { [ordered]@{ name = $_.Name; source = [string]$_.PrincipalSource; type = [string]$_.ObjectClass } }) }
Chk 'guest_enabled' { [bool](Get-LocalUser | Where-Object { $_.SID -like '*-501' }).Enabled }
Chk 'llmnr_disabled' { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -ErrorAction Stop).EnableMulticast -eq 0 }
Chk 'secure_boot'  { Confirm-SecureBootUEFI -ErrorAction Stop }
Chk 'min_password_length' { [int]((net accounts | Select-String 'Minimum password length') -replace '\D','') }
Chk 'is_admin'     { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
$r | ConvertTo-Json -Depth 4 -Compress
"""


def get_security_config():
    data = powershell(SECURITY_PS, timeout=120) or {}
    # PowerShell turns one-element arrays into objects; normalise the list fields
    for k in ("firewall", "antivirus", "local_admins"):
        if isinstance(data.get(k), dict):
            data[k] = [data[k]]
    if data.get("llmnr_disabled") is None and data:
        data["llmnr_disabled"] = False      # no policy set means LLMNR is on (Windows default)
    return data


def collect():
    return {
        "schema_version": 2,
        "collected_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "os": get_os_info(),
        "software": get_installed_software(),
        "hotfixes": get_hotfixes(),
        "services": get_services(),
        "listening_ports": get_listening_ports(),
        "security": get_security_config(),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=".", help="output folder for the snapshot")
    ap.add_argument("--tag", default=None, help="device label, e.g. Client-PC01")
    ap.add_argument("--criticality", default="normal", choices=["low", "normal", "high", "critical"],
                    help="how important this device is to the business")
    a = ap.parse_args()
    if platform.system() != "Windows" or winreg is None:
        print("The collector runs on Windows. Use --snapshot with scan.py elsewhere.", file=sys.stderr)
        sys.exit(1)
    snap = collect()
    if a.tag:
        snap["device_tag"] = a.tag
    snap["criticality"] = a.criticality
    os.makedirs(a.out, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
    path = os.path.join(a.out, f"{snap['os']['hostname']}_{ts}.json")
    json.dump(snap, open(path, "w"), indent=2)
    sec = snap["security"]
    print(f"Collected {len(snap['software'])} apps, {len(snap['hotfixes'])} updates, "
          f"{len(snap['services'])} running services, {len(snap['listening_ports'])} listening ports.")
    print(f"OS: {snap['os']['product']} {snap['os']['feature_release'] or ''} build {snap['os']['full_build']}")
    if not sec.get("is_admin"):
        print("Note: not running as Administrator; BitLocker and some checks may be blank.")
    print(f"Snapshot written to {path}")


if __name__ == "__main__":
    main()

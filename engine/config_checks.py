"""
config_checks.py - turn the collector's security settings into findings.
Every check says what is wrong, why it matters and the exact fix.
"""
import datetime

W = {"CRITICAL": 8, "HIGH": 5, "MEDIUM": 3, "LOW": 1, "INFO": 0}


def _issue(cid, sev, title, detail, fix):
    return {"id": cid, "severity": sev, "title": title, "detail": detail, "fix": fix, "weight": W[sev]}


def evaluate(snapshot, os_summary=None, today=None):
    s = snapshot.get("security") or {}
    ports = {p.get("port") for p in snapshot.get("listening_ports", []) if p.get("exposed", True)}
    out = []
    if not s:
        return [_issue("no-config", "INFO", "Security settings not collected",
                       "This snapshot came from an older collector, so configuration checks were skipped.",
                       "Re-run the latest collector on the device.")]
    if s.get("smb1_enabled") is True:
        out.append(_issue("smb1", "HIGH", "SMBv1 is enabled",
                          "SMBv1 is the protocol WannaCry and NotPetya spread through. Nothing modern needs it.",
                          "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"))
    if s.get("rdp_enabled") is True and s.get("rdp_nla") is False:
        out.append(_issue("rdp-nla", "HIGH", "Remote Desktop is on without Network Level Authentication",
                          "Anyone who can reach port 3389 gets a login screen before proving who they are, "
                          "which exposes the machine to pre-authentication attacks and password spraying.",
                          "System Properties > Remote > tick 'Allow connections only from computers running "
                          "Remote Desktop with Network Level Authentication'."))
    elif s.get("rdp_enabled") is True and "3389" in ports:
        out.append(_issue("rdp-open", "MEDIUM", "Remote Desktop is listening",
                          "RDP is a top initial-access route for ransomware. Keep it off the internet.",
                          "Restrict 3389 to the VPN or management subnet in the firewall, or turn RDP off."))
    for fw in s.get("firewall") or []:
        if fw.get("enabled") is False:
            sev = "HIGH" if fw.get("profile") == "Public" else "MEDIUM"
            out.append(_issue(f"fw-{fw.get('profile','').lower()}", sev,
                              f"Windows Firewall is off for the {fw.get('profile')} profile",
                              "Every listening service is reachable from that network type.",
                              f"Set-NetFirewallProfile -Profile {fw.get('profile')} -Enabled True"))
    d = s.get("defender") or {}
    third_party = [a for a in (s.get("antivirus") or []) if "defender" not in (a.get("name") or "").lower()]
    if d and d.get("realtime") is False and not third_party:
        out.append(_issue("av-off", "CRITICAL", "No real-time antivirus protection",
                          "Defender real-time protection is off and no other antivirus is registered.",
                          "Set-MpPreference -DisableRealtimeMonitoring $false"))
    elif d and isinstance(d.get("signature_age_days"), int) and d["signature_age_days"] > 7 and not third_party:
        out.append(_issue("av-stale", "MEDIUM", f"Antivirus signatures are {d['signature_age_days']} days old",
                          "Out-of-date signatures miss recent malware.", "Update-MpSignature"))
    if d and d.get("tamper") is False and not third_party:
        out.append(_issue("tamper", "LOW", "Defender tamper protection is off",
                          "Malware with admin rights can switch Defender off.",
                          "Turn on Tamper Protection in Windows Security, or enforce it from Intune / Defender portal."))
    bl = str(s.get("bitlocker_os") or "")
    if bl.lower() in ("off", "0"):
        out.append(_issue("bitlocker", "MEDIUM", "System drive is not encrypted (BitLocker off)",
                          "If the device is lost or stolen, everything on the disk is readable.",
                          "Enable-BitLocker -MountPoint C: -EncryptionMethod XtsAes256 -RecoveryPasswordProtector "
                          "(store the recovery key in Entra ID / AD first)."))
    if s.get("uac_enabled") is False:
        out.append(_issue("uac", "HIGH", "User Account Control is disabled",
                          "Every program runs with full admin rights without asking.",
                          "Set EnableLUA = 1 under HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System, then reboot."))
    admins = [a.get("name", "") for a in (s.get("local_admins") or [])]
    extra = [a for a in admins if not a.lower().endswith("\\administrator") and "domain admins" not in a.lower()]
    if len(extra) >= 2:
        out.append(_issue("admins", "MEDIUM", f"{len(extra)} extra accounts have local admin rights",
                          "Admin accounts: " + ", ".join(extra) + ". Each one is a full-control foothold if phished.",
                          "Remove day-to-day users from the local Administrators group; use LAPS for the built-in account."))
    if s.get("guest_enabled") is True:
        out.append(_issue("guest", "MEDIUM", "Guest account is enabled", "Allows unauthenticated local logons.",
                          "Disable-LocalUser -Name Guest"))
    if s.get("llmnr_disabled") is False:
        out.append(_issue("llmnr", "LOW", "LLMNR name resolution is on",
                          "Attackers on the same network can answer these lookups and capture password hashes.",
                          "Group Policy: Computer Configuration > Administrative Templates > Network > DNS Client > "
                          "Turn off multicast name resolution = Enabled."))
    if s.get("secure_boot") is False:
        out.append(_issue("secureboot", "LOW", "Secure Boot is off",
                          "Boot-level malware (bootkits) can load before Windows.", "Enable Secure Boot in UEFI setup."))
    mpl = s.get("min_password_length")
    if isinstance(mpl, int) and mpl < 8:
        out.append(_issue("pwlen", "MEDIUM", f"Local password minimum length is {mpl}",
                          "Local accounts may have blank or trivially short passwords.",
                          "net accounts /minpwlen:12  (or set it via Group Policy / Intune)"))
    if (os_summary or {}).get("status") in ("skipped", "unmatched"):
        today = today or datetime.date.today()
        dates = [h.get("installed_on") for h in snapshot.get("hotfixes", []) if h.get("installed_on")]
        if dates:
            last = max(dates)
            age = (today - datetime.date.fromisoformat(last)).days
            if age > 45:
                out.append(_issue("updates-age", "HIGH", f"No Windows updates installed for {age} days",
                                  f"The most recent update was installed on {last}.",
                                  "Run Windows Update and install the latest cumulative update."))
    if s.get("is_admin") is False:
        out.append(_issue("not-admin", "INFO", "Scan ran without administrator rights",
                          "BitLocker and some Defender checks may be incomplete.",
                          "Re-run from an elevated PowerShell for full coverage."))
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    return sorted(out, key=lambda x: order.index(x["severity"]))

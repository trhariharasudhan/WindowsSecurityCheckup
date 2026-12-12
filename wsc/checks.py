"""Turn collected data into plain-language findings. Pure functions: easy to test anywhere.

Status meanings:
  ok       looks good
  warn     worth fixing soon
  fail     fix this first
  info     for your information, not a problem by itself
  unknown  could not be checked (often needs "Run as administrator")
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

Status = Literal["ok", "warn", "fail", "info", "unknown"]
ORDER: dict[Status, int] = {"fail": 0, "warn": 1, "unknown": 2, "info": 3, "ok": 4}

# Listening ports that deserve a second look when reachable from the network.
RISKY_PORTS = {
    21: "FTP",
    23: "Telnet",
    135: "RPC",
    139: "NetBIOS",
    445: "SMB file sharing",
    3389: "Remote Desktop",
    5900: "VNC",
    5985: "WinRM",
}


@dataclass(frozen=True, slots=True)
class Finding:
    id: str
    title: str
    status: Status
    detail: str
    advice: str = ""


def _items(value: Any) -> list[dict[str, Any]]:
    """ConvertTo-Json gives an object for one row and a list for several."""
    if value is None:
        return []
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    return [value] if isinstance(value, dict) else []


def _error(value: Any) -> str | None:
    if isinstance(value, dict) and "error" in value:
        return str(value["error"])
    return None


def _unknown(fid: str, title: str, why: str) -> Finding:
    return Finding(fid, title, "unknown", f"Could not check: {why}", "Try again with 'Run as administrator'.")


def check_defender(d: Any) -> Finding:
    t = "Antivirus (Microsoft Defender)"
    if err := _error(d):
        return _unknown("defender", t, err)
    row = (_items(d) or [{}])[0]
    if not row.get("AntivirusEnabled") or not row.get("RealTimeProtectionEnabled"):
        return Finding(
            "defender",
            t,
            "fail",
            "Defender antivirus or real-time protection is OFF.",
            "Open Windows Security > Virus & threat protection and turn real-time protection on "
            "(unless another antivirus is installed and managing this PC).",
        )
    age = row.get("AntivirusSignatureAge")
    if isinstance(age, int) and age > 7:
        return Finding(
            "defender",
            t,
            "warn",
            f"Protection is on, but virus definitions are {age} days old.",
            "Windows Security > Virus & threat protection > Protection updates > Check for updates.",
        )
    return Finding("defender", t, "ok", "Real-time protection is on and definitions are up to date.")


def check_firewall(d: Any) -> Finding:
    t = "Firewall"
    if err := _error(d):
        return _unknown("firewall", t, err)
    profiles = _items(d)
    off = [str(p.get("Name")) for p in profiles if not p.get("Enabled")]
    if off:
        return Finding(
            "firewall",
            t,
            "fail",
            f"Firewall is OFF for: {', '.join(off)}.",
            "Windows Security > Firewall & network protection: turn it on for every network type.",
        )
    return Finding("firewall", t, "ok", f"On for all {len(profiles)} network profiles.")


def check_updates(hotfix: Any, os_info: Any) -> Finding:
    t = "Windows updates"
    if err := _error(hotfix):
        return _unknown("updates", t, err)
    row = (_items(hotfix) or [{}])[0]
    days = row.get("DaysAgo")
    if not isinstance(days, int):
        return _unknown("updates", t, "no update history found")
    os_row = (_items(os_info) or [{}])[0] if not _error(os_info) else {}
    build = f" ({os_row.get('Caption')} build {os_row.get('BuildNumber')})" if os_row.get("Caption") else ""
    if days > 60:
        status: Status = "fail"
    elif days > 35:
        status = "warn"
    else:
        status = "ok"
    advice = "" if status == "ok" else "Settings > Windows Update > Check for updates, then restart."
    return Finding("updates", t, status, f"Last update installed {days} days ago{build}.", advice)


def check_restart(os_info: Any) -> Finding:
    t = "Last restart"
    if err := _error(os_info):
        return _unknown("restart", t, err)
    days = (_items(os_info) or [{}])[0].get("LastBootDays")
    if not isinstance(days, int):
        return _unknown("restart", t, "boot time not available")
    if days > 14:
        return Finding(
            "restart",
            t,
            "warn",
            f"This PC has not restarted for {days} days.",
            "Restart it: many updates only finish installing after a restart.",
        )
    return Finding("restart", t, "ok", f"Restarted {days} day(s) ago.")


def check_ports(d: Any) -> Finding:
    t = "Open network ports"
    if err := _error(d):
        return _unknown("ports", t, err)
    rows = _items(d)
    risky = []
    for r in rows:
        port = r.get("LocalPort")
        if isinstance(port, int) and port in RISKY_PORTS:
            risky.append(f"{port} {RISKY_PORTS[port]} ({r.get('Process') or 'unknown program'})")
    listed = ", ".join(f"{r.get('LocalPort')} {r.get('Process') or ''}".strip() for r in rows[:12])
    if risky:
        return Finding(
            "ports",
            t,
            "warn",
            f"Listening to the network on: {', '.join(risky)}.",
            "If you don't use these (file sharing, remote access), turn them off or keep the firewall "
            "set to block them on public networks.",
        )
    if not rows:
        return Finding("ports", t, "ok", "No programs are listening for network connections.")
    return Finding("ports", t, "info", f"{len(rows)} listening port(s): {listed}.", "Check you recognise each program.")


def check_startup(d: Any) -> Finding:
    t = "Startup programs"
    if err := _error(d):
        return _unknown("startup", t, err)
    rows = _items(d)
    names = ", ".join(sorted({str(r.get("Name")) for r in rows if r.get("Name")})[:15])
    status: Status = "warn" if len(rows) > 15 else "info"
    advice = "Task Manager > Startup apps: disable anything you don't recognise or need."
    return Finding("startup", t, status, f"{len(rows)} program(s) start with Windows: {names or 'none'}.", advice)


def check_uac(d: Any) -> Finding:
    t = "User Account Control (UAC)"
    if err := _error(d):
        return _unknown("uac", t, err)
    row = (_items(d) or [{}])[0]
    if row.get("EnableLUA") == 0:
        return Finding(
            "uac",
            t,
            "fail",
            "UAC is turned off: programs can make admin changes without asking.",
            "Search 'Change User Account Control settings' and set it back to the default level.",
        )
    if row.get("ConsentPromptBehaviorAdmin") == 0:
        return Finding(
            "uac",
            t,
            "warn",
            "UAC is on but set to never notify administrators.",
            "Raise it to the default level in 'Change User Account Control settings'.",
        )
    return Finding("uac", t, "ok", "UAC is on.")


def check_rdp(d: Any) -> Finding:
    t = "Remote Desktop"
    if err := _error(d):
        return _unknown("rdp", t, err)
    deny = (_items(d) or [{}])[0].get("fDenyTSConnections")
    if deny == 0:
        return Finding(
            "rdp",
            t,
            "warn",
            "Remote Desktop is ON: this PC accepts remote logins.",
            "If you don't use it: Settings > System > Remote Desktop > Off. If you do, use a strong password.",
        )
    return Finding("rdp", t, "ok", "Remote Desktop is off.")


def check_smb1(d: Any) -> Finding:
    t = "SMBv1 (old file-sharing protocol)"
    if err := _error(d):
        return _unknown("smb1", t, err)
    if (_items(d) or [{}])[0].get("EnableSMB1Protocol"):
        return Finding(
            "smb1",
            t,
            "fail",
            "SMBv1 is enabled. It was used by the WannaCry ransomware.",
            "Turn it off in 'Turn Windows features on or off' > SMB 1.0/CIFS File Sharing Support.",
        )
    return Finding("smb1", t, "ok", "SMBv1 is disabled.")


def check_bitlocker(d: Any) -> Finding:
    t = "Drive encryption (BitLocker)"
    if err := _error(d):
        return _unknown("bitlocker", t, err)
    row = (_items(d) or [{}])[0]
    # ProtectionStatus: 1 / "On" means protected.
    if row.get("ProtectionStatus") in (1, "On"):
        return Finding("bitlocker", t, "ok", f"System drive {row.get('MountPoint', '')} is encrypted.")
    return Finding(
        "bitlocker",
        t,
        "info",
        "The system drive is not encrypted. If the laptop is lost, its files can be read.",
        "On Windows Pro: search 'Manage BitLocker'. On Home: check 'Device encryption' in Settings.",
    )


def check_guest(d: Any) -> Finding:
    t = "Guest account"
    if err := _error(d):
        if "not found" in err.lower() or "cannot find" in err.lower():
            return Finding("guest", t, "ok", "There is no Guest account.")
        return _unknown("guest", t, err)
    if (_items(d) or [{}])[0].get("Enabled"):
        return Finding("guest", t, "warn", "The Guest account is enabled.", "Disable it unless you really need it.")
    return Finding("guest", t, "ok", "The Guest account is disabled.")


def evaluate(data: dict[str, Any]) -> list[Finding]:
    findings = [
        check_defender(data.get("defender")),
        check_firewall(data.get("firewall")),
        check_updates(data.get("hotfix"), data.get("os")),
        check_restart(data.get("os")),
        check_uac(data.get("uac")),
        check_smb1(data.get("smb1")),
        check_rdp(data.get("rdp")),
        check_ports(data.get("ports")),
        check_bitlocker(data.get("bitlocker")),
        check_guest(data.get("guest")),
        check_startup(data.get("startup")),
    ]
    return sorted(findings, key=lambda f: ORDER[f.status])


def score(findings: list[Finding]) -> int:
    """0-100. Unknown and info do not count against the PC."""
    weights = {"ok": 1.0, "warn": 0.5, "fail": 0.0}
    rated = [weights[f.status] for f in findings if f.status in weights]
    return round(100 * sum(rated) / len(rated)) if rated else 0

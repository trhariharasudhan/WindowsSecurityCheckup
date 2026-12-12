"""Read-only data collection through PowerShell.

Every script here only READS: Get-* cmdlets and registry reads. Nothing is changed, started,
stopped, installed or sent anywhere. tests/test_safety.py fails the build if a script ever uses a
verb that could change the machine.

Each collector returns parsed JSON (dict / list) or raises CollectorError. A check that needs
administrator rights and does not have them reports "unknown", never a guess.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Callable
from typing import Any

TIMEOUT_SECONDS = 60


class CollectorError(Exception):
    """A collector could not read its data (not Windows, no permission, cmdlet missing…)."""


# name -> PowerShell script. Output is always piped through ConvertTo-Json by run_ps().
SCRIPTS: dict[str, str] = {
    "defender": (
        "Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, "
        "RealTimeProtectionEnabled, AntivirusSignatureAge, AntivirusSignatureLastUpdated, "
        "QuickScanAge, FullScanAge, IsTamperProtected"
    ),
    "firewall": "Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction",
    "os": (
        "Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, "
        "@{n='LastBootDays';e={[int]((Get-Date) - $_.LastBootUpTime).TotalDays}}"
    ),
    "hotfix": (
        "Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | "
        "Select-Object -First 1 HotFixID, @{n='DaysAgo';e={[int]((Get-Date) - $_.InstalledOn).TotalDays}}"
    ),
    "ports": (
        "Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notin @('127.0.0.1','::1') } | "
        "Select-Object LocalAddress, LocalPort, @{n='Process';e={(Get-Process -Id $_.OwningProcess "
        "-ErrorAction SilentlyContinue).ProcessName}} | Sort-Object LocalPort -Unique"
    ),
    "startup": "Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User",
    "uac": (
        "Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
        "| Select-Object EnableLUA, ConsentPromptBehaviorAdmin"
    ),
    "rdp": (
        "Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' "
        "| Select-Object fDenyTSConnections"
    ),
    "smb1": "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol",
    "bitlocker": (
        "Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object MountPoint, ProtectionStatus, VolumeStatus"
    ),
    "guest": "Get-LocalUser -Name Guest -ErrorAction Stop | Select-Object Name, Enabled",
}


def powershell() -> str:
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        raise CollectorError("PowerShell was not found. This tool runs on Windows.")
    return exe


def run_ps(script: str) -> Any:
    """Run one read-only script and return its JSON output (None when it printed nothing)."""
    command = f"$ErrorActionPreference='Stop'; {script} | ConvertTo-Json -Depth 4 -Compress"
    try:
        done = subprocess.run(  # noqa: S603 - fixed scripts from SCRIPTS, no user input
            [powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CollectorError("Timed out") from exc
    if done.returncode != 0:
        first = (done.stderr or "failed").strip().splitlines()[0][:200]
        raise CollectorError(first)
    out = done.stdout.strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except ValueError as exc:
        raise CollectorError("Unexpected output") from exc


Collected = dict[str, Any]


def collect(runner: Callable[[str], Any] = run_ps) -> Collected:
    """Run every collector. Failures are kept as {"error": "..."} so the report can say why."""
    data: Collected = {}
    for name, script in SCRIPTS.items():
        try:
            data[name] = runner(script)
        except CollectorError as exc:
            data[name] = {"error": str(exc)}
    return data

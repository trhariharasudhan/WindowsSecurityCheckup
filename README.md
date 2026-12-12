# Windows Security Checkup

A **read-only** security checkup for a Windows PC, written up in plain language.
It looks at the things I check first when I support a customer's laptop, and tells you
what is fine, what to fix first, and how — without changing anything on the machine.

```
Windows Security Checkup — score 82/100 (read-only)

❌ Firewall: Fix first
   Firewall is OFF for: Public.
   -> Windows Security > Firewall & network protection: turn it on for every network type.
⚠️ Last restart: Fix soon
   This PC has not restarted for 31 days.
   -> Restart it: many updates only finish installing after a restart.
✅ Antivirus (Microsoft Defender): OK
...
```

## What it checks

| Check | Fix first / Fix soon when… |
|---|---|
| Microsoft Defender | real-time protection is off / definitions older than 7 days |
| Firewall | any network profile has the firewall off |
| Windows updates | last update older than 60 / 35 days |
| Last restart | not restarted for more than 14 days |
| User Account Control | UAC off / never notifies admins |
| SMBv1 | the old WannaCry-era protocol is enabled |
| Remote Desktop | remote logins are allowed |
| Open ports | file sharing, RDP, VNC, Telnet, WinRM… listening on the network |
| BitLocker | (info) system drive not encrypted |
| Guest account | enabled |
| Startup programs | (info) what starts with Windows; warns above 15 |

A check that needs administrator rights shows **Not checked** instead of guessing.

## Run it

Needs Windows 10/11 and Python 3.10+. No other dependencies.

```powershell
git clone https://github.com/trhariharasudhan/WindowsSecurityCheckup
cd WindowsSecurityCheckup
python -m wsc                       # summary in the terminal
python -m wsc --html report.html    # also a report you can open in the browser
python -m wsc --json                # machine-readable
```

For the most complete result, open PowerShell with **Run as administrator** (BitLocker and some
Defender details need it). Exit code: `1` when something is in "Fix first", otherwise `0`.

## Why you can trust it not to change anything

* Every check is a fixed `Get-*` PowerShell command or a registry **read** (`wsc/collectors.py`).
* `tests/test_safety.py` fails the build if any script uses a verb that could change the PC
  (`Set-`, `Remove-`, `Disable-`, `Start-`, `Invoke-WebRequest`, `reg add`, redirects to files…).
* Nothing is sent anywhere. The report is written only where you ask.

## Development

```bash
pip install -e ".[dev]"
pytest -q          # checks run against saved samples, so tests work on Linux/macOS too
ruff check .
```

CI runs the tests on Ubuntu and then runs the real checkup on a GitHub **Windows** runner,
keeping the HTML report as a downloadable artifact.

## Status

v0.1 — first working version. Ideas next: checking browser extensions, saved Wi-Fi networks
with weak security, and a scheduled weekly report.

MIT licensed.

"""The whole point of this tool is that it only READS. This test enforces it."""

import re

from wsc.collectors import SCRIPTS

# Any cmdlet verb that can change the machine or reach the network.
FORBIDDEN = re.compile(
    r"\b(Set|Remove|New|Add|Clear|Disable|Enable|Stop|Start|Restart|Install|Uninstall|Invoke|Update|"
    r"Register|Unregister|Rename|Move|Copy|Out-File|Export|Send|Suspend|Resume|Reset|Mount|Dismount)-"
    r"|Invoke-WebRequest|Invoke-RestMethod|\biex\b|\bsc(\.exe)?\s|\breg(\.exe)?\s+(add|delete)|>\s*\S",
    re.IGNORECASE,
)


def test_every_script_is_read_only():
    for name, script in SCRIPTS.items():
        assert not FORBIDDEN.search(script), f"{name} uses a command that could change the PC: {script}"


def test_every_cmdlet_is_a_get():
    for name, script in SCRIPTS.items():
        verbs = set(re.findall(r"\b([A-Z][a-z]+)-[A-Z][A-Za-z]+", script))
        allowed = {"Get", "Select", "Where", "Sort", "ConvertTo"}
        assert verbs <= allowed, f"{name}: {verbs - allowed}"

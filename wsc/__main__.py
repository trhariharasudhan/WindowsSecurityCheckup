"""python -m wsc [--html FILE] [--md FILE] [--json]

Prints a plain-text summary and optionally writes a report. Read-only: it changes nothing.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from wsc import __version__
from wsc.checks import evaluate, score
from wsc.collectors import collect
from wsc.report import ICON, LABEL, markdown, to_html, to_json


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="wsc", description="Read-only security checkup for a Windows PC.")
    p.add_argument("--html", type=Path, help="write an HTML report to this file")
    p.add_argument("--md", type=Path, help="write a Markdown report to this file")
    p.add_argument("--json", action="store_true", help="print JSON instead of the summary")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    # Older Windows consoles use cp1252 and would crash on the status icons.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if sys.platform != "win32":
        print("Windows Security Checkup runs on Windows only.", file=sys.stderr)
        return 2

    findings = evaluate(collect())
    if args.json:
        print(to_json(findings))
    else:
        print(f"Windows Security Checkup — score {score(findings)}/100 (read-only)\n")
        for f in findings:
            print(f"{ICON[f.status]} {f.title}: {LABEL[f.status]}")
            print(f"   {f.detail}")
            if f.advice:
                print(f"   -> {f.advice}")
    if args.html:
        args.html.write_text(to_html(findings), encoding="utf-8")
        print(f"\nHTML report: {args.html}")
    if args.md:
        args.md.write_text(markdown(findings), encoding="utf-8")
        print(f"Markdown report: {args.md}")
    # Exit 1 when something needs fixing first, so it can be used in scripts.
    return 1 if any(f.status == "fail" for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())

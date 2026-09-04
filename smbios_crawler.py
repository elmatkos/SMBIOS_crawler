#!/usr/bin/env python3
"""SMBIOS Crawler: walks the entire local SMBIOS table and writes an HTML report.

Usage:
    python smbios_crawler.py                       Read the live system, write report.html
    python smbios_crawler.py --output out.html      Choose the report path
    python smbios_crawler.py --dump raw.bin          Also save the raw table bytes
    python smbios_crawler.py --input raw.bin         Parse a previously-saved dump instead of live HW
"""
from __future__ import annotations

import argparse
import sys
import webbrowser
from pathlib import Path

from smbios.parser import decode
from smbios.reader import SmbiosReadError, read_from_file, read_from_system
from smbios.report import build_report
from smbios.walker import walk


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--output", "-o", default="report.html", help="Path to write the HTML report (default: report.html)")
    ap.add_argument("--input", "-i", help="Parse a raw SMBIOS dump file instead of reading the live system")
    ap.add_argument("--dump", help="Also save the raw SMBIOS table bytes to this path")
    ap.add_argument("--open", action="store_true", help="Open the generated report in the default browser")
    args = ap.parse_args()

    try:
        if args.input:
            raw = read_from_file(args.input)
            source_label = f"dump file: {args.input}"
        else:
            raw = read_from_system()
            source_label = "live system (GetSystemFirmwareTable)"
    except SmbiosReadError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.dump:
        Path(args.dump).write_bytes(raw.raw_full)
        print(f"Raw SMBIOS dump ({len(raw.raw_full)} bytes, header included) saved to {args.dump}")

    structures = walk(raw.table_data)
    decoded = [decode(s) for s in structures]

    html_report = build_report(decoded, raw, source_label)
    out_path = Path(args.output)
    out_path.write_text(html_report, encoding="utf-8")

    print(f"SMBIOS {raw.major_version}.{raw.minor_version}: {len(decoded)} structures parsed.")
    print(f"Report written to {out_path.resolve()}")

    if args.open:
        webbrowser.open(out_path.resolve().as_uri())

    return 0


if __name__ == "__main__":
    sys.exit(main())

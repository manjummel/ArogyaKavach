#!/usr/bin/env python3
"""ArogyaKavach offline privacy firewall CLI entry point.

Runs completely offline on CPU using only the Python standard library.
Usage:
    RAKSHA_SECRET=<secret> python main.py --input <input_dir> --output <output_dir>
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from kavach.pipeline import run_pipeline


def main() -> int:
    parser = argparse.ArgumentParser(
        description="ArogyaKavach offline multilingual healthcare privacy firewall"
    )
    parser.add_argument("--input", required=True, help="Input directory containing hospital exports")
    parser.add_argument("--output", required=True, help="Output directory for sanitized release")
    args = parser.parse_args()

    inp = Path(args.input)
    out = Path(args.output)
    if not inp.is_dir():
        print("ERROR: input directory does not exist", file=sys.stderr)
        return 1

    try:
        summary = run_pipeline(inp, out)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        # Never print raw exception messages that might contain record text.
        print(f"ERROR: pipeline failure ({type(exc).__name__})", file=sys.stderr)
        return 1

    # PII-free aggregate summary only.
    print(
        f"files {summary['files_total']} sanitized {summary['files_sanitized']} "
        f"quarantined {summary['files_quarantined']} records {summary['records_processed']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

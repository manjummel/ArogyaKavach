#!/usr/bin/env python3
"""Terminal leak & clinical-preservation audit for firewall.py (offline, zero dependencies)."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent

LEAK_PATTERNS = {
    "PHONE": re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"),
    "AADHAAR": re.compile(r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"),
    "AADHAAR_MASKED": re.compile(r"\b[Xx*]{4}[\s-]?[Xx*]{4}[\s-]?\d{4}\b"),
    "ABHA": re.compile(r"\b\d{2}-\d{4}-\d{4}-\d{4}\b"),
    "PAN": re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
    "EMAIL": re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"),
    "MRN": re.compile(r"\b(?:UHID|IPD|ADM|JJH|DHH-IPD|SNJ|MRN)[/-]?(?:[A-Z0-9]+[-/])*[0-9]{3,}\b"),
    "INSURANCE_ID": re.compile(r"\b(?:INS|POL|CLAIM)[/-]?[A-Z0-9-]{4,}\b"),
    "PIN": re.compile(r"(?i)(?:-\s*|\bPIN\s*[:\-]?\s*)([1-8]\d{5})\b"),
    "DOB": re.compile(r"(?i)\b(?:DOB|Date\s+of\s+Birth)\s*[:\-]?\s*\d{1,2}[/-]\d{1,2}[/-]\d{2,4}"),
    "RELATIVE_LEAK": re.compile(r"(?i)\b(?:S/o|D/o|W/o)\s+(?!\[RELATIVE\])[A-Z][a-z]+"),
    "PATIENT_LABEL_LEAK": re.compile(r"(?i)\b(?:Patient\s+Name|Attendant)\s*:\s*(?!\[NAME\])[A-Z][a-z]+"),
}

CLINICAL_PATTERNS = {
    "DOCTOR": re.compile(r"\bDr\.?\s+[A-Z][a-z]+"),
    "BP_VITALS": re.compile(r"\bBP\s+\d{2,3}/\d{2,3}"),
    "DOSAGE": re.compile(r"\b\d-\d-\d\b"),
    "MED_UNIT": re.compile(r"\b\d+(?:\.\d+)?\s*(?:mg|ml|g/dL|mg/dL|mmHg)\b", re.I),
    "KCO_HISTORY": re.compile(r"\bK/C/O\s+(?!\[)[A-Za-z0-9'/ -]+"),
}


def main() -> int:
    ap = argparse.ArgumentParser(description="Audit firewall.py output for PII leaks & clinical retention")
    ap.add_argument("--input", default=str(ROOT / "samples"), help="Input file or folder (default: samples/)")
    ap.add_argument("--output", default=str(ROOT / "output"), help="Output folder to save sanitized files (default: output/)")
    ap.add_argument("--secret", default="eval-secret-2026", help="RAKSHA_SECRET to use")
    args = ap.parse_args()

    inp_arg = Path(args.input).resolve()
    out_dir = Path(args.output).resolve()
    if not inp_arg.exists():
        print(f"ERROR: input not found: {inp_arg}", file=sys.stderr)
        return 1

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="fw-audit-") as tmp:
        inp_dir = Path(tmp) / "input"
        inp_dir.mkdir()

        if inp_arg.is_file():
            (inp_dir / inp_arg.name).write_bytes(inp_arg.read_bytes())
        else:
            for p in inp_arg.rglob("*"):
                if p.is_file():
                    dst = inp_dir / p.relative_to(inp_arg)
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(p.read_bytes())

        env = dict(os.environ, RAKSHA_SECRET=args.secret)
        t0 = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, str(ROOT / "firewall.py"), "--input", str(inp_dir), "--output", str(out_dir)],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
        )
        wall = time.perf_counter() - t0
        if proc.returncode != 0:
            print(proc.stderr or proc.stdout, file=sys.stderr)
            return proc.returncode

        report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
        file_entries = report.get("files", [])
        n_total = len(file_entries)
        n_san = sum(1 for e in file_entries if e.get("status") == "sanitized")
        n_quar = sum(1 for e in file_entries if e.get("status") == "quarantined")
        print("=" * 64)
        print(" AROGYAKAVACH TERMINAL LEAK & UTILITY AUDIT")
        print("=" * 64)
        print(f"Files: {n_total} | Sanitized: {n_san} | Quarantined: {n_quar} | Wall: {wall:.2f}s")
        print(f"Saved output to: {out_dir}")

        redacted_counts: Counter[str] = Counter()
        leak_hits: list[tuple[str, str, str]] = []
        clinical_counts: Counter[str] = Counter()

        for entry in report.get("files", []):
            if entry.get("status") != "sanitized" or not entry.get("output"):
                continue
            out_file = out_dir / entry["output"]
            text = out_file.read_text(encoding="utf-8", errors="replace")

            for tok in re.findall(r"\[([A-Z_]+)\]", text):
                redacted_counts[tok] += 1

            for ltype, rx in LEAK_PATTERNS.items():
                for m in rx.finditer(text):
                    leak_hits.append((ltype, entry["output"], m.group(0)))

            for ctype, rx in CLINICAL_PATTERNS.items():
                clinical_counts[ctype] += len(rx.findall(text))

        print("\n1) REDACTED PLACEHOLDERS:")
        for k, v in redacted_counts.most_common():
            print(f"   [{k:<15}] {v}")

        print(f"\n2) RESIDUAL PII LEAKS FOUND: {len(leak_hits)}")
        if leak_hits:
            for ltype, fname, val in leak_hits[:15]:
                print(f"   LEAK  {ltype:<18} | {fname} | {val!r}")
        else:
            print("   0 leaks detected across scanned patterns.")

        print("\n3) CLINICAL CONTEXT PRESERVED:")
        for k, v in clinical_counts.items():
            print(f"   {k:<15} {v}")
        print("=" * 64)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

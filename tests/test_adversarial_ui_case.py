"""Regression tests reproducing every red-team edge case from the user's screenshot."""

from __future__ import annotations

import datetime as dt
import os
import re
import tempfile
import unittest
from pathlib import Path

from kavach.pipeline import run_pipeline
from kavach.privacy import shift_dates_in_text

_SCREENSHOT_NOTE = """DISCHARGE SUMMARY
Pt: Mr. ZORAWAR  QUILLFEATHER (Zorawar Q.)   52Y/M
UHID: AHC-0099731 | IP No. IP/26/44817
Mob: +91 98123-00765, alt 0 9812 3007 66
Aadhaar: 739146285504     PAN: ZQKPF4821M
ABHA: 91-4421-7730-6658
Email: zorawar.q (at) example (dot) com
Addr: H.No 7/B, 3rd Cross, opp. Neelkanth Temple,
      Vijay Nagar, Indore 452010
S/o Late Shri Bhavarlal Quillfeather
Ref. by Dr. Ishaan Varkey, Reg. No. MP-55821
DOA: 03-Mar-2026  DOD: 7/3/26   Follow-up: 14th March

Notes: Zorawar ji ko 3 din se bukhar hai. ज़ोरावर के भाई
महेंद्र साथ आए। pt's wife Sunita (ph nine eight one two
three zero zero seven six seven) informed.
Works as head postmaster, Rau
"""


_CARDIOLOGY_KANNADA_NOTE = (
    "Patient Mr. Ramesh Kumar Gowda (Ramesh K. / ರಮೇಶ್), 54 yrs/M, "
    "S/o Late Shivanna Gowda, UHID AK-2026-004517, ABHA 00-0000-1234-5678, "
    "Aadhaar 0000 1111 2222, residing at #23, 4th Cross, near Ganesha Temple, "
    "Vijayanagar, Bengaluru 560040, Ph: +91 00000 12345, was admitted on "
    "12/11/2026 under Dr. S. Meenakshi Rao with c/o chest pain and breathlessness "
    "since 2 days. K/c/o T2DM and HTN for 8 yrs, on T. Metformin 500 mg BD and "
    "T. Amlodipine 5 mg OD. ECG s/o inferior wall MI; pt. was shifted to ICU, "
    "bed 7, and managed conservatively. His wife Smt. Lakshmi (mob. 00000 67890) "
    "was counselled regarding prognosis. Pt. works as a conductor with KSRTC, Mandya depot."
)


class TestScreenshotRegressions(unittest.TestCase):
    def test_no_leaks_and_postmaster_intact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            inp, out = tpath / "in", tpath / "out"
            inp.mkdir()
            (inp / "record.txt").write_text(_SCREENSHOT_NOTE, encoding="utf-8")
            prev = os.environ.get("RAKSHA_SECRET")
            try:
                os.environ["RAKSHA_SECRET"] = "demo-secret-2026"
                run_pipeline(inp, out)
            finally:
                if prev is None:
                    os.environ.pop("RAKSHA_SECRET", None)
                else:
                    os.environ["RAKSHA_SECRET"] = prev

            result = (out / "sanitized" / "record.txt").read_text(encoding="utf-8")
            for forbidden in (
                "ZORAWAR",
                "QUILLFEATHER",
                "Zorawar",
                "AHC-0099731",
                "IP/26/44817",
                "98123-00765",
                "9812 3007 66",
                "739146285504",
                "ZQKPF4821M",
                "91-4421-7730-6658",
                "zorawar.q",
                "example (dot) com",
                "Neelkanth Temple",
                "Vijay Nagar",
                "452010",
                "Bhavarlal",
                "ज़ोरावर",
                "महेंद्र",
                "Sunita",
                "nine eight one two",
            ):
                self.assertNotIn(forbidden, result, f"Leaked: {forbidden!r}\n---\n{result}")

            # Clinical & ordinary words MUST survive cleanly
            self.assertIn("Dr. Ishaan Varkey", result)
            self.assertIn("postmaster", result)
            self.assertNotIn("post[VILLAGE]", result)
            self.assertIn("40-59", result)
            self.assertIn("452***", result)

    def test_mixed_format_dates_preserve_logical_gaps(self) -> None:
        raw = "DOA: 03-Mar-2026  DOD: 7/3/26   Follow-up: 14th March"
        shifted = shift_dates_in_text(raw, -159)
        m_doa = re.search(r"DOA:\s*(\d{2})-([A-Za-z]{3})-(\d{4})", shifted)
        m_dod = re.search(r"DOD:\s*(\d{2})/(\d{2})/(\d{2})", shifted)
        m_fu = re.search(r"Follow-up:\s*(\d{1,2})(?:st|nd|rd|th)\s+([A-Za-z]+)", shifted)
        self.assertIsNotNone(m_doa, shifted)
        self.assertIsNotNone(m_dod, shifted)
        self.assertIsNotNone(m_fu, shifted)

        doa = dt.datetime.strptime(f"{m_doa.group(1)}-{m_doa.group(2)}-{m_doa.group(3)}", "%d-%b-%Y").date()
        dod = dt.date(2000 + int(m_dod.group(3)), int(m_dod.group(2)), int(m_dod.group(1)))
        self.assertEqual((dod - doa).days, 4, shifted)
        self.assertEqual(m_fu.group(1), "6", shifted)
        self.assertEqual(m_fu.group(2), "October", shifted)

    def test_cardiology_kannada_and_clinical_so_trap(self) -> None:
        import json

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            inp, out = tpath / "in", tpath / "out"
            inp.mkdir()
            (inp / "record.txt").write_text(_CARDIOLOGY_KANNADA_NOTE, encoding="utf-8")
            prev = os.environ.get("RAKSHA_SECRET")
            try:
                os.environ["RAKSHA_SECRET"] = "demo-secret-2026"
                run_pipeline(inp, out)
            finally:
                if prev is None:
                    os.environ.pop("RAKSHA_SECRET", None)
                else:
                    os.environ["RAKSHA_SECRET"] = prev

            result = (out / "sanitized" / "record.txt").read_text(encoding="utf-8")
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))

            for forbidden in (
                "Ramesh Kumar Gowda",
                "Ramesh",
                "ರಮೇಶ್",
                "Shivanna",
                "Gowda",
                "AK-2026-004517",
                "00-0000-1234-5678",
                "0000 1111 2222",
                "#23",
                "4th Cross",
                "Ganesha Temple",
                "Vijayanagar",
                "560040",
                "00000 12345",
                "Lakshmi",
                "00000 67890",
            ):
                self.assertNotIn(forbidden, result, f"Leaked: {forbidden!r}\n---\n{result}")

            # Clinical meaning & doctor name & generalized quasi-IDs MUST survive cleanly
            self.assertIn("ECG s/o inferior wall MI", result)
            self.assertIn("Dr. S. Meenakshi Rao", result)
            self.assertIn("40-59 yrs/M", result)
            self.assertIn("560***", result)
            self.assertIn("Bengaluru", result)
            self.assertGreater(report["counts"]["records_generalized"], 0)


if __name__ == "__main__":
    unittest.main()

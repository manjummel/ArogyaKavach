"""Privacy defense tests: age bands, DOB suppression, date shifts, ICD-10, determinism & unlinkability."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import tempfile
import unittest
from pathlib import Path

from kavach.pipeline import run_pipeline
from kavach.policy import Policy, make_date_shift_days, make_pseudonym
from kavach.privacy import (
    format_age_band,
    generalize_rare_icd_text,
    icd_chapter,
    shift_dates_in_text,
    suppress_dob_and_band_age,
)


class TestPrivacyDefenses(unittest.TestCase):
    def test_age_band_contains_true_age_and_top_codes(self) -> None:
        policy = Policy(age_band_years=20, age_top_code=80)
        self.assertEqual(format_age_band(47, policy), "40-59")
        self.assertEqual(format_age_band(0, policy), "0-19")
        self.assertEqual(format_age_band(80, policy), "80+")
        self.assertEqual(format_age_band(97, policy), "80+")

    def test_dob_suppressed_and_age_banded(self) -> None:
        policy = Policy(age_band_years=20, age_top_code=80, dob="suppress")
        raw = "Age/Sex: 47 Yrs/F\nDOB: 14/05/1979\nAdmitted 47 Y/F"
        out, count = suppress_dob_and_band_age(raw, policy)
        self.assertGreaterEqual(count, 2)
        self.assertNotIn("1979", out)
        self.assertIn("DOB: [DOB]", out)
        self.assertIn("40-59", out)

    def test_date_shift_preserves_length_of_stay(self) -> None:
        raw = "Admitted: 2026-08-02\nDischarged: 2026-08-11"
        shifted = shift_dates_in_text(raw, -46)
        found = re.findall(r"\d{4}-\d{2}-\d{2}", shifted)
        self.assertEqual(len(found), 2)
        d1 = dt.date.fromisoformat(found[0])
        d2 = dt.date.fromisoformat(found[1])
        self.assertEqual((d2 - d1).days, 9)
        self.assertNotEqual(found[0], "2026-08-02")

    def test_rare_icd_generalizes_to_chapter(self) -> None:
        chap_code, chap_name = icd_chapter("G20")
        self.assertEqual(chap_code, "G00-G99")
        out = generalize_rare_icd_text("Diagnosis: Parkinson's disease (G20)", {"G20"}, {"G20": "Parkinson's disease"})
        self.assertNotIn("G20", out)
        self.assertIn(chap_name, out)

    def test_hmac_determinism_and_secret_separation(self) -> None:
        s1, s2 = b"secret-alpha", b"secret-beta"
        self.assertEqual(make_pseudonym(s1, "aad:1234"), make_pseudonym(s1, "aad:1234"))
        self.assertNotEqual(make_pseudonym(s1, "aad:1234"), make_pseudonym(s2, "aad:1234"))
        self.assertNotEqual(make_date_shift_days(s1, "aad:1234"), 0)

    def test_pipeline_determinism_and_honest_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            inp = tpath / "in"
            inp.mkdir()
            (inp / "note.txt").write_text(
                "Patient Name: Meera Devi\nAge: 47\nDOB: 14/05/1979\nMobile: 9876543210\n"
                "Admitted: 2026-08-02\nDischarged: 2026-08-11\nDiagnosis: G20\n",
                encoding="utf-8",
            )
            prev_secret = os.environ.get("RAKSHA_SECRET")
            try:
                os.environ["RAKSHA_SECRET"] = "test-secret-one"
                out1, out2, out3 = tpath / "o1", tpath / "o2", tpath / "o3"
                run_pipeline(inp, out1)
                run_pipeline(inp, out2)
                os.environ["RAKSHA_SECRET"] = "test-secret-two"
                run_pipeline(inp, out3)

                self.assertEqual(
                    (out1 / "records.jsonl").read_bytes(),
                    (out2 / "records.jsonl").read_bytes(),
                )
                self.assertNotEqual(
                    (out1 / "records.jsonl").read_bytes(),
                    (out3 / "records.jsonl").read_bytes(),
                )
                report = json.loads((out1 / "report.json").read_text(encoding="utf-8"))
                self.assertGreater(report["counts"]["records_generalized"], 0)
                self.assertGreater(report["counts"]["identifiers_detected"], 0)
                self.assertIn("privacy_metrics", report)
                self.assertNotIn("test-secret-one", json.dumps(report))
            finally:
                if prev_secret is None:
                    os.environ.pop("RAKSHA_SECRET", None)
                else:
                    os.environ["RAKSHA_SECRET"] = prev_secret


if __name__ == "__main__":
    unittest.main()

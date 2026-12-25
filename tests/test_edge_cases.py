"""General edge-case tests covering obfuscation, Indic scripts, IDs, dates, and clinical traps."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from kavach.detector import BatchKnowledge, redact_text
from kavach.pipeline import run_pipeline
from kavach.privacy import extract_icd_codes, generalize_rare_icd_text, shift_dates_in_text, suppress_dob_and_band_age
from kavach.policy import Policy
from kavach.translit import normalize_digits, strip_invisible


class TestGeneralEdgeCases(unittest.TestCase):
    def test_zero_width_and_indic_digits(self) -> None:
        self.assertEqual(strip_invisible("A\u200bB\ufeffC\u00adD"), "ABCD")
        self.assertEqual(normalize_digits("०१२३४५६७८९ ೦೧೨೩೪೫೬೭೮೯ ௦௧௨௩௪௫௬௭௮௯"), "0123456789 0123456789 0123456789")

    def test_extended_ids_contacts_and_alias_without_honorific(self) -> None:
        raw = (
            "Patient K\u200barthik S\u200bubramanian (K. Subramanian / \u0b95\u0bbe\u0bb0\u0bcd\u0ba4\u0bcd\u0ba4\u0bbf\u0b95\u0bcd), "
            "58-year-old male, YOB: 1968, DOB: 12th Jan, 1968, "
            "ABHA: 12345678901234, ABHA addr: karthik.sub@abdm, UPI: karthik@okaxis, "
            "Aadhaar: 0000.1111.2222, PAN: abcde1234f, Passport No: J1234567, "
            "Voter ID: ABC1234567, DL No: TN-01-2019-1234567, "
            "A/c No: 123456789012, IFSC: SBIN0001234, Car: TN-01-AB-1234, "
            "Landline: (044) 2456-7890, Alt: (+91) 00000 54321, "
            "Email: karthik (at) hospital (dot) co (dot) in, "
            "Addr: #42/B, 2nd Main Road, Sector 14, opp. Bus Stand, Adyar, Chennai 600 020. "
            "Seen by Dr. A. K. Natarajan. "
            "CXR s/o right lower lobe consolidation. "
            "Patient discharged w/o complication on 15.11.2026. "
            "His mother Smt. Padma R. (mob 98765.43210) was informed."
        )
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "in").mkdir()
            (t / "in" / "case.txt").write_text(raw, encoding="utf-8")
            prev = os.environ.get("RAKSHA_SECRET")
            try:
                os.environ["RAKSHA_SECRET"] = "edge-case-secret-2026"
                run_pipeline(t / "in", t / "out")
            finally:
                if prev is None:
                    os.environ.pop("RAKSHA_SECRET", None)
                else:
                    os.environ["RAKSHA_SECRET"] = prev

            out = (t / "out" / "sanitized" / "case.txt").read_text(encoding="utf-8")
            rep = json.loads((t / "out" / "report.json").read_text(encoding="utf-8"))

            for leaked in (
                "Karthik", "Subramanian", "கார்த்திக்", "1968",
                "12345678901234", "karthik.sub@abdm", "karthik@okaxis",
                "0000.1111.2222", "abcde1234f", "J1234567", "ABC1234567",
                "TN-01-2019-1234567", "123456789012", "SBIN0001234",
                "TN-01-AB-1234", "2456-7890", "00000 54321", "hospital (dot) co (dot) in",
                "#42/B", "2nd Main Road", "Sector 14", "Bus Stand", "Adyar",
                "600 020", "15.11.2026", "Padma", "98765.43210",
            ):
                self.assertNotIn(leaked, out, f"Leaked {leaked!r}:\n{out}")

            for kept in (
                "Dr. A. K. Natarajan",
                "CXR s/o right lower lobe consolidation",
                "w/o complication",
                "40-59-year-old",
                "Chennai 600***",
            ):
                self.assertIn(kept, out, f"Lost clinical/policy text {kept!r}:\n{out}")

            self.assertGreaterEqual(rep["counts"]["records_generalized"], 5)

    def test_clinical_traps_and_vitamin_b12_preserved(self) -> None:
        raw = (
            "Admitted for chest pain, Bengaluru 560040. "
            "ECG s/o anterior wall ischemia. USG s/o cholelithiasis. "
            "Pt w/o fever or dyspnea. Managed w/o surgery. "
            "Vitamin B12 deficiency noted. BP 120/80 mmHg. HR 88/min."
        )
        k = BatchKnowledge()
        k.finalize()
        out = redact_text(raw, k)
        out = generalize_rare_icd_text(out, extract_icd_codes(out))
        for kept in (
            "Admitted for chest pain, Bengaluru 560***",
            "ECG s/o anterior wall ischemia",
            "USG s/o cholelithiasis",
            "Pt w/o fever or dyspnea",
            "Managed w/o surgery",
            "Vitamin B12 deficiency noted",
            "BP 120/80 mmHg",
            "HR 88/min",
        ):
            self.assertIn(kept, out)

    def test_date_shifting_dotted_us_and_sentence_end(self) -> None:
        raw = "Seen on 15.11.2026. Follow-up November 20, 2026 and 25 Nov, 2026."
        shifted = shift_dates_in_text(raw, 10)
        self.assertIn("25.11.2026.", shifted)
        self.assertIn("November 30, 2026", shifted)
        self.assertIn("05 Dec, 2026", shifted)

    def test_dob_and_age_variants(self) -> None:
        policy = Policy(age_band_years=20, age_top_code=80, dob="suppress")
        raw = "Pt 54-year-old, 54yo, aged 54, DOB: 12th Jan, 1972, YOB: 1972."
        out, count = suppress_dob_and_band_age(raw, policy)
        self.assertNotIn("1972", out)
        self.assertNotIn("54", out)
        self.assertGreaterEqual(count, 5)
        self.assertIn("40-59", out)


if __name__ == "__main__":
    unittest.main()

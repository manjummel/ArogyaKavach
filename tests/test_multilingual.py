"""Multilingual PII detection & meaning-trap tests (English, Hindi Devanagari, Hinglish)."""

from __future__ import annotations

import unittest

from kavach.detector import BatchKnowledge, redact_text


class TestMultilingualDetection(unittest.TestCase):
    def setUp(self) -> None:
        self.k = BatchKnowledge()
        self.k.learn_name("Mohammad Arif")
        self.k.learn_name("मोहम्मद आरिफ")
        self.k.learn_name("Ramesh Verma")
        self.k.learn_name("रमेश वर्मा", is_relative=True)
        self.k.learn_place("Gopaldih", "VILLAGE")
        self.k.learn_place("Sitapur", "DISTRICT")
        self.k.finalize()

    def test_english_patient_and_ids(self) -> None:
        raw = "Patient Name: Ashok Patel, Mobile +91 98765 43210, Aadhaar 4123 5678 9012, ABHA 91-3514-4654-5892, PAN ABCDE1234F"
        out = redact_text(raw, self.k)
        for leaked in ("Ashok Patel", "98765 43210", "4123 5678 9012", "91-3514-4654-5892", "ABCDE1234F"):
            self.assertNotIn(leaked, out)
        self.assertIn("[NAME]", out)
        self.assertIn("[PHONE]", out)
        self.assertIn("[AADHAAR]", out)
        self.assertIn("[ABHA]", out)
        self.assertIn("[PAN]", out)

    def test_meaning_traps_preserved(self) -> None:
        raw = (
            "Seen by Dr. Ramesh Iyer. C/O fever and cough since 3 days. "
            "K/C/O Parkinson's disease. Rx Dolo 650 mg BD x 5 days; Metformin 500 mg 1-0-1; "
            "BP 130/75 mmHg; Platelets 1.45 lakh/uL; ASHA worker reviewed."
        )
        out = redact_text(raw, self.k)
        for kept in (
            "Dr. Ramesh Iyer",
            "C/O fever",
            "Parkinson's disease",
            "Dolo 650 mg BD x 5 days",
            "1-0-1",
            "BP 130/75 mmHg",
            "1.45 lakh/uL",
            "ASHA worker",
        ):
            self.assertIn(kept, out)

    def test_hindi_devanagari_and_landmark(self) -> None:
        raw = (
            "मरीज़ का नाम: मोहम्मद आरिफ, मोबाइल: 9876543210\n"
            "कविता रेड्डी पत्नी राजेश रेड्डी\n"
            "डॉ. रमेश शर्मा द्वारा देखा गया।\n"
            "पता: मकान 12, काली माता मंदिर के पास, तहसील मिसरिख, जिला सीतापुर - 261715"
        )
        out = redact_text(raw, self.k)
        for leaked in ("मोहम्मद आरिफ", "9876543210", "कविता रेड्डी", "राजेश रेड्डी", "काली माता मंदिर के पास", "तहसील मिसरिख", "261715"):
            self.assertNotIn(leaked, out)
        self.assertIn("डॉ. रमेश शर्मा", out)
        self.assertIn("261***", out)
        self.assertIn("सीतापुर", out)

    def test_hinglish_honorifics_and_kinship(self) -> None:
        raw = "Asha ji ka BP 140/90 hai. Ajay Bhaiya ko bataya. Mohd. Arif admitted. Called by Kaveri Nambiar."
        out = redact_text(raw, self.k)
        for leaked in ("Asha", "Ajay", "Kaveri Nambiar"):
            self.assertNotIn(leaked, out)
        self.assertIn("BP 140/90", out)
        self.assertIn("[RELATIVE] Bhaiya", out)

    def test_role_paren_and_mrn_variants(self) -> None:
        raw = "18:40 - Zorawar Qadri (attendant, bed 12), mob 6910522119, IP/26/00116"
        out = redact_text(raw, self.k)
        self.assertNotIn("Zorawar Qadri", out)
        self.assertNotIn("6910522119", out)
        self.assertNotIn("IP/26/00116", out)
        self.assertIn("[NAME]", out)
        self.assertIn("[MRN]", out)

    def test_batch_learned_cross_file_name_and_village(self) -> None:
        raw = "Follow-up note for Mohammad Arif from Gopaldih, Distt. Sitapur."
        out = redact_text(raw, self.k)
        self.assertNotIn("Mohammad Arif", out)
        self.assertNotIn("Gopaldih", out)
        self.assertIn("Sitapur", out)


if __name__ == "__main__":
    unittest.main()

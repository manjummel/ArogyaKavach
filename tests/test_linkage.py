"""Cross-script record linkage and conservative merge-veto tests."""

from __future__ import annotations

import unittest

from kavach.linkage import Evidence, extract_evidence_from_text, link_records, normalize_mrn


class TestRecordLinkage(unittest.TestCase):
    def test_cross_script_name_linked_by_shared_id(self) -> None:
        e1 = Evidence("r1", "a.txt", "doc")
        extract_evidence_from_text(e1, "Patient Name: Mohammad Arif\nAadhaar: 4123 5678 9012\nAge: 46\nDistt. Sitapur")
        e2 = Evidence("r2", "b.txt", "doc")
        extract_evidence_from_text(e2, "नाम: मोहम्मद आरिफ\nAadhaar: 4123-5678-9012\nAge: 46\nDistt. Sitapur")
        clusters = link_records([e1, e2])
        self.assertEqual(clusters["r1"], clusters["r2"])

    def test_homonyms_with_conflicting_ids_never_merge(self) -> None:
        e1 = Evidence("r1", "a.csv", "row:0")
        extract_evidence_from_text(e1, "Patient Name: Ramesh Kumar\nUHID: UHID-100001\nMobile: 9876500001\nAge: 45")
        e2 = Evidence("r2", "b.csv", "row:0")
        extract_evidence_from_text(e2, "Patient Name: Ramesh Kumar\nUHID: UHID-200002\nMobile: 9876500002\nAge: 45")
        clusters = link_records([e1, e2])
        self.assertNotEqual(clusters["r1"], clusters["r2"])

    def test_shared_family_phone_different_first_names_never_merge(self) -> None:
        e1 = Evidence("r1", "a.txt", "doc")
        extract_evidence_from_text(e1, "Patient Name: Rohan Sharma\nMobile: 9876543210\nAge: 12")
        e2 = Evidence("r2", "b.txt", "doc")
        extract_evidence_from_text(e2, "Patient Name: Priya Sharma\nMobile: 9876543210\nAge: 12")
        clusters = link_records([e1, e2])
        self.assertNotEqual(clusters["r1"], clusters["r2"])

    def test_conflicting_dob_vetoes_merge(self) -> None:
        e1 = Evidence("r1", "a.txt", "doc")
        extract_evidence_from_text(e1, "Patient Name: Sunita Devi\nDOB: 12/04/1975\nMobile: 9876501111")
        e2 = Evidence("r2", "b.txt", "doc")
        extract_evidence_from_text(e2, "Patient Name: Sunita Devi\nDOB: 19/08/1988\nMobile: 9876501111")
        clusters = link_records([e1, e2])
        self.assertNotEqual(clusters["r1"], clusters["r2"])

    def test_distinctive_mrn_prefixes_stay_separate(self) -> None:
        self.assertNotEqual(normalize_mrn("INC-00057"), normalize_mrn("HOSP-00057"))
        self.assertEqual(normalize_mrn("UHID-010610"), normalize_mrn("MRN-010610"))

    def test_multi_patient_document_stays_unlinked(self) -> None:
        e = Evidence("reg", "register.txt", "doc")
        extract_evidence_from_text(
            e,
            "Patient Name: Alice Rao\nPatient Name: Bob Singh\nPatient Name: Carol Das\nMobile: 9876500011",
        )
        self.assertTrue(e.multi_patient)
        self.assertNotIn("reg", link_records([e]))


if __name__ == "__main__":
    unittest.main()

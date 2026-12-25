"""Semantic classifier for CSV/TSV column headers, JSON keys, and FHIR R4 paths."""

from __future__ import annotations

import re
import unicodedata

# Categories returned by classify_field():
#   NAME, RELATIVE, PHONE, EMAIL, AADHAAR, ABHA, PAN, MRN, INSURANCE,
#   DOB, AGE, GENDER, ADDRESS, VILLAGE, TEHSIL, DISTRICT, PIN, HOUSE,
#   SECRET, META_PATH, DATE, CLINICAL, PRESERVE, UNKNOWN

_SEP_RX = re.compile(r"[^a-z0-9\u0900-\u097F]+")

_FIELD_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("SECRET", (
        "password", "passwd", "pwd", "passcode", "passphrase", "api key", "apikey",
        "access token", "auth token", "refresh token", "client secret", "secret key",
        "private key", "bearer token", "canary", "secret",
    )),
    ("META_PATH", (
        "source path", "filepath", "file path", "exported by", "export path",
        "created by user", "uploader", "uploaded by", "logged by", "operator",
        "staff name", "filename", "file name", "source file", "local path",
    )),
    ("RELATIVE", (
        "relative", "guardian", "father name", "mother name", "spouse name",
        "husband name", "wife name", "next of kin", "nok", "attendant", "care of",
        "guardian name", "father", "mother", "spouse", "husband", "wife",
        "s o", "d o", "w o", "kin name", "emergency contact name", "emergency contact",
        "contact person", "pita", "pati", "patni", "mata", "relative name",
    )),
    ("EMAIL", ("email", "e mail", "mail id", "email address", "emailid")),
    ("PHONE", (
        "phone", "mobile", "mob", "contact number", "contact no", "contact#",
        "tel", "telephone", "cell", "whatsapp", "ph no", "call number", "emergency phone",
        "alt phone", "secondary phone", "mo no", "callback", "phoneno", "mobileno",
        "contactno", "दूरभाष", "मोबाइल",
    )),
    ("ABHA", ("abha", "abdm", "health id", "ndhm", "abhano", "abhaid")),
    ("AADHAAR", ("aadhaar", "aadhar", "uidai", "uid no", "uid number", "aadhaarno", "aadharno", "आधार")),
    ("PAN", ("pan no", "pan number", "pan card", "permanent account", "panno")),
    ("INSURANCE", (
        "insurance id", "policy no", "policy number", "claim id", "claim no",
        "tpa id", "pmjay", "ayushman", "card no", "insurer id", "pol no", "insuranceid",
    )),
    ("MRN", (
        "uhid", "mrn", "ipd", "opd no", "opd id", "reg no", "registration no",
        "registration id", "reg id", "patient id", "pat id", "patientid", "patid",
        "hospital id", "admission id", "adm no", "case no", "file no", "cr no",
        "encounter id", "patient ref", "record id", "chart no", "id number",
        "hosp id", "token no", "regno", "mrnno", "ipdno",
    )),
    ("DOB", ("dob", "date of birth", "birthdate", "birth date", "born on", "d o b", "जन्म तिथि")),
    ("AGE", ("age", "age yrs", "age years", "umar", "उम्र", "आयु")),
    ("GENDER", ("gender", "sex", "ling", "लिंग")),
    ("PIN", ("pin code", "pincode", "postal code", "zip", "zipcode", "pin", "पिन")),
    ("HOUSE", ("house no", "house", "h no", "flat no", "door no", "plot no", "ward no", "mohalla", "gali", "landmark", "street", "makan")),
    ("VILLAGE", ("village", "gram", "gaav", "gaon", "town", "locality", "hamlet", "city", "गांव", "ग्राम")),
    ("TEHSIL", ("tehsil", "taluka", "taluk", "block", "subdistrict", "sub district", "तहसील")),
    ("DISTRICT", ("district", "distt", "dist", "zila", "zilla", "जिला")),
    ("ADDRESS", ("address", "addr", "residence", "residential address", "pata", "पता", "location", "place")),
    ("NAME", (
        "patient name", "patients name", "pat name", "pt name", "full name",
        "mareez name", "mareez ka naam", "naam", "नाम", "मरीज का नाम", "रोगी का नाम",
        "surname", "first name", "firstname", "last name", "lastname",
        "middle name", "middlename", "given name", "givenname", "family name",
        "familyname", "fname", "lname", "caller name", "requester name",
        "reported by", "subscriber name", "raised by",
    )),
    ("DATE", (
        "admission date", "date of admission", "discharge date", "date of discharge",
        "visit date", "date of visit", "doa", "dod", "collected", "issued",
        "effective", "recorded date", "authored", "performed", "timestamp",
        "created at", "updated at", "date", "encounter date", "sample date", "report date",
    )),
]

_EXACT_CLINICAL = {
    "diagnosis", "diagnoses", "icd", "icd10", "icd 10", "loinc", "snomed",
    "test", "tests", "panel", "panels", "result", "results", "value", "unit",
    "units", "range", "ref range", "reference range", "vital", "vitals",
    "bp", "pulse", "hr", "spo2", "temp", "temperature", "rr", "weight", "height",
    "bmi", "hb", "haemoglobin", "hemoglobin", "wbc", "rbc", "platelets", "creatinine",
    "rbs", "glucose", "medication", "medications", "medicine", "drug", "dose",
    "dosage", "frequency", "route", "duration", "rx", "prescription",
    "procedure", "procedures", "complaint", "complaints", "chief complaint",
    "history", "advice", "plan", "investigation", "investigations", "finding",
    "findings", "department", "specialty", "ward", "bed", "hospital", "facility",
    "organization", "lab", "report type", "resource type", "status", "category",
    "code", "coding", "system", "display", "referred by", "doctor", "consultant",
    "physician", "surgeon", "clinical status", "severity", "outcome", "amount",
    "package", "tariff", "los", "length of stay", "days",
}

_CLINICAL_PARENTS = {
    "panels", "tests", "results", "code", "coding", "medication", "medications",
    "medicationcodeableconcept", "valuequantity", "referencerange", "hospital",
    "facility", "organization", "practitioner", "location", "dosage", "condition",
    "diagnosis", "procedure", "observation", "allergyintolerance", "type", "category",
}


def normalize_key(key: str) -> str:
    clean = unicodedata.normalize("NFKC", str(key)).lower()
    clean = clean.replace("'", "").replace("’", "")
    clean = _SEP_RX.sub(" ", clean).strip()
    return clean


def is_clinical_parent(parent_key: str) -> bool:
    return normalize_key(parent_key).replace(" ", "") in {p.replace(" ", "") for p in _CLINICAL_PARENTS} or normalize_key(parent_key) in _CLINICAL_PARENTS


def classify_field(key: str, parent_key: str = "") -> str:
    """Classify a column header or JSON key into a semantic category."""
    nk = normalize_key(key)
    np = normalize_key(parent_key)
    if not nk:
        return "UNKNOWN"

    # Exact clinical keys win immediately (especially `name` inside `panels`/`results`/`organization`).
    if nk == "name" and (np in _CLINICAL_PARENTS or np in ("panels", "tests", "results", "hospital", "facility", "organization", "lab", "drug", "medication")):
        return "CLINICAL"
    if np in ("guardian", "contact", "relative", "nok", "attendant") and nk in ("name", "first", "last", "middle", "given", "family", "local", "text", "full"):
        return "RELATIVE"
    if np in ("name", "raised by", "caller", "requester", "subscriber") and nk in ("first", "last", "middle", "given", "family", "local", "text", "full", "name"):
        return "NAME"
    if nk == "text" and np in ("coding", "code", "category", "dosage"):
        return "CLINICAL"
    if nk in _EXACT_CLINICAL:
        return "CLINICAL"
    if nk == "pan":
        return "PAN"
    if nk == "contact":
        return "PHONE"
    if nk == "name":
        return "NAME"
    if nk == "patient" and not np:
        return "NAME"
    if nk in ("id", "identifier") and np in ("patient", "subject", "beneficiary"):
        return "MRN"
    if nk == "value" and np in ("identifier", "telecom"):
        return "MRN" if np == "identifier" else "PHONE"
    if nk == "line" and np == "address":
        return "ADDRESS"
    if nk == "postalcode":
        return "PIN"
    if nk == "birthdate":
        return "DOB"
    if nk == "telecom":
        return "PHONE"
    if nk == "city" and np == "address":
        return "VILLAGE"

    # Substring phrase matching in priority order (more specific categories first).
    padded = f" {nk} "
    for label, phrases in _FIELD_RULES:
        for phrase in phrases:
            if nk == phrase or f" {phrase} " in padded:
                return label

    # Catch generic `*_id` / `*_no` only when clearly registration-like.
    if nk.endswith((" uhid", " mrn", " ipd", " regno")):
        return "MRN"
    if nk.endswith(" name") and np not in ("panels", "tests", "results", "hospital", "facility", "organization"):
        return "NAME"
    if nk.endswith(" date"):
        return "DATE"
    return "UNKNOWN"

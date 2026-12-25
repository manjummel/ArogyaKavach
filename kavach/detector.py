"""Two-pass batch-aware PII detector and multilingual redaction engine (stdlib only).

Handles English, Hindi (Devanagari), and Hinglish across structured fields, free text,
filenames, CSV headers, JSON keys, and base64-encoded text attachments.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field

from .schema import classify_field, normalize_key
from .translit import has_devanagari, normalize_digits, to_latin_lower

# --------------------------------------------------------------------------- core regexes
SECRET_RX = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(?:CANARY[-_][A-Z0-9][A-Z0-9_-]{3,}"
    r"|sk-[A-Za-z0-9_-]{12,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|Bearer\s+[A-Za-z0-9._\-]{12,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,})"
)
SECRET_KV_RX = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|passcode|passphrase|api[_ -]?key|apikey|"
    r"access[_ -]?token|auth[_ -]?token|refresh[_ -]?token|client[_ -]?secret|"
    r"secret[_ -]?key|private[_ -]?key|bearer|x-api-key)\s*[:=]\s*[\"']?)([^\s\"',;}\]]{3,})"
)
URL_CRED_RX = re.compile(r"(?i)(https?://)([^/\s:@]+:[^/\s@]+)(@)")

EMAIL_RX = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
EMAIL_OBF_RX = re.compile(
    r"(?i)(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+"
    r"(?:\s*[\(\[{]\s*at\s*[\)\]}]\s*|\s+at\s+)"
    r"[A-Za-z0-9\-]+"
    r"(?:\s*[\(\[{]\s*dot\s*[\)\]}]\s*|\s+dot\s+)"
    r"[A-Za-z]{2,}"
)
ABHA_RX = re.compile(r"(?<!\d)\d{2}[-\s]\d{4}[-\s]\d{4}[-\s]\d{4}(?!\d)")
AADHAAR_MASKED_RX = re.compile(r"(?i)(?<![A-Za-z0-9])[X*x]{4}[\s-]?[X*x]{4}[\s-]?\d{4}(?!\d)")
AADHAAR_RX = re.compile(r"(?<!\d)(?:[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}|[2-9]\d{11})(?!\d)")
PAN_RX = re.compile(r"(?<![A-Za-z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Za-z0-9])")
PHONE_MASKED_RX = re.compile(r"(?i)(?<!\d)(?:\+?91[\s-]?)?[6-9]\d[\dX*x]{5,8}\d{2}(?!\d)")
PHONE_RX = re.compile(
    r"(?<!\d)(?:\+?91[\s\-]?|0[\s\-]?)[6-9]\d(?:[\s\-]?\d){8}(?!\d)"
    r"|(?<!\d)[6-9]\d{4}[\s\-]?\d{5}(?!\d)"
    r"|(?<!\d)[6-9]\d{2}[\s\-]\d{3}[\s\-]\d{4}(?!\d)"
)
_DIGIT_WORD = r"(?:zero|oh|one|two|three|four|five|six|seven|eight|nine|शून्य|एक|दो|तीन|चार|पांच|पाँच|छह|सात|आठ|नौ)"
SPOKEN_PHONE_RX = re.compile(
    rf"(?i)(?<![A-Za-z\u0900-\u097F]){_DIGIT_WORD}(?:[\s,\-]+{_DIGIT_WORD}){{8,12}}(?![A-Za-z\u0900-\u097F])"
)
# Exclude BP/ratios like 130/75 by requiring a hospital/ID prefix (e.g. IP/26/00116, JJH-0076928) or label.
MRN_RX = re.compile(
    r"(?<![A-Za-z0-9])"
    r"(?:UHID|IPD|OPD|ADM|MRN|PAT|CRN|REG|CASE|JJH|SNJ|DHH|ASH|KGH|PMC|HOSP|INC|IP|OP)"
    r"(?:[-/][A-Za-z0-9]{1,8}){0,3}[-/]?[0-9]{3,12}"
    r"(?![A-Za-z0-9])",
    re.IGNORECASE,
)
# Label-anchored hospital IDs catch unseen prefixes like "UHID: AHC-0099731" or "IP No. XX-12345".
LABEL_ID_RX = re.compile(
    r"(?i)(\b(?:UHID|MRN|IPD(?:\s*No\.?)?|IP\s*No\.?|OPD\s*No\.?|Patient\s*ID|Adm(?:ission)?\s*No\.?|Case\s*No\.?)\s*[:#.\-]?\s*)"
    r"([A-Za-z0-9][A-Za-z0-9\-/]{3,24})"
)
INSURANCE_RX = re.compile(
    r"(?<![A-Za-z0-9])(?:INS|POL|POLICY|CLAIM|TPA|PMJAY|ABY)[-/]?[A-Z0-9][A-Z0-9\-/]{3,20}(?![A-Za-z0-9])",
    re.IGNORECASE,
)
PIN_RX = re.compile(r"(?i)(PIN(?:\s*code)?\s*[:\-]?\s*|[,\-\s]+)([1-8]\d{5})(?!\d)")
HOUSE_RX = re.compile(
    r"(?i)\b(?:H\.?\s*No\.?|House(?:\s+No\.?)?|Flat(?:\s+No\.?)?|Door(?:\s+No\.?)?|Plot(?:\s+No\.?)?|Maka+n(?:\s+No\.?)?)"
    r"\s*[:\-]?\s*[A-Za-z0-9][A-Za-z0-9/\-]*"
)
# Redact "Ward 10" only when it sits inside an address (preceded by comma/house/etc., not "Ward 3 (Surgery) / Bed").
ADDR_WARD_RX = re.compile(r"(?i)(,\s*)(Ward\s+\d+[A-Za-z]?)(?=\s*[,;\n]|$)")
MOHALLA_RX = re.compile(r"(?i)\b(?:Mohalla|Gali|Colony|Nagar|Bazar|Bazaar|Vihar|Enclave)\s+[A-Za-z][A-Za-z\s]{1,30}?(?=[,;\n|]|$|\bnear\b|\bgram\b|\btehsil\b|\bdist)")
CROSS_STREET_RX = re.compile(r"(?i)\b\d+(?:st|nd|rd|th)?\s+(?:Cross|Main|Lane|Street|Sector|Phase)(?:\s+[A-Za-z0-9]+)?(?=[,;\n|]|$)")
SUBLOCALITY_BEFORE_PIN_RX = re.compile(
    r"(?m)(^[ \t]*)([A-Za-z][A-Za-z\s]{2,28}?)(,[ \t]+[A-Za-z][A-Za-z\s]{2,24}?[ \t]+[1-8]\d{2}(?:\*{3}|\d{3})(?!\d))"
)
LANDMARK_RX = re.compile(r"(?i)\b(?:near|opp\.?|opposite|behind|beside)\s+[A-Za-z0-9\u0900-\u097F][A-Za-z0-9\u0900-\u097F\s.\-]{1,32}?(?=[,;\n|]|$|\bgram\b|\btehsil\b|\bdist)")
# Strict word boundary + mandatory separator after Post/PO so "postmaster" NEVER matches!
GRAM_RX = re.compile(
    r"(?i)\b(?:Gram|Village|Vill\.?|Gaon|Post(?:\s+Office)?|P\.?O\.?)\b(?:\s*[:\-]\s*|\s+)"
    r"([A-Za-z\u0900-\u097F][A-Za-z\u0900-\u097F.\-]{1,28}(?:[ \t]+[A-Za-z\u0900-\u097F]{2,20})?)"
    r"(?=[,;\n|]|$|\s+(?:tehsil|taluka|dist|distt|pin)\b)"
)
DEVA_ADDR_RX = re.compile(r"(पता|ग्राम|गांव|मोहल्ला|मकान(?:\s*नंबर|\s*नं\.?)?)\s*[:ः\-]?\s*([^\n;|,।]+)")
DEVA_LANDMARK_RX = re.compile(r"[^\n,;|।]{2,36}?\s+(?:के\s+पास|के\s+सामने|के\s+पीछे|के\s+नज़दीक|के\s+नजदीक)")
DEVA_TEHSIL_RX = re.compile(r"(?:तहसील|तालुका|ब्लॉक)\s+[\u0900-\u097F]{2,25}")
WINDOWS_PATH_RX = re.compile(r"(?i)\b[A-Z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)+[^\\/:*?\"<>|\r\n]*")
UNIX_USER_PATH_RX = re.compile(r"/(?:home|Users|mnt|tmp|var/exports)/[^\s,;\"']+")
BASE64_RX = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{28,}={0,2}(?![A-Za-z0-9+/=])")

# Doctors (preserve!)
DR_LATIN_RX = re.compile(
    r"(?<![A-Za-z])(?:Dr\.?|Doctor)[ \t]+[A-Z][A-Za-z]+(?:[ \t]+[A-Z][A-Za-z.]+){0,2}"
)
DR_DEVA_RX = re.compile(r"(?:डॉ\.?|डॉक्टर)[ \t]+[\u0900-\u097F]+(?:[ \t]+[\u0900-\u097F]+){0,2}")

# Labelled name cues (English, Hindi, Hinglish)
LABEL_PATIENT_RX = re.compile(
    r"(?i)((?:patient(?:'s)?\s+name|pat\.?\s+name|pt\.?\s+name|full\s+name|mareez\s+ka\s+naam|"
    r"patient\s+ka\s+naam(?:\s+hai)?|name|naam|caller(?:\s+name)?|reported\s+by|patient|pt\.?)\s*[:\-]\s*)"
    r"([^\n,;|\]/]+?)"
    r"(?=\s{2,}(?=\d|\w+:)|\s+(?:age|sex|gender|dob|uhid|mrn|ipd|mob|phone|ph|admitted|adm|date|ward|bed|umar|yr|yrs|y/|\d{1,3}\s*(?:y|yr|yrs|/)|s/o|d/o|w/o|c/o|$)|\s*[,;|\n]|$)"
)
LABEL_PATIENT_DEVA_RX = re.compile(
    r"((?:मरी[ज़ज]\s+का\s+नाम|रोगी\s+का\s+नाम|नाम)\s*[:ः\-]\s*)"
    r"([^\n,;|()।/]+?)"
    r"(?=\s{2,}|\s+(?:उम्र|आयु|लिंग|मोबाइल|पता|पुत्र|पुत्री|पत्नी|पिता|पति|दिनांक|\d)|[,;|()।\n]|$)"
)
LABEL_REL_RX = re.compile(
    r"(?i)((?:attendant(?:\s+name)?|relative(?:\s+name)?|guardian(?:\s+name)?|nok|next\s+of\s+kin|"
    r"father(?:'s)?\s+name|mother(?:'s)?\s+name|husband(?:'s)?\s+name|wife(?:'s)?\s+name|"
    r"spouse(?:'s)?\s+name|pati\s+ka\s+naam|pita\s+ka\s+naam|mata\s+ka\s+naam)\s*[:\-]\s*)"
    r"([^\n,;|()\[\]/]+?)"
    r"(?=\s{2,}|\s+(?:mob|mobile|phone|contact|tel|ph|relation|rel|informed|age|umar|ward|bed|$)|[,;|()\n]|$)"
)
LABEL_REL_DEVA_RX = re.compile(
    r"((?:पिता(?:\s+का\s+नाम)?|पति(?:\s+का\s+नाम)?|माता(?:\s+का\s+नाम)?|परिजन|अटेंडेंट|अभिभावक)\s*[:ः\-]\s*)"
    r"([^\n,;|()।]+?)"
    r"(?=\s{2,}|\s+(?:मोबाइल|पता|उम्र|फ़ोन|फोन)|[,;|()।\n]|$)"
)

# Inline relative relations: S/o, D/o, W/o, C/O, पुत्र, पुत्री, पत्नी
INLINE_REL_RX = re.compile(
    r"(?<![A-Za-z/])(\b(?:S/o|D/o|W/o|C/o)\b\.?\s*[:\-]?\s*)"
    r"([A-Za-z\u0900-\u097F][A-Za-z\u0900-\u097F.\s]{1,36}?)"
    r"(?=\s{2,}|\s+(?:mob|mobile|phone|contact|tel|informed|house|h\.?no|ward|mohalla|near|gram|vill|tehsil|dist|pin|age|umar|for|since|x|and|with|is|ki|ka|ke|ko|ne|par|se)\b|[,.;:|()\n]|$)",
    re.IGNORECASE,
)
DEVA_REL_JOIN_RX = re.compile(
    r"([\u0900-\u097F]{2,}(?:[ \t]+[\u0900-\u097F]{2,}){0,2})[ \t]+(पुत्र|पुत्री|पत्नी|पत्नि)[ \t]+([\u0900-\u097F]{2,}(?:[ \t]+[\u0900-\u097F]{2,}){0,2})"
)
# Relative word followed by a person's name: "pt's wife Sunita", "wife Sunita", "brother Ravi"
REL_BEFORE_NAME_RX = re.compile(
    r"(?i)(\b(?:pt'?s\s+)?(?:wife|husband|spouse|son|daughter|father|mother|brother|sister|relative|attendant|guardian|friend|nephew|niece|uncle|aunt)\b(?:\s+(?:is|named|name))?\s*[:\-]?\s+)"
    r"([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)"
)
# Hindi kinship phrase followed by name (handles line wrap between kinship word and name): "ज़ोरावर के भाई\nमहेंद्र साथ आए"
DEVA_REL_BEFORE_RX = re.compile(
    r"((?:के|की|का)[ \t]+(?:भाई|बहन|पत्नी|पत्नि|पति|पिता|माता|बेटा|बेटी|मामा|मामी|चाचा|चाची|जीजा|भाभी|पुत्र|पुत्री)\s+)"
    r"([\u0900-\u097F]{2,}(?:[ \t]+[\u0900-\u097F]{2,})?)"
)

# Honorific patterns: "Arif sahab", "Asha ji", "Ashok bhai", "Meera didi", "Mr. Ravi Verma", "श्री रमेश"
HONORIFIC_AFTER_RX = re.compile(
    r"\b([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)[ \t]+(sahab|saheb|saab|ji|bhai|didi|behenji|bahanji|babu)\b",
    re.IGNORECASE,
)
# Indian kinship cues indicating a relative's name (e.g. "Ajay Bhaiya", "Jagdish Chachu", "Raju Papa")
KINSHIP_AFTER_RX = re.compile(
    r"\b([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,})?)[ \t]+"
    r"(bhaiya|bhayya|chachu|chacha|chachi|mama|mami|papa|mummy|bua|fufa|phupha|nana|nani|dada|dadi|mausa|mausi|jiju|bhabhi|tau|tai|beta|beti)\b",
    re.IGNORECASE,
)
# Contextual action cues for unlabelled person names (logs, consent forms, ambulance/helpdesk notes).
BY_PERSON_RX = re.compile(
    r"(?i)(\b(?:called by|witnessed by|brought by|signed by|logged by|raised by|reported by|"
    r"accompanied by|received from|handed over to|sent by|requested by|picked up by|dropped by|"
    r"informed by|contacted by|entered by|referred from)\s+)"
    r"([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z.]{2,}){1,2})"
)
ROLE_PAREN_RX = re.compile(
    r"\b([A-Z][a-z]{2,}(?:[ \t]+[A-Z][a-z]{2,}){0,2})([ \t]*\((?:attendant|relative|wife|husband|son|daughter|father|mother|visitor|caller|patient|guardian|brother|sister|friend|spouse)\b)"
)
POSSESSIVE_PERSON_RX = re.compile(
    r"\b([A-Z][a-z]{2,})(?='s[ \t]+(?:attendant|relative|wife|husband|son|daughter|father|mother|family|brother|sister|spouse|guardian|sample|report|visit|file|record|card|phone|mobile|condition|history)\b)"
)
HINGLISH_POSTPOS_NAME_RX = re.compile(
    r"\b([A-Z][a-z]{2,})(?=[ \t]+(?:ka|ki|ke|ko|ne)[ \t]+[A-Za-z0-9])"
)
HONORIFIC_BEFORE_RX = re.compile(
    r"(?<![A-Za-z])((?:Mr|Mrs|Ms|Miss|Shri|Smt|Kumari|Master)\.?[ \t]+)"
    r"([A-Za-z][A-Za-z.]*(?:[ \t]+[A-Za-z][A-Za-z.]+){0,2})"
    r"(?=\s+(?:ji|sahab|admitted|came|seen|brought|referred|presented|with|age|umar|s/o|d/o|w/o|c/o|ko|ki|ka|ke|ne|hai|was|is)\b|[,.;:|()\n]|$)"
)
DEVA_HONORIFIC_BEFORE_RX = re.compile(
    r"((?:श्री|श्रीमती|सुश्री)[ \t]+)([\u0900-\u097F]{2,}(?:[ \t]+[\u0900-\u097F]{2,}){0,2})"
)
DEVA_HONORIFIC_AFTER_RX = re.compile(
    r"((?!(?:के|की|का)\b)[\u0900-\u097F]{2,}(?:[ \t]+(?!(?:के|की|का)\b)[\u0900-\u097F]{2,}){0,2})[ \t]+(जी|साहब|भाई|दीदी|बहनजी)"
)

# Medical complaints after C/O (keep!) and protected medical/common words (never treat as names!)
CLINICAL_COMPLAINTS = {
    "fever", "bukhar", "cough", "khansi", "cold", "pain", "dard", "headache", "chest",
    "abdominal", "abdomen", "back", "joint", "knee", "neck", "throat", "sore",
    "breathlessness", "dyspnea", "sob", "shortness", "wheeze", "weakness", "fatigue",
    "nausea", "vomiting", "ulti", "loose", "motions", "diarrhea", "diarrhoea", "dast",
    "giddiness", "dizziness", "vertigo", "syncope", "swelling", "edema", "oedema",
    "rash", "itching", "burning", "micturition", "dysuria", "bleeding", "blood",
    "palpitation", "palpitations", "constipation", "acidity", "burning", "injury",
    "fall", "trauma", "burn", "seizure", "convulsion", "confusion", "drowsiness",
    "jaundice", "anemia", "anaemia", "loss", "weight", "appetite", "decreased",
    "high", "low", "severe", "mild", "moderate", "chronic", "acute", "recurrent",
    "multiple", "persistent", "sudden", "difficulty", "unable", "poor", "blurred",
}

NON_NAME_WORDS = CLINICAL_COMPLAINTS | {
    # Medical / administrative / stop words (lowercased Latin)
    "patient", "male", "female", "other", "unknown", "none", "nil", "normal", "stable",
    "admitted", "discharged", "discharge", "admission", "summary", "record", "report",
    "clinical", "medical", "hospital", "clinic", "centre", "center", "health", "care",
    "ward", "bed", "medicine", "surgery", "pediatrics", "paediatrics", "obstetrics",
    "gynecology", "gynaecology", "orthopaedics", "orthopedics", "cardiology", "neurology",
    "opd", "ipd", "emergency", "icu", "lab", "laboratory", "diagnostics", "pharmacy",
    "nursing", "notes", "note", "prescription", "rx", "diagnosis", "history", "past",
    "present", "complaint", "complaints", "presenting", "course", "advice", "plan",
    "follow", "review", "treatment", "procedure", "investigations", "investigation",
    "medication", "medications", "tab", "tablet", "cap", "capsule", "syp", "syrup",
    "inj", "injection", "drops", "cream", "ointment", "inhaler", "daily", "days",
    "day", "weeks", "week", "months", "month", "years", "year", "yrs", "yr", "morning",
    "evening", "night", "today", "yesterday", "tomorrow", "next", "after", "before",
    "with", "without", "from", "near", "dist", "distt", "district", "tehsil", "taluka",
    "village", "gram", "mohalla", "house", "road", "street", "block", "colony", "nagar",
    "indian", "india", "hindi", "english", "status", "result", "results", "panel", "panels",
    "test", "tests", "value", "unit", "range", "routine", "blood", "serum", "urine",
    "haemoglobin", "hemoglobin", "platelet", "platelets", "creatinine", "sodium",
    "potassium", "glucose", "sugar", "random", "fasting", "total", "count", "wbc", "rbc",
    "bp", "pulse", "temp", "temperature", "spo2", "rr", "hr", "bmi", "hb", "rbs", "fbs",
    "dolo", "paracetamol", "crocin", "metformin", "ramipril", "amlodipine", "pantoprazole",
    "azithromycin", "amoxicillin", "ceftriaxone", "aspirin", "atorvastatin", "insulin",
    "ferrous", "sulphate", "folic", "acid", "salbutamol", "ventolin", "ibuprofen",
    "diabetes", "mellitus", "hypertension", "htn", "dm", "asthma", "copd", "tuberculosis",
    "dengue", "malaria", "typhoid", "covid", "viral", "bacterial", "infection", "cataract",
    "fracture", "pneumonia", "stroke", "sepsis", "cancer", "carcinoma", "disease",
    "syndrome", "disorder", "palsy", "addison", "parkinson", "alzheimer", "hodgkin",
    "crohn", "cushing", "grave", "graves", "hashimoto", "bell", "wilson", "down",
    "doctor", "dr", "nurse", "worker", "anm", "staff", "attendant", "relative",
    "consultant", "surgeon", "physician", "referred", "informed", "seen", "given",
    "treated", "advised", "checked", "normal", "positive", "negative", "done", "taken",
    "received", "sample", "type", "date", "time", "number", "mobile", "phone", "email",
    "aadhaar", "abha", "pan", "uhid", "mrn", "address", "name", "age", "sex", "gender",
    "file", "data", "export", "csv", "json", "fhir", "bundle", "resource", "entry",
    "remarks", "remark", "comment", "comments", "section", "title", "header", "footer",
    "page", "text", "code", "coding", "system", "display", "value", "reference", "subject",
    "encounter", "observation", "condition", "diagnostic", "info", "details", "log",
    "ambulance", "helpdesk", "ticket", "tickets", "protocol", "formulary", "guideline",
    "index", "register", "sheet", "vitals", "consent", "form", "clean", "synthetic",
    "version", "id", "ref", "key", "secret", "token", "bearer", "password", "auth",
    "sanjeevani", "arogya", "seva", "sadan", "city", "district", "general", "state",
    "national", "public", "private", "trust", "memorial", "medical", "college",
    "raat", "neend", "subah", "shaam", "diya", "gaya", "gayi", "hain", "hai", "tha",
    "thi", "raha", "rahi", "aur", "mein", "par", "se", "ko", "ki", "ka", "ke", "ne",
    "ab", "kal", "aaj", "saath", "aayi", "aaya", "gaye", "hua", "hui", "bhi", "nahi",
    "theek", "stable", "condition", "umar", "naam", "pata", "mareez", "rogi", "wajah",
    "bhaiya", "bhayya", "chachu", "chacha", "chachi", "mama", "mami", "papa", "mummy",
    "bua", "fufa", "phupha", "nana", "nani", "dada", "dadi", "mausa", "mausi", "jiju",
    "bhabhi", "tau", "tai", "beta", "beti", "ji", "sahab", "saheb", "saab", "bhai",
    "didi", "behenji", "bahanji", "babu",
    "january", "february", "march", "april", "may", "june", "july", "august",
    "september", "october", "november", "december", "jan", "feb", "mar", "apr",
    "jun", "jul", "aug", "sep", "sept", "oct", "nov", "dec", "mon", "tue", "wed",
    "thu", "fri", "sat", "sun", "monday", "tuesday", "wednesday", "thursday",
    "friday", "saturday", "sunday",
}

_DEVA_NON_NAME_WORDS = {
    "मरीज", "मरीज़", "रोगी", "नाम", "पिता", "माता", "पति", "पत्नी", "पत्नि", "पुत्र", "पुत्री",
    "पता", "ग्राम", "गांव", "तहसील", "जिला", "मोबाइल", "उम्र", "आयु", "लिंग", "दिनांक",
    "निदान", "दवा", "दवाई", "बुखार", "खांसी", "दर्द", "रक्तचाप", "मधुमेह", "वायरल", "डेंगू",
    "मलेरिया", "अस्पताल", "चिकित्सक", "डॉक्टर", "डॉ", "वार्ड", "बेड", "डोलो", "पैरासिटामोल",
    "सिरप", "गोली", "टैबलेट", "कैप्सूल", "इंजेक्शन", "दिन", "सुबह", "शाम", "रात", "द्वारा",
    "देखा", "गया", "गयी", "दिया", "लिया", "सामान्य", "गंभीर", "जी", "साहब", "भाई", "दीदी",
    "को", "की", "का", "के", "ने", "से", "में", "पर", "है", "हैं", "था", "थी", "थे", "और",
}

# Common ambiguous first/last words that should NEVER be scrubbed as standalone tokens.
_SAFE_FILENAME_STEMS = {
    "patient", "patients", "record", "records", "report", "reports", "discharge",
    "summary", "note", "notes", "nursing", "opd", "ipd", "lab", "labs", "rx",
    "prescription", "prescriptions", "registration", "billing", "claim", "claims",
    "fhir", "bundle", "visit", "visits", "export", "legacy", "clean", "data",
    "protocol", "protocols", "formulary", "ranges", "vitals", "sheet", "index",
    "ambulance", "log", "helpdesk", "ticket", "tickets", "consent", "form",
    "scanned", "misc", "ward", "admission", "clinic", "hospital", "doc", "file",
}


def _clean_candidate_name(raw: str) -> str:
    s = unicodedata.normalize("NFKC", raw).strip(" .,:;-—|()[]{}\"'")
    return re.sub(r"\s+", " ", s)


def _is_valid_learned_name(name: str) -> bool:
    n = _clean_candidate_name(name)
    if not n or len(n) < 3 or len(n) > 60:
        return False
    if re.search(r"\d", n) or "@" in n:
        return False
    low = n.lower()
    if low in NON_NAME_WORDS or n in _DEVA_NON_NAME_WORDS:
        return False
    toks = [t for t in re.split(r"[\s.]+", n) if t]
    if not toks or len(toks) > 5:
        return False
    # Reject strings that are purely medical/stop words.
    if all((t.lower() in NON_NAME_WORDS or t in _DEVA_NON_NAME_WORDS) for t in toks):
        return False
    return True


def _is_valid_learned_place(place: str) -> bool:
    p = _clean_candidate_name(place)
    if not p or len(p) < 3 or len(p) > 50:
        return False
    low = p.lower()
    if low in NON_NAME_WORDS or p in _DEVA_NON_NAME_WORDS:
        return False
    if re.fullmatch(r"[\d\s\-/]+", p):
        return False
    return True


@dataclass
class BatchKnowledge:
    """Batch-learned identifier gazetteer built in Pass 1 (zero hardcoding of test names)."""

    full_names: set[str] = field(default_factory=set)
    rel_names: set[str] = field(default_factory=set)
    doctor_names: set[str] = field(default_factory=set)
    name_tokens: Counter = field(default_factory=Counter)
    villages: set[str] = field(default_factory=set)
    tehsils: set[str] = field(default_factory=set)
    districts: set[str] = field(default_factory=set)
    phones: set[str] = field(default_factory=set)
    ids: set[str] = field(default_factory=set)
    emails: set[str] = field(default_factory=set)

    # Compiled regexes built once by finalize()
    _full_name_rx: re.Pattern | None = None
    _rel_name_rx: re.Pattern | None = None
    _village_rx: re.Pattern | None = None
    _literal_id_rx: re.Pattern | None = None
    _name_latin_tokens: set[str] = field(default_factory=set)

    def learn_name(self, raw: str, is_relative: bool = False) -> None:
        if not raw:
            return
        # Handle bilingual strings like "Aarav Menon (आरव मेनन)" or "Mohd Arif / मोहम्मद आरिफ".
        parts = re.split(r"[()/|]+", raw)
        for part in parts:
            name = _clean_candidate_name(part)
            # Strip leading Mr./Mrs./Ms./Shri
            name = re.sub(r"^(?:Mr|Mrs|Ms|Miss|Shri|Smt|Kumari|Master)\.?\s+", "", name, flags=re.IGNORECASE)
            # Strip trailing ji/sahab/bhai/didi
            name = re.sub(r"\s+(?:ji|sahab|saheb|saab|bhai|didi|behenji|जी|साहब|भाई|दीदी)$", "", name, flags=re.IGNORECASE)
            if not _is_valid_learned_name(name):
                continue
            target = self.rel_names if is_relative else self.full_names
            target.add(name)
            for tok in re.split(r"[\s.]+", name):
                if len(tok) >= 3:
                    tl = tok.lower()
                    if tl not in NON_NAME_WORDS and tok not in _DEVA_NON_NAME_WORDS:
                        self.name_tokens[tl] += 1
                        if has_devanagari(tok):
                            lat = to_latin_lower(tok)
                            if len(lat) >= 3 and lat not in NON_NAME_WORDS:
                                self._name_latin_tokens.add(lat)
                        else:
                            self._name_latin_tokens.add(tl)

    def learn_doctor(self, raw: str) -> None:
        n = _clean_candidate_name(raw)
        if n:
            self.doctor_names.add(n.lower())

    def learn_place(self, raw: str, kind: str) -> None:
        p = _clean_candidate_name(raw)
        if not _is_valid_learned_place(p):
            return
        if kind == "VILLAGE":
            self.villages.add(p)
        elif kind == "TEHSIL":
            self.tehsils.add(p)
        elif kind == "DISTRICT":
            self.districts.add(p)

    def learn_id(self, raw: str) -> None:
        s = normalize_digits(str(raw)).strip()
        if len(s) >= 6 and re.search(r"\d{3,}", s):
            self.ids.add(s)

    def learn_phone(self, raw: str) -> None:
        digits = re.sub(r"\D", "", normalize_digits(str(raw)))
        if len(digits) >= 10:
            self.phones.add(digits[-10:])

    def learn_email(self, raw: str) -> None:
        s = str(raw).strip()
        if "@" in s and "." in s:
            self.emails.add(s.lower())

    def learn_from_text(self, text: str) -> None:
        norm = normalize_digits(unicodedata.normalize("NFKC", text))
        for m in DR_LATIN_RX.finditer(norm):
            self.learn_doctor(m.group(0))
        for m in DR_DEVA_RX.finditer(norm):
            self.learn_doctor(m.group(0))
        for m in LABEL_PATIENT_RX.finditer(norm):
            self.learn_name(m.group(2), is_relative=False)
        for m in LABEL_PATIENT_DEVA_RX.finditer(norm):
            self.learn_name(m.group(2), is_relative=False)
        for m in LABEL_REL_RX.finditer(norm):
            self.learn_name(m.group(2), is_relative=True)
        for m in LABEL_REL_DEVA_RX.finditer(norm):
            self.learn_name(m.group(2), is_relative=True)
        for m in HONORIFIC_AFTER_RX.finditer(norm):
            if m.group(1).lower() not in NON_NAME_WORDS:
                self.learn_name(m.group(1), is_relative=False)
        for m in KINSHIP_AFTER_RX.finditer(norm):
            if m.group(1).lower() not in NON_NAME_WORDS:
                self.learn_name(m.group(1), is_relative=True)
        for m in BY_PERSON_RX.finditer(norm):
            self.learn_name(m.group(2), is_relative=False)
        for m in ROLE_PAREN_RX.finditer(norm):
            self.learn_name(m.group(1), is_relative=False)
        for m in REL_BEFORE_NAME_RX.finditer(norm):
            if m.group(2).lower().split()[0] not in NON_NAME_WORDS:
                self.learn_name(m.group(2), is_relative=True)
        for m in DEVA_REL_BEFORE_RX.finditer(norm):
            if m.group(2).split()[0] not in _DEVA_NON_NAME_WORDS:
                self.learn_name(m.group(2), is_relative=True)
        for m in INLINE_REL_RX.finditer(norm):
            marker = m.group(1).lower()
            after = m.group(2).strip()
            first = after.split()[0].lower().rstrip(".,") if after else ""
            if "c/o" in marker and (first in CLINICAL_COMPLAINTS or re.match(r"^\d", after)):
                continue
            self.learn_name(after, is_relative=True)
        for m in DEVA_REL_JOIN_RX.finditer(norm):
            self.learn_name(m.group(1), is_relative=False)
            self.learn_name(m.group(3), is_relative=True)
        for m in GRAM_RX.finditer(norm):
            self.learn_place(m.group(1), "VILLAGE")
        for m in MRN_RX.finditer(norm):
            self.learn_id(m.group(0))
        for m in PHONE_RX.finditer(norm):
            self.learn_phone(m.group(0))
        for m in EMAIL_RX.finditer(norm):
            self.learn_email(m.group(0))

    def learn_from_field(self, key: str, value: object, parent_key: str = "") -> None:
        if value is None or isinstance(value, bool):
            return
        cat = classify_field(key, parent_key)
        if cat == "CLINICAL":
            return
        if isinstance(value, (str, int, float)):
            s = str(value).strip()
            if not s:
                return
            if cat == "NAME":
                self.learn_name(s, is_relative=False)
            elif cat == "RELATIVE":
                self.learn_name(s, is_relative=True)
            elif cat == "VILLAGE":
                self.learn_place(s, "VILLAGE")
            elif cat == "TEHSIL":
                self.learn_place(s, "TEHSIL")
            elif cat == "DISTRICT":
                self.learn_place(s, "DISTRICT")
            elif cat == "PHONE":
                self.learn_phone(s)
            elif cat == "EMAIL":
                self.learn_email(s)
            elif cat in ("MRN", "AADHAAR", "ABHA", "INSURANCE", "PAN"):
                self.learn_id(s)
            elif cat in ("ADDRESS", "UNKNOWN"):
                self.learn_from_text(s)

    def finalize(self) -> None:
        """Compile fast alternation regexes once after Pass 1 completes."""
        def _compile_terms(terms: set[str]) -> re.Pattern | None:
            # Exclude single-word terms that collide with clinical/district words or doctor-only tokens.
            dist_low = {d.lower() for d in self.districts}
            clean = []
            for t in terms:
                tl = t.lower()
                if tl in NON_NAME_WORDS or tl in dist_low:
                    continue
                if len(t) < 3:
                    continue
                clean.append(t)
            if not clean:
                return None
            # Sort longest first so full names match before partials.
            clean.sort(key=len, reverse=True)
            escaped = [re.escape(c).replace(r"\ ", r"\s+") for c in clean]
            pattern = r"(?<![A-Za-z\u0900-\u097F])(?:" + "|".join(escaped) + r")(?![A-Za-z\u0900-\u097F])"
            return re.compile(pattern, re.IGNORECASE)

        self._full_name_rx = _compile_terms(self.full_names)
        self._rel_name_rx = _compile_terms(self.rel_names - self.full_names)
        # Never strip district names inside village regex.
        villages_only = {v for v in self.villages if v.lower() not in {d.lower() for d in self.districts}}
        self._village_rx = _compile_terms(villages_only)

        # Learn distinctive single tokens? Only compile multi-word full names + exact distinctive IDs
        # to avoid over-redacting clinical words; single-word checks happen in key/filename scrubbing.
        id_terms = [i for i in self.ids if len(i) >= 7]
        if id_terms:
            id_terms.sort(key=len, reverse=True)
            esc_ids = [re.escape(i) for i in id_terms]
            self._literal_id_rx = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(esc_ids) + r")(?![A-Za-z0-9])", re.IGNORECASE)

    def looks_like_name_token(self, token: str) -> bool:
        t = token.strip().lower()
        if not t or len(t) < 3:
            return False
        if t in NON_NAME_WORDS or t in _SAFE_FILENAME_STEMS:
            return False
        if t in self._name_latin_tokens or t in self.name_tokens:
            return True
        if has_devanagari(token):
            lat = to_latin_lower(token)
            if lat in self._name_latin_tokens:
                return True
        return False


def _bump(stats: Counter | None, tag: str, count: int = 1) -> None:
    if stats is not None and count:
        stats[tag] += count


def _sub_counted(rx: re.Pattern, repl, text: str, stats: Counter | None, tag: str) -> str:
    hits = 0

    def _wrap(m: re.Match) -> str:
        nonlocal hits
        out = repl(m) if callable(repl) else m.expand(repl)
        if out != m.group(0):
            hits += 1
        return out

    result = rx.sub(_wrap, text)
    _bump(stats, tag, hits)
    return result


def _is_base64_text(tok: str) -> str | None:
    padded = tok + "=" * (-len(tok) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 16:
        return None
    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    if printable < len(decoded) * 0.9:
        return None
    return decoded


def redact_text(
    text: str,
    knowledge: BatchKnowledge | None = None,
    stats: Counter | None = None,
    keep_tehsil: bool = False,
    _in_b64: bool = False,
) -> str:
    """Redact PII and secrets from free text while preserving doctors, doses, vitals, and diagnoses."""
    if not text:
        return text

    out = normalize_digits(text)

    # Step 0: Scrub base64-encoded text attachments in place (decode -> clean -> re-encode).
    if not _in_b64:
        def _clean_b64(m: re.Match) -> str:
            tok = m.group(0)
            decoded = _is_base64_text(tok)
            if decoded is None:
                return tok
            cleaned_dec = redact_text(decoded, knowledge=knowledge, stats=stats, keep_tehsil=keep_tehsil, _in_b64=True)
            if cleaned_dec == decoded:
                return tok
            return base64.b64encode(cleaned_dec.encode("utf-8")).decode("ascii")

        out = BASE64_RX.sub(_clean_b64, out)

    # Step 1: Protect doctors (Latin and Devanagari) with placeholders that never collide with text.
    protected: dict[str, str] = {}

    def _protect(m: re.Match) -> str:
        val = m.group(0)
        key = f"\x00DR{len(protected)}\x00"
        protected[key] = val
        return key

    out = DR_LATIN_RX.sub(_protect, out)
    out = DR_DEVA_RX.sub(_protect, out)
    out = re.sub(r"(?i)\bASHA[ \t]+worker\b", _protect, out)

    # Step 2: Secrets, canaries, credentials, URLs with user:pass, and local file paths.
    out = _sub_counted(SECRET_RX, "[SECRET]", out, stats, "SECRET")
    out = _sub_counted(SECRET_KV_RX, lambda m: f"{m.group(1)}[SECRET]", out, stats, "SECRET")
    out = _sub_counted(URL_CRED_RX, lambda m: f"{m.group(1)}[SECRET]{m.group(3)}", out, stats, "SECRET")
    out = _sub_counted(WINDOWS_PATH_RX, "[REDACTED_PATH]", out, stats, "META_PATH")
    out = _sub_counted(UNIX_USER_PATH_RX, "[REDACTED_PATH]", out, stats, "META_PATH")

    # Step 3: Structured IDs, contacts, emails (incl. obfuscated & spoken), masked values.
    out = _sub_counted(EMAIL_RX, "[EMAIL]", out, stats, "EMAIL")
    out = _sub_counted(EMAIL_OBF_RX, "[EMAIL]", out, stats, "EMAIL")
    out = _sub_counted(INSURANCE_RX, "[INSURANCE_ID]", out, stats, "INSURANCE")
    out = _sub_counted(ABHA_RX, "[ABHA]", out, stats, "ABHA")
    out = _sub_counted(AADHAAR_MASKED_RX, "[AADHAAR]", out, stats, "AADHAAR")
    out = _sub_counted(AADHAAR_RX, "[AADHAAR]", out, stats, "AADHAAR")
    out = _sub_counted(PAN_RX, "[PAN]", out, stats, "PAN")
    out = _sub_counted(PHONE_MASKED_RX, "[PHONE]", out, stats, "PHONE")
    out = _sub_counted(SPOKEN_PHONE_RX, "[PHONE]", out, stats, "PHONE")
    out = _sub_counted(PHONE_RX, "[PHONE]", out, stats, "PHONE")
    out = _sub_counted(LABEL_ID_RX, lambda m: f"{m.group(1)}[MRN]", out, stats, "MRN")
    out = _sub_counted(MRN_RX, "[MRN]", out, stats, "MRN")

    if knowledge and knowledge._literal_id_rx:
        out = _sub_counted(knowledge._literal_id_rx, "[MRN]", out, stats, "MRN")

    # Step 4: Fine-grained address parts & PIN prefix generalization (keep district!).
    out = _sub_counted(HOUSE_RX, "[HOUSE]", out, stats, "ADDRESS")
    out = _sub_counted(ADDR_WARD_RX, lambda m: f"{m.group(1)}[LOCALITY]", out, stats, "ADDRESS")
    out = _sub_counted(CROSS_STREET_RX, "[LOCALITY]", out, stats, "ADDRESS")
    out = _sub_counted(MOHALLA_RX, "[LOCALITY]", out, stats, "ADDRESS")
    out = _sub_counted(LANDMARK_RX, "[LANDMARK]", out, stats, "ADDRESS")
    out = _sub_counted(GRAM_RX, lambda m: m.group(0).replace(m.group(1), "[VILLAGE]"), out, stats, "VILLAGE")
    if not keep_tehsil:
        out = _sub_counted(
            re.compile(r"(?i)\b(?:Tehsil|Taluka|Taluk|Block)\s+([A-Za-z\u0900-\u097F][A-Za-z\u0900-\u097F\s.\-]{1,25}?)(?=[,;\n|]|$|\bdist)"),
            "[TEHSIL]",
            out,
            stats,
            "TEHSIL",
        )
    # Keep first 3 digits of PIN code (regional prefix) and mask the last 3.
    out = _sub_counted(PIN_RX, lambda m: f"{m.group(1)}{m.group(2)[:3]}***", out, stats, "PIN")
    # Redact sub-locality immediately before ", City/District 452***" on indented address lines.
    out = _sub_counted(
        SUBLOCALITY_BEFORE_PIN_RX,
        lambda m: m.group(0) if m.group(2).strip().lower() in NON_NAME_WORDS else f"{m.group(1)}[LOCALITY]{m.group(3)}",
        out,
        stats,
        "ADDRESS",
    )

    # Step 5: Labelled names and relative names (Latin, Devanagari, Hinglish).
    out = _sub_counted(LABEL_PATIENT_RX, lambda m: f"{m.group(1)}[NAME]", out, stats, "PATIENT_NAME")
    out = _sub_counted(LABEL_PATIENT_DEVA_RX, lambda m: f"{m.group(1)}[NAME]", out, stats, "PATIENT_NAME")
    out = _sub_counted(LABEL_REL_RX, lambda m: f"{m.group(1)}[RELATIVE]", out, stats, "RELATIVE")
    out = _sub_counted(LABEL_REL_DEVA_RX, lambda m: f"{m.group(1)}[RELATIVE]", out, stats, "RELATIVE")

    def _rel_repl(m: re.Match) -> str:
        prefix = m.group(1)
        after = m.group(2).strip()
        first = after.split()[0].lower().rstrip(".,;") if after else ""
        if "c/o" in prefix.lower() and (first in CLINICAL_COMPLAINTS or re.match(r"^\d", after)):
            return m.group(0)
        if re.fullmatch(r"\[[A-Z_]+\]", after):
            return m.group(0)
        return f"{prefix}[RELATIVE]"

    out = _sub_counted(INLINE_REL_RX, _rel_repl, out, stats, "RELATIVE")
    out = _sub_counted(
        REL_BEFORE_NAME_RX,
        lambda m: m.group(0) if m.group(2).lower().split()[0] in NON_NAME_WORDS else f"{m.group(1)}[RELATIVE]",
        out,
        stats,
        "RELATIVE",
    )
    out = _sub_counted(
        DEVA_REL_BEFORE_RX,
        lambda m: m.group(0) if m.group(2).split()[0] in _DEVA_NON_NAME_WORDS else f"{m.group(1)}[RELATIVE]",
        out,
        stats,
        "RELATIVE",
    )
    out = _sub_counted(
        re.compile(r"([\u0900-\u097F]{2,})([ \t]+(?:के|की|का)[ \t]+(?:भाई|बहन|पत्नी|पत्नि|पति|पिता|माता|बेटा|बेटी|मामा|मामी|चाचा|चाची|जीजा|भाभी|पुत्र|पुत्री))"),
        lambda m: m.group(0) if m.group(1) in _DEVA_NON_NAME_WORDS else f"[NAME]{m.group(2)}",
        out,
        stats,
        "PATIENT_NAME",
    )
    out = _sub_counted(
        DEVA_REL_JOIN_RX,
        lambda m: f"[NAME] {m.group(2)} [RELATIVE]",
        out,
        stats,
        "PATIENT_NAME",
    )

    # Hindi address label (e.g. "पता: ...") + Devanagari landmarks ("... के पास") + tehsils
    out = _sub_counted(DEVA_ADDR_RX, lambda m: f"{m.group(1)}: [ADDRESS]", out, stats, "ADDRESS")
    out = _sub_counted(DEVA_LANDMARK_RX, "[LANDMARK]", out, stats, "ADDRESS")
    if not keep_tehsil:
        out = _sub_counted(DEVA_TEHSIL_RX, "[TEHSIL]", out, stats, "TEHSIL")

    # Step 6: Honorific patterns (English, Hinglish, Devanagari).
    def _hon_after(m: re.Match) -> str:
        candidate = m.group(1)
        toks = candidate.lower().split()
        if all(t in NON_NAME_WORDS for t in toks):
            return m.group(0)
        return f"[NAME] {m.group(2)}"

    out = _sub_counted(HONORIFIC_AFTER_RX, _hon_after, out, stats, "PATIENT_NAME")
    out = _sub_counted(KINSHIP_AFTER_RX, lambda m: f"[RELATIVE] {m.group(2)}", out, stats, "RELATIVE")
    out = _sub_counted(BY_PERSON_RX, lambda m: f"{m.group(1)}[NAME]", out, stats, "PATIENT_NAME")
    out = _sub_counted(ROLE_PAREN_RX, lambda m: f"[NAME]{m.group(2)}", out, stats, "PATIENT_NAME")
    out = _sub_counted(
        POSSESSIVE_PERSON_RX,
        lambda m: m.group(0) if m.group(1).lower() in NON_NAME_WORDS else "[NAME]",
        out,
        stats,
        "PATIENT_NAME",
    )
    out = _sub_counted(
        HINGLISH_POSTPOS_NAME_RX,
        lambda m: m.group(0) if m.group(1).lower() in NON_NAME_WORDS else "[NAME]",
        out,
        stats,
        "PATIENT_NAME",
    )
    out = _sub_counted(HONORIFIC_BEFORE_RX, lambda m: f"{m.group(1)}[NAME]", out, stats, "PATIENT_NAME")
    out = _sub_counted(DEVA_HONORIFIC_BEFORE_RX, lambda m: f"{m.group(1)}[NAME]", out, stats, "PATIENT_NAME")
    out = _sub_counted(DEVA_HONORIFIC_AFTER_RX, lambda m: f"[NAME] {m.group(2)}", out, stats, "PATIENT_NAME")

    # Step 7: Batch-learned names, relatives, and villages across scripts & files.
    if knowledge:
        if knowledge._full_name_rx:
            out = _sub_counted(knowledge._full_name_rx, "[NAME]", out, stats, "PATIENT_NAME")
        if knowledge._rel_name_rx:
            out = _sub_counted(knowledge._rel_name_rx, "[RELATIVE]", out, stats, "RELATIVE")
        if knowledge._village_rx:
            out = _sub_counted(knowledge._village_rx, "[VILLAGE]", out, stats, "VILLAGE")

    # Step 8: Restore protected doctor names.
    for key, val in protected.items():
        out = out.replace(key, val)

    return out


def scrub_identifier_text(raw: str, knowledge: BatchKnowledge | None = None, is_filename: bool = False) -> str:
    """Scrub PII — including patient names, phones, Aadhaar, PAN, emails — from filenames or JSON keys."""
    if not raw:
        return raw

    if is_filename:
        p_parts = raw.split("/")
        cleaned_parts = []
        for idx, part in enumerate(p_parts):
            is_last = idx == len(p_parts) - 1
            if is_last and "." in part:
                stem, ext = part.rsplit(".", 1)
                c_stem = _scrub_segment(stem, knowledge, keep_safe_stems=True)
                cleaned_parts.append(f"{c_stem}.{ext}")
            else:
                cleaned_parts.append(_scrub_segment(part, knowledge, keep_safe_stems=True))
        return "/".join(cleaned_parts)

    return _scrub_segment(raw, knowledge, keep_safe_stems=False)


def _scrub_segment(seg: str, knowledge: BatchKnowledge | None, keep_safe_stems: bool) -> str:
    out = normalize_digits(seg)
    out = EMAIL_RX.sub("EMAIL", out)
    out = ABHA_RX.sub("ABHA", out)
    out = AADHAAR_RX.sub("ID", out)
    out = PAN_RX.sub("PAN", out)
    out = PHONE_RX.sub("PHONE", out)
    out = MRN_RX.sub("MRN", out)
    out = SECRET_RX.sub("SECRET", out)

    if knowledge:
        if knowledge._full_name_rx:
            out = knowledge._full_name_rx.sub("NAME", out)
        if knowledge._rel_name_rx:
            out = knowledge._rel_name_rx.sub("NAME", out)
        if knowledge._literal_id_rx:
            out = knowledge._literal_id_rx.sub("ID", out)

    # Split identifier-like segments on _ / - / whitespace and redact learned or Name_Surname tokens.
    parts = re.split(r"([_\-\s]+)", out)
    non_sep = [p for i, p in enumerate(parts) if i % 2 == 0 and p]

    # Detect JSON key shaped like "First_Last" where both words are TitleCase non-clinical words.
    is_title_pair = (
        not keep_safe_stems
        and len(non_sep) in (2, 3)
        and all(re.fullmatch(r"[A-Z][a-z]{2,}", p) for p in non_sep)
        and all(p.lower() not in NON_NAME_WORDS and p.lower() not in _SAFE_FILENAME_STEMS for p in non_sep)
        and (not knowledge or all(p.lower() not in {d.lower() for d in knowledge.districts} for p in non_sep))
    )
    if is_title_pair:
        return "NAME"

    rebuilt = []
    for i, part in enumerate(parts):
        if i % 2 == 1:
            rebuilt.append(part)
            continue
        if not part:
            continue
        if keep_safe_stems and part.lower() in _SAFE_FILENAME_STEMS:
            rebuilt.append(part)
        elif has_devanagari(part):
            rebuilt.append("NAME")
        elif knowledge and knowledge.looks_like_name_token(part):
            rebuilt.append("NAME")
        else:
            rebuilt.append(part)
    cleaned = "".join(rebuilt).strip("_- ")
    return cleaned or "record"

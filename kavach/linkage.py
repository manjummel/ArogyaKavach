"""Cross-script evidence-based record linkage with conservative merge vetoes."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from .detector import (
    AADHAAR_MASKED_RX,
    AADHAAR_RX,
    ABHA_RX,
    DEVA_HONORIFIC_AFTER_RX,
    DEVA_HONORIFIC_BEFORE_RX,
    DEVA_REL_JOIN_RX,
    EMAIL_RX,
    GRAM_RX,
    HONORIFIC_AFTER_RX,
    HONORIFIC_BEFORE_RX,
    HONORIFIC_WITH_ALIAS_RX,
    INLINE_REL_RX,
    LABEL_PATIENT_DEVA_RX,
    LABEL_PATIENT_RX,
    LABEL_REL_DEVA_RX,
    LABEL_REL_RX,
    MRN_RX,
    NON_NAME_WORDS,
    PAN_RX,
    PHONE_RX,
    CLINICAL_COMPLAINTS,
    _is_clinical_so_context,
    _is_clinical_wo_context,
)
from .privacy import _MONTHS, extract_icd_codes
from .schema import classify_field
from .translit import (
    first_name_phonetic,
    levenshtein_ratio,
    name_signature,
    normalize_digits,
    normalize_name_tokens,
    phonetic_key,
    strip_invisible,
    to_latin_lower,
)

# Generic MRN label prefixes dropped so "MRN 123456" and "UHID-123456" match;
# hospital-specific prefixes like "INC-" or "HOSP-" or "JJH-" are kept to avoid collisions!
_GENERIC_MRN_PREFIXES = {"mrn", "uhid", "ipd", "opd", "pat", "crn", "reg", "adm", "case"}


def normalize_mrn(raw: str) -> str:
    s = normalize_digits(str(raw)).strip().lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    parts = [p for p in s.split("-") if p]
    while len(parts) > 1 and parts[0] in _GENERIC_MRN_PREFIXES:
        parts.pop(0)
    if not parts:
        return ""
    joined = "-".join(parts)
    # Strip trailing/leading noise only if there is still >= 4 digits.
    if len(re.sub(r"\D", "", joined)) < 4:
        return ""
    # Handle merged generic prefix without separator (e.g. ADM000162 -> adm000162, keep digits core for generic).
    m = re.fullmatch(r"(mrn|uhid|ipd|opd|pat|crn|reg|adm)(\d{4,})", joined)
    if m:
        return f"num:{m.group(2).lstrip('0') or '0'}"
    if joined.isdigit():
        return f"num:{joined.lstrip('0') or '0'}"
    # Preserve hospital-specific prefix + normalized numeric core (zero-padding stripped).
    parts_norm = [p.lstrip("0") or "0" if p.isdigit() else p for p in parts]
    return "-".join(parts_norm)


def normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", normalize_digits(str(raw)))
    if len(digits) == 10 and digits[0] in "6789":
        return digits
    if len(digits) == 11 and digits.startswith("0") and digits[1] in "6789":
        return digits[1:]
    if len(digits) == 12 and digits.startswith("91") and digits[2] in "6789":
        return digits[2:]
    if len(digits) == 14 and digits.startswith("0091") and digits[4] in "6789":
        return digits[4:]
    return ""


def normalize_dob(raw: str) -> str:
    s = normalize_digits(str(raw)).strip()
    m = re.fullmatch(r"(\d{4})[/\-.](\d{2})[/\-.](\d{2})", s)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    m = re.fullmatch(r"(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{4})", s)
    if m:
        a, b, yr = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if b > 12 and a <= 12:
            return f"{yr:04d}-{a:02d}-{b:02d}"
        if 1 <= b <= 12 and 1 <= a <= 31:
            return f"{yr:04d}-{b:02d}-{a:02d}"
    m = re.fullmatch(r"(?i)(\d{1,2})(?:st|nd|rd|th)?[\s\-]+([A-Za-z]{3,9}),?[\s\-]+(\d{4})", s)
    if m and m.group(2).lower()[:3] in _MONTHS:
        return f"{int(m.group(3)):04d}-{_MONTHS[m.group(2).lower()[:3]]:02d}-{int(m.group(1)):02d}"
    return ""


def normalize_gender(raw: str) -> str:
    s = to_latin_lower(str(raw))
    if s in ("m", "male", "purush", "man", "boy"):
        return "M"
    if s in ("f", "female", "mahila", "stri", "woman", "girl"):
        return "F"
    if s in ("o", "other", "t", "transgender"):
        return "O"
    return ""


@dataclass
class Evidence:
    rec_id: str
    rel_path: str
    loc: str
    names: list[str] = field(default_factory=list)
    relatives: list[str] = field(default_factory=list)
    abha: set[str] = field(default_factory=set)
    aadhaar: set[str] = field(default_factory=set)
    aadhaar_last4: set[str] = field(default_factory=set)
    pan: set[str] = field(default_factory=set)
    phones: set[str] = field(default_factory=set)
    emails: set[str] = field(default_factory=set)
    mrns: set[str] = field(default_factory=set)
    dobs: set[str] = field(default_factory=set)
    ages: list[int] = field(default_factory=list)
    gender: str = ""
    districts: set[str] = field(default_factory=set)
    villages: set[str] = field(default_factory=set)
    icd_codes: set[str] = field(default_factory=set)
    multi_patient: bool = False

    def has_any_identity(self) -> bool:
        return bool(
            self.abha or self.aadhaar or self.pan or self.phones or self.emails or self.mrns or self.names
        )

    def name_sigs(self) -> set[tuple[str, ...]]:
        return {name_signature(n) for n in self.names if name_signature(n)}

    def primary_first(self) -> str:
        for n in self.names:
            f = first_name_phonetic(n)
            if f:
                return f
        return ""

    def rel_keys(self) -> set[str]:
        keys = set()
        for r in self.relatives:
            toks = [phonetic_key(t) for t in normalize_name_tokens(r) if len(t) >= 2]
            if toks:
                keys.add(toks[0])
        return keys

    def canonical_token(self) -> str:
        for bucket, prefix in (
            (self.abha, "abha"),
            (self.aadhaar, "aad"),
            (self.pan, "pan"),
            (self.mrns, "mrn"),
            (self.phones, "ph"),
            (self.emails, "em"),
        ):
            if bucket:
                return f"{prefix}:{min(bucket)}"
        return f"rec:{self.rel_path}|{self.loc}"


def extract_evidence_from_text(ev: Evidence, text: str) -> None:
    if not text:
        return
    norm = strip_invisible(normalize_digits(text))
    ev.icd_codes.update(extract_icd_codes(norm))

    distinct_label_names = set()
    for m in LABEL_PATIENT_RX.finditer(norm):
        nm = m.group(2).strip(" .,:;-")
        if nm and not any(w in nm.lower().split() for w in ("summary", "record", "report")):
            ev.names.append(nm)
            distinct_label_names.add(tuple(name_signature(nm)))
    for m in LABEL_PATIENT_DEVA_RX.finditer(norm):
        nm = m.group(2).strip(" .,:;-।")
        if nm:
            ev.names.append(nm)
            distinct_label_names.add(tuple(name_signature(nm)))
    for m in DEVA_REL_JOIN_RX.finditer(norm):
        ev.names.append(m.group(1).strip())
        ev.relatives.append(m.group(3).strip())
    for m in HONORIFIC_WITH_ALIAS_RX.finditer(norm):
        ev.names.append(m.group(1).strip())
        for part in re.split(r"[()/|]+", m.group(2)):
            p = part.strip(" .,:;-")
            if p:
                ev.names.append(p)
    for m in HONORIFIC_BEFORE_RX.finditer(norm):
        ev.names.append(m.group(2).strip())
    for m in HONORIFIC_AFTER_RX.finditer(norm):
        cand = m.group(1).strip()
        if cand.lower() not in NON_NAME_WORDS:
            ev.names.append(cand)
    for m in DEVA_HONORIFIC_BEFORE_RX.finditer(norm):
        ev.names.append(m.group(2).strip())
    for m in DEVA_HONORIFIC_AFTER_RX.finditer(norm):
        ev.names.append(m.group(1).strip())

    for m in LABEL_REL_RX.finditer(norm):
        ev.relatives.append(m.group(2).strip(" .,:;-"))
    for m in LABEL_REL_DEVA_RX.finditer(norm):
        ev.relatives.append(m.group(2).strip(" .,:;-।"))
    for m in INLINE_REL_RX.finditer(norm):
        marker = m.group(1).lower()
        after = m.group(2).strip()
        first = after.split()[0].lower().rstrip(".,;") if after else ""
        if "c/o" in marker and (first in CLINICAL_COMPLAINTS or re.match(r"^\d", after)):
            continue
        if "s/o" in marker and _is_clinical_so_context(norm, m.start(), after):
            continue
        if "w/o" in marker and _is_clinical_wo_context(after):
            continue
        ev.relatives.append(after)

    for m in ABHA_RX.finditer(norm):
        ev.abha.add(re.sub(r"\D", "", m.group(0)))
    for m in AADHAAR_MASKED_RX.finditer(norm):
        ev.aadhaar_last4.add(re.sub(r"\D", "", m.group(0))[-4:])
    for m in AADHAAR_RX.finditer(norm):
        d = re.sub(r"\D", "", m.group(0))
        if len(d) == 12:
            ev.aadhaar.add(d)
            ev.aadhaar_last4.add(d[-4:])
    for m in PAN_RX.finditer(norm):
        ev.pan.add(m.group(0).upper())
    for m in EMAIL_RX.finditer(norm):
        ev.emails.add(m.group(0).lower())
    for m in PHONE_RX.finditer(norm):
        p = normalize_phone(m.group(0))
        if p:
            ev.phones.add(p)
    for m in MRN_RX.finditer(norm):
        mn = normalize_mrn(m.group(0))
        if mn:
            ev.mrns.add(mn)

    for m in re.finditer(r"(?i)\b(?:DOB|Date\s+of\s+Birth)\s*[:\-]?\s*(\d{1,4}[/\-]\d{1,2}[/\-]\d{1,4})", norm):
        d = normalize_dob(m.group(1))
        if d:
            ev.dobs.add(d)

    for m in re.finditer(r"(?i)\b(?:Age(?:/Sex)?|Umar|उम्र|आयु)\s*[:ः\-]\s*(\d{1,3})\b", norm):
        age = int(m.group(1))
        if 0 <= age <= 120:
            ev.ages.append(age)
    for m in re.finditer(r"(?i)(?<!\d)(\d{1,3})\s*(?:Yrs?|Years?|Y)\s*/\s*([MF]|Male|Female)\b", norm):
        age = int(m.group(1))
        if 0 <= age <= 120:
            ev.ages.append(age)
        if not ev.gender:
            ev.gender = normalize_gender(m.group(2))
    if not ev.gender:
        gm = re.search(r"(?i)\b(?:Sex|Gender|Age/Sex)\s*[:\-]\s*(?:\d{1,3}\s*(?:Yrs?|Y)?\s*/\s*)?(M|F|Male|Female)\b", norm)
        if gm:
            ev.gender = normalize_gender(gm.group(1))

    for m in re.finditer(r"(?i)\b(?:distt?\.?|district|zila)\s*[:\-]?\s*([A-Za-z\u0900-\u0DFF][A-Za-z\u0900-\u0DFF\s]{1,24}?)(?=[,\-\n;]|$)", norm):
        dist = to_latin_lower(m.group(1))
        if dist and dist not in NON_NAME_WORDS:
            ev.districts.add(dist)
    for m in GRAM_RX.finditer(norm):
        v = to_latin_lower(m.group(1))
        if v and v not in NON_NAME_WORDS:
            ev.villages.add(v)

    # Multi-patient dump check (registers, lists, helpdesk summaries) -> never assign one patient ID!
    distinct_label_names.discard(())
    if len(distinct_label_names) >= 3 or len(ev.mrns) >= 4 or len(ev.phones) >= 4 or len(ev.aadhaar) >= 3:
        ev.multi_patient = True


def extract_evidence_from_field(ev: Evidence, key: str, value: object, parent_key: str = "") -> None:
    if value is None or isinstance(value, bool):
        return
    cat = classify_field(key, parent_key)
    if cat == "CLINICAL":
        if isinstance(value, str):
            ev.icd_codes.update(extract_icd_codes(value))
        return
    if not isinstance(value, (str, int, float)):
        return
    s = str(value).strip()
    if not s:
        return
    if cat == "NAME":
        for part in re.split(r"[()/|]+", s):
            if part.strip():
                ev.names.append(part.strip())
    elif cat == "RELATIVE":
        ev.relatives.append(s)
    elif cat == "ABHA":
        d = re.sub(r"\D", "", normalize_digits(s))
        if len(d) >= 12:
            ev.abha.add(d)
    elif cat == "AADHAAR":
        d = re.sub(r"\D", "", normalize_digits(s))
        if len(d) == 12:
            ev.aadhaar.add(d)
            ev.aadhaar_last4.add(d[-4:])
        elif len(d) == 4:
            ev.aadhaar_last4.add(d)
    elif cat == "PAN":
        pm = PAN_RX.search(s)
        if pm:
            ev.pan.add(pm.group(0).upper())
    elif cat == "PHONE":
        p = normalize_phone(s)
        if p:
            ev.phones.add(p)
    elif cat == "EMAIL":
        em = EMAIL_RX.search(s)
        if em:
            ev.emails.add(em.group(0).lower())
    elif cat == "MRN":
        mn = normalize_mrn(s)
        if mn:
            ev.mrns.add(mn)
    elif cat == "DOB":
        d = normalize_dob(s)
        if d:
            ev.dobs.add(d)
    elif cat == "AGE":
        m = re.search(r"\d{1,3}", normalize_digits(s))
        if m:
            age = int(m.group(0))
            if 0 <= age <= 120:
                ev.ages.append(age)
    elif cat == "GENDER":
        g = normalize_gender(s)
        if g and not ev.gender:
            ev.gender = g
    elif cat == "DISTRICT":
        d = to_latin_lower(s)
        if d and d not in NON_NAME_WORDS:
            ev.districts.add(d)
    elif cat == "VILLAGE":
        v = to_latin_lower(s)
        if v and v not in NON_NAME_WORDS:
            ev.villages.add(v)
    elif cat in ("ADDRESS", "UNKNOWN"):
        extract_evidence_from_text(ev, s)


# --------------------------------------------------------------------------- clustering with strict vetoes
def _names_compatible(sigs_a: set[tuple[str, ...]], sigs_b: set[tuple[str, ...]], first_a: str, first_b: str) -> bool:
    if not sigs_a or not sigs_b:
        return True
    if sigs_a & sigs_b:
        return True
    # Check token subset or strong fuzzy similarity on sorted phonetic signatures.
    for sa in sigs_a:
        for sb in sigs_b:
            set_a, set_b = set(sa), set(sb)
            if set_a and set_b and (set_a <= set_b or set_b <= set_a):
                return True
            if sa and sb and levenshtein_ratio(" ".join(sa), " ".join(sb)) >= 0.78:
                return True
    if first_a and first_b and levenshtein_ratio(first_a, first_b) >= 0.75:
        return True
    return False


def _cluster_conflict(a: Evidence, b: Evidence, strong_id_match: bool) -> bool:
    """Return True if merging a and b violates a hard identity invariant."""
    if a.dobs and b.dobs and not (a.dobs & b.dobs):
        return True
    if a.gender and b.gender and a.gender != b.gender:
        return True
    if strong_id_match:
        return False
    # Shared family phone / common name MUST veto twins, siblings, or parent-child!
    if a.names and b.names and not _names_compatible(a.name_sigs(), b.name_sigs(), a.primary_first(), b.primary_first()):
        return True
    # Homonym trap: conflicting phones AND conflicting MRNs must never merge.
    if (a.phones and b.phones and not (a.phones & b.phones)) and (a.mrns and b.mrns and not (a.mrns & b.mrns)):
        return True
    if a.ages and b.ages:
        if min(abs(x - y) for x in a.ages for y in b.ages) > 2:
            return True
    return False


class _ClusterState:
    def __init__(self, ev: Evidence):
        self.members = [ev]
        self.abha = set(ev.abha)
        self.aadhaar = set(ev.aadhaar)
        self.aadhaar_last4 = set(ev.aadhaar_last4)
        self.pan = set(ev.pan)
        self.phones = set(ev.phones)
        self.emails = set(ev.emails)
        self.mrns = set(ev.mrns)
        self.dobs = set(ev.dobs)
        self.ages = list(ev.ages)
        self.gender = ev.gender
        self.districts = set(ev.districts)
        self.villages = set(ev.villages)
        self.name_sigs = set(ev.name_sigs())
        self.firsts = {ev.primary_first()} if ev.primary_first() else set()
        self.rel_keys = set(ev.rel_keys())
        self.names_present = bool(ev.names)

    def as_evidence(self) -> Evidence:
        ev = Evidence(rec_id="", rel_path="", loc="")
        ev.abha = self.abha
        ev.aadhaar = self.aadhaar
        ev.aadhaar_last4 = self.aadhaar_last4
        ev.pan = self.pan
        ev.phones = self.phones
        ev.emails = self.emails
        ev.mrns = self.mrns
        ev.dobs = self.dobs
        ev.ages = self.ages
        ev.gender = self.gender
        ev.districts = self.districts
        ev.villages = self.villages
        ev.names = ["_"] if self.names_present else []
        return ev

    def merge(self, other: _ClusterState) -> None:
        self.members.extend(other.members)
        self.abha.update(other.abha)
        self.aadhaar.update(other.aadhaar)
        self.aadhaar_last4.update(other.aadhaar_last4)
        self.pan.update(other.pan)
        self.phones.update(other.phones)
        self.emails.update(other.emails)
        self.mrns.update(other.mrns)
        self.dobs.update(other.dobs)
        self.ages.extend(other.ages)
        if not self.gender:
            self.gender = other.gender
        self.districts.update(other.districts)
        self.villages.update(other.villages)
        self.name_sigs.update(other.name_sigs)
        self.firsts.update(other.firsts)
        self.rel_keys.update(other.rel_keys)
        self.names_present = self.names_present or other.names_present


def _clusters_compatible(ca: _ClusterState, cb: _ClusterState, strong_match: bool) -> bool:
    if ca.dobs and cb.dobs and not (ca.dobs & cb.dobs):
        return False
    if ca.gender and cb.gender and ca.gender != cb.gender:
        return False
    if strong_match:
        return True
    if ca.names_present and cb.names_present:
        fa = next(iter(ca.firsts), "")
        fb = next(iter(cb.firsts), "")
        if not _names_compatible(ca.name_sigs, cb.name_sigs, fa, fb):
            return False
    if (ca.phones and cb.phones and not (ca.phones & cb.phones)) and (
        ca.mrns and cb.mrns and not (ca.mrns & cb.mrns)
    ):
        return False
    if ca.ages and cb.ages and min(abs(x - y) for x in ca.ages for y in cb.ages) > 2:
        return False
    return True


def link_records(records: list[Evidence]) -> dict[str, str]:
    """Return mapping rec_id -> canonical deterministic cluster key for eligible records."""
    eligible = [r for r in records if not r.multi_patient and r.has_any_identity()]
    if not eligible:
        return {}

    parent = {r.rec_id: r.rec_id for r in eligible}
    clusters = {r.rec_id: _ClusterState(r) for r in eligible}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def try_union(id_a: str, id_b: str, strong_match: bool) -> bool:
        ra, rb = find(id_a), find(id_b)
        if ra == rb:
            return False
        ca, cb = clusters[ra], clusters[rb]
        if not _clusters_compatible(ca, cb, strong_match):
            return False
        # Deterministic union root choice
        if ra > rb:
            ra, rb = rb, ra
            ca, cb = cb, ca
        parent[rb] = ra
        ca.merge(cb)
        del clusters[rb]
        return True

    # Phase A: Block on exact strong IDs (ABHA, Aadhaar12, PAN, hospital-prefixed MRN).
    for attr in ("abha", "aadhaar", "pan", "mrns"):
        blocks: dict[str, list[str]] = defaultdict(list)
        for r in eligible:
            for val in getattr(r, attr):
                blocks[val].append(r.rec_id)
        is_govt_id = attr in ("abha", "aadhaar", "pan")
        for key in sorted(blocks):
            ids = sorted(set(blocks[key]))
            for i in range(1, len(ids)):
                try_union(ids[0], ids[i], strong_match=is_govt_id)

    # Phase B: Block on exact phone or email (subject to twin/shared-phone name veto!).
    for attr in ("phones", "emails"):
        blocks = defaultdict(list)
        for r in eligible:
            for val in getattr(r, attr):
                blocks[val].append(r.rec_id)
        for key in sorted(blocks):
            ids = sorted(set(blocks[key]))
            for i in range(len(ids)):
                for j in range(i + 1, len(ids)):
                    try_union(ids[i], ids[j], strong_match=False)

    # Phase C: Cross-script name signature + corroboration (relative / district+age / village+age / last4).
    name_blocks: dict[str, list[str]] = defaultdict(list)
    for r in eligible:
        for sig in r.name_sigs():
            if len(sig) >= 2:
                name_blocks[" ".join(sig)].append(r.rec_id)
            elif sig and (r.rel_keys() or r.districts or r.villages or r.aadhaar_last4):
                # Bare single token ONLY participates when corroborated.
                name_blocks[f"1:{sig[0]}"].append(r.rec_id)

    for key in sorted(name_blocks):
        ids = sorted(set(name_blocks[key]))
        if len(ids) < 2:
            continue
        is_single = key.startswith("1:")
        for i in range(len(ids)):
            for j in range(i + 1, len(ids)):
                ra, rb = find(ids[i]), find(ids[j])
                if ra == rb:
                    continue
                ca, cb = clusters[ra], clusters[rb]
                corroborated = False
                if ca.aadhaar_last4 and cb.aadhaar_last4 and (ca.aadhaar_last4 & cb.aadhaar_last4):
                    corroborated = True
                elif ca.rel_keys and cb.rel_keys and (ca.rel_keys & cb.rel_keys):
                    corroborated = True
                elif not is_single:
                    same_loc = bool((ca.districts & cb.districts) or (ca.villages & cb.villages))
                    close_age = bool(ca.ages and cb.ages and min(abs(x - y) for x in ca.ages for y in cb.ages) <= 1)
                    if same_loc and close_age:
                        corroborated = True
                if corroborated:
                    try_union(ra, rb, strong_match=False)

    # Build deterministic canonical anchor key per cluster.
    # Guarantee uniqueness: if two distinct clusters share a phone/email token (e.g., twins or family phone),
    # disambiguate with the cluster's smallest record ID so separate people NEVER get the same pseudonym!
    raw_anchors = {root: sorted(m.canonical_token() for m in cstate.members)[0] for root, cstate in sorted(clusters.items())}
    anchor_counts: dict[str, int] = defaultdict(int)
    for anc in raw_anchors.values():
        anchor_counts[anc] += 1

    result: dict[str, str] = {}
    for root, cstate in sorted(clusters.items()):
        anchor = raw_anchors[root]
        if anchor_counts[anchor] > 1:
            rec_key = sorted(f"{m.rel_path}|{m.loc}" for m in cstate.members)[0]
            anchor = f"{anchor}|cluster:{rec_key}"
        for m in cstate.members:
            result[m.rec_id] = anchor
    return result

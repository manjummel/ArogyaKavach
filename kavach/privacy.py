"""Quasi-identifier defenses: age banding, DOB suppression, date shifting, location & ICD-10 generalization."""

from __future__ import annotations

import datetime as dt
import re
from collections import Counter

from .policy import Policy
from .translit import normalize_digits

# --------------------------------------------------------------------------- ICD-10 chapters
_ICD_CHAPTERS: list[tuple[str, str, str, str]] = [
    ("A00", "B99", "A00-B99", "Certain infectious and parasitic diseases"),
    ("C00", "D49", "C00-D49", "Neoplasms"),
    ("D50", "D89", "D50-D89", "Diseases of the blood and immune mechanism"),
    ("E00", "E89", "E00-E89", "Endocrine, nutritional and metabolic diseases"),
    ("F01", "F99", "F01-F99", "Mental and behavioural disorders"),
    ("G00", "G99", "G00-G99", "Diseases of the nervous system"),
    ("H00", "H59", "H00-H59", "Diseases of the eye and adnexa"),
    ("H60", "H95", "H60-H95", "Diseases of the ear and mastoid process"),
    ("I00", "I99", "I00-I99", "Diseases of the circulatory system"),
    ("J00", "J99", "J00-J99", "Diseases of the respiratory system"),
    ("K00", "K95", "K00-K95", "Diseases of the digestive system"),
    ("L00", "L99", "L00-L99", "Diseases of the skin and subcutaneous tissue"),
    ("M00", "M99", "M00-M99", "Diseases of the musculoskeletal system"),
    ("N00", "N99", "N00-N99", "Diseases of the genitourinary system"),
    ("O00", "O9A", "O00-O99", "Pregnancy, childbirth and the puerperium"),
    ("P00", "P96", "P00-P96", "Certain conditions in the perinatal period"),
    ("Q00", "Q99", "Q00-Q99", "Congenital malformations"),
    ("R00", "R99", "R00-R99", "Symptoms, signs and abnormal clinical findings"),
    ("S00", "T88", "S00-T88", "Injury, poisoning and external causes"),
    ("V00", "Y99", "V00-Y99", "External causes of morbidity"),
    ("Z00", "Z99", "Z00-Z99", "Factors influencing health status"),
]

ICD_RX = re.compile(r"(?<![A-Za-z0-9\-/])([A-TV-Z]\d{2}(?:\.\d{1,2})?)(?![A-Za-z0-9\-/])")


def icd_chapter(code: str) -> tuple[str, str]:
    base = code.upper().split(".", 1)[0]
    for lo, hi, chap_code, chap_name in _ICD_CHAPTERS:
        if lo <= base <= hi:
            return chap_code, chap_name
    return "ICD-10", "Other clinical condition"


def extract_icd_codes(text: str) -> set[str]:
    return {m.upper() for m in ICD_RX.findall(text)}


def generalize_rare_icd_text(
    text: str,
    rare_codes: set[str],
    rare_displays: dict[str, str] | None = None,
    stats: Counter | None = None,
) -> str:
    """Replace rare ICD-10 codes (seen in <= N patients) with their broader chapter."""
    if not text or not rare_codes:
        return text

    out = text
    hits = 0

    def _repl(m: re.Match) -> str:
        nonlocal hits
        code = m.group(1)
        if code.upper() in rare_codes:
            hits += 1
            chap_code, chap_name = icd_chapter(code)
            return f"{chap_code} ({chap_name})"
        return m.group(0)

    out = ICD_RX.sub(_repl, out)
    if rare_displays:
        for code, disp in rare_displays.items():
            if code.upper() in rare_codes and disp and len(disp) >= 4:
                chap_code, chap_name = icd_chapter(code)
                rx = re.compile(re.escape(disp), re.IGNORECASE)
                if rx.search(out):
                    out = rx.sub(chap_name, out)
                    hits += 1
    if stats is not None and hits:
        stats["RARE_CONDITION"] += hits
    return out


# --------------------------------------------------------------------------- age banding & DOB suppression
def format_age_band(age: int, policy: Policy) -> str:
    """Return a band that strictly contains `age`, top-coded at policy.age_top_code."""
    if age < 0:
        age = 0
    if age >= policy.age_top_code:
        return f"{policy.age_top_code}+"
    width = max(1, policy.age_band_years)
    lo = (age // width) * width
    hi = min(policy.age_top_code - 1, lo + width - 1)
    return f"{lo}-{hi}"


_DOB_LINE_RX = re.compile(
    r"(?i)(\b(?:DOB|D\.O\.B\.?|Date\s+of\s+Birth|Birth\s*Date|जन्म\s*तिथि)\s*[:ः\-]?\s*)"
    r"(\d{1,4}[/\-.]\d{1,2}[/\-.]\d{1,4}|\d{1,2}\s+[A-Za-z]{3,9}\s+\d{2,4})"
)
_AGE_LABEL_RX = re.compile(
    r"(?i)(\b(?:Age(?:/Sex)?|Umar|उम्र|आयु)\s*[:ः\-]\s*)(\d{1,3})(\s*(?:Yrs?|Years?|Y|वर्ष)?)"
)
_AGE_INLINE_RX = re.compile(
    r"(?i)(?<![\d\-])(\d{1,3})(\s*(?:Yrs?|Years?|Y|वर्ष)\s*/\s*(?:[MF]|Male|Female|पुरुष|महिला)\b)"
)


def suppress_dob_and_band_age(text: str, policy: Policy, stats: Counter | None = None) -> tuple[str, int]:
    """Suppress DOB (or keep year only if policy.dob == 'year') and generalize explicit ages."""
    out = normalize_digits(text)
    gen_count = 0

    def _dob_repl(m: re.Match) -> str:
        nonlocal gen_count
        gen_count += 1
        if stats is not None:
            stats["DOB"] += 1
        if policy.dob == "year":
            ym = re.search(r"\b((?:19|20)\d{2})\b", m.group(2))
            return f"{m.group(1)}{ym.group(1)}" if ym else f"{m.group(1)}[DOB]"
        return f"{m.group(1)}[DOB]"

    out = _DOB_LINE_RX.sub(_dob_repl, out)

    def _age_repl(m: re.Match) -> str:
        nonlocal gen_count
        age = int(m.group(2))
        if 0 <= age <= 120:
            gen_count += 1
            if stats is not None:
                stats["AGE_BAND"] += 1
            return f"{m.group(1)}{format_age_band(age, policy)}{m.group(3)}"
        return m.group(0)

    out = _AGE_LABEL_RX.sub(_age_repl, out)
    out = _AGE_INLINE_RX.sub(
        lambda m: (
            f"{format_age_band(int(m.group(1)), policy)}{m.group(2)}"
            if 0 <= int(m.group(1)) <= 120
            else m.group(0)
        ),
        out,
    )
    return out, gen_count


# --------------------------------------------------------------------------- format-preserving date shifting
_ISO_DATE_RX = re.compile(r"(?<!\d)(\d{4})-(\d{2})-(\d{2})(?![\d])")
_SLASH_DATE_RX = re.compile(r"(?<!\d)(\d{1,2})([/\-])(\d{1,2})\2(\d{2}|\d{4})(?!\d)")
_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
_MON_DATE_RX = re.compile(
    r"(?i)(?<!\d)(\d{1,2})(?:st|nd|rd|th)?([\s\-])(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\2(\d{2}|\d{4})(?!\d)"
)
_ORD_MON_NOYEAR_RX = re.compile(
    r"(?i)(?<!\d)(\d{1,2})(st|nd|rd|th)?[ \t]+(January|February|March|April|May|June|July|August|September|October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)\b(?![ \t\-]+\d{2,4})"
)


def _expand_year(yr_str: str) -> int:
    yr = int(yr_str)
    if len(yr_str) == 2:
        return 2000 + yr if yr <= 49 else 1900 + yr
    return yr


def _ordinal_suffix(day: int) -> str:
    if 11 <= (day % 100) <= 13:
        return "th"
    return {1: "st", 2: "nd", 3: "rd"}.get(day % 10, "th")


def _safe_date(year: int, month: int, day: int) -> dt.date | None:
    if not (1900 <= year <= 2100 and 1 <= month <= 12 and 1 <= day <= 31):
        return None
    try:
        return dt.date(year, month, day)
    except ValueError:
        return None


def shift_dates_in_text(text: str, offset_days: int) -> str:
    """Shift every recognizable calendar date in `text` (incl. DD/MM/YY & '14th March') by the exact same offset."""
    if not text or offset_days == 0:
        return text
    delta = dt.timedelta(days=offset_days)

    # Detect an anchor year from any full-year date present in the text before shifting.
    anchor_year: int | None = None
    ym_iso = _ISO_DATE_RX.search(text)
    if ym_iso:
        anchor_year = int(ym_iso.group(1))
    if anchor_year is None:
        ym_mon = _MON_DATE_RX.search(text)
        if ym_mon:
            anchor_year = _expand_year(ym_mon.group(4))
    if anchor_year is None:
        ym_sl = _SLASH_DATE_RX.search(text)
        if ym_sl:
            anchor_year = _expand_year(ym_sl.group(4))

    def _iso_repl(m: re.Match) -> str:
        d = _safe_date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if not d:
            return m.group(0)
        nd = d + delta
        return f"{nd.year:04d}-{nd.month:02d}-{nd.day:02d}"

    def _slash_repl(m: re.Match) -> str:
        a_str, sep, b_str, yr_str = m.group(1), m.group(2), m.group(3), m.group(4)
        a, b, yr = int(a_str), int(b_str), _expand_year(yr_str)
        # Skip blood-pressure / non-date ratios (already excluded by requiring 2nd separator).
        if b > 12 and a <= 12:
            d = _safe_date(yr, a, b)
            if not d:
                return m.group(0)
            nd = d + delta
            yr_out = f"{nd.year % 100:02d}" if len(yr_str) == 2 else f"{nd.year:04d}"
            return f"{nd.month:02d}{sep}{nd.day:02d}{sep}{yr_out}"
        d = _safe_date(yr, b, a)
        if not d:
            return m.group(0)
        nd = d + delta
        yr_out = f"{nd.year % 100:02d}" if len(yr_str) == 2 else f"{nd.year:04d}"
        return f"{nd.day:02d}{sep}{nd.month:02d}{sep}{yr_out}"

    def _mon_repl(m: re.Match) -> str:
        day, sep, mon_str, yr_str = int(m.group(1)), m.group(2), m.group(3).lower()[:3], m.group(4)
        d = _safe_date(_expand_year(yr_str), _MONTHS[mon_str], day)
        if not d:
            return m.group(0)
        nd = d + delta
        yr_out = f"{nd.year % 100:02d}" if len(yr_str) == 2 else f"{nd.year:04d}"
        return f"{nd.day:02d}{sep}{_MONTH_NAMES[nd.month - 1]}{sep}{yr_out}"

    def _ord_repl(m: re.Match) -> str:
        if anchor_year is None:
            return m.group(0)
        day = int(m.group(1))
        suf = m.group(2)
        mon_full = m.group(3)
        mon_key = mon_full.lower()[:3]
        if mon_key not in _MONTHS:
            return m.group(0)
        d = _safe_date(anchor_year, _MONTHS[mon_key], day)
        if not d:
            return m.group(0)
        nd = d + delta
        out_suf = _ordinal_suffix(nd.day) if suf else ""
        mon_out = _MONTH_NAMES[nd.month - 1]
        if len(mon_full) > 4:
            full_names = [
                "January", "February", "March", "April", "May", "June",
                "July", "August", "September", "October", "November", "December",
            ]
            mon_out = full_names[nd.month - 1]
        return f"{nd.day}{out_suf} {mon_out}"

    # Shift yearless "14th March" FIRST using the original unshifted anchor year,
    # using a temporary sentinel so _MON_DATE_RX does not double-shift it.
    sentinels: dict[str, str] = {}

    def _ord_protect(m: re.Match) -> str:
        res = _ord_repl(m)
        if res == m.group(0):
            return res
        key = f"\x00DT{len(sentinels)}\x00"
        sentinels[key] = res
        return key

    out = _ORD_MON_NOYEAR_RX.sub(_ord_protect, text) if anchor_year is not None else text
    out = _ISO_DATE_RX.sub(_iso_repl, out)
    out = _SLASH_DATE_RX.sub(_slash_repl, out)
    out = _MON_DATE_RX.sub(_mon_repl, out)
    for k, v in sentinels.items():
        out = out.replace(k, v)
    return out


def generalize_pin_value(raw: str) -> str:
    digits = re.sub(r"\D", "", normalize_digits(str(raw)))
    if len(digits) == 6 and digits[0] in "12345678":
        return f"{digits[:3]}***"
    return "[PIN]"


def generalize_address_value(raw: str, policy: Policy, district_hint: str = "") -> str:
    """Reduce a full address down to district (and optional 3-digit PIN prefix)."""
    s = normalize_digits(str(raw)).strip()
    if not s:
        return s
    dist_m = re.search(r"(?i)\b(?:distt?\.?|district|zila)\s*[:\-]?\s*([A-Za-z\u0900-\u097F][A-Za-z\u0900-\u097F\s]{1,25}?)(?=[,\-\n;]|$)", s)
    pin_m = re.search(r"\b([1-8]\d{5})\b", s)
    parts = []
    if dist_m:
        parts.append(f"Distt. {dist_m.group(1).strip()}")
    elif district_hint:
        parts.append(district_hint.strip())
    if pin_m:
        parts.append(f"{pin_m.group(1)[:3]}***")
    if parts:
        return ", ".join(parts)
    if policy.keep_tehsil:
        return "[LOCALITY]"
    return "[ADDRESS]"


def compute_k_anonymity_summary(cluster_qi: dict[str, tuple[str, str, str]], min_k: int) -> dict:
    """Compute screening k-anonymity stats on (age_band, gender, district) across clusters."""
    complete = [qi for qi in cluster_qi.values() if all(qi)]
    if not complete:
        return {"clusters_checked": 0, "min_group_size": min_k, "min_observed_k": 0, "below_k_clusters": 0}
    counts = Counter(complete)
    below = sum(v for v in counts.values() if v < min_k)
    return {
        "clusters_checked": len(complete),
        "distinct_qi_groups": len(counts),
        "min_group_size": min_k,
        "min_observed_k": min(counts.values()),
        "below_k_clusters": below,
    }

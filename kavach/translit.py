"""Devanagari-to-Latin transliteration, digit normalization, and phonetic name folding."""

from __future__ import annotations

import re
import unicodedata

# Indic & Arabic-Indic digits -> ASCII digits (Devanagari, Bengali, Gurmukhi, Gujarati, Odia, Tamil, Telugu, Kannada, Malayalam, Arabic-Indic)
_DIGIT_ZERO_BASES = (
    0x0966,  # Devanagari ०-९
    0x09E6,  # Bengali ০-৯
    0x0A66,  # Gurmukhi ੦-੯
    0x0AE6,  # Gujarati ૦-૯
    0x0B66,  # Odia ୦-୯
    0x0BE6,  # Tamil ௦-௯
    0x0C66,  # Telugu ౦-౯
    0x0CE6,  # Kannada ೦-೯
    0x0D66,  # Malayalam ൦-൯
    0x0660,  # Arabic-Indic ٠-٩
    0x06F0,  # Extended Arabic-Indic ۰-۹
)
_DEVA_DIGITS = str.maketrans({
    base + d: ord("0") + d
    for base in _DIGIT_ZERO_BASES
    for d in range(10)
})
# Invisible obfuscation chars (soft hyphens, zero-width spaces, directional controls, BOM).
# Intentionally preserves ZWNJ (U+200C) and ZWJ (U+200D) used legitimately in Indic scripts.
_INVISIBLE_RX = re.compile(r"[\u00ad\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\ufeff]")

# Nukta precomposed / combined normalizations
_NUKTA_MAP = {
    "\u0958": "क",  # क़
    "\u0959": "ख",  # ख़
    "\u095a": "ग",  # ग़
    "\u095b": "ज",  # ज़
    "\u095c": "ड",  # ड़
    "\u095d": "ढ",  # ढ़
    "\u095e": "फ",  # फ़
    "\u095f": "य",  # य़
}

_INDEPENDENT_VOWELS = {
    "अ": "a", "आ": "aa", "इ": "i", "ई": "i", "उ": "u", "ऊ": "u",
    "ऋ": "ri", "ए": "e", "ऐ": "ai", "ओ": "o", "औ": "au", "ऑ": "o", "ऍ": "e",
}

_MATRAS = {
    "ा": "a", "ि": "i", "ी": "i", "ु": "u", "ू": "u", "ृ": "ri",
    "े": "e", "ै": "ai", "ो": "o", "ौ": "au", "ॉ": "o", "ॅ": "e",
}

_CONSONANTS = {
    "क": "k", "ख": "kh", "ग": "g", "घ": "gh", "ङ": "n",
    "च": "ch", "छ": "chh", "ज": "j", "झ": "jh", "ञ": "n",
    "ट": "t", "ठ": "th", "ड": "d", "ढ": "dh", "ण": "n",
    "त": "t", "थ": "th", "द": "d", "ध": "dh", "न": "n",
    "प": "p", "फ": "ph", "ब": "b", "भ": "bh", "म": "m",
    "य": "y", "र": "r", "ल": "l", "ळ": "l", "व": "v",
    "श": "sh", "ष": "sh", "स": "s", "ह": "h",
}

_NASALS = {"ं", "ँ"}
_HALANT = "्"
_NUKTA = "़"

_DEVANAGARI_RX = re.compile(r"[\u0900-\u097F]")
_INDIC_RX = re.compile(r"[\u0900-\u0DFF]")

# Common honorifics, titles, and filler prefixes stripped during linkage comparison.
_HONORIFICS = {
    "mr", "mrs", "ms", "miss", "shri", "smt", "kumari", "km", "master",
    "ji", "sahab", "saheb", "saab", "bhai", "didi", "behenji", "bahanji",
    "devi", "babu", "pt", "patient", "mareez", "rogi",
    "मोहम्मद", "श्रीमती", "श्री", "सुश्री", "जी", "साहब", "भाई", "दीदी",
}

_PREFIX_CANON = {
    "md": "mohammad",
    "mohd": "mohammad",
    "muhammad": "mohammad",
    "mohammed": "mohammad",
    "mohamad": "mohammad",
    "mahammad": "mohammad",
    "muhammed": "mohammad",
    "mhd": "mohammad",
    "syed": "saiyad",
    "sayed": "saiyad",
    "sk": "sheikh",
    "shaikh": "sheikh",
    "km": "kumari",
}

# Phonetic folding replacements (order matters).
_PHONETIC_RULES = [
    (re.compile(r"ph"), "f"),
    (re.compile(r"bh"), "b"),
    (re.compile(r"gh"), "g"),
    (re.compile(r"kh"), "k"),
    (re.compile(r"dh"), "d"),
    (re.compile(r"th"), "t"),
    (re.compile(r"chh"), "c"),
    (re.compile(r"ch"), "c"),
    (re.compile(r"sh"), "s"),
    (re.compile(r"jh"), "j"),
    (re.compile(r"z"), "j"),
    (re.compile(r"w"), "v"),
    (re.compile(r"q"), "k"),
    (re.compile(r"ee"), "i"),
    (re.compile(r"oo"), "u"),
    (re.compile(r"aa"), "a"),
    (re.compile(r"(.)\1+"), r"\1"),
]


def normalize_digits(text: str) -> str:
    """Convert Devanagari, Indic, and Arabic-Indic digits to ASCII digits."""
    return text.translate(_DEVA_DIGITS)


def strip_invisible(text: str) -> str:
    """Remove zero-width / directional / soft-hyphen obfuscation characters."""
    return _INVISIBLE_RX.sub("", text)


def has_devanagari(text: str) -> bool:
    return bool(_DEVANAGARI_RX.search(text))


def has_indic(text: str) -> bool:
    return bool(_INDIC_RX.search(text))


def devanagari_to_latin(text: str) -> str:
    """Lightweight offline Devanagari-to-Latin transliteration for name/place matching."""
    text = normalize_digits(unicodedata.normalize("NFKC", text))
    for k, v in _NUKTA_MAP.items():
        text = text.replace(k, v)

    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch in _INDEPENDENT_VOWELS:
            out.append(_INDEPENDENT_VOWELS[ch])
            i += 1
        elif ch in _CONSONANTS:
            base = _CONSONANTS[ch]
            nxt = text[i + 1] if i + 1 < n else ""
            if nxt == _NUKTA:
                # Approximate nukta consonant variants (e.g. फ़ -> f, ज़ -> z)
                base = {"ph": "f", "j": "z", "k": "k", "g": "g", "d": "r"}.get(base, base)
                i += 1
                nxt = text[i + 1] if i + 1 < n else ""

            if nxt == _HALANT:
                out.append(base)
                i += 2
            elif nxt in _MATRAS:
                out.append(base + _MATRAS[nxt])
                i += 2
            else:
                # Suppress inherent trailing schwa at word boundaries (Hindi convention).
                at_end = (i + 1 >= n) or (not _DEVANAGARI_RX.match(nxt))
                out.append(base if at_end else base + "a")
                i += 1
        elif ch in _MATRAS:
            out.append(_MATRAS[ch])
            i += 1
        elif ch in _NASALS:
            out.append("n")
            i += 1
        elif ch in (_HALANT, _NUKTA, "ः"):
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def to_latin_lower(text: str) -> str:
    """Convert any English/Hindi/Hinglish string into normalized lowercase Latin."""
    norm = normalize_digits(unicodedata.normalize("NFKC", text))
    if has_devanagari(norm):
        norm = devanagari_to_latin(norm)
    norm = norm.lower()
    norm = re.sub(r"[.\-_'’`]+", " ", norm)
    return re.sub(r"\s+", " ", norm).strip()


def normalize_name_tokens(raw_name: str) -> list[str]:
    """Return canonical lowercase Latin name tokens (honorifics removed, variants unified)."""
    if not raw_name:
        return []
    latin = to_latin_lower(raw_name)
    tokens: list[str] = []
    for tok in latin.split():
        clean = re.sub(r"[^a-z]", "", tok)
        if not clean:
            continue
        if clean in _HONORIFICS and clean != "मोहम्मद":
            continue
        clean = _PREFIX_CANON.get(clean, clean)
        tokens.append(clean)
    return tokens


def phonetic_key(token: str) -> str:
    """Fold an Indian name token into a rough phonetic skeleton for cross-script matching."""
    t = re.sub(r"[^a-z]", "", to_latin_lower(token))
    t = _PREFIX_CANON.get(t, t)
    if len(t) <= 1:
        return t
    for rx, rep in _PHONETIC_RULES:
        t = rx.sub(rep, t)
    # Remove medial vowels after the first char to equate spelling variants (Arif ~ Aref, Hareesh ~ Harish).
    if len(t) > 2:
        t = t[0] + re.sub(r"[aeiou]", "", t[1:])
    return t


def name_signature(raw_name: str) -> tuple[str, ...]:
    """Sorted tuple of phonetic tokens (handles surname-first order like 'Arif Mohammad')."""
    toks = normalize_name_tokens(raw_name)
    sigs = [phonetic_key(t) for t in toks if len(t) >= 2]
    return tuple(sorted(set(sigs)))


def first_name_phonetic(raw_name: str) -> str:
    """Phonetic key of the first substantive name token (used for twin/shared-phone vetoes)."""
    toks = [t for t in normalize_name_tokens(raw_name) if len(t) >= 2]
    if not toks:
        return ""
    return phonetic_key(toks[0])


def levenshtein_ratio(a: str, b: str) -> float:
    """Normalized edit similarity in [0.0, 1.0] using stdlib only."""
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    if len(a) > len(b):
        a, b = b, a
    prev = list(range(len(a) + 1))
    for j, cb in enumerate(b, 1):
        curr = [j] + [0] * len(a)
        for i, ca in enumerate(a, 1):
            cost = 0 if ca == cb else 1
            curr[i] = min(prev[i] + 1, curr[i - 1] + 1, prev[i - 1] + cost)
        prev = curr
    return 1.0 - (prev[-1] / max(len(a), len(b)))

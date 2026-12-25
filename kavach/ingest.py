"""Safe multi-format, multi-encoding ingestion with security quarantine checks."""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

SUPPORTED_EXTS = {".csv", ".tsv", ".json", ".jsonl", ".txt"}

_MALWARE_RX = re.compile(
    rb"X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR|EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
    re.IGNORECASE,
)

_KEY_FILE_EXTS = {".key", ".pem", ".p12", ".pfx", ".jks", ".aesgcm", ".enc", ".gpg", ".kdbx"}
_KEY_MATERIAL_RX = re.compile(
    rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
    rb"|(?i:\b(?:aes|enc|encryption|private|secret|master|session|data)[_ -]?"
    rb"(?:key|nonce|iv|secret)(?:[_ -]?(?:hex|b64|base64))?\b\s*[=:]\s*[\"']?[0-9a-fA-F+/=]{24,})"
)

_BINARY_MAGIC = (
    (b"%PDF-", "unsupported_format"),
    (b"\x89PNG\r\n\x1a\n", "unsupported_format"),
    (b"\xff\xd8\xff", "unsupported_format"),
    (b"GIF87a", "unsupported_format"),
    (b"GIF89a", "unsupported_format"),
    (b"PK\x03\x04", "unsupported_format"),
    (b"\x7fELF", "unsupported_format"),
    (b"MZ", "unsupported_format"),
    (b"SQLite format 3\x00", "unsupported_format"),
)


class QuarantineError(Exception):
    """Raised when a file must be quarantined rather than sanitized."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class LoadedDoc:
    rel_path: str
    sha256: str
    fmt: str  # csv | tsv | json | jsonl | fhir | txt
    encoding: str
    delimiter: str = ","
    text: str = ""
    rows: list[list[str]] = field(default_factory=list)
    data: object = None
    jsonl_items: list[object] = field(default_factory=list)


def _has_binary_magic(raw: bytes) -> str | None:
    head = raw[:32]
    for magic, reason in _BINARY_MAGIC:
        if head.startswith(magic):
            return reason
    return None


def _looks_like_utf16_no_bom(raw: bytes) -> str | None:
    sample = raw[:400]
    if len(sample) < 4 or len(sample) % 2 != 0:
        return None
    even_nulls = sum(1 for b in sample[0::2] if b == 0)
    odd_nulls = sum(1 for b in sample[1::2] if b == 0)
    half = len(sample) // 2
    if odd_nulls > half * 0.6 and even_nulls < half * 0.15:
        return "utf-16-le"
    if even_nulls > half * 0.6 and odd_nulls < half * 0.15:
        return "utf-16-be"
    return None


def decode_bytes(raw: bytes) -> tuple[str, str]:
    """Decode bytes strictly or raise QuarantineError('undecodable_text')."""
    if not raw:
        raise QuarantineError("empty_file")

    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw[3:].decode("utf-8", errors="strict"), "utf-8-sig"
        except UnicodeDecodeError:
            raise QuarantineError("undecodable_text")

    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16", errors="strict"), "utf-16"
        except UnicodeDecodeError:
            raise QuarantineError("undecodable_text")

    u16 = _looks_like_utf16_no_bom(raw)
    if u16:
        try:
            return raw.decode(u16, errors="strict"), u16
        except UnicodeDecodeError:
            raise QuarantineError("undecodable_text")

    if b"\x00" in raw[:4096]:
        raise QuarantineError("binary_content")

    # Try strict UTF-8 first.
    try:
        return raw.decode("utf-8", errors="strict"), "utf-8"
    except UnicodeDecodeError:
        pass

    # Fallback: legacy Windows-1252 (only accept if mostly printable text without excessive control chars).
    try:
        text = raw.decode("cp1252", errors="strict")
    except UnicodeDecodeError:
        raise QuarantineError("undecodable_text")

    bad_ctrl = sum(1 for ch in text[:2000] if ord(ch) < 32 and ch not in "\t\r\n")
    non_print = sum(1 for ch in text[:2000] if 0x80 <= ord(ch) <= 0x9F)
    if bad_ctrl > 0 or non_print > max(2, len(text[:2000]) * 0.02):
        raise QuarantineError("undecodable_text")
    return text, "cp1252"


def _json_depth(obj: object, limit: int) -> int:
    """Iterative depth check so deeply nested JSON cannot hit RecursionError."""
    stack = [(obj, 1)]
    max_seen = 0
    while stack:
        node, depth = stack.pop()
        if depth > max_seen:
            max_seen = depth
        if max_seen > limit:
            return max_seen
        if isinstance(node, dict):
            for v in node.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
    return max_seen


def _detect_delimiter(text: str, default: str) -> str:
    sample = "\n".join(text.splitlines()[:10])
    if not sample.strip():
        return default
    counts = {d: sample.count(d) for d in ("\t", ",", ";", "|")}
    # Prefer the file's extension delimiter when tied or dominant.
    if default == "\t" and counts["\t"] > 0:
        return "\t"
    best = max(counts, key=lambda d: counts[d])
    if counts[best] >= max(2, counts[default] * 2) and best in ("\t", ",", ";", "|"):
        return best
    return default


def _check_depth_raw_json(text: str, max_depth: int) -> None:
    """Fast bracket-depth scan before calling json.loads() on untrusted JSON."""
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise QuarantineError("excessive_nesting")
        elif ch in "}]":
            depth -= 1


def _parse_json_or_jsonl(text: str, ext: str, max_depth: int) -> tuple[str, object, list[object]]:
    stripped = text.strip()
    if ext == ".jsonl":
        items = []
        for line in stripped.splitlines():
            if not line.strip():
                continue
            _check_depth_raw_json(line, max_depth)
            try:
                items.append(json.loads(line))
            except (json.JSONDecodeError, RecursionError):
                raise QuarantineError("json_parse_error")
        if not items:
            raise QuarantineError("empty_file")
        return "jsonl", None, items

    _check_depth_raw_json(stripped, max_depth)
    try:
        data = json.loads(stripped)
    except RecursionError:
        raise QuarantineError("excessive_nesting")
    except json.JSONDecodeError:
        # Handle JSONL stored in a .json file if every non-empty line is valid JSON.
        lines = [ln for ln in stripped.splitlines() if ln.strip()]
        if len(lines) >= 2:
            items = []
            try:
                for ln in lines:
                    _check_depth_raw_json(ln, max_depth)
                    items.append(json.loads(ln))
                return "jsonl", None, items
            except (json.JSONDecodeError, RecursionError):
                pass
        raise QuarantineError("json_parse_error")

    if _json_depth(data, max_depth) > max_depth:
        raise QuarantineError("excessive_nesting")

    if isinstance(data, dict) and data.get("resourceType") in (
        "Bundle", "Patient", "Encounter", "Observation", "Condition",
        "DiagnosticReport", "MedicationRequest", "Procedure",
    ):
        return "fhir", data, []
    return "json", data, []


def load_document(path: Path, inp_root: Path, max_bytes: int, max_depth: int) -> LoadedDoc:
    """Validate security invariants, decode, and parse one input file."""
    rel = path.relative_to(inp_root).as_posix()

    # Check symlink on file itself or any parent dir within input root.
    rel_parts = path.relative_to(inp_root)
    cur = inp_root
    for part in rel_parts.parts:
        cur = cur / part
        if cur.is_symlink():
            raise QuarantineError("symlink")

    try:
        size = path.stat().st_size
    except OSError:
        raise QuarantineError("unreadable_file")

    if size == 0:
        raise QuarantineError("empty_file")
    if size > max_bytes:
        raise QuarantineError("file_too_large")

    ext = path.suffix.lower()
    if ext in _KEY_FILE_EXTS:
        raise QuarantineError("key_material")

    raw = path.read_bytes()
    import hashlib

    sha = hashlib.sha256(raw).hexdigest()

    if _MALWARE_RX.search(raw):
        raise QuarantineError("malware_signature")

    if _KEY_MATERIAL_RX.search(raw):
        raise QuarantineError("key_material")

    magic_reason = _has_binary_magic(raw)
    if magic_reason:
        raise QuarantineError(magic_reason)

    if ext not in SUPPORTED_EXTS:
        raise QuarantineError("unsupported_format")

    text, encoding = decode_bytes(raw)
    if not text.strip():
        raise QuarantineError("empty_file")

    # Reject XML masquerading as .txt/.csv.
    lstrip = text.lstrip()
    if ext == ".xml" or lstrip.startswith("<?xml"):
        raise QuarantineError("unsupported_format")

    if ext in (".csv", ".tsv"):
        # Catch JSON masquerading with a .csv/.tsv extension so it is sanitized cleanly (or quarantined).
        if lstrip.startswith(("{", "[")):
            try:
                fmt, data, items = _parse_json_or_jsonl(text, ".json", max_depth)
                return LoadedDoc(
                    rel_path=rel,
                    sha256=sha,
                    fmt=fmt,
                    encoding=encoding,
                    text=text,
                    data=data,
                    jsonl_items=items,
                )
            except QuarantineError:
                raise QuarantineError("mislabeled_format")

        delim = _detect_delimiter(text, "\t" if ext == ".tsv" else ",")
        try:
            rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=delim))
        except csv.Error:
            raise QuarantineError("csv_parse_error")
        if not rows or not any(any(c.strip() for c in r) for r in rows):
            raise QuarantineError("empty_csv")
        return LoadedDoc(
            rel_path=rel,
            sha256=sha,
            fmt="tsv" if delim == "\t" else "csv",
            encoding=encoding,
            delimiter=delim,
            text=text,
            rows=rows,
        )

    if ext in (".json", ".jsonl"):
        fmt, data, items = _parse_json_or_jsonl(text, ext, max_depth)
        return LoadedDoc(
            rel_path=rel,
            sha256=sha,
            fmt=fmt,
            encoding=encoding,
            text=text,
            data=data,
            jsonl_items=items,
        )

    return LoadedDoc(
        rel_path=rel,
        sha256=sha,
        fmt="txt",
        encoding=encoding,
        text=text,
    )

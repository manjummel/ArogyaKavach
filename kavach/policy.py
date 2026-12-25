"""Policy parsing, keyed HMAC crypto primitives, and cross-platform RSS measurement."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import sys
from dataclasses import dataclass
from pathlib import Path

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "policy.yaml"


@dataclass(frozen=True)
class Policy:
    age_band_years: int = 20
    age_top_code: int = 80
    date_shift_max_days: int = 180
    dob: str = "suppress"
    keep_tehsil: bool = False
    rare_condition_max_patients: int = 3
    min_group_size: int = 5
    max_nesting_depth: int = 64
    max_file_bytes: int = 52_428_800


def _parse_scalar(raw: str):
    low = raw.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if raw.lstrip("-").isdigit():
        return int(raw)
    return raw.strip("\"'")


def load_policy(path: Path | None = None) -> Policy:
    """Load simple `key: value` rules from policy.yaml without external YAML deps."""
    target = path or _DEFAULT_POLICY_PATH
    values: dict = {}
    if target.is_file():
        for line in target.read_text(encoding="utf-8").splitlines():
            clean = line.split("#", 1)[0].strip()
            if ":" not in clean:
                continue
            key, val = (part.strip() for part in clean.split(":", 1))
            if key in Policy.__dataclass_fields__:
                values[key] = _parse_scalar(val)
    return Policy(**values)


def read_secret() -> bytes:
    """Read RAKSHA_SECRET from environment. Never print, log, or write the returned value."""
    raw = os.environ.get("RAKSHA_SECRET", "")
    if not raw:
        raise ValueError("RAKSHA_SECRET environment variable is not set")
    return raw.encode("utf-8")


def _hmac_bytes(secret: bytes, purpose: str, identity: str) -> bytes:
    msg = f"{purpose}\x1f{identity}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).digest()


def make_pseudonym(secret: bytes, cluster_key: str) -> str:
    """Generate a deterministic, non-reversible Crockford-base32 pseudonym (PSN-XXXXXXXX)."""
    digest = _hmac_bytes(secret, "psn", cluster_key)
    value = int.from_bytes(digest[:6], "big")
    chars = "".join(_CROCKFORD[(value >> (5 * i)) & 31] for i in range(8))
    return f"PSN-{chars}"


def make_date_shift_days(secret: bytes, cluster_key: str, max_days: int = 180) -> int:
    """Deterministic per-patient day shift in [-max_days, +max_days], guaranteed non-zero."""
    span = max(1, int(max_days))
    digest = _hmac_bytes(secret, "date-shift", cluster_key)
    offset = int.from_bytes(digest[:4], "big") % (2 * span) - span
    return offset if offset != 0 else 1


def peak_rss_mb() -> float:
    """Measure process peak RSS memory in MB using stdlib only (Linux/macOS/Windows)."""
    try:
        import resource  # type: ignore

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        # macOS reports bytes; Linux reports kilobytes.
        if sys.platform == "darwin":
            return round(usage / (1024 * 1024), 2)
        return round(usage / 1024, 2)
    except Exception:
        pass

    if sys.platform == "win32":
        try:
            from ctypes import wintypes

            class _PMC(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PMC), wintypes.DWORD]
            k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
            pmc = _PMC()
            pmc.cb = ctypes.sizeof(_PMC)
            if k32.K32GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
                return round(pmc.PeakWorkingSetSize / (1024 * 1024), 2)
        except Exception:
            pass
    return 0.0

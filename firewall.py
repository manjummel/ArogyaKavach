#!/usr/bin/env python3
"""Backward-compatible wrapper around the modular kavach offline pipeline.

Preferred entry point: `python main.py --input <in> --output <out>`
"""

from __future__ import annotations

import sys

from main import main

if __name__ == "__main__":
    raise SystemExit(main())

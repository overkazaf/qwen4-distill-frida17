#!/usr/bin/env python3
"""Backward-compatible shim: forwards to eval_m6_local.py (MacBook Pro M6 24GB)."""
import sys
from eval_m6_local import main

if __name__ == "__main__":
    print("[note] eval_m5_local.py has been renamed to eval_m6_local.py (MacBook Pro M6 24GB).", file=sys.stderr)
    main()

#!/usr/bin/env python3
"""Fail if the consensus parameter document drifts from chainparams.cpp."""
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parent.parent
doc = (root / "doc" / "consensus-params.md").read_text()
code = (root / "src" / "kernel" / "chainparams.cpp").read_text()
ct_code = (root / "src" / "wallet" / "ct_sunset.h").read_text()
checks = [
    ("00000000000000000000000000000000000000000000000000016e29b399f1fe", "nMinimumChainWork"),
    ("7875c770f1b6cf3582304ade02f589dce5d49f89c01d9a3cea1cd844cbf5e8fe", "defaultAssumeValid"),
]


failed = False
if not re.search(r"CT_SUNSET_MARGIN\{1440\}", ct_code):
    print("parameter drift: CT_SUNSET_MARGIN is not 1440 in code", file=sys.stderr)
    failed = True
if "38560" not in doc:
    print("parameter drift: CT stop height 38560 missing from doc", file=sys.stderr)
    failed = True
for value, name in checks:
    if value not in doc or value not in code:
        print(f"parameter drift: {name} {value} missing from doc or code", file=sys.stderr)
        failed = True
sys.exit(1 if failed else 0)

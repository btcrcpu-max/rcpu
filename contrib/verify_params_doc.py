#!/usr/bin/env python3
"""Fail if the consensus parameter document drifts from chainparams.cpp."""
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parent.parent
doc = (root / "doc" / "consensus-params.md").read_text(encoding="utf-8")
code = (root / "src" / "kernel" / "chainparams.cpp").read_text(encoding="utf-8")
ct_code = (root / "src" / "wallet" / "ct_sunset.h").read_text(encoding="utf-8")
checks = [
    ("00000000000000000000000000000000000000000000000000016e29b399f1fe", "nMinimumChainWork"),
    ("7875c770f1b6cf3582304ade02f589dce5d49f89c01d9a3cea1cd844cbf5e8fe", "defaultAssumeValid"),
]


failed = False

# Derive the mainnet CT stop height instead of hardcoding it. The first
# nCTSunsetHeight assignment is CMainParams; CT_SUNSET_MARGIN is shared.
sunset_match = re.search(r"consensus\.nCTSunsetHeight\s*=\s*(\d+);", code)
margin_match = re.search(r"CT_SUNSET_MARGIN\{(\d+)\}", ct_code)
if not sunset_match:
    print("parameter drift: cannot find mainnet nCTSunsetHeight", file=sys.stderr)
    failed = True
if not margin_match:
    print("parameter drift: cannot find CT_SUNSET_MARGIN", file=sys.stderr)
    failed = True
if sunset_match and margin_match:
    stop_height = int(sunset_match.group(1)) - int(margin_match.group(1))
    if str(stop_height) not in doc:
        print(f"parameter drift: CT stop height {stop_height} missing from doc", file=sys.stderr)
        failed = True
for value, name in checks:
    if value not in doc or value not in code:
        print(f"parameter drift: {name} {value} missing from doc or code", file=sys.stderr)
        failed = True
sys.exit(1 if failed else 0)

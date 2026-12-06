"""Generate a GW_MASK_KEY value (32 random bytes, base64 or hex)."""
from __future__ import annotations

import base64
import os
import sys


def generate_key() -> tuple[str, str]:
    key = os.urandom(32)
    return base64.b64encode(key).decode("ascii"), key.hex()


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    b64, hex_value = generate_key()
    if "--bare" in args:
        print(b64)
        return 0
    if "--bare-hex" in args:
        print(hex_value)
        return 0
    print("base64 (recommended):")
    print("  GW_MASK_KEY=base64:" + b64)
    print("hex:")
    print("  GW_MASK_KEY=hex:" + hex_value)
    print("")
    print("PowerShell: $env:GW_MASK_KEY = 'base64:" + b64 + "'")
    print("bash:       export GW_MASK_KEY='base64:" + b64 + "'")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

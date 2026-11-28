#!/usr/bin/env python3
"""Regenerate the TransKuroGate deploy calldata for the baw factory path.

Reads the compiled creation bytecode (forge build first), appends the
ABI-encoded constructor arg (Agent ID address), prepends the fixed salt,
prints the full inputData for `baw contract-call preview/execute` and the
predicted CREATE2 address.

Salt is fixed: keccak256("TransKuroGate-v2"). Rebuilding with the same solc +
optimizer settings reproduces the same init code and the same address.
NOTE: the old AttestGate-v1 salt (nama lama sebelum rename 28 Nov 2026) /
predicted address 0x2da5…362a23 are
STALE since the Safety Passport extension changed the bytecode — this
script is the source of truth for the new predicted address.
"""
import json
import subprocess
import sys
from pathlib import Path

from Crypto.Hash import keccak

ROOT = Path(__file__).resolve().parent
AGENT_ID = "60b9262456de011f7d15a54cdd8c48baaa8b022f"
FACTORY = "4e59b44847b379578588920ca78fbf26c0b4956c"
SALT = keccak.new(digest_bits=256, data=b"TransKuroGate-v2").hexdigest()


def main() -> None:
    r = subprocess.run(
        ["forge", "inspect", "TransKuroGate", "bytecode"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr)
        sys.exit(1)
    bytecode = r.stdout.strip()
    if bytecode.startswith("0x"):
        bytecode = bytecode[2:]
    init = bytecode + "000000000000000000000000" + AGENT_ID
    input_data = "0x" + SALT + init
    init_hash = keccak.new(digest_bits=256, data=bytes.fromhex(init)).hexdigest()
    predicted = keccak.new(
        digest_bits=256,
        data=bytes.fromhex("ff" + FACTORY + SALT + init_hash),
    ).hexdigest()[24:]
    print(f"factory:    0x{FACTORY}")
    print(f"salt:       0x{SALT}")
    print(f"init bytes: {len(init) // 2}")
    print(f"predicted:  0x{predicted}")
    print(f"inputData:  {input_data}")


if __name__ == "__main__":
    main()

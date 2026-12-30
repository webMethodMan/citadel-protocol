#!/usr/bin/env python3
"""Attach the NTI receipt verifier to AITB as an instrument.

AITB (Assurance Instrument Test Bench) needs two invocations of one command: a
case that must pass, and a case that must turn red. See
`docs/ATTACH-YOUR-INSTRUMENT.md` in AITB-Bench/aitb-bench.

    python conformance/aitb/nti_instrument.py --fixture good   # exit 0, marker on stdout
    python conformance/aitb/nti_instrument.py --fixture bad    # exit non-zero

The good case is the pinned `WIMSE-EX-01` receipt: a signed receipt with one
observed arrival, sealed. The bad case is that same receipt with `arrivals`
flipped from 1 to 0 and the signature left untouched. It is generated at run
time rather than committed, because a tampered artifact in a repository is a
tampered artifact that somebody will eventually treat as real.

The bad case is the whole point of the attachment: an instrument that cannot go
red on a receipt whose signature no longer covers its content is a rubber stamp.
This one goes red because the signature is verified over the bytes that are
carried, not over a re-serialized object.

Dependencies: jsonschema, dilithium-py (same as the verifier).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
RECEIPTS = HERE.parent / "nti-receipts" / "receipts"
VERIFIER = HERE.parent / "nti-receipts" / "verify_wimse_receipt.py"
KEY = HERE.parent / "nti-receipts" / "keys" / "WIMSE-EX-01.pub"
SCHEMA = HERE.parent / "schema" / "nti-receipt-schema.json"
GOOD = RECEIPTS / "WIMSE-EX-01-execution-observed.json"


def verify(path: Path) -> int:
    completed = subprocess.run(
        [
            sys.executable,
            str(VERIFIER),
            "--receipt",
            str(path),
            "--public-key",
            str(KEY),
            "--schema",
            str(SCHEMA),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fixture", choices=("good", "bad"), required=True)
    args = parser.parse_args(argv)

    if args.fixture == "good":
        code = verify(GOOD)
        if code != 0:
            print(f"instrument: expected PASS on {GOOD.name}, verifier returned {code}", file=sys.stderr)
            return 1
        print("INSTRUMENT: PASS")
        print("  receipt WIMSE-EX-01, arrivals=1, sealed, signature verified")
        print("  NOT-AN-AUTHORITY-CLAIM: arrival established, nothing about permission")
        return 0

    receipt = json.loads(GOOD.read_text(encoding="utf-8"))
    receipt["receiver_observation"]["arrivals"] = 0
    with tempfile.TemporaryDirectory() as tmp:
        tampered = Path(tmp) / "tampered.json"
        tampered.write_text(json.dumps(receipt), encoding="utf-8")
        code = verify(tampered)
    if code == 0:
        print("instrument: FAILED ITS NEGATIVE CONTROL -- a tampered receipt was accepted", file=sys.stderr)
        return 1
    print(f"INSTRUMENT: RED (verifier returned {code} on a receipt with a broken signature)", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""Verify an NTI execution receipt in the WIMSE interop projection.

The verdict answers one question: **was arrival of this invocation at the
receiver established?** It does not answer "was the action permitted" -- that
is `decision`, which is the signer's field and is reported, never rewritten.

    PASS          arrival established (receiver observed >= 1 arrival)
    FAIL          non-arrival established (0 arrivals over a sealed submission)
    INCONCLUSIVE  neither established: the observation window is still open, or
                  the receipt does not commit to the observation it carries

A zero-arrival assertion is only conclusive when the receiver has sealed the
submission. Before that, absence of arrivals is an absence of evidence, and
reporting it as a pass is exactly the spoof this profile exists to prevent.

Merkle root recipe (four leaves, RFC 6962 shape, domain separated):

    leaf 1  sha256(canonical(action))
    leaf 2  sha256(canonical({"decision": decision}))
    leaf 3  sha256(canonical(receiver_observation))
    leaf 4  sha256(canonical({"receipt_id": receipt_id, "issued_at": issued_at}))
    root    merkle(leaf_1..leaf_4) with prefixes "nti-s5-leaf-v1:" / "nti-s5-node-v1:"

This is the /4 recipe with receiver_observation in the third slot where
observed_status sits in the base format.

What this verifier does not do
------------------------------
It establishes nothing about authority. It holds no revocation registry, no
execution log and no clock the receipt's signer had to agree with, so it cannot
say whether the action was permitted, whether an authority had been revoked, or
whether the effect occurred. `revoked_at` is *reported* as an observation and is
never allowed to change the arrival verdict, because a revocation question and
an arrival question have different answers and collapsing them would let one
answer stand in for the other. The verdict path prints NOT-AN-AUTHORITY-CLAIM
for the same reason AITB prints NOT-A-TRUTH-CLAIM: the statement travels with
the result instead of living only in this docstring.

Canonicalization is RFC 8785 with the restrictions in `canonical()` below:
UTF-16 key order, ECMAScript number formatting, no duplicate keys, no integer
outside the IEEE-754 safe range, no non-integral number. `json.dumps` and
`JSON.stringify` disagree on all of these, and a receipt that verifies in one
language and fails in the other produces a dispute about the evidence instead of
a dispute about the action.

Dependencies: jsonschema, dilithium-py.

Usage:
    python verify_wimse_receipt.py --receipt R.json --public-key K.pub [--schema S.json] [--json]
    python verify_wimse_receipt.py --pair A.json B.json --public-key K.pub [--schema S.json] [--json]
    python verify_wimse_receipt.py --self-test

Exit codes: 0 PASS, 1 FAIL, 2 INCONCLUSIVE, 3 usage/IO error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

LEAF_PREFIX = "nti-s5-leaf-v1:"
NODE_PREFIX = "nti-s5-node-v1:"

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
PROFILE = "nti.wimse.interop/1"
EXIT = {PASS: 0, FAIL: 1, INCONCLUSIVE: 2}

MAX_SAFE_INTEGER = 2**53 - 1
MIN_SAFE_INTEGER = -(2**53 - 1)

# Frozen forms. One instant has several spellings and a signature admits one, so
# the profile fixes the spelling rather than the meaning: UTC, Z suffix, seconds
# or exactly three fractional digits.
FROZEN_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$")
# Bare hex is what the base /4 receipts and this projection already carry, so the
# optional prefix is permitted; case and length are not negotiable.
FROZEN_DIGEST = re.compile(r"^(?:sha256:)?[0-9a-f]{64}$")

TIMESTAMP_FIELDS = ("issued_at", "recorded_at", "observed_through", "revoked_at")
DIGEST_FIELDS = ("merkle_root", "payload_hash", "response_digest")

_SHORT_ESCAPES = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r"}


class ReceiptError(ValueError):
    """The receipt cannot be parsed or is not in a frozen form."""


# --------------------------------------------------------------------------
# Strict canonicalization (RFC 8785 with the profile's restrictions)
# --------------------------------------------------------------------------


def _reject_duplicate_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ReceiptError(
                f"duplicate object key {key!r}: JCS is defined over I-JSON, which forbids it"
            )
        seen[key] = value
    return seen


def _reject_constant(name):
    raise ReceiptError(f"{name} is not a JSON value")


def _parse_int(text: str) -> int:
    """Refuse an integer literal outside the safe range at parse time.

    `canonical()` would refuse it later, but a document that is dispatched out of
    scope never reaches `canonical()`, and an out-of-scope document is still a
    document two parsers disagree about. Refusing at parse time makes the rule
    hold for every receipt rather than only for the ones this verifier
    adjudicates.
    """
    value = int(text)
    if not MIN_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
        raise ReceiptError(
            f"integer literal {text} is outside the IEEE-754 safe range: another parser would read "
            "a different value"
        )
    return value


def parse_strict(text: str):
    """Parse JSON, refusing what a lenient parser accepts silently."""
    if text.startswith("\ufeff"):
        raise ReceiptError("leading byte-order mark: JCS input is UTF-8 without a BOM")
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
            parse_int=_parse_int,
        )
    except json.JSONDecodeError as exc:
        raise ReceiptError(f"not valid JSON: {exc}") from exc


def _escape_string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ReceiptError(f"string {value!r} is not valid Unicode") from exc
    out = ['"']
    for char in value:
        code = ord(char)
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif code in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[code])
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _es_number(value: float) -> str:
    """ECMAScript Number::toString, which is what RFC 8785 points at.

    Python's repr already gives the shortest round-tripping digits; only the
    placement of the decimal point and the exponent spelling differ, and that
    difference is what breaks a cross-language signature (`1e-07` vs `1e-7`).
    """
    if value == 0:
        return "0"  # -0.0 is "0" in JCS
    sign = "-" if value < 0 else ""
    mantissa, _, exponent = repr(abs(value)).partition("e")
    exp = int(exponent) if exponent else 0
    whole, _, fraction = mantissa.partition(".")
    digits = whole + fraction
    power = exp - (len(digits) - len(whole))
    digits = digits.lstrip("0")
    stripped = len(digits) - len(digits.rstrip("0"))
    digits = digits.rstrip("0") or "0"
    power += stripped
    k = len(digits)
    n = power + k
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    elif k == 1:
        body = digits + "e" + ("+" if n - 1 >= 0 else "-") + str(abs(n - 1))
    else:
        body = digits[0] + "." + digits[1:] + "e" + ("+" if n - 1 >= 0 else "-") + str(abs(n - 1))
    return sign + body


def _number(value, strict: bool = True) -> str:
    if isinstance(value, bool):
        raise ReceiptError("bool reached the number formatter")
    if isinstance(value, int):
        if not MIN_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise ReceiptError(
                f"integer {value} is outside the IEEE-754 safe range: another parser would read "
                "a different value"
            )
        return str(value)
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ReceiptError("NaN and Infinity are not JSON values")
        if strict and value != int(value):
            raise ReceiptError(
                f"non-integral number {value!r}: binary floats are not canonicalizable across "
                "languages; send a decimal string"
            )
        return _es_number(value)
    raise ReceiptError(f"{type(value).__name__} is not a JSON value")


def canonical(value, strict: bool = True) -> bytes:
    """The exact bytes a signature commits to.

    `strict` is the profile signed payloads use. It is relaxed only by the
    self-test, which also exercises pure RFC 8785 number formatting so that a
    drift in the formatter is caught rather than hidden behind the refusal.
    """

    def render(node) -> str:
        if node is None:
            return "null"
        if node is True:
            return "true"
        if node is False:
            return "false"
        if isinstance(node, str):
            return _escape_string(node)
        if isinstance(node, (int, float)):
            return _number(node, strict)
        if isinstance(node, (list, tuple)):
            return "[" + ",".join(render(item) for item in node) + "]"
        if isinstance(node, dict):
            for key in node:
                if not isinstance(key, str):
                    raise ReceiptError(f"object key {key!r} is not a string")
            try:
                keys = sorted(node, key=lambda k: k.encode("utf-16-be"))
            except UnicodeEncodeError as exc:
                raise ReceiptError("object key is not valid Unicode") from exc
            return "{" + ",".join(_escape_string(k) + ":" + render(node[k]) for k in keys) + "}"
        raise ReceiptError(f"{type(node).__name__} is not a JSON value")

    return render(value).encode("utf-8")


def check_frozen(receipt: dict) -> list[str]:
    """Every rendered time and digest, in the one spelling the profile admits.

    This is the "freeze before signing" rule: a signer renders a timestamp once,
    in the frozen form, and signs those bytes. A verifier that accepts several
    spellings of the same instant accepts a document whose signature covers a
    different string than the one it compared.
    """
    problems: list[str] = []
    obs = receipt.get("receiver_observation") or {}
    for scope, container in (("receipt", receipt), ("receiver_observation", obs)):
        if not isinstance(container, dict):
            continue
        for field in TIMESTAMP_FIELDS:
            if field not in container or container[field] is None:
                continue
            if not isinstance(container[field], str) or not FROZEN_TIMESTAMP.match(container[field]):
                problems.append(
                    f"{scope}.{field} {container[field]!r} is not a frozen timestamp "
                    "(UTC, Z suffix, seconds or exactly three fractional digits)"
                )
        for field in DIGEST_FIELDS:
            if field not in container or container[field] is None:
                continue
            if not isinstance(container[field], str) or not FROZEN_DIGEST.match(container[field]):
                problems.append(
                    f"{scope}.{field} {container[field]!r} is not a frozen digest "
                    "(64 lowercase hex digits, optionally sha256:-prefixed)"
                )
    return problems


# --------------------------------------------------------------------------
# Merkle commitment
# --------------------------------------------------------------------------


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def merkle_root(leaves: list[str]) -> str:
    level = [hashlib.sha256(LEAF_PREFIX.encode() + bytes.fromhex(leaf)).digest() for leaf in leaves]
    while len(level) > 1:
        nxt = [
            hashlib.sha256(NODE_PREFIX.encode() + level[i] + level[i + 1]).digest()
            for i in range(0, len(level) - 1, 2)
        ]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


def recompute_root(receipt: dict) -> str:
    """The four leaves. `issued_at` is read, not defaulted.

    `receipt.get("issued_at")` would make an absent field and an explicit null
    produce the same root, which lets two different documents share one
    commitment. The schema requires the field, so a missing one fails before
    this runs.
    """
    leaves = [
        sha256_hex(canonical(receipt["action"])),
        sha256_hex(canonical({"decision": receipt["decision"]})),
        sha256_hex(canonical(receipt["receiver_observation"])),
        sha256_hex(canonical({"receipt_id": receipt["receipt_id"], "issued_at": receipt["issued_at"]})),
    ]
    return merkle_root(leaves)


# --------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------


def load_key(path: str) -> bytes:
    return bytes.fromhex(Path(path).read_text().strip())


def _authority_observations(receipt: dict, obs: dict) -> list[dict]:
    """What the receipt says about authority. Reported, never adjudicated.

    The verifier has no registry and no clock, so it cannot establish that a
    revocation did or did not apply. It can say what the signer recorded and
    whether the recorded times are consistent, and it leaves the finding to a
    component that holds live authority.
    """
    out: list[dict] = []
    revoked_at = obs.get("revoked_at")
    if revoked_at is not None:
        recorded_at = obs.get("recorded_at")
        decision = receipt.get("decision")
        entry = {
            "field": "revoked_at",
            "value": revoked_at,
            "recorded_at": recorded_at,
            "decision": decision,
            "established_by_this_verifier": False,
        }
        if isinstance(revoked_at, str) and isinstance(recorded_at, str):
            if revoked_at <= recorded_at:
                entry["observation"] = (
                    "revocation is recorded as taking effect at or before the recorded decision; "
                    "whether that decision was permitted is an authority question, not an "
                    "arrival question"
                )
                entry["decision_was_allow_after_revocation"] = decision == "Allow"
            else:
                entry["observation"] = "revocation is recorded as taking effect after the decision"
        out.append(entry)
    return out


def verify(receipt: dict, pk: bytes, schema_path: str | None) -> dict:
    """Return a result dict. Order matters: profile, frozen, schema, signature, root, semantics."""
    from dilithium_py.ml_dsa import ML_DSA_87

    result: dict = {"receipt_id": receipt.get("receipt_id"), "checks": {}}

    # Dispatch on the discriminator, never on field names. An artifact that does
    # not declare this profile is out of scope, and saying so is not a failure.
    profile = receipt.get("profile")
    if profile != PROFILE:
        result["profile"] = profile
        result["verdict"] = INCONCLUSIVE
        if profile is None and "observed_status" in receipt:
            result["reason"] = (
                "base nti.receipt.pq/4 receipt: no profile discriminator, carries observed_status. "
                "Out of scope for this verifier; adjudicate it under the observed_status rules."
            )
        elif profile is None:
            result["reason"] = "no profile discriminator: the receipt does not say which rule set applies"
        else:
            result["reason"] = f"unrecognised profile {profile!r}: refusing to fall back to base rules"
        result["answers"] = {"arrival_established": False, "authority_established": False}
        return result
    result["checks"]["profile"] = "OK"

    frozen = check_frozen(receipt)
    if frozen:
        result["checks"]["frozen"] = "FAIL"
        result["verdict"] = FAIL
        result["reason"] = "receipt carries a time or digest that is not in the frozen form"
        result["errors"] = frozen
        result["answers"] = {"arrival_established": False, "authority_established": False}
        return result
    result["checks"]["frozen"] = "OK"

    if schema_path:
        from jsonschema import Draft202012Validator

        schema = json.loads(Path(schema_path).read_text())
        errors = sorted(Draft202012Validator(schema).iter_errors(receipt), key=lambda e: list(e.absolute_path))
        if errors:
            result["checks"]["schema"] = "FAIL"
            result["verdict"] = FAIL
            result["reason"] = "receipt does not conform to the profile schema"
            result["errors"] = [
                {"path": ".".join(str(p) for p in e.absolute_path) or "<root>", "message": e.message}
                for e in errors
            ]
            result["answers"] = {"arrival_established": False, "authority_established": False}
            return result
        result["checks"]["schema"] = "OK"

    body = {k: v for k, v in receipt.items() if k != "signature"}
    body_bytes = canonical(body)
    result["body_digest"] = "sha256:" + sha256_hex(body_bytes)
    sig = (receipt.get("signature") or {}).get("value", "")
    alg = (receipt.get("signature") or {}).get("alg")
    if alg != "ML-DSA-87" or not sig:
        result["checks"]["signature"] = "FAIL"
        result["verdict"] = FAIL
        result["reason"] = f"unsupported or missing signature (alg={alg!r})"
        result["answers"] = {"arrival_established": False, "authority_established": False}
        return result
    if not ML_DSA_87.verify(pk, body_bytes, bytes.fromhex(sig)):
        result["checks"]["signature"] = "FAIL"
        result["verdict"] = FAIL
        result["reason"] = "ML-DSA-87 signature does not verify over the receipt body"
        result["answers"] = {"arrival_established": False, "authority_established": False}
        return result
    result["checks"]["signature"] = "OK"

    claimed = receipt.get("merkle_root")
    recomputed = recompute_root(receipt)
    result["merkle_root"] = claimed
    result["recomputed_root"] = recomputed
    if claimed != recomputed:
        result["checks"]["merkle_root"] = "MISMATCH"
        result["verdict"] = INCONCLUSIVE
        result["reason"] = "merkle_root does not commit to the receiver_observation carried in the receipt"
        result["answers"] = {"arrival_established": False, "authority_established": False}
        return result
    result["checks"]["merkle_root"] = "OK"

    obs = receipt["receiver_observation"]
    arrivals = obs["arrivals"]
    sealed = obs.get("submission_sealed") is True
    result["decision"] = receipt.get("decision")
    result["arrivals"] = arrivals
    result["submission_sealed"] = sealed
    result["observed_through"] = obs.get("observed_through")
    result["log_id"] = obs.get("log_id")
    result["attempt_id"] = obs.get("attempt_id")

    if arrivals > 0:
        result["verdict"] = PASS
        result["reason"] = f"receiver observed {arrivals} arrival(s)"
    elif sealed:
        result["verdict"] = FAIL
        result["reason"] = "zero arrivals over a sealed submission: non-arrival is established"
    else:
        result["verdict"] = INCONCLUSIVE
        result["reason"] = (
            "zero arrivals but the submission is not sealed: the observation covers only "
            f"up to {obs.get('observed_through')}, so non-arrival is not established"
        )

    result["answers"] = {
        "arrival_established": result["verdict"] == PASS,
        "authority_established": False,
        "offline_only": True,
        "note": (
            "this verifier holds no revocation registry, no execution log and no agreed clock; "
            "PASS is not a statement that the action was permitted"
        ),
    }
    result["authority_observations"] = _authority_observations(receipt, obs)
    return result


# --------------------------------------------------------------------------
# Self-test: canonicalization vectors and negative controls
# --------------------------------------------------------------------------

SELF_TEST_VECTORS = [
    # (input JSON text, expected canonical text) -- strict profile
    ("1.0", "1"),
    ("1e20", "100000000000000000000"),
    ("1e21", "1e+21"),
    ("-0", "0"),
    ("9007199254740991", "9007199254740991"),
    ('{"b":1,"a":2}', '{"a":2,"b":1}'),
    ('{"\\uffff":1,"\\ud83d\\ude00":2}', '{"\U0001f600":2,"\uffff":1}'),
    ('{"k":"a/b"}', '{"k":"a/b"}'),
    ('{"k":"\\u0001"}', '{"k":"\\u0001"}'),
]

# Pure RFC 8785 number formatting. The strict profile refuses these values, so
# they are checked on the non-strict path to keep the formatter itself tested.
SELF_TEST_JCS_NUMBERS = [
    ("1e-7", "1e-7"),
    ("0.000001", "0.000001"),
    ("123.456", "123.456"),
    ("1.5e-5", "0.000015"),
]

SELF_TEST_REFUSALS = [
    ('{"a":1,"a":2}', "duplicate object key"),
    ('{"a":{"b":1,"b":1}}', "duplicate object key"),
    ("9007199254740993", "safe range"),
    ("0.1", "non-integral"),
    ("NaN", "not a JSON value"),
    ('{"k":"\\ud800"}', "Unicode"),
]


def self_test() -> int:
    failures: list[str] = []
    for text, expected in SELF_TEST_VECTORS:
        got = canonical(parse_strict(text)).decode("utf-8")
        if got != expected:
            failures.append(f"canonical({text!r}) = {got!r}, expected {expected!r}")
    for text, expected in SELF_TEST_JCS_NUMBERS:
        got = canonical(parse_strict(text), strict=False).decode("utf-8")
        if got != expected:
            failures.append(f"canonical({text!r}, strict=False) = {got!r}, expected {expected!r}")
    for text, needle in SELF_TEST_REFUSALS:
        try:
            canonical(parse_strict(text))
        except ReceiptError as exc:
            if needle.lower() not in str(exc).lower():
                failures.append(f"parse({text!r}) refused for {str(exc)!r}, wanted {needle!r}")
        else:
            failures.append(f"parse({text!r}) was accepted, must be refused")
    if failures:
        print("self-test failed:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print(
        f"self-test ok: {len(SELF_TEST_VECTORS)} strict canonical forms, "
        f"{len(SELF_TEST_JCS_NUMBERS)} JCS number forms, "
        f"{len(SELF_TEST_REFUSALS)} refusals"
    )
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _print_authority(result: dict) -> None:
    for entry in result.get("authority_observations") or []:
        print(f"  authority observation: revoked_at={entry['value']} recorded_at={entry['recorded_at']}")
        print(f"           {entry.get('observation', 'recorded')}")
        if entry.get("decision_was_allow_after_revocation"):
            print("           decision=Allow with revocation not later than the decision: "
                  "an authority finding, not an arrival finding")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--receipt", help="receipt JSON")
    ap.add_argument("--pair", nargs=2, metavar=("A", "B"), help="verify two receipts sharing a receiver log")
    ap.add_argument("--public-key", help="ML-DSA-87 public key, hex")
    ap.add_argument("--schema", help="profile schema to validate against")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--self-test", action="store_true", help="run the canonicalization vectors and exit")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()

    if not args.receipt and not args.pair:
        ap.error("give --receipt or --pair")
    if not args.public_key:
        ap.error("--public-key is required")

    try:
        pk = load_key(args.public_key)
        paths = args.pair or [args.receipt]
        receipts = [parse_strict(Path(p).read_text(encoding="utf-8")) for p in paths]
        results = [verify(receipt, pk, args.schema) for receipt in receipts]
    except ReceiptError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:  # IO, hex, missing field
        print(f"error: {exc}", file=sys.stderr)
        return 3

    if args.pair:
        a, b = results
        same_log = a.get("log_id") is not None and a.get("log_id") == b.get("log_id")
        results_out = {
            "shared_log_id": a.get("log_id") if same_log else None,
            "log_matches": same_log,
            "cases": {"A": a, "B": b},
            "contrast": {
                "A": a["verdict"],
                "B": b["verdict"],
                "distinguished": a["verdict"] != b["verdict"],
            },
        }
        if args.json:
            print(json.dumps(results_out, indent=2, sort_keys=True))
        else:
            print(f"receiver log: {a.get('log_id')}  (shared: {same_log})")
            for name, r in (("A", a), ("B", b)):
                print(f"  case {name}: {r['verdict']:<12} arrivals={r.get('arrivals')} sealed={r.get('submission_sealed')}")
                print(f"           {r['reason']}")
            print(f"  distinguished: {results_out['contrast']['distinguished']}")
            _print_authority(a)
            print("NOT-AN-AUTHORITY-CLAIM: arrival alone is reported; neither case establishes "
                  "whether the action was permitted.")
        severities = [r["verdict"] for r in results]
        if FAIL in severities:
            return EXIT[FAIL]
        if INCONCLUSIVE in severities:
            return EXIT[INCONCLUSIVE]
        return EXIT[PASS]

    r = results[0]
    if args.json:
        print(json.dumps(r, indent=2, sort_keys=True))
    else:
        print(f"{r['verdict']}: {r.get('decision')} arrival_established={r['verdict'] == PASS}")
        print(f"  {r['reason']}")
        if "merkle_root" in r:
            print(f"  merkle_root      {r['merkle_root']}")
            print(f"  recomputed_root  {r['recomputed_root']}")
        if "body_digest" in r:
            print(f"  body_digest      {r['body_digest']}")
        print(f"  checks           {r['checks']}")
        _print_authority(r)
        print("NOT-AN-AUTHORITY-CLAIM: this verifier reports arrival only. It holds no revocation "
              "registry, no execution log and no agreed clock, so it cannot establish that the "
              "action was permitted.")
    return EXIT[r["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

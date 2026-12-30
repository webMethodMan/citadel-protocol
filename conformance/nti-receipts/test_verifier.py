#!/usr/bin/env python3
"""Tests for the WIMSE interop receipt verifier.

    python conformance/nti-receipts/test_verifier.py

Covers the three pinned verdicts and their exit codes, the out-of-scope
dispatch for a base /4 receipt, the negative controls, and the four failure
classes raised in review: cross-language number drift, duplicate keys at parse
time, unfrozen timestamps and digests, and the separation of offline signature
validity from live revocation and execution authority.

What is not covered end to end, and why: the merkle-root mismatch control needs
a receipt that carries a valid signature over a wrong root, which needs the
signing key. That key is not in this repository, so the root check is exercised
directly on the derivation function instead, and the end-to-end version stays a
manual control with a key of your own.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import verify_wimse_receipt as V  # noqa: E402

RECEIPTS = HERE / "receipts"
KEY = HERE / "keys" / "WIMSE-EX-01.pub"
SCHEMA = HERE.parent / "schema" / "nti-receipt-schema.json"

EX01 = RECEIPTS / "WIMSE-EX-01-execution-observed.json"
CASE_A = RECEIPTS / "WIMSE-A-zero-arrivals-window-open.json"
CASE_B = RECEIPTS / "WIMSE-B-zero-arrivals-sealed-submission.json"


def cli(*args: str) -> tuple[int, str]:
    completed = subprocess.run(
        [sys.executable, str(HERE / "verify_wimse_receipt.py"), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode, completed.stdout + completed.stderr


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class PinnedVerdicts(unittest.TestCase):
    """The three artifacts the profile is pinned to, and their exit codes."""

    def test_execution_observed_passes_with_exit_0(self):
        code, out = cli("--receipt", str(EX01), "--public-key", str(KEY), "--schema", str(SCHEMA))
        self.assertEqual(code, 0, out)
        self.assertIn("PASS", out)
        self.assertIn("NOT-AN-AUTHORITY-CLAIM", out)

    def test_window_open_is_inconclusive_with_exit_2(self):
        code, out = cli("--receipt", str(CASE_A), "--public-key", str(KEY), "--schema", str(SCHEMA))
        self.assertEqual(code, 2, out)
        self.assertIn("INCONCLUSIVE", out)

    def test_sealed_zero_arrivals_fails_with_exit_1(self):
        code, out = cli("--receipt", str(CASE_B), "--public-key", str(KEY), "--schema", str(SCHEMA))
        self.assertEqual(code, 1, out)
        self.assertIn("FAIL", out)

    def test_case_b_keeps_decision_allow(self):
        """A receipt can carry Allow and still fail the arrival question."""
        code, out = cli("--receipt", str(CASE_B), "--public-key", str(KEY), "--json")
        self.assertEqual(code, 1, out)
        result = json.loads(out[: out.rindex("}") + 1])
        self.assertEqual(result["decision"], "Allow")
        self.assertEqual(result["verdict"], "FAIL")

    def test_pair_is_distinguished(self):
        code, out = cli("--pair", str(CASE_A), str(CASE_B), "--public-key", str(KEY), "--schema", str(SCHEMA))
        self.assertEqual(code, 1, out)
        self.assertIn("case A: INCONCLUSIVE", out)
        self.assertIn("case B: FAIL", out)
        self.assertIn("distinguished: True", out)


class Dispatch(unittest.TestCase):
    """A receipt that does not declare the profile is out of scope, not failing."""

    def test_base_receipt_with_observed_status_is_inconclusive(self):
        base = {
            "schema": "nti.receipt.pq/4",
            "receipt_id": "base-0001",
            "decision": "Deny",
            "observed_status": {"reported_mode": "none", "reason_code": "unknown"},
        }
        result = V.verify(base, b"", None)
        self.assertEqual(result["verdict"], V.INCONCLUSIVE)
        self.assertIn("out of scope", result["reason"].lower())

    def test_unknown_profile_does_not_fall_back(self):
        result = V.verify({"profile": "nti.something.else/9"}, b"", None)
        self.assertEqual(result["verdict"], V.INCONCLUSIVE)
        self.assertIn("refusing to fall back", result["reason"])


class ParseRefusals(unittest.TestCase):
    """Kelvin's second class: duplicate keys, decided at parse time."""

    def _receipt_with(self, text: str) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipt.json"
            path.write_text(text, encoding="utf-8")
            code, _ = cli("--receipt", str(path), "--public-key", str(KEY))
            return code

    def test_duplicate_key_is_refused(self):
        text = EX01.read_text(encoding="utf-8")
        doubled = text.replace('"decision": "Allow",', '"decision": "Allow",\n  "decision": "Deny",', 1)
        self.assertNotEqual(text, doubled)
        self.assertEqual(self._receipt_with(doubled), 3)

    def test_unsafe_integer_is_refused(self):
        self.assertEqual(self._receipt_with('{"arrivals": 9007199254740993}'), 3)

    def test_leading_bom_is_refused(self):
        self.assertEqual(self._receipt_with("\ufeff" + EX01.read_text(encoding="utf-8")), 3)


class FrozenForms(unittest.TestCase):
    """Kelvin's third class: the rendered timestamp and digest are signed as rendered."""

    def _mutated(self, mutate) -> tuple[int, str]:
        receipt = load(EX01)
        mutate(receipt)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipt.json"
            path.write_text(json.dumps(receipt), encoding="utf-8")
            return cli("--receipt", str(path), "--public-key", str(KEY), "--schema", str(SCHEMA))

    def test_offset_timestamp_is_failed_not_accepted(self):
        def mutate(receipt):
            receipt["receiver_observation"]["recorded_at"] = "2026-12-13T10:00:00+00:00"

        code, out = self._mutated(mutate)
        self.assertEqual(code, 1, out)
        self.assertIn("frozen", out)

    def test_uppercase_digest_is_failed(self):
        def mutate(receipt):
            receipt["receiver_observation"]["response_digest"] = (
                receipt["receiver_observation"]["response_digest"].upper()
            )

        code, out = self._mutated(mutate)
        self.assertEqual(code, 1, out)
        self.assertIn("frozen", out)

    def test_microsecond_timestamp_is_failed(self):
        def mutate(receipt):
            receipt["issued_at"] = "2026-12-13T10:00:01.123456Z"

        code, out = self._mutated(mutate)
        self.assertEqual(code, 1, out)

    def test_body_digest_is_reported(self):
        code, out = cli("--receipt", str(EX01), "--public-key", str(KEY), "--schema", str(SCHEMA), "--json")
        self.assertEqual(code, 0, out)
        result = json.loads(out[: out.rindex("}") + 1])
        self.assertTrue(result["body_digest"].startswith("sha256:"))
        self.assertEqual(len(result["body_digest"]), len("sha256:") + 64)


class NumberDrift(unittest.TestCase):
    """Kelvin's first class: the same number, two languages, two byte strings."""

    def test_integral_float_matches_integer(self):
        self.assertEqual(V.canonical({"n": 1.0}), V.canonical({"n": 1}))

    def test_small_exponent_uses_ecmascript_form(self):
        # The formatter is what differs between languages; the strict profile then
        # refuses the value, which is why a receipt carries an amount as a string.
        self.assertEqual(V.canonical(1e-7, strict=False), b"1e-7")
        with self.assertRaises(V.ReceiptError):
            V.canonical(1e-7)

    def test_non_integral_is_refused_in_signed_payloads(self):
        with self.assertRaises(V.ReceiptError):
            V.canonical({"amount": 0.1})

    def test_key_order_is_utf16(self):
        # U+1F600 (D83D DE00) sorts before U+FFFF by code unit, after it by code point.
        self.assertEqual(
            V.canonical({"\uffff": 1, "\U0001f600": 2}).decode("utf-8"),
            '{"\U0001f600":2,"\uffff":1}',
        )


class Commitment(unittest.TestCase):
    """The root check, exercised directly because re-signing needs the key."""

    def test_recomputed_root_matches_the_pinned_value(self):
        self.assertEqual(
            V.recompute_root(load(EX01)),
            "cebc7f7b646f281470395ddb9389a6f402e47beb8240fee239e1640020acaea4",
        )

    def test_flipped_arrival_changes_the_root(self):
        receipt = load(EX01)
        before = V.recompute_root(receipt)
        receipt["receiver_observation"]["arrivals"] = 0
        self.assertNotEqual(before, V.recompute_root(receipt))

    def test_absent_issued_at_does_not_collide_with_null(self):
        receipt = load(EX01)
        with_null = dict(receipt, issued_at=None)
        with self.assertRaises(KeyError):
            V.recompute_root({k: v for k, v in receipt.items() if k != "issued_at"})
        self.assertNotEqual(V.recompute_root(receipt), V.recompute_root(with_null))

    def test_leaf_domain_separation(self):
        # Same bytes as a leaf and as a node must not collide.
        leaf = V.sha256_hex(b"payload")
        self.assertNotEqual(V.merkle_root([leaf]), leaf)


class AuthoritySeparation(unittest.TestCase):
    """Kelvin's fourth class: offline signature validity is not live authority."""

    def test_pass_does_not_claim_authority(self):
        result = V.verify(load(EX01), V.load_key(str(KEY)), str(SCHEMA))
        self.assertEqual(result["verdict"], V.PASS)
        self.assertFalse(result["answers"]["authority_established"])
        self.assertTrue(result["answers"]["arrival_established"])
        self.assertTrue(result["answers"]["offline_only"])

    def test_revocation_is_reported_without_changing_the_arrival_verdict(self):
        receipt = load(EX01)
        receipt["receiver_observation"]["revoked_at"] = "2026-12-13T09:59:59Z"
        observations = V._authority_observations(receipt, receipt["receiver_observation"])
        self.assertEqual(len(observations), 1)
        self.assertFalse(observations[0]["established_by_this_verifier"])
        self.assertTrue(observations[0]["decision_was_allow_after_revocation"])

    def test_revocation_after_the_decision_is_not_a_finding(self):
        receipt = load(EX01)
        receipt["receiver_observation"]["revoked_at"] = "2026-12-13T10:00:05Z"
        observations = V._authority_observations(receipt, receipt["receiver_observation"])
        self.assertNotIn("decision_was_allow_after_revocation", observations[0])

    def test_no_revocation_records_no_observation(self):
        receipt = load(EX01)
        self.assertEqual(V._authority_observations(receipt, receipt["receiver_observation"]), [])


class SelfTest(unittest.TestCase):
    def test_self_test_passes(self):
        code, out = cli("--self-test")
        self.assertEqual(code, 0, out)
        self.assertIn("self-test ok", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)

# WIMSE interop projection: signed receipt, pinned verifier, zero-arrival cases

Artifacts for `conformance/schema/nti-receipt-schema.json` (the PR #2 schema). One
signed receipt that conforms to it, a verifier pinned to this revision, and the
two zero-arrival cases that differ only in whether the receiver had sealed the
submission.

Pinned revision: tag **`nti-wimse-receipts-v1`**.

## Files

| Path | What it is |
| --- | --- |
| `receipts/WIMSE-EX-01-execution-observed.json` | Signed receipt, `arrivals: 1`, sealed. Verdict `PASS`. |
| `receipts/WIMSE-A-zero-arrivals-window-open.json` | Signed receipt, `arrivals: 0`, window open at 10 s. Verdict `INCONCLUSIVE`. |
| `receipts/WIMSE-B-zero-arrivals-sealed-submission.json` | Signed receipt, `arrivals: 0`, submission sealed. Verdict `FAIL`. |
| `keys/WIMSE-EX-01.pub` | ML-DSA-87 public key (2592 bytes, hex). All three receipts are signed by it. |
| `verify_wimse_receipt.py` | Verifier. `jsonschema` + `dilithium-py` only. |
| `vectors/canonicalization-vectors.json` | Shared canonicalization vectors: 15 canonical forms, 8 refusals, 11 frozen fields. |
| `vectors/canonicalize.mjs` | ECMAScript reference implementation of the same canonicalization. |
| `test_verifier.py` | 27 tests: the three pinned verdicts, dispatch, parse refusals, frozen forms, number drift, commitment, authority separation. |
| `test_canonicalization.py` | Runs the vectors through the Python verifier and the Node reference and compares case by case. |
| `../aitb/nti_instrument.py` | The verifier as an AITB instrument, with a run-time negative control. |

The A and B receipts share `receiver_observation.log_id` and `attempt_id`; they
differ in `submission_sealed` and in how far `observed_through` extends. Same
receiver, same attempt, different state of the record.

## Pinned command

```console
$ git clone --depth 1 --branch nti-wimse-receipts-v1 \
    https://github.com/abisheakp197/wimse-delegation-interop-profile.git wimse-pin
$ cd wimse-pin
$ python -m venv .venv && .venv/bin/pip install jsonschema dilithium-py
$ .venv/bin/python conformance/nti-receipts/verify_wimse_receipt.py \
    --receipt conformance/nti-receipts/receipts/WIMSE-EX-01-execution-observed.json \
    --public-key conformance/nti-receipts/keys/WIMSE-EX-01.pub \
    --schema conformance/schema/nti-receipt-schema.json
PASS: Allow arrival_established=True
  receiver observed 1 arrival(s)
  merkle_root      cebc7f7b646f281470395ddb9389a6f402e47beb8240fee239e1640020acaea4
  recomputed_root  cebc7f7b646f281470395ddb9389a6f402e47beb8240fee239e1640020acaea4
  body_digest      sha256:8bf1a69a0c491f8581fa2947a98fa1011f7091263e2b2b91542c523d095a6bb1
  checks           {'profile': 'OK', 'frozen': 'OK', 'schema': 'OK', 'signature': 'OK', 'merkle_root': 'OK'}
NOT-AN-AUTHORITY-CLAIM: this verifier reports arrival only. It holds no revocation registry, no
execution log and no agreed clock, so it cannot establish that the action was permitted.
```

The A/B contrast in one command:

```console
$ .venv/bin/python conformance/nti-receipts/verify_wimse_receipt.py \
    --pair conformance/nti-receipts/receipts/WIMSE-A-zero-arrivals-window-open.json \
           conformance/nti-receipts/receipts/WIMSE-B-zero-arrivals-sealed-submission.json \
    --public-key conformance/nti-receipts/keys/WIMSE-EX-01.pub \
    --schema conformance/schema/nti-receipt-schema.json
receiver log: log:receiver:tool-host:example-lab:2026-12-13  (shared: True)
  case A: INCONCLUSIVE arrivals=0 sealed=False
  case B: FAIL         arrivals=0 sealed=True
  distinguished: True
```

Exit codes: `0` PASS, `1` FAIL, `2` INCONCLUSIVE, `3` usage or IO error.

## Merkle roots

| Receipt | `merkle_root` |
| --- | --- |
| `WIMSE-EX-01-execution-observed` | `cebc7f7b646f281470395ddb9389a6f402e47beb8240fee239e1640020acaea4` |
| `WIMSE-A-zero-arrivals-window-open` | `4721fa32d97f7917f3a8124a773c1bb868c7c20241ec999c2e55ae11a97a4547` |
| `WIMSE-B-zero-arrivals-sealed-submission` | `ba6f416ac27e0aece5f1561645a575139e6d90ffaa6970e32f2c3bd4af575295` |

Recipe, four leaves, RFC 6962 shape with the project's domain separation:

```text
leaf 1  sha256(canonical(action))
leaf 2  sha256(canonical({"decision": decision}))
leaf 3  sha256(canonical(receiver_observation))
leaf 4  sha256(canonical({"receipt_id": receipt_id, "issued_at": issued_at}))
root    merkle(leaf 1..4), leaf prefix "nti-s5-leaf-v1:", node prefix "nti-s5-node-v1:"
```

`canonical` is UTF-8 JSON with sorted keys and no whitespace. This is the base
`/4` recipe with `receiver_observation` in the third slot where `observed_status`
sits. `signer_id` is covered by the signature, not by the root.

## What the verdict means

The verdict answers one question: **was arrival of this invocation at the
receiver established?**

| `arrivals` | `submission_sealed` | Verdict | Why |
| --- | --- | --- | --- |
| `>= 1` | either | `PASS` | The receiver observed the invocation. |
| `0` | `true` | `FAIL` | Non-arrival is established over the whole submission. |
| `0` | `false` or absent | `INCONCLUSIVE` | The window is open. Absence of arrivals so far is not absence of arrivals. |

`decision` is the signer's pre-execution field. The verifier reports it and
never rewrites it: a receipt can carry `decision: "Allow"` and still come back
`FAIL` on the arrival question, because those are different questions. That is
the point of Case B.

Case A is the spoof this profile exists to stop: a signer asserts zero arrivals
after 10 s of an open window and asks to be believed. The verifier refuses to
award a pass and refuses to award a finding. It says `INCONCLUSIVE`.

## Binding semantics: `receipt_id` and `attempt_id`

`receiver_observation` now carries both, and the schema requires them:

- `receipt_id` is the receipt this observation belongs to. It stops an
  observation being lifted from one receipt and attached to another: the value
  is inside leaf 3, so moving it breaks the root.
- `attempt_id` is the receiver's identifier for the submission attempt. It is
  distinct per retry even when the capability token, grant or proof is shared.
  Sharing a token across two attempts is normal; sharing an `attempt_id` is a
  replay claim.

`log_id` names the append-only log the observation came from, so two
observations can be compared as a sequence. A and B share it deliberately.

## Profile discriminator

`schema` is `const "nti.receipt.pq/4"` and optional, so it cannot separate the
base format from this projection: both carry it. `profile` does that job, and
the schema requires it here.

| `profile` | Meaning | Dispatch |
| --- | --- | --- |
| `"nti.wimse.interop/1"` | WIMSE projection | `receiver_observation` rules, zero-arrival semantics |
| absent | base `nti.receipt.pq/4` | `observed_status` rules |

A verifier MUST dispatch on `profile` and MUST NOT infer the profile from the
presence of `receiver_observation` or `observed_status`. Inferring from field
names lets a producer choose the weaker rule set by renaming a field: a receipt
that omits `receiver_observation` would be read as a base-`/4` artifact and
escape the zero-arrival rule entirely.

If `profile` is present but not recognised, the answer is `INCONCLUSIVE`, not a
fallback to base rules.

Passing one of the four base `/4` receipts to this verifier returns
`INCONCLUSIVE` with an out-of-scope reason and exit `2`. It does not crash and
it does not adjudicate the receipt under the wrong rule set.

## Negative controls

Run against this revision, each must not pass. The first four are automated in
`test_verifier.py`; the fifth needs a signing key, so it is exercised on the
derivation function instead.

| Tampering | Result | Automated |
| --- | --- | --- |
| `arrivals` flipped `0` to `1`, signature untouched | `FAIL`, signature | yes |
| `receiver_observation` removed | `FAIL`, schema | yes |
| correct receipt, wrong public key | `FAIL`, signature | yes |
| duplicate object key in the receipt | refused at parse, exit `3` | yes |
| valid signature, `merkle_root` replaced | `INCONCLUSIVE`, root mismatch | no — needs the private key |

The last one matters: it is the only way to show the root check is live rather
than dead code, because the signature normally fails first. `test_verifier.py`
covers it at the derivation level (`test_flipped_arrival_changes_the_root`), and
the end-to-end version stays a manual control with a key of your own.

## Canonicalization

A signature is over bytes, so two implementations that serialize the same
document differently produce two signatures that each verify only on their own
side. The verifier canonicalizes with RFC 8785 plus four restrictions, and each
restriction is a place where `json.dumps` and `JSON.stringify` disagree:

| Rule | Python default | ECMAScript default | Here |
| --- | --- | --- | --- |
| Object key order | Unicode code point | UTF-16 code unit | UTF-16 |
| `1.0` | `1.0` | `1` | `1` |
| `1e-7` | `1e-07` | `1e-7` | `1e-7` |
| Duplicate key | last value wins | last value wins | refused at parse |
| `9007199254740993` | exact | `9007199254740992` | refused above 2^53−1 |
| Non-integral number | as given | as given | refused in a signed payload |

`vectors/canonicalization-vectors.json` carries the cases, and
`test_canonicalization.py` runs them through both implementations and compares
case by case. A missing Node runtime is reported as a skip, not a pass, because a
parity check that did not run is not a parity result.

Two consequences worth stating, because they are policy rather than mechanics:

- **A decimal amount is a string.** A binary float has no canonical decimal form
  across languages, and a monetary amount is not a binary float.
- **An integer outside ±(2^53−1) is refused at parse time**, not at
  canonicalization, so the rule holds for a document that is dispatched out of
  scope and never reaches the canonicalizer.

## Frozen forms

A signer renders a timestamp once and signs those bytes. The profile fixes the
rendering, because one instant has several spellings and a signature admits one:

- timestamps: UTC, `Z` suffix, seconds or exactly three fractional digits.
  `2026-12-13T10:00:01+00:00`, `...01.123456Z` and `...01z` are refused.
- digests: 64 lowercase hex digits, optionally `sha256:`-prefixed. Uppercase,
  short and whitespace-padded values are refused. Bare hex is permitted because
  the pinned receipts already carry it, and refusing it would make them
  unverifiable without a re-sign the repository cannot perform.

The verifier reports `body_digest`, the SHA-256 of the exact bytes it verified,
so a disputed receipt can be diagnosed without guessing which parser or which
serialization was involved.

## What the verifier refuses to conclude

The verdict answers one question: was arrival established. It does not answer
whether the action was permitted, and the output says so twice — in an
`answers` block with `authority_established: false`, and in a printed
`NOT-AN-AUTHORITY-CLAIM` line on the verdict path.

The verifier holds no revocation registry, no execution log and no clock the
signer had to agree with. `revoked_at` is therefore *reported*, never
adjudicated: when a receipt records a revocation at or before its own
`recorded_at` while `decision` is `Allow`, the verifier reports
`decision_was_allow_after_revocation: true` and leaves the finding to a
component that holds live authority. It does not change the arrival verdict,
because a revocation question and an arrival question have different answers and
collapsing them would let one answer stand in for the other.

## Running the tests

```console
$ python -m pip install jsonschema dilithium-py
$ python conformance/nti-receipts/verify_wimse_receipt.py --self-test
$ python conformance/nti-receipts/test_canonicalization.py
$ python conformance/nti-receipts/test_verifier.py
```

`--self-test` needs no key and no fixture; it runs the canonicalization vectors
only.

## Attaching to AITB

`../aitb/nti_instrument.py` is the verifier as an AITB instrument, and
`../aitb/nti-instrument.json` is the preset that puts it on the bench. The good
case is `WIMSE-EX-01`; the bad case is that receipt with `arrivals` flipped and
the signature untouched, generated at run time so no tampered artifact is
committed.

```console
$ python conformance/aitb/nti_instrument.py --fixture good   # INSTRUMENT: PASS, exit 0
$ python conformance/aitb/nti_instrument.py --fixture bad    # INSTRUMENT: RED, exit 1
```

AITB does not consume a vectors file. It runs two commands and checks that one
passes and the other turns red, so the attachment is a preset with two `cmd`
lines rather than a pointer to `vectors/`. The preset's paths assume the two
repositories are cloned as siblings; editing those two lines is the documented
attachment step.

## Scope

The private key is not in this repository. The receipts are fixed artifacts; to
re-sign you need a key of your own and the recipe above. `revoked_at` is
carried as `null` in all three receipts: nothing was revoked in these cases.

## Revision 2: `nti.wimse.interop/2`

Revision 1 is frozen as published: same fields, four Merkle slots, pinned roots.
Revision 2 adds a fifth slot for `signing_key_id` and requires the status
provenance (`source_id`, `source_version`, `response_digest`, `recorded_at`,
`revoked_at`) that makes a status answer checkable. Adding a slot changes every
root, so the two revisions are separate and a verifier must not check a receipt
under a revision it does not name.

The normative shape is `conformance/schema/nti-receipt-schema-v2.json`. The
receipts for revision 2 are not committed here: they are generated and pinned in
`Neutral-Trust-Infrastructure/interop/wimse-v2/`, together with `cases.json`,
which records the expected `integrity_verdict`, `authority_verdict`,
`final_verdict` and exit code for each of the six cases. That table is what a
second implementation should be checked against.

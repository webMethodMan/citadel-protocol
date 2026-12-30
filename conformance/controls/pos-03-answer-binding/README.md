# POS-03 companion · Which call did this answer?

This offline control tests the consumer immediately before it accepts a
provider confirmation. POS-03 itself already has a settled entry. Its
operation, action, issuer, grant, application payload and outcome are
used here with fresh synthetic requests and test keys.

Run `python3 -B check.py` here with Python 3.10+ and the Python package
`cryptography` (Ed25519). Exit 0 means all expected rows and final
states matched. Each output row lists slot, association, diagnostic,
state before and state after. Diagnostics are local to the test.

## Evidence

X is the original execution. The provider signed an effect receipt E
naming H(X). Two later read-only calls R and S refer to that operation.
Their bodies differ only in request ID. Before processing answers the
test recorder independently fixed a signed mapping of each slot to H(Q).
Q is the entire signed application request, including its signature.
Each provider answer A covers its request reference and the same E.

For these inputs, H is lowercase hex SHA-256 over compact UTF-8 JSON
with recursively sorted keys and no trailing newline. The signed data
uses printable ASCII strings and objects only. Ed25519 signs the ASCII
prefix `example.pos03.v1`, one zero byte and the encoded body. Raw
public keys and signatures are hex. The control pins the whole fixture
before parsing it. Its keys, role authority and recording order are test
premises. An implementation can use another authenticated reference
that uniquely selects the same call in scope.

## Replay

Each triple selects an expected slot, retained request packet and
delivered answer. Null withholds the packet. A trailing ! flips bit 0
of signature byte 0 for the invalid-signature control only. Each view
starts from the same IN_FLIGHT snapshot.

| View | Expected observation |
| --- | --- |
| original | Two supported pairings, one commitment. |
| reverse_intact | Process the intact pairs in order S, R. S moves the action to COMMITTED. R also matches and leaves the cached effect digest unchanged. |
| exchange | Move intact answers only. Both signatures and E remain valid. Both pairings are refuted. No commitment. |
| absent_packet, moved_packet, absent_reference | Unverified for three distinct reasons. |
| bad_signature | Unverified with invalid evidence. This cannot pass as a swap. |
| restore | The first two associations remain refuted. Correct answers then allow one commitment. |
| late_mismatch | A late mismatched answer cannot reopen the committed action. |

In [Andrii Akhtanin's comparison](https://github.com/webMethodMan/wimse-delegation-interop-profile/pull/4#issuecomment-7729748562),
`reverse_intact` and `exchange` present the same signed answers in the
same order (S, R). Only `reverse_intact` preserves both pairings.

An effect may have occurred even if a pairing is refuted. No other
authoritative confirmation is available to the consumer in this model.
A second delivery of identical request bytes retains H(Q). Establishing
the exact delivery attempt needs independent receiver evidence.

This control has no execution interface. Verify actual redispatch
and effect counts independently in a live test. No new HTTP behavior,
grant validation, DPoP, release policy or ingress coverage is tested.

Based on [Andrii Akhtanin’s proposal](https://github.com/webMethodMan/wimse-delegation-interop-profile/pull/2#issuecomment-7699487302)
and the [Radiolaria recording](https://github.com/AAkhtanin/radiolaria-experiments/tree/e31f1923977d269352350e1783693f88dae07f4b/experiments/order-recovery-kars).
The recording pairs reconciliation with a duplicate. This control retains
both signed requests and holds the type of call constant.

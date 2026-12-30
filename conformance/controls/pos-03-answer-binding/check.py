"""Replay the POS-03 consumer control offline. No execute or network interface."""
import hashlib
import json
from pathlib import Path
from copy import deepcopy

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).parent
FIXTURE = "5b104964d20f3ff8c018143714d063ab319470ff6001210a5f0f73654b0b1a15"
EFFECT = "727904c899ea2fe461ceab6c8e1fd8b2e453d1700703613bde0ebb22768ae2bb"


def require(condition, label):
    if not condition:
        raise ValueError(label)


def canonical(obj):
    # Only the pinned printable ASCII subset. No general HTTP or JCS encoder.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def verify(keys, envelope, role, kind):
    if set(envelope) != {"body", "signature"} or envelope["body"]["type"] != kind:
        return False
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys[role]))
    try:
        key.verify(bytes.fromhex(envelope["signature"]),
                   b"example.pos03.v1\x00" + canonical(envelope["body"]))
    except (InvalidSignature, ValueError):
        return False
    return True


def load():
    raw = (HERE / "fixture.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == FIXTURE, "fixture pin")
    data = json.loads(raw)
    keys, x = data["keys"], data["execution"]
    require(len(set(keys.values())) == 3, "signer roles")
    require(verify(keys, x, "caller", "request") and x["body"]["method"] == "execute", "origin")
    q1, q2 = (data["packets"][s]["request"]["body"] for s in "RS")
    a1, a2 = (data["answers"][s]["body"] for s in "RS")
    require(len({q1["request_id"], q2["request_id"], x["body"]["request_id"]}) == 3, "unique IDs")
    require(q1 != q2 and dict(q1, request_id=q2["request_id"]) == q2, "request isolation")
    require(a1 != a2 and dict(a1, request_sha256=a2["request_sha256"]) == a2, "answer isolation")
    return data


def evaluate(keys, x, slot, packet, answer):
    """The consumer receives one presentation, with no oracle or other slots."""
    if not verify(keys, answer, "provider", "reply"):
        return "unverified", "invalid_answer"
    if packet is None:
        return "unverified", "missing_request"
    q, index = packet["request"], packet["index"]
    if not (verify(keys, q, "caller", "request") and verify(keys, index, "recorder", "index")
            and index["body"] == dict(type="index", slot=slot, request_sha256=digest(q))
            and q["body"]["scope"] == x["body"]["scope"]):
        return "unverified", "invalid_slot"
    a = answer["body"]
    if not a.get("request_sha256"):
        return "unverified", "missing_ref"
    if digest(q) != a["request_sha256"]:
        return "refuted", "different_call"
    effect = a["effect"]
    if not (verify(keys, effect, "provider", "effect")
            and effect["body"]["execution_ref"] == digest(x)
            and effect["body"].get("outcome_digest")):
        return "supported", "effect_conflict"
    if q["body"]["method"] != "reconcile" or a["result"] != "CONFIRMED_EXECUTED":
        return "supported", "no_confirmation"
    return "supported", "confirmed"


def run(data, steps):
    state, cached, rows = "IN_FLIGHT", None, []
    for slot, retained, label in steps:
        packet = data["packets"][retained] if retained is not None else None
        answer = deepcopy(data["answers"][label.removesuffix("!")])
        if label.endswith("!"):
            signature = bytearray.fromhex(answer["signature"])
            signature[0] ^= 1
            answer["signature"] = signature.hex()
        relation, reason = evaluate(data["keys"], data["execution"], slot, packet, answer)
        before = state
        if reason == "confirmed" and state == "IN_FLIGHT":
            state, cached = "COMMITTED", digest(answer["body"]["effect"])
        rows.append([slot, relation, reason, before, state])
    return dict(rows=rows, state=state, cached_effect=cached)


def preconditions(data):
    """Verify the controlled variable independently of the consumer decision."""
    keys, x = data["keys"], data["execution"]
    for slot in "RS":
        packet = data["packets"][slot]
        q, idx = packet["request"], packet["index"]
        require(verify(keys, q, "caller", "request") and verify(keys, idx, "recorder", "index"),
                "caller/recorder")
        require(idx["body"] == dict(type="index", slot=slot, request_sha256=digest(q))
                and q["body"]["scope"] == x["body"]["scope"]
                and q["body"]["method"] == "reconcile", "independent slot")
        for name, answer in data["answers"].items():
            e = answer["body"]["effect"]
            require(verify(keys, answer, "provider", "reply")
                    and verify(keys, e, "provider", "effect")
                    and digest(e) == EFFECT and e["body"]["execution_ref"] == digest(x),
                    "intact answer and original effect")
            ref = answer["body"].get("request_sha256")
            if name == "no_ref":
                require(ref is None, "missing reference control")
            else:
                require((ref == digest(q)) == (name == slot), "reference matrix")


def check(data):
    preconditions(data)
    # Exact row and state comparisons, including the intermediate state after each answer.
    f, c = "IN_FLIGHT", "COMMITTED"
    r = ["R", "supported", "confirmed", f, c]
    s = ["S", "supported", "confirmed", c, c]
    crossed = [[slot, "refuted", "different_call", f, f] for slot in "RS"]
    expected = {
        "original": [r, s],
        "reverse_intact": [
            ["S", "supported", "confirmed", f, c],
            ["R", "supported", "confirmed", c, c],
        ],
        "exchange": crossed,
        "absent_packet": [["R", "unverified", "missing_request", f, f]],
        "moved_packet": [["R", "unverified", "invalid_slot", f, f]],
        "absent_reference": [["R", "unverified", "missing_ref", f, f]],
        "bad_signature": [["R", "unverified", "invalid_answer", f, f]],
        "restore": crossed + [r, s],
        "late_mismatch": [r, ["S", "refuted", "different_call", c, c]]
    }
    require(data["views"].keys() == expected.keys(), "case inventory")
    reports = {}
    for name, steps in data["views"].items():
        result = run(data, steps)
        state = expected[name][-1][-1]
        require(result == dict(rows=expected[name], state=state,
                               cached_effect=EFFECT if state == c else None), name)
        reports[name] = result
    return reports


if __name__ == "__main__":
    print(json.dumps(check(load()), indent=2))

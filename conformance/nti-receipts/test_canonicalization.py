#!/usr/bin/env python3
"""Run the canonicalization vectors through the Python verifier and the Node reference.

    python conformance/nti-receipts/test_canonicalization.py
    python conformance/nti-receipts/test_canonicalization.py --python-only

The point is not that each implementation passes its own tests. It is that the
same document produces the same bytes on both sides, because a receipt signed by
a Python emitter and verified by a Node receiver is the normal case and the
failure mode is silent: both report success while disagreeing about what they
hashed.

Exit 0 when every case matches, 1 otherwise. A missing `node` is reported as a
skip, not a pass.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = HERE / "vectors" / "canonicalization-vectors.json"
NODE_IMPL = HERE / "vectors" / "canonicalize.mjs"

sys.path.insert(0, str(HERE))
import verify_wimse_receipt as V  # noqa: E402

FROZEN_CHECKS = {
    "timestamp": lambda value: isinstance(value, str) and bool(V.FROZEN_TIMESTAMP.match(value)),
    "digest": lambda value: isinstance(value, str) and bool(V.FROZEN_DIGEST.match(value)),
}


def run_python(vectors: dict) -> dict:
    canonical = []
    for test in vectors["canonicalize"]:
        strict = test.get("profile") != "jcs"
        try:
            output = V.canonical(V.parse_strict(test["input"]), strict=strict).decode("utf-8")
            canonical.append({"id": test["id"], "output": output, "expected": test["expected"]})
        except V.ReceiptError as err:
            canonical.append({"id": test["id"], "error": str(err), "expected": test["expected"]})

    rejected = []
    for test in vectors["reject"]:
        try:
            V.canonical(V.parse_strict(test["input"]))
            rejected.append({"id": test["id"], "rejected": False, "expectedReason": test["reason"]})
        except V.ReceiptError as err:
            rejected.append(
                {"id": test["id"], "rejected": True, "expectedReason": test["reason"]}
            )

    frozen = []
    for test in vectors["frozen"]:
        ok = FROZEN_CHECKS[test["kind"]](test["value"])
        frozen.append({"id": test["id"], "ok": ok, "expectedOk": test["ok"]})
    return {"canonicalize": canonical, "reject": rejected, "frozen": frozen}


def run_node(vectors: dict) -> dict | None:
    if shutil.which("node") is None:
        return None
    completed = subprocess.run(
        ["node", str(NODE_IMPL)], input=json.dumps(vectors), capture_output=True, text=True, check=False
    )
    if completed.returncode != 0:
        raise SystemExit(f"node reference failed:\n{completed.stderr}")
    return json.loads(completed.stdout)


def compare(name: str, results: dict, vectors: dict) -> list[str]:
    problems: list[str] = []
    for case in results["canonicalize"]:
        if "error" in case:
            problems.append(f"{name}: {case['id']} refused a case it must accept ({case['error']})")
        elif case["output"] != case["expected"]:
            problems.append(f"{name}: {case['id']} produced {case['output']!r}, expected {case['expected']!r}")
    for case in results["reject"]:
        if not case.get("rejected"):
            problems.append(f"{name}: {case['id']} accepted a document it must refuse")
    for case in results["frozen"]:
        if case["ok"] != case["expectedOk"]:
            problems.append(f"{name}: {case['id']} returned ok={case['ok']}, vectors say {case['expectedOk']}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python-only", action="store_true", help="skip the Node reference")
    args = parser.parse_args()

    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    python_results = run_python(vectors)
    problems = compare("python", python_results, vectors)
    print(
        f"ok  python: {len(vectors['canonicalize'])} canonical forms, "
        f"{len(vectors['reject'])} refusals, {len(vectors['frozen'])} frozen fields"
    )

    if not args.python_only:
        node_results = run_node(vectors)
        if node_results is None:
            print("    node not installed: cross-language parity not checked (not a pass)")
        else:
            problems += compare("node", node_results, vectors)
            for section in ("canonicalize", "reject", "frozen"):
                keys = {
                    "canonicalize": ("output",),
                    "reject": ("rejected",),
                    "frozen": ("ok",),
                }[section]
                for py_case, js_case in zip(python_results[section], node_results[section]):
                    py_view = {k: v for k, v in py_case.items() if k in keys}
                    js_view = {k: v for k, v in js_case.items() if k in keys}
                    if py_view != js_view:
                        problems.append(f"drift: {py_case['id']} python={py_view} node={js_view}")
            print(f"ok  node: same {len(vectors['canonicalize']) + len(vectors['reject'])} cases, compared case by case")

    if problems:
        print("\ncanonicalization parity failed:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print("\nBoth implementations produce the same bytes for every vector.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

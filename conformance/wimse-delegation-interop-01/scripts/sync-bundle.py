#!/usr/bin/env python3
"""Verify or sync the pinned WIMSE interop conformance bundle (zero network access).

Usage:
  Verify the checked-in bundle against interop-source.lock:
    python3 conformance/wimse-delegation-interop-01/scripts/sync-bundle.py --verify

  Sync from a local vectors.json checkout or exported tarball:
    python3 conformance/wimse-delegation-interop-01/scripts/sync-bundle.py --from-file /path/to/vectors.json
    python3 conformance/wimse-delegation-interop-01/scripts/sync-bundle.py --from-file /path/to/bundle.tar.gz --pinned-ref draft-01 --pinned-commit <sha>
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tarfile
from pathlib import Path
from typing import Any

CONFORMANCE_DIR = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = CONFORMANCE_DIR.parent.parent
DEFAULT_LOCK_PATH = CONFORMANCE_DIR / "interop-source.lock"
DEFAULT_BUNDLE_REL_PATH = "conformance/wimse-delegation-interop-01/bundles/vectors.json"
DEFAULT_SOURCE_REPO = "webMethodMan/wimse-delegation-interop-profile"
REQUIRED_LOCK_FIELDS = (
    "source_repo",
    "bundle_path",
    "bundle_sha256",
    "vector_count",
    "pinned_ref",
)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key '{key}'")
        obj[key] = value
    return obj


def compute_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def is_valid_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


def resolve_safe_bundle_path(bundle_rel_path: str) -> Path:
    rel = Path(bundle_rel_path)
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError(
            f"lockfile bundle_path '{bundle_rel_path}' must be a safe workspace-relative path"
        )
    resolved = (WORKSPACE_ROOT / rel).resolve()
    workspace_resolved = WORKSPACE_ROOT.resolve()
    if resolved != workspace_resolved and workspace_resolved not in resolved.parents:
        raise ValueError(
            f"lockfile bundle_path '{bundle_rel_path}' escapes workspace root"
        )
    return resolved


def load_lockfile(lock_path: Path) -> dict[str, Any]:
    if not lock_path.is_file():
        raise FileNotFoundError(f"lockfile not found: {lock_path}")
    text = lock_path.read_text(encoding="utf-8")
    data = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    if not isinstance(data, dict):
        raise ValueError(f"lockfile must be a JSON object: {lock_path}")

    for field in REQUIRED_LOCK_FIELDS:
        if field not in data:
            raise ValueError(f"lockfile missing required field '{field}': {lock_path}")

    for str_field in ("source_repo", "bundle_path", "pinned_ref"):
        if not isinstance(data[str_field], str) or not data[str_field].strip():
            raise ValueError(f"lockfile field '{str_field}' must be a non-empty string")

    if not is_valid_sha256_hex(data["bundle_sha256"]):
        raise ValueError(
            f"lockfile field 'bundle_sha256' must be 64 lowercase hex characters, got '{data['bundle_sha256']}'"
        )

    if isinstance(data["vector_count"], bool) or not isinstance(data["vector_count"], int) or data["vector_count"] <= 0:
        raise ValueError(
            f"lockfile field 'vector_count' must be a positive integer, got {data['vector_count']!r}"
        )

    return data


def parse_and_validate_bundle(raw: bytes, label: str) -> tuple[list[str], str | None]:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid JSON in {label}: {exc}") from exc

    schema_version: str | None = None
    if isinstance(parsed, dict) and isinstance(parsed.get("vectors"), list):
        vectors = parsed["vectors"]
        if isinstance(parsed.get("schema_version"), str):
            schema_version = parsed["schema_version"]
    elif isinstance(parsed, list):
        vectors = parsed
    else:
        raise ValueError(f"{label} must contain a JSON array of conformance vectors")

    if not vectors:
        raise ValueError(f"{label} contains zero vectors")

    seen: set[str] = set()
    ids: list[str] = []
    for idx, entry in enumerate(vectors):
        if not isinstance(entry, dict):
            raise ValueError(f"{label} entry at index {idx} is not a JSON object")
        vec_id = entry.get("id")
        if not isinstance(vec_id, str) or not vec_id.strip():
            raise ValueError(f"{label} entry at index {idx} has missing or empty 'id'")
        if vec_id in seen:
            raise ValueError(f"duplicate vector id '{vec_id}' in {label}")
        payload = entry.get("payload")
        if isinstance(payload, dict) and "id" in payload and payload["id"] != vec_id:
            raise ValueError(
                f"vector id mismatch at index {idx} in {label}: top-level '{vec_id}' != payload.id '{payload['id']}'"
            )
        seen.add(vec_id)
        ids.append(vec_id)

    return ids, schema_version


def read_source_bundle_bytes(source_path: Path) -> tuple[bytes, str]:
    if not source_path.is_file():
        raise FileNotFoundError(f"source file not found: {source_path}")

    if tarfile.is_tarfile(source_path):
        with tarfile.open(source_path, mode="r:*") as tf:
            candidates = [
                member
                for member in tf.getmembers()
                if member.isfile() and Path(member.name).name == "vectors.json"
            ]
            if not candidates:
                raise ValueError(f"no vectors.json member found inside archive {source_path}")
            if len(candidates) > 1:
                names = ", ".join(m.name for m in candidates)
                raise ValueError(
                    f"multiple vectors.json members found inside archive {source_path}: {names}"
                )
            extracted = tf.extractfile(candidates[0])
            if extracted is None:
                raise ValueError(f"could not read archive member {candidates[0].name}")
            return extracted.read(), f"{source_path}:{candidates[0].name}"

    return source_path.read_bytes(), str(source_path)


def verify_bundle(lock_path: Path) -> int:
    lock = load_lockfile(lock_path)
    bundle_path = resolve_safe_bundle_path(lock["bundle_path"])
    if not bundle_path.is_file():
        raise FileNotFoundError(f"bundle file not found: {bundle_path}")

    raw = bundle_path.read_bytes()
    actual_sha256 = compute_sha256(raw)
    if actual_sha256 != lock["bundle_sha256"]:
        raise ValueError(
            "SHA-256 mismatch for "
            f"{lock['bundle_path']}: expected {lock['bundle_sha256']} (from {lock_path.name}), "
            f"computed {actual_sha256}"
        )

    ids, _ = parse_and_validate_bundle(raw, str(bundle_path))
    if len(ids) != lock["vector_count"]:
        raise ValueError(
            f"vector_count mismatch for {lock['bundle_path']}: "
            f"expected {lock['vector_count']} (from {lock_path.name}), parsed {len(ids)}"
        )

    print(
        f"OK: {lock['bundle_path']} verified "
        f"(sha256={actual_sha256}, vectors={len(ids)}, pinned_ref={lock['pinned_ref']})"
    )
    return 0


def sync_from_file(
    source_path: Path,
    lock_path: Path,
    pinned_ref: str | None,
    pinned_commit: str | None,
) -> int:
    new_raw, source_label = read_source_bundle_bytes(source_path)
    new_ids, detected_schema_version = parse_and_validate_bundle(new_raw, source_label)
    new_sha256 = compute_sha256(new_raw)

    if lock_path.is_file():
        lock = load_lockfile(lock_path)
    else:
        lock = {
            "source_repo": DEFAULT_SOURCE_REPO,
            "bundle_path": DEFAULT_BUNDLE_REL_PATH,
            "bundle_sha256": new_sha256,
            "vector_count": len(new_ids),
            "pinned_ref": pinned_ref or "draft-01",
            "pinned_commit": pinned_commit,
            "schema_version": detected_schema_version,
        }

    bundle_path = resolve_safe_bundle_path(lock["bundle_path"])
    old_sha256 = lock.get("bundle_sha256")
    old_ids: list[str] = []
    if bundle_path.is_file():
        old_ids, _ = parse_and_validate_bundle(bundle_path.read_bytes(), str(bundle_path))

    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    bundle_path.write_bytes(new_raw)

    updated_lock = {
        "source_repo": lock["source_repo"],
        "bundle_path": lock["bundle_path"],
        "bundle_sha256": new_sha256,
        "vector_count": len(new_ids),
        "pinned_ref": pinned_ref if pinned_ref is not None else lock["pinned_ref"],
        "pinned_commit": pinned_commit if pinned_commit is not None else lock.get("pinned_commit"),
        "schema_version": (
            detected_schema_version
            if detected_schema_version is not None
            else lock.get("schema_version")
        ),
    }
    lock_path.write_text(json.dumps(updated_lock, indent=2) + "\n", encoding="utf-8")

    old_set = set(old_ids)
    new_set = set(new_ids)
    added = sorted(new_set - old_set)
    removed = sorted(old_set - new_set)
    unchanged = len(old_set & new_set)

    print(f"Synced {source_label} -> {lock['bundle_path']}")
    print(f"SHA-256: {old_sha256} -> {new_sha256}")
    print(f"Vector count: {len(old_ids)} -> {len(new_ids)} ({unchanged} unchanged)")
    if not added and not removed:
        print(f"Vector ID diff: no changes ({len(new_ids)} vectors)")
    else:
        if added:
            print(f"Added IDs ({len(added)}): {', '.join(added)}")
        if removed:
            print(f"Removed IDs ({len(removed)}): {', '.join(removed)}")

    return verify_bundle(lock_path)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify or sync conformance/wimse-delegation-interop-01/bundles/vectors.json against interop-source.lock."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--verify",
        action="store_true",
        help="Verify bundles/vectors.json checksum, JSON structure, unique IDs, and vector_count against interop-source.lock (no network access).",
    )
    mode.add_argument(
        "--from-file",
        type=Path,
        metavar="PATH",
        help="Copy a local vectors.json (or tarball containing vectors.json), validate it, update interop-source.lock, and print the vector ID diff.",
    )
    parser.add_argument(
        "--lockfile",
        type=Path,
        default=DEFAULT_LOCK_PATH,
        help=f"Path to interop-source.lock (default: {DEFAULT_LOCK_PATH})",
    )
    parser.add_argument(
        "--pinned-ref",
        type=str,
        default=None,
        help="Optional upstream ref/tag to record in interop-source.lock when using --from-file.",
    )
    parser.add_argument(
        "--pinned-commit",
        type=str,
        default=None,
        help="Optional upstream commit SHA to record in interop-source.lock when using --from-file.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.verify:
            if args.pinned_ref is not None or args.pinned_commit is not None:
                parser.error("--pinned-ref and --pinned-commit are only valid with --from-file")
            return verify_bundle(args.lockfile)
        return sync_from_file(
            args.from_file,
            args.lockfile,
            args.pinned_ref,
            args.pinned_commit,
        )
    except Exception as exc:  # noqa: BLE001 - intentional top-level CLI error reporting
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

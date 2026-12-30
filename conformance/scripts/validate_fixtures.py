import glob
import json
import sys
from collections import Counter
from jsonschema import Draft202012Validator

SCHEMA_PATH = "conformance/schema/fixture.schema.json"
FIXTURE_GLOBS = ("conformance/fixtures/positive/*.json", "conformance/fixtures/negative/*.json")


def main() -> int:
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        schema = json.load(f)

    validator = Draft202012Validator(schema)
    paths = sorted(p for g in FIXTURE_GLOBS for p in glob.glob(g))

    if not paths:
        print(f"ERROR: No fixtures matched {FIXTURE_GLOBS}")
        return 1

    failures = 0
    status_counts = Counter()

    for path in paths:
        with open(path, encoding="utf-8") as f:
            fixture = json.load(f)

        errors = [e.message for e in validator.iter_errors(fixture)]
        obs = fixture.get("expected", {}).get("receiver_observation")

        if obs:
            status = obs.get("expected_assertion_status")
            cov = obs.get("coverage_complete")
            if status:
                status_counts[status] += 1
            if status == "supported" and (cov is not True or obs.get("non_wimse_source") is True):
                errors.append("supported requires coverage_complete=true and non_wimse_source!=true")
            if status == "unverified" and (cov is not False or not obs.get("unsuppliable_fields")):
                errors.append("unverified requires coverage_complete=false and non-empty unsuppliable_fields")
            if status == "refuted" and obs.get("arrivals_observed_count", 0) < 1:
                errors.append("refuted requires arrivals_observed_count >= 1")

        if errors:
            failures += 1
            print(f"FAIL {path}: {errors}")

    if failures:
        print(f"FAILED: {failures}/{len(paths)} fixtures had errors.")
        return 1

    breakdown = ", ".join(f"{k}={v}" for k, v in sorted(status_counts.items()))
    suffix = f" ({breakdown})" if breakdown else ""
    print(f"PASS: {len(paths)}/{len(paths)} fixtures valid{suffix}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
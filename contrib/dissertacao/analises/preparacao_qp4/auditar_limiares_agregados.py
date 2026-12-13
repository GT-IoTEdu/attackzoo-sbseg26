#!/usr/bin/env python3
"""Audit the frozen QP4 aggregation thresholds and reproduce their selection."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

import caracterizar_limiares_agregados as characterization


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_RESULT = SCRIPT_DIR / "limiares_agregados_restritivos_v1.json"
DEFAULT_AUDIT = SCRIPT_DIR / "resultado_auditoria_limiares_agregados_v1.json"


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result", type=Path, default=DEFAULT_RESULT)
    parser.add_argument("--output", type=Path, default=DEFAULT_AUDIT)
    return parser.parse_args(argv)


def check(checks: list[dict[str, Any]], name: str, ok: bool, detail: Any = None) -> None:
    item: dict[str, Any] = {"check": name, "ok": bool(ok)}
    if detail is not None:
        item["detail"] = detail
    checks.append(item)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    result_path = args.result.resolve()
    output_path = args.output.resolve()
    try:
        result = characterization.read_json(result_path)
        method = result["method"]
        plan_path = (characterization.OVERLEAF_ROOT / method["plan"]).resolve()
        matrix_path = (characterization.OVERLEAF_ROOT / method["matrix"]).resolve()
        mechanism_path = (characterization.OVERLEAF_ROOT / method["mechanism"]).resolve()
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"[ERROR] invalid result: {exc}", file=sys.stderr)
        return 2

    checks: list[dict[str, Any]] = []
    check(checks, "result_status_complete", result.get("status") == "complete")
    check(checks, "six_rules_frozen", result.get("status_counts") == {"frozen": 6})
    check(
        checks,
        "plan_sha256",
        plan_path.is_file() and characterization.sha256_file(plan_path) == method.get("plan_sha256"),
    )
    check(
        checks,
        "matrix_sha256",
        matrix_path.is_file() and characterization.sha256_file(matrix_path) == method.get("matrix_sha256"),
    )
    check(
        checks,
        "mechanism_sha256",
        mechanism_path.is_file()
        and characterization.sha256_file(mechanism_path) == method.get("mechanism_sha256"),
    )
    protection = result.get("test_protection", {})
    check(
        checks,
        "development_scope_only",
        protection.get("development_runs") == ["run01", "run02", "run03"]
        and protection.get("validation_run_accessed") is False
        and protection.get("protected_test_run_accessed") is False,
    )

    input_checks = 0
    input_failures: list[str] = []
    for rule in result.get("rules", []):
        for source in rule.get("inputs", []):
            input_checks += 2
            source_path = (characterization.OVERLEAF_ROOT / source["source"]).resolve()
            timing_path = (characterization.OVERLEAF_ROOT / source["timing_source"]).resolve()
            if not source_path.is_file() or characterization.sha256_file(source_path) != source["source_sha256"]:
                input_failures.append(str(source["source"]))
            if not timing_path.is_file() or characterization.sha256_file(timing_path) != source["timing_source_sha256"]:
                input_failures.append(str(source["timing_source"]))
    check(
        checks,
        "all_input_hashes",
        not input_failures and input_checks > 0,
        {"hashes_checked": input_checks, "failures": sorted(set(input_failures))},
    )

    recompute_args = argparse.Namespace(
        attackzoo_root=characterization.ATTACKZOO_ROOT,
        plan=plan_path,
        matrix=matrix_path,
        output=result_path,
        ntl_full_dir=characterization.DEFAULT_NTL_FULL,
    )
    try:
        reproduced = characterization.compute_result(
            recompute_args, generated_at=str(result.get("generated_at_utc"))
        )
        check(checks, "rules_reproduced", reproduced.get("rules") == result.get("rules"))
        check(checks, "scope_reproduced", reproduced.get("scope") == result.get("scope"))
        check(
            checks,
            "selection_policy_reproduced",
            reproduced.get("selection_policy") == result.get("selection_policy"),
        )
        check(
            checks,
            "timestamp_interpretation_reproduced",
            reproduced.get("timestamp_interpretation")
            == result.get("timestamp_interpretation"),
        )
    except Exception as exc:  # The audit must report, not hide, any reproduction failure.
        check(checks, "reproduction_completed", False, str(exc))

    failed = [item["check"] for item in checks if not item["ok"]]
    audit = {
        "schema_version": 1,
        "audit_id": "qp4_restrictive_aggregation_thresholds_audit_v1",
        "audited_at_utc": characterization.utc_now(),
        "status": "approved" if not failed else "rejected",
        "result": characterization.portable_path(result_path),
        "result_sha256": characterization.sha256_file(result_path),
        "checks": checks,
        "summary": {
            "checks": len(checks),
            "passed": len(checks) - len(failed),
            "failed": len(failed),
            "failed_checks": failed,
        },
    }
    characterization.atomic_json(output_path, audit)
    print(
        f"[audit] status={audit['status']} passed={audit['summary']['passed']}/"
        f"{audit['summary']['checks']} output={output_path}",
        flush=True,
    )
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())

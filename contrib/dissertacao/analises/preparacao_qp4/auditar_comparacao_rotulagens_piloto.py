#!/usr/bin/env python3
"""Reproduce and audit the paired permissive/restrictive pilot comparison."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

import comparar_rotulagens_piloto as comparison
import executar_piloto_preparacao as common


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_COMPARISON = SCRIPT_DIR / "comparacao_rotulagens_piloto_v1.json"
DEFAULT_OUTPUT = SCRIPT_DIR / "resultado_auditoria_comparacao_rotulagens_piloto_v1.json"


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--comparison", type=Path, default=DEFAULT_COMPARISON)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    return parser.parse_args(argv)


def add(checks: list[dict[str, Any]], name: str, ok: bool) -> None:
    checks.append({"check": name, "ok": bool(ok)})


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        result = common.load_json(args.comparison.resolve())
        plan_path = (comparison.OVERLEAF_ROOT / str(result["plan"])).resolve()
        matrix_path = (comparison.OVERLEAF_ROOT / str(result["matrix"])).resolve()
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] invalid comparison: {exc}", file=sys.stderr)
        return 2

    checks: list[dict[str, Any]] = []
    add(checks, "comparison_approved", result.get("status") == "approved" and not result.get("errors"))
    add(
        checks,
        "attack_denominators",
        result.get("attack_status_counts")
        == {
            "coherent": 6,
            "not_comparable_missing_permissive_track": 7,
            "not_comparable_restrictive_unavailable": 8,
        },
    )
    add(
        checks,
        "benign_denominators",
        result.get("benign_status_counts")
        == {"coherent": 4, "not_comparable_missing_permissive_track": 2},
    )
    add(checks, "plan_sha256", common.sha256_file(plan_path) == result.get("plan_sha256"))
    add(checks, "matrix_sha256", common.sha256_file(matrix_path) == result.get("matrix_sha256"))
    add(
        checks,
        "mechanism_sha256",
        common.sha256_file(Path(comparison.__file__).resolve()) == result.get("mechanism_sha256"),
    )
    artifact_hashes_ok = True
    for artifact in result.get("artifacts", {}).values():
        for kind in ("manifest", "summary"):
            path = (comparison.OVERLEAF_ROOT / str(artifact[kind])).resolve()
            artifact_hashes_ok &= path.is_file() and common.sha256_file(path) == artifact[f"{kind}_sha256"]
    add(checks, "pilot_artifact_hashes", artifact_hashes_ok)
    protection = result.get("test_protection", {})
    add(
        checks,
        "development_only",
        protection
        == {
            "development_only": True,
            "validation_accessed": False,
            "protected_test_accessed": False,
        },
    )

    try:
        recompute_args = argparse.Namespace(
            plan=plan_path,
            matrix=matrix_path,
            permissive_dir=comparison.DEFAULT_PERMISSIVE,
            restrictive_dir=comparison.DEFAULT_RESTRICTIVE,
            output=args.comparison.resolve(),
            dry_run=False,
        )
        reproduced = comparison.compute(recompute_args)
        add(
            checks,
            "attack_comparisons_reproduced",
            reproduced["attack_comparisons"] == result.get("attack_comparisons"),
        )
        add(
            checks,
            "benign_comparisons_reproduced",
            reproduced["benign_comparisons"] == result.get("benign_comparisons"),
        )
    except Exception:
        add(checks, "comparison_reproduction", False)

    failed = [item["check"] for item in checks if not item["ok"]]
    audit = {
        "schema_version": 1,
        "audit_id": "qp4_permissive_restrictive_paired_comparison_audit_v1",
        "audited_at_utc": common.utc_now(),
        "status": "approved" if not failed else "rejected",
        "comparison": comparison.portable_path(args.comparison.resolve()),
        "comparison_sha256": common.sha256_file(args.comparison.resolve()),
        "checks": checks,
        "summary": {
            "checks": len(checks),
            "passed": len(checks) - len(failed),
            "failed": len(failed),
            "failed_checks": failed,
        },
    }
    common.atomic_json(args.output.resolve(), audit)
    print(
        f"Comparison audit {audit['status']}: {audit['summary']['passed']}/"
        f"{audit['summary']['checks']} checks."
    )
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())

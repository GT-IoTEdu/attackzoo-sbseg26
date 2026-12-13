#!/usr/bin/env python3
"""Audita o plano congelado da seleção de atributos A2 restritiva v2."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.metadata
import json
import os
import platform
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PLAN = HERE / "plano_selecao_atributos_a2_catalogo_v2.json"
RESULT = HERE / "resultado_auditoria_plano_selecao_atributos_a2_catalogo_v2.json"
REQUIREMENTS = HERE / "requirements_selecao_atributos_a2_catalogo_v2.txt"
EXPECTED_REQUIREMENTS_SHA256 = "fdc1f74fd3b5832a88f4a933b2aee12799e481e96dc27e57e0f75b8d64246d1c"
EXPECTED_INPUTS = {
    "protocolo/configuracao_analitica_v1.json": "f5cf164c78f2d839e3026d223e5ee2da2717e5b54f89400fc97a1e65293d79e9",
    "protocolo/PROTOCOLO_ANALITICO_V1.md": "47837ba59fa9bd855b95c722b2d7dbcef11100315f02cfb8a9c40bc36d2448a6",
    "protocolo/taxonomia_ataques.csv": "d6259297e84a6dcbfecd388599625121fa53e61879afd2c035c8539e2b3d96fe",
    "analises/preparacao_qp4/plano_consolidacao_preprocessamento_analitico_catalogo_v2.json": "1998a9ec10b94772a9809abb641e37ddbf039859cd260348a53003c02ad1bd91",
    "analises/preparacao_qp4/resultado_auditoria_plano_consolidacao_preprocessamento_analitico_catalogo_v2.json": "699a588d9233fd8e127c671139477ba4d7115426302c92e62b1bc87f23890cf7",
    "analises/preparacao_qp4/inventario_analitico_restritivo_catalogo_v2.json": "d26aff1569114242ffda350c9fd75b9e9e3be068d83545b55fd491f242465e0c",
    "analises/preparacao_qp4/resultado_auditoria_inventario_analitico_restritivo_catalogo_v2.json": "26930bbd5a4d90db1f964c6b66af6735bffddbf1a5c20159e88f05bc618f9ae2",
    "analises/preparacao_qp4/manifesto_preprocessamento_analitico_restritivo_catalogo_v2.json": "8cbf08dfe42bb4668300aac1366f05791e9bd90299b5157a6738e8b6fa4785a5",
    "analises/preparacao_qp4/resultado_auditoria_preprocessamento_analitico_restritivo_catalogo_v2.json": "dbed02b363bf78bfb8861706834e9cfbd5a302b67814569b7a3033a84fe56b3e",
}
EXISTING_PACKAGES = {
    "numpy": "2.5.0",
    "pandas": "3.0.4",
    "pyarrow": "24.0.0",
    "scipy": "1.18.0",
}
ADDITIONAL_PACKAGES = {
    "cloudpickle": "3.1.2",
    "joblib": "1.6.0",
    "scikit-learn": "1.9.1",
    "threadpoolctl": "3.7.0",
}
EXPECTED_REQUIREMENT_LINES = {
    "cloudpickle==3.1.2 --hash=sha256:9acb47f6afd73f60dc1df93bb801b472f05ff42fa6c84167d25cb206be1fbf4a",
    "joblib==1.6.0 --hash=sha256:3dbbf9f6e4b592a2357b854608e980fe6390d131d7a82f011a377ef2ebef7aba",
    "scikit-learn==1.9.1 --hash=sha256:e5d7b18a5b9dca241a74695f3275fa4c895a9dadc72b3d8df5fa9d1083c9b83e",
    "threadpoolctl==3.7.0 --hash=sha256:cd8b60b5641b45c67bbf73c64c843235fc2d8a480c87389f52f5dbee893b86be",
}
RUNS = ("run01", "run02", "run03")
LEVELS = ("L1", "L2", "L3")
EXTRACTORS = ("ntlflowlyzer", "scapy", "tshark")
METHODS = ("mutual_information", "mrmr", "random_forest_permutation_importance")
TOP_K = (5, 10, 20)
NOT_ANALYZABLE_PAIRS = {
    "iot_zenoh_pico_keepalive_flood/scapy",
    "iot_zenoh_pico_keepalive_flood/tshark",
    "iot_zenoh_pico_memory_exhaustion/scapy",
    "iot_zenoh_pico_memory_exhaustion/tshark",
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=RESULT)
    return parser.parse_args(argv)


def load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"objeto JSON esperado: {path}")
    return value


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def package_versions() -> dict[str, Optional[str]]:
    result: dict[str, Optional[str]] = {}
    for name in (*EXISTING_PACKAGES, *ADDITIONAL_PACKAGES):
        try:
            result[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            result[name] = None
    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    checks: list[str] = []
    errors: list[str] = []

    def require(condition: bool, message: str) -> None:
        if condition:
            checks.append(message)
        else:
            errors.append(message)

    observed_packages = package_versions()
    try:
        plan = load(PLAN)
        declared = {item["path"]: item["sha256"] for item in plan["normative_inputs"]}
        require(declared == EXPECTED_INPUTS, "nove insumos normativos e hashes congelados")
        for relative, expected in EXPECTED_INPUTS.items():
            path = ROOT / relative
            require(path.is_file() and sha(path) == expected, f"integridade normativa: {relative}")

        config = load(ROOT / "protocolo/configuracao_analitica_v1.json")
        previous_plan_audit = load(HERE / "resultado_auditoria_plano_consolidacao_preprocessamento_analitico_catalogo_v2.json")
        inventory = load(HERE / "inventario_analitico_restritivo_catalogo_v2.json")
        inventory_audit = load(HERE / "resultado_auditoria_inventario_analitico_restritivo_catalogo_v2.json")
        manifest = load(HERE / "manifesto_preprocessamento_analitico_restritivo_catalogo_v2.json")
        preprocessing_audit = load(HERE / "resultado_auditoria_preprocessamento_analitico_restritivo_catalogo_v2.json")

        require(plan.get("status") == "frozen_before_a2_implementation", "plano congelado antes da implementação A2")
        require(config.get("status") == "frozen_after_advisor_authorized_methodological_decision", "protocolo analítico congelado")
        require(previous_plan_audit.get("status") == "approved" and not previous_plan_audit.get("errors"), "plano de pré-processamento auditado")
        require(inventory_audit.get("status") == "approved" and not inventory_audit.get("errors"), "inventário analítico auditado")
        require(preprocessing_audit.get("status") == "approved" and preprocessing_audit.get("errors") == [], "pré-processamento auditado sem erros")
        require(manifest.get("status") == "completed", "manifesto de pré-processamento completo")

        for run_id in RUNS:
            split = config["splits"][run_id]
            require(split.get("role") == "development" and split.get("feature_selection") is True, f"seleção permitida em {run_id}")
        require(config["splits"]["run04"].get("feature_selection") is False, "run04 não seleciona atributos")
        require(config["splits"]["run05"].get("protected") is True and config["splits"]["run05"].get("feature_selection") is False, "run05 protegido")

        scope = plan["scope"]
        require(tuple(scope["development_runs"]) == RUNS, "escopo limitado a run01-run03")
        require(tuple(scope["attack_levels"]) == LEVELS, "escopo limitado a L1-L3")
        require(tuple(scope["extractors"]) == EXTRACTORS and scope.get("extractors_remain_independent") is True, "extratores separados")

        artifacts = {item["identity"]: item for item in inventory["artifacts"]}
        comparisons = {item["identity"]: item for item in inventory["comparisons"]}
        samples = {item["identity"]: item for item in manifest["samples"]}
        transformers = {item["identity"]: item for item in manifest["transformers"]}
        require(len(artifacts) == len(samples) == 756 and set(artifacts) == set(samples), "756 amostras físicas completas")
        require(len(comparisons) == len(transformers) == 567 and set(comparisons) == set(transformers), "567 células completas")
        statuses = Counter(item["status"] for item in transformers.values())
        require(statuses == Counter({"ready": 531, "not_analyzable_after_preprocessing": 36}), "531 células prontas e 36 não analisáveis")

        pairs: dict[tuple[str, str], list[tuple[str, str, str]]] = defaultdict(list)
        for identity, comparison in comparisons.items():
            pairs[(comparison["attack_id"], comparison["extractor"])].append(
                (comparison["level"], comparison["run_id"], transformers[identity]["status"])
            )
        require(len(pairs) == 63, "63 pares ataque-extrator")
        expected_grid = {(level, run_id) for level in LEVELS for run_id in RUNS}
        require(all({(level, run_id) for level, run_id, _status in rows} == expected_grid for rows in pairs.values()), "grade 3x3 completa em cada par")
        ready_pairs = {f"{attack}/{extractor}" for (attack, extractor), rows in pairs.items() if all(status == "ready" for _level, _run, status in rows)}
        blocked_pairs = {f"{attack}/{extractor}" for (attack, extractor), rows in pairs.items() if all(status != "ready" for _level, _run, status in rows)}
        require(len(ready_pairs) == 59 and blocked_pairs == NOT_ANALYZABLE_PAIRS, "59 pares prontos e quatro pares não analisáveis esperados")

        require(scope.get("materializable_attack_extractor_pairs") == 63 and scope.get("ready_attack_extractor_pairs") == 59, "denominadores de pares no plano")
        require(scope.get("logical_cells") == 567 and scope.get("ready_cells") == 531 and scope.get("not_analyzable_cells") == 36, "denominadores de células no plano")
        require(scope.get("planned_cell_method_rankings") == 531 * 3 == 1593, "1593 rankings célula-método")
        require(scope.get("planned_not_analyzable_cell_method_records") == 36 * 3 == 108 and scope.get("planned_total_cell_method_records") == 567 * 3 == 1701, "1701 registros célula-método com 108 exclusões explícitas")
        require(scope.get("planned_cell_method_subset_records") == 531 * 3 * 3 == 4779, "4779 registros célula-método-k")
        require(scope.get("planned_not_analyzable_cell_method_subset_records") == 36 * 3 * 3 == 324 and scope.get("planned_total_cell_method_subset_records") == 567 * 3 * 3 == 5103, "5103 registros célula-método-k com 324 exclusões explícitas")
        require(scope.get("planned_pair_method_stability_artifacts") == 59 * 3 == 177 and scope.get("planned_not_analyzable_pair_method_records") == 4 * 3 == 12 and scope.get("planned_total_pair_method_records") == 63 * 3 == 189, "189 registros par-método com 12 exclusões explícitas")
        require(scope.get("planned_pair_method_stability_records") == 59 * 3 * 3 == 531, "531 registros de estabilidade par-método-k")
        require(scope.get("planned_not_analyzable_pair_method_subset_records") == 4 * 3 * 3 == 36 and scope.get("planned_total_pair_method_subset_records") == 63 * 3 * 3 == 567, "567 registros par-método-k com 36 exclusões explícitas")
        require(set(scope.get("not_analyzable_pairs", [])) == NOT_ANALYZABLE_PAIRS, "quatro pares não analisáveis explicitados")

        environment = plan["environment_contract"]
        require(environment.get("python") == "3.12.3", "Python 3.12.3 congelado")
        require(platform.python_version() == "3.12.3" and platform.system() == "Linux" and platform.machine() == "x86_64", "Python e plataforma observados")
        require(environment.get("existing_packages") == EXISTING_PACKAGES, "quatro pacotes existentes congelados")
        require(environment.get("additional_packages") == ADDITIONAL_PACKAGES, "quatro dependências adicionais congeladas")
        require(environment.get("additional_requirements_sha256") == EXPECTED_REQUIREMENTS_SHA256, "hash dos requisitos adicionais declarado")
        require(REQUIREMENTS.is_file() and sha(REQUIREMENTS) == EXPECTED_REQUIREMENTS_SHA256, "integridade dos requisitos adicionais")
        requirement_lines = {line.strip() for line in REQUIREMENTS.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")}
        require(requirement_lines == EXPECTED_REQUIREMENT_LINES, "versões e hashes dos quatro wheels")
        require(environment.get("external_mrmr_package") is False, "mRMR sem pacote externo")
        require(environment["threading"] == {
            "outer_cell_parallelism": 1,
            "sklearn_n_jobs": 4,
            "joblib_parallel_backend": "threading",
            "OMP_NUM_THREADS": 1,
            "OPENBLAS_NUM_THREADS": 1,
            "MKL_NUM_THREADS": 1,
        }, "paralelismo congelado")
        require(all(observed_packages[name] == version for name, version in EXISTING_PACKAGES.items()), "versões existentes observadas")

        data = plan["data_application_contract"]
        require(data.get("no_refit_of_preprocessing") is True and data.get("no_scaling") is True, "transformadores persistidos sem reajuste ou escala")
        require(data.get("no_random_row_split") is True and data.get("sample_keys_and_case_membership_must_be_persisted") is True, "casos indivisíveis e chaves persistidas")

        filter_view = plan["equal_case_filter_view"]
        require(tuple(filter_view.get("applies_to", [])) == METHODS[:2], "visão de casos iguais limitada aos dois filtros")
        require(filter_view.get("replacement") is False and filter_view.get("random_forest_uses_filter_view") is False, "subamostragem sem reposição e floresta fora da visão")
        require(filter_view.get("rows_per_case") == "Minimum selected row count among the four physical samples in the cell.", "quatro casos com cardinalidade mínima comum")

        ranking = plan["ranking_contract"]
        require(ranking.get("global_seed") == 20260901 and tuple(ranking.get("methods", [])) == METHODS, "semente e três métodos congelados")
        common = ranking["common_rules"]
        require(tuple(common.get("requested_subset_sizes", [])) == TOP_K, "top-5/10/20 congelados")
        require(common.get("effective_k") == "min(requested_k, output_feature_columns)" and common.get("padding_or_feature_duplication") is False, "effective-k sem preenchimento")
        require(common.get("full_ranking_required") is True and common.get("final_tie_break") == "ascending exact feature name", "ranking completo e desempate determinístico")

        mutual = ranking["mutual_information"]
        require(mutual.get("implementation") == "sklearn.feature_selection.mutual_info_classif", "implementação de informação mútua")
        require(mutual.get("n_neighbors") == 3 and mutual.get("random_state") == 20260901 and mutual.get("n_jobs") == 4, "parâmetros da informação mútua")
        require(mutual.get("input_view") == "equal_case_filter_view", "informação mútua ponderada por casos iguais")

        mrmr = ranking["mrmr"]
        require(mrmr.get("input_view") == "equal_case_filter_view", "mRMR ponderado por casos iguais")
        require(mrmr["continuous_discretization"].get("maximum_bins") == 16, "mRMR com no máximo 16 bins")
        require("relevance minus the arithmetic mean redundancy" in mrmr.get("criterion", ""), "critério mRMR difference")
        require(mrmr.get("tie_break") == "Higher relevance, then ascending exact feature name.", "desempate mRMR congelado")

        forest = ranking["random_forest_permutation_importance"]
        expected_forest = {
            "n_estimators": 300,
            "criterion": "gini",
            "max_depth": None,
            "min_samples_split": 2,
            "min_samples_leaf": 2,
            "max_features": "sqrt",
            "bootstrap": True,
            "class_weight": "balanced_subsample",
            "random_state": 20260901,
            "n_jobs": 4,
        }
        require(forest.get("fit_parameters") == expected_forest, "floresta congelada integralmente")
        permutation = forest["permutation_parameters"]
        require(permutation.get("scoring") == "balanced_accuracy" and permutation.get("n_repeats") == 10, "permutação com balanced accuracy e dez repetições")
        require(permutation.get("random_state") == 20260901 and permutation.get("n_jobs") == 4 and permutation.get("max_samples") == 1.0, "semente, paralelismo e amostra da permutação")
        require(forest.get("input_view") == "All transformed sampled rows in the cell.", "floresta usa todas as linhas transformadas")
        require("not estimates of generalization" in forest.get("interpretation_limit", ""), "importância de treino não interpretada como generalização")

        stability = plan["stability_contract"]
        require(stability.get("minimum_distinct_runs") == 2 and stability.get("minimum_distinct_levels") == 2, "estabilidade 2/3 runs e 2/3 níveis")
        require(stability["pairwise_comparisons"].get("all_unordered_cell_pairs") == 36, "36 comparações pareadas entre nove células")
        require(set(stability["pairwise_comparisons"].get("strata", [])) == {"all_pairs", "same_run_across_levels", "same_level_across_runs"}, "estratos de estabilidade")
        require("denominator is positive" in stability["pairwise_comparisons"].get("generalized_kuncheva", ""), "Kuncheva generalizada com degenerescência explícita")
        require("do not pad" in stability.get("consensus_subset", ""), "consenso sem atributos instáveis de preenchimento")

        output = plan["output_contract"]
        require(output.get("execution_root") == "analises/preparacao_qp4/execucoes/selecao_atributos_a2_catalogo_v2", "raiz de execução ignorada")
        require(output.get("versioned_manifest") == "analises/preparacao_qp4/manifesto_selecao_atributos_a2_catalogo_v2.json", "manifesto A2 versionável")
        require("all 1701 cell-method records" in output.get("manifest_completion", "") and "all 189 pair-method records" in output.get("manifest_completion", ""), "conclusão somente após todos os checkpoints e exclusões")

        guardrails = plan["guardrails"]
        require(guardrails.get("atomic_writes") is True and guardrails.get("exclusive_lock") is True, "escrita atômica e lock exclusivo")
        require(guardrails.get("checkpoint_per_cell_method") is True and guardrails.get("checkpoint_per_pair_method") is True, "checkpoints nos dois níveis")
        require(guardrails.get("min_free_gib") == 256 and guardrails.get("max_load1") == 30, "guardrails de disco e carga")
        require(guardrails.get("min_available_memory_gib") == 8 and guardrails.get("max_used_memory_percent") == 85 and guardrails.get("max_process_rss_gib") == 4, "guardrails de memória")
        require(guardrails.get("guardrail_exit_code") == 75 and guardrails.get("long_runs_require_persistent_terminal") is True, "pausa 75 em terminal persistente")

        protection = plan["test_protection"]
        require(tuple(protection.get("allowed_runs", [])) == RUNS, "interface limitada aos runs de desenvolvimento")
        require(protection.get("validation_run04_accessed") is False and protection.get("protected_test_run05_accessed") is False, "validação e teste não acessados")
        require(protection.get("interface_exposes_run_selector") is False and protection.get("may_resolve_unlisted_runs") is False, "sem seletor ou resolução de runs externos")
        require(protection.get("model_performance_guides_development_ranking") is False, "desempenho não orienta ranking de desenvolvimento")
    except Exception as exc:
        errors.append(f"falha estrutural: {type(exc).__name__}: {exc}")

    environment_ready = all(observed_packages[name] == version for name, version in {**EXISTING_PACKAGES, **ADDITIONAL_PACKAGES}.items())
    result = {
        "schema_version": 1,
        "audit_id": "qp4_a2_development_feature_selection_catalog_v2_plan_audit",
        "audited_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "status": "approved" if not errors else "rejected",
        "plan_path": str(PLAN.relative_to(ROOT)),
        "plan_sha256": sha(PLAN) if PLAN.is_file() else None,
        "requirements_sha256": sha(REQUIREMENTS) if REQUIREMENTS.is_file() else None,
        "auditor_sha256": sha(Path(__file__).resolve()),
        "checks_passed": len(checks),
        "checks": checks,
        "errors": errors,
        "environment_observation": observed_packages,
        "environment_ready_for_implementation": environment_ready,
        "next_precondition": None if environment_ready else "install_and_verify_frozen_additional_dependencies",
        "validation_accessed": False,
        "test_accessed": False,
    }
    atomic_json(args.output, result)
    print(
        f"[audit] status={result['status']} checks={len(checks)} errors={len(errors)} "
        f"environment_ready={environment_ready} result={args.output}"
    )
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())

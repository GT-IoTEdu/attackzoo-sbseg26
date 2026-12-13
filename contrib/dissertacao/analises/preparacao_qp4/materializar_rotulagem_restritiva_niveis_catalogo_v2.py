#!/usr/bin/env python3
"""Materializa as 378 tarefas adversariais L2/L3 com regras L1 congeladas."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import fcntl
import hashlib
import json
import os
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional, Sequence

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

import caracterizar_regras_parametros_catalogo_v2 as characterize
import executar_piloto_preparacao as common
import materializar_rotulagem_restritiva_catalogo_v2 as base


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EXTENSION_PLAN = HERE / "plano_extensao_niveis_desenvolvimento_catalogo_v2.json"
BASE_PLAN = HERE / "plano_materializacao_restritiva_catalogo_v2.json"
RULES = HERE / "regras_parametros_restritivos_catalogo_v2.json"
RULES_AUDIT = HERE / "resultado_auditoria_regras_parametros_catalogo_v2.json"
INVENTORY = HERE / "inventario_fontes_extensao_niveis_catalogo_v2.json"
INVENTORY_AUDIT = HERE / "resultado_auditoria_inventario_extensao_niveis_catalogo_v2.json"
REEXTRACTION_AUDIT = HERE / "resultado_auditoria_reextracao_niveis_catalogo_v2.json"
L1_MATERIALIZATION_AUDIT = HERE / "resultado_auditoria_materializacao_restritiva_catalogo_v2.json"
CHARACTERIZER = HERE / "caracterizar_regras_parametros_catalogo_v2.py"
SHARED_MATERIALIZER = HERE / "materializar_rotulagem_restritiva_catalogo_v2.py"
NTL_DIR = ROOT / "analises/ntlflowlyzer/execucoes/ntlflowlyzer_l2_l3_catalog_v2_development"
L1_BENIGN_DIR = HERE / "execucoes/materializacao_restritiva_catalogo_v2_development"
OUTPUT = HERE / "execucoes/materializacao_restritiva_catalogo_v2_development_levels"
LEVELS = ("L2", "L3")
RUNS = ("run01", "run02", "run03")
EXPECTED = {
    EXTENSION_PLAN: "7057d0ea000a099d703147f8be89346c01b850e9d218bf932702de6bb9552e50",
    BASE_PLAN: "7c50db65cebc36754d28772d4d2d2bbe79e0ac09d709bc034ab7ce7786939db4",
    RULES: "1e5cf3f0a19a8dcab50d93deedcc35eeb3e93029602deed931d0c2b8723188df",
    RULES_AUDIT: "093655eea00028fde8408ce152cb2c2946b3a72ec3226b615b89936c335a09cf",
    INVENTORY: "b0b460a0f29eef8c2d1a4ca936b2b8e404a1b1d3d7dcb618060933078a274149",
    INVENTORY_AUDIT: "9ab3d7dc87add521072d9b8432f57d30b6e98cdea883dba508d5584ca6068b5d",
    REEXTRACTION_AUDIT: "a0fcc5008df70ebdc117e865d22b22d2ee1cd4aa5e7d8a4e27e1faeb86bb6aad",
    L1_MATERIALIZATION_AUDIT: "0e2316510724834431e488447ac8606bcb6010ea63fc96344b6adc7b83d61211",
    CHARACTERIZER: "505e3881dfa5bb59df5fdef91b2af0303c52ea73a4f6f64a3cd14a58166ca6d1",
    SHARED_MATERIALIZER: "4ad0959d5ab0618b5013531cc25853a320007f46b7e8570ad613cebaee5d1dc6",
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Aplica as 63 regras congeladas a L2/L3 e run01-run03. "
            "Não há seletor de nível ou run."
        )
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--fail-fast", action="store_true")
    parser.add_argument("--rerun-completed", action="store_true")
    parser.add_argument("--chunk-rows", type=int)
    return parser.parse_args(argv)


def load(path: Path) -> dict[str, Any]:
    return base.load(path)


def sha(path: Path) -> str:
    return base.sha(path)


def task_level(task: base.Task) -> str:
    parts = task.identity.split("/")
    if len(parts) != 5 or parts[0] != "attack" or parts[3] not in LEVELS:
        raise ValueError(f"identidade L2/L3 inválida: {task.identity}")
    return parts[3]


def verify_contract() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    for path, expected in EXPECTED.items():
        actual = sha(path)
        if actual != expected:
            raise ValueError(f"hash normativo divergente: {base.portable(path)} ({actual})")
    extension, materialization, rules, inventory = (
        load(EXTENSION_PLAN), load(BASE_PLAN), load(RULES), load(INVENTORY)
    )
    gates = (
        (RULES_AUDIT, "auditoria das regras"),
        (INVENTORY_AUDIT, "auditoria do inventário L2/L3"),
        (REEXTRACTION_AUDIT, "auditoria das reextrações L2/L3"),
        (L1_MATERIALIZATION_AUDIT, "auditoria da materialização L1"),
    )
    for path, label in gates:
        if load(path).get("status") != "approved":
            raise ValueError(f"{label} não aprovada")
    scope = extension.get("scope", {})
    protection = extension.get("test_protection", {})
    if (
        scope.get("levels") != list(LEVELS)
        or scope.get("runs") != list(RUNS)
        or scope.get("attack_tasks") != 378
        or scope.get("existing_benign_tasks_reused") != 189
        or protection.get("allowed_levels") != list(LEVELS)
        or protection.get("allowed_runs") != list(RUNS)
        or protection.get("interface_exposes_run_selector") is not False
    ):
        raise ValueError("escopo congelado L2/L3 divergiu")
    if rules.get("status") != "complete" or rules.get("status_counts") != {"frozen": 63}:
        raise ValueError("as 63 regras não estão congeladas")
    reextraction = load(REEXTRACTION_AUDIT)
    if reextraction.get("counts", {}).get("approved") != 90 or reextraction.get("counts", {}).get("rejected") != 0:
        raise ValueError("gate das 90 reextrações divergiu")
    return extension, materialization, rules, inventory


def reextracted_sources(pair: dict[str, Any], case: dict[str, Any]) -> tuple[base.Source, ...]:
    level, run_id, attack = case["level"], case["run_id"], pair["attack_id"]
    path = NTL_DIR / "cases" / level / run_id / f"{attack}.json"
    wrapper = load(path)
    expected_interpretation = case["feature"]["required_interpretation"]
    wrapped_case = wrapper.get("case", {})
    if (
        wrapper.get("status") != "completed"
        or wrapper.get("required_interpretation") != expected_interpretation
        or wrapped_case.get("attack_id") != attack
        or wrapped_case.get("level") != level
        or wrapped_case.get("run_id") != run_id
    ):
        raise ValueError(f"reextração inválida: {attack}/{level}/{run_id}")
    return tuple(
        base.Source(base.resolve_portable(item["path"]), int(item["bytes"]), item["sha256"])
        for item in wrapper["outputs"]
    )


def attack_task(pair: dict[str, Any], case: dict[str, Any], rule: dict[str, Any]) -> base.Task:
    level, run_id = case["level"], case["run_id"]
    target_ip, target_port = characterize.hook_target(case["target"]["attack_start_hook"])
    capture = dt.datetime.fromisoformat(case["timing"]["started_at_utc"]).timestamp()
    active = capture + float(case["timing"]["warmup_s"])
    feature = case["feature"]
    if feature["status"] == "reextraction_required":
        sources = reextracted_sources(pair, case)
    elif feature["status"] == "ready":
        sources = (
            base.Source(
                base.resolve_portable(feature["path"]),
                int(feature["bytes"]),
                feature["sha256"],
            ),
        )
    else:
        raise ValueError(f"status de fonte inesperado: {pair['identity']}/{level}/{run_id}")
    timing = base.resolve_portable(case["timing"]["path"])
    return base.Task(
        identity=f"attack/{pair['extractor']}/{pair['attack_id']}/{level}/{run_id}",
        condition="attack_present",
        extractor=pair["extractor"],
        attack_id=pair["attack_id"],
        family_id=pair["family_id"],
        service_id=pair["matched_benign_service"],
        benign_profile=None,
        run_id=run_id,
        eligibility_decision=pair["eligibility_decision"],
        rule_group=pair["rule_group"],
        rule_identity=rule["identity"],
        rule_sha256=base.canonical_sha(rule),
        sources=sources,
        timing_path=timing,
        timing_sha256=case["timing"]["sha256"],
        capture_start=capture,
        active_start=active,
        active_end=active + float(case["timing"]["attack_s"]),
        target_ip=target_ip,
        target_port=target_port,
        pair=pair,
        rule=rule,
    )


def build_tasks(rules: dict[str, Any], inventory: dict[str, Any]) -> list[base.Task]:
    rule_index = {item["identity"]: item for item in rules["rules"]}
    tasks = [
        attack_task(pair, case, rule_index[pair["identity"]])
        for pair in inventory["attack_pairs"]
        for case in pair["cases"]
    ]
    tasks.sort(key=lambda task: task.identity)
    if len(tasks) != 378 or len({task.identity for task in tasks}) != 378:
        raise ValueError(f"cardinalidade de tarefas divergente: {len(tasks)}")
    if Counter(task_level(task) for task in tasks) != {"L2": 189, "L3": 189}:
        raise ValueError("cardinalidade por nível divergente")
    return tasks


def positive_context(
    task: base.Task, plan: dict[str, Any], args: argparse.Namespace
) -> Optional[dict[str, Any]]:
    if task.rule_group == "direct_tcp_flag_signature":
        return None
    assert task.pair is not None and task.rule is not None
    level = task_level(task)
    spec = {
        "id": f"attack:{level}:{task.run_id}",
        "condition": "attack",
        "run_id": task.run_id,
        "profile": None,
        "files": [item.path for item in task.sources],
        "start": task.active_start,
        "end": task.active_end,
        "target_ip": task.target_ip,
        "target_port": task.target_port,
        "timing_path": base.portable(task.timing_path),
        "timing_sha256": task.timing_sha256,
    }
    original_guard = characterize.guard
    characterize.guard = lambda _plan: dataclasses.asdict(common.enforce_guard(args, OUTPUT))
    try:
        scanned = characterize.scan_case(task.pair, spec, plan)
    finally:
        characterize.guard = original_guard
    seconds = int(task.rule["window"]["value"])
    thresholds = {key: int(value) for key, value in task.rule["thresholds"].items()}
    windows = scanned["metrics"][str(seconds)]
    aliases = {"ip_protocol_diversity": "represented_protocol_diversity"}
    for values in windows:
        for legacy, current in aliases.items():
            if legacy in thresholds and legacy not in values and current in values:
                values[legacy] = values[current]
    positive = [
        index
        for index, values in enumerate(windows)
        if any(int(values[name]) >= threshold for name, threshold in thresholds.items())
    ]
    context: dict[str, Any] = {
        "window_seconds": seconds,
        "thresholds": thresholds,
        "positive_window_indexes": positive,
        "active_window_statistics": windows,
        "scan_rows": scanned["rows_read"],
        "scan_rows_active": scanned["rows_in_active_phase"],
        "no_positive_under_frozen_rule": not positive,
    }
    if task.rule_group == "destination_host_diversity":
        destinations: dict[int, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for source in task.sources:
            for frame in pd.read_csv(
                source.path,
                dtype=str,
                keep_default_na=False,
                chunksize=100000,
                low_memory=False,
            ):
                stamps = base.epoch_series(frame, task.extractor)
                active = base.active_phase(stamps, task)
                proto = base.protocol(frame)
                src, dst = base.addresses(frame)
                buckets = np.floor((stamps - task.active_start) / seconds).astype("int64")
                mask = active & proto.eq("ICMP")
                for bucket, origin, destination in zip(buckets[mask], src[mask], dst[mask]):
                    if origin and destination:
                        destinations[int(bucket)][str(origin)].add(str(destination))
        threshold = thresholds["distinct_destination_hosts"]
        context["positive_sources_by_window"] = {
            str(bucket): sorted(
                origin
                for origin, hosts in origins.items()
                if len(hosts) == max((len(value) for value in origins.values()), default=0)
                and len(hosts) >= threshold
            )
            for bucket, origins in destinations.items()
            if bucket in positive
        }
        if positive and not any(context["positive_sources_by_window"].values()):
            raise ValueError(f"nenhuma origem diversa reproduzida: {task.identity}")
    return context


def prepare(
    raw: pd.DataFrame,
    task: base.Task,
    context: Optional[dict[str, Any]],
    offset: int,
    part: int,
) -> pd.DataFrame:
    prepared = base.prepare(raw, task, context, offset, part)
    prepared["level"] = task_level(task)
    return prepared


def report_path(task: base.Task) -> Path:
    return OUTPUT / "reports" / f"{task.identity}.json"


def output_path(task: base.Task) -> Path:
    level = task_level(task)
    return (
        OUTPUT
        / "data"
        / f"extractor={task.extractor}"
        / "condition=attack_present"
        / f"attack_id={task.attack_id}"
        / "profile=none"
        / f"level={level}"
        / f"run_id={task.run_id}"
        / "data.parquet"
    )


def code_hashes() -> dict[str, str]:
    return {
        "materializer_sha256": sha(Path(__file__).resolve()),
        "shared_materializer_sha256": EXPECTED[SHARED_MATERIALIZER],
        "characterizer_sha256": EXPECTED[CHARACTERIZER],
    }


def source_manifest(task: base.Task) -> list[dict[str, Any]]:
    return base.source_manifest(task)


def valid_report(path: Path, task: base.Task, codes: dict[str, str]) -> bool:
    try:
        report = load(path)
        artifact = base.resolve_portable(report["output"]["path"])
        output = report["output"]
        return (
            report.get("status") in {"completed", "no_positive_under_frozen_rule"}
            and report.get("identity") == task.identity
            and report.get("level") == task_level(task)
            and report.get("code_hashes") == codes
            and report.get("extension_plan_sha256") == EXPECTED[EXTENSION_PLAN]
            and report.get("materialization_plan_sha256") == EXPECTED[BASE_PLAN]
            and report.get("rules_sha256") == EXPECTED[RULES]
            and report.get("inventory_sha256") == EXPECTED[INVENTORY]
            and report.get("reextraction_audit_sha256") == EXPECTED[REEXTRACTION_AUDIT]
            and report.get("rule_sha256") == task.rule_sha256
            and report.get("sources") == source_manifest(task)
            and report.get("timing_sha256") == task.timing_sha256
            and artifact.is_relative_to(OUTPUT.resolve())
            and artifact.is_file()
            and artifact.stat().st_size == output["bytes"]
            and sha(artifact) == output["sha256"]
            and pq.ParquetFile(artifact).metadata.num_rows == output["rows"]
        )
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        return False


def materialize(
    args: argparse.Namespace,
    task: base.Task,
    plan: dict[str, Any],
    chunk_rows: int,
    codes: dict[str, str],
) -> dict[str, Any]:
    context = positive_context(task, plan, args)
    destination = output_path(task)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.tmp-{os.getpid()}")
    temporary.unlink(missing_ok=True)
    writer: Optional[pq.ParquetWriter] = None
    rows = groups = 0
    labels: Counter[str] = Counter()
    provenances: Counter[str] = Counter()
    phases: Counter[str] = Counter()
    snapshots = []
    started = time.perf_counter()
    feature_columns: list[str] = []
    try:
        for part, source in enumerate(task.sources, start=1):
            for raw in pd.read_csv(
                source.path,
                dtype=str,
                keep_default_na=False,
                chunksize=chunk_rows,
                low_memory=False,
            ):
                prepared = prepare(raw, task, context, rows, part)
                table = pa.Table.from_pandas(prepared, preserve_index=False)
                if writer is None:
                    writer = pq.ParquetWriter(temporary, table.schema, compression="zstd")
                    feature_columns = [name for name in table.schema.names if name not in base.METADATA]
                elif table.schema != writer.schema:
                    table = table.cast(writer.schema)
                writer.write_table(table, row_group_size=chunk_rows)
                rows += len(prepared)
                groups += 1
                labels.update(prepared["row_label"].astype(str))
                provenances.update(prepared["provenance"].astype(str))
                phases.update(prepared["phase"].astype(str))
                snapshots.append(dataclasses.asdict(common.enforce_guard(args, OUTPUT)))
        if writer is None:
            raise ValueError("nenhuma linha de fonte")
        if writer is not None:
            writer.close()
            writer = None
        os.replace(temporary, destination)
    except Exception:
        if writer is not None:
            writer.close()
        temporary.unlink(missing_ok=True)
        raise
    no_positive = labels["attack"] == 0
    status = "no_positive_under_frozen_rule" if no_positive else "completed"
    output = {
        "path": base.portable(destination),
        "bytes": destination.stat().st_size,
        "sha256": sha(destination),
        "rows": rows,
        "row_groups": groups,
        "schema": pq.ParquetFile(destination).schema_arrow.names,
        "feature_columns": feature_columns,
        "label_counts": dict(sorted(labels.items())),
        "provenance_counts": dict(sorted(provenances.items())),
        "phase_counts": dict(sorted(phases.items())),
    }
    return {
        "schema_version": 1,
        "identity": task.identity,
        "status": status,
        "condition": task.condition,
        "extractor": task.extractor,
        "attack_id": task.attack_id,
        "family_id": task.family_id,
        "service_id": task.service_id,
        "benign_profile": None,
        "level": task_level(task),
        "run_id": task.run_id,
        "eligibility_decision": task.eligibility_decision,
        "rule_group": task.rule_group,
        "rule_identity": task.rule_identity,
        "rule_sha256": task.rule_sha256,
        "interpretation": (
            "tcp_subset_only"
            if task.eligibility_decision.startswith("partial_protocol")
            else "full_declared_transport_support"
        ),
        "extension_plan_sha256": EXPECTED[EXTENSION_PLAN],
        "materialization_plan_sha256": EXPECTED[BASE_PLAN],
        "rules_sha256": EXPECTED[RULES],
        "inventory_sha256": EXPECTED[INVENTORY],
        "inventory_audit_sha256": EXPECTED[INVENTORY_AUDIT],
        "reextraction_audit_sha256": EXPECTED[REEXTRACTION_AUDIT],
        "l1_materialization_audit_sha256": EXPECTED[L1_MATERIALIZATION_AUDIT],
        "code_hashes": codes,
        "sources": source_manifest(task),
        "timing_path": base.portable(task.timing_path),
        "timing_sha256": task.timing_sha256,
        "aggregation": context,
        "output": output,
        "guard_snapshots": snapshots,
        "elapsed_seconds": round(time.perf_counter() - started, 6),
        "finished_at_utc": common.utc_now(),
    }


def configure(args: argparse.Namespace, extension: dict[str, Any], plan: dict[str, Any]) -> int:
    guards = extension["guardrails"]
    args.max_output_gib = float(guards["max_materialization_output_gib"])
    for name in (
        "min_free_gib", "max_load1", "min_available_memory_gib",
        "max_used_memory_percent", "max_process_rss_gib",
    ):
        setattr(args, name, float(guards[name]))
    chunk = args.chunk_rows or int(plan["feature_policy"]["chunk_rows"])
    if chunk < 1:
        raise ValueError("chunk_rows inválido")
    return chunk


def write_summary(
    manifest: dict[str, Any],
    tasks: list[dict[str, str]],
    counts: Counter[str],
    status: str,
    paused: Optional[common.GuardSnapshot],
) -> None:
    common.atomic_json(
        OUTPUT / "summary.json",
        {
            "schema_version": 1,
            "pipeline_id": manifest["pipeline_id"],
            "status": status,
            "planned_tasks": 378,
            "status_counts": dict(sorted(counts.items())),
            "tasks": tasks,
            "guard_snapshot": dataclasses.asdict(paused) if paused else None,
            "validation_accessed": False,
            "test_accessed": False,
            "updated_at_utc": common.utc_now(),
        },
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    try:
        extension, plan, rules, inventory = verify_contract()
        tasks = build_tasks(rules, inventory)
        chunk_rows = configure(args, extension, plan)
        for task in tasks:
            base.validate_task(task, hash_sources=True)
            common.enforce_guard(args, OUTPUT)
    except common.GuardrailTriggered as exc:
        print(f"[PAUSED] preflight: {exc.snapshot.reason}", file=sys.stderr)
        return common.PAUSED_EXIT_CODE
    except Exception as exc:
        print(f"[ERROR] preflight: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    direct_bytes = sum(
        item.path.stat().st_size
        for task in tasks
        if task.rule_group == "direct_tcp_flag_signature"
        for item in task.sources
    )
    aggregate_bytes = sum(
        item.path.stat().st_size
        for task in tasks
        if task.rule_group != "direct_tcp_flag_signature"
        for item in task.sources
    )
    io_bytes = direct_bytes + 2 * aggregate_bytes
    low_minutes = io_bytes / (100 * 1024**2) / 60
    high_minutes = io_bytes / (20 * 1024**2) / 60
    print(
        f"Plan: 378 Parquets adversariais L2/L3; entrada="
        f"{(direct_bytes + aggregate_bytes) / 1024**3:.2f} GiB."
    )
    print(
        f"Estimativa de leitura: {io_bytes / 1024**3:.2f} GiB; faixa de I/O bruto "
        f"~{low_minutes:.0f}-{high_minutes:.0f} min, sem incluir CPU/Parquet."
    )
    print("Controles: 189 Parquets L1 auditados serão reutilizados por referência.")
    print("Proteção: somente L2/L3 e run01-run03; a interface não expõe validação nem teste.")
    snapshot = common.guard_snapshot(args, OUTPUT)
    if not snapshot.ok:
        print(f"[PAUSED] {snapshot.reason}", file=sys.stderr)
        return common.PAUSED_EXIT_CODE
    if args.dry_run:
        print(
            f"[DRY-RUN] preflight aprovado; tarefas={len(tasks)}; "
            f"livres={snapshot.free_gib:.1f} GiB; carga1={snapshot.load1:.2f}."
        )
        return 0
    OUTPUT.mkdir(parents=True, exist_ok=True)
    lock_handle = (OUTPUT / ".lock").open("w", encoding="utf-8")
    try:
        fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"[ERROR] outro materializador usa {OUTPUT}", file=sys.stderr)
        return 2
    codes = code_hashes()
    manifest = {
        "schema_version": 1,
        "pipeline_id": "qp4_restrictive_label_materialization_catalog_v2_development_levels",
        "extension_plan_sha256": EXPECTED[EXTENSION_PLAN],
        "materialization_plan_sha256": EXPECTED[BASE_PLAN],
        "rules_sha256": EXPECTED[RULES],
        "inventory_sha256": EXPECTED[INVENTORY],
        "inventory_audit_sha256": EXPECTED[INVENTORY_AUDIT],
        "reextraction_audit_sha256": EXPECTED[REEXTRACTION_AUDIT],
        "l1_materialization_audit_sha256": EXPECTED[L1_MATERIALIZATION_AUDIT],
        "code_hashes": codes,
        "chunk_rows": chunk_rows,
        "planned_tasks": 378,
        "attack_tasks": 378,
        "new_benign_tasks": 0,
        "reused_l1_benign_tasks": 189,
        "reused_l1_benign_directory": base.portable(L1_BENIGN_DIR),
        "guardrails": extension["guardrails"],
        "test_protection": extension["test_protection"],
    }
    manifest_path = OUTPUT / "manifest.json"
    if manifest_path.exists() and load(manifest_path) != manifest:
        print("[ERROR] manifesto divergente; restaure o mecanismo ou use saída limpa", file=sys.stderr)
        return 2
    common.atomic_json(manifest_path, manifest)
    counts: Counter[str] = Counter()
    records: list[dict[str, str]] = []
    paused = None
    for index, task in enumerate(tasks, start=1):
        path = report_path(task)
        if not args.rerun_completed and valid_report(path, task, codes):
            report = load(path)
            status = str(report["status"])
            counts[f"skipped_valid_{status}"] += 1
            records.append({"identity": task.identity, "status": status})
            print(f"[{index}/378] SKIP {task.identity} ({status})", flush=True)
            continue
        print(f"[{index}/378] RUN {task.identity}", flush=True)
        try:
            record = materialize(args, task, plan, chunk_rows, codes)
            common.atomic_json(path, record)
            counts[record["status"]] += 1
            records.append({"identity": task.identity, "status": record["status"]})
            print(
                f"  -> status={record['status']} rows={record['output']['rows']} "
                f"labels={record['output']['label_counts']}",
                flush=True,
            )
        except common.GuardrailTriggered as exc:
            paused = exc.snapshot
            counts["paused_guardrail"] += 1
            records.append({"identity": task.identity, "status": "paused_guardrail"})
            print(f"  -> PAUSED: {paused.reason}", file=sys.stderr, flush=True)
            break
        except Exception as exc:
            common.atomic_json(
                path,
                {
                    "schema_version": 1,
                    "identity": task.identity,
                    "status": "failed",
                    "error": f"{type(exc).__name__}: {exc}",
                    "extension_plan_sha256": EXPECTED[EXTENSION_PLAN],
                    "code_hashes": codes,
                    "finished_at_utc": common.utc_now(),
                },
            )
            counts["failed"] += 1
            records.append({"identity": task.identity, "status": "failed"})
            print(f"  -> FAILED: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            if args.fail_fast:
                break
    terminal = (
        counts["completed"]
        + counts["no_positive_under_frozen_rule"]
        + counts["skipped_valid_completed"]
        + counts["skipped_valid_no_positive_under_frozen_rule"]
    )
    status = "paused_guardrail" if paused else "failed" if counts["failed"] else "completed"
    if terminal != 378 and status == "completed":
        status = "failed"
    write_summary(manifest, records, counts, status, paused)
    print(f"[runner] state={status} completed={terminal}/378")
    lock_handle.close()
    if paused:
        return common.PAUSED_EXIT_CODE
    return 1 if status == "failed" else 0


if __name__ == "__main__":
    raise SystemExit(main())

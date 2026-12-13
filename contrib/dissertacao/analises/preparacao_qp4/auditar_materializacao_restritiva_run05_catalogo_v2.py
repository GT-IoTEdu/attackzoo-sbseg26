#!/usr/bin/env python3
"""Audita, de forma independente e retomável, os 234 Parquets da run05."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import math
import os
import shutil
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Optional, Sequence

import pyarrow.compute as pc
import pyarrow.parquet as pq


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CAMPAIGN = ROOT.parent / "attackzoo-sbseg26/experiments/all_5runs_4levels"
PLAN = HERE / "plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
PLAN_AUDIT = HERE / "resultado_auditoria_plano_confirmacao_validacao_a2_run04_catalogo_v2.json"
BASE_PLAN = HERE / "plano_materializacao_restritiva_catalogo_v2.json"
RULES = HERE / "regras_parametros_restritivos_catalogo_v2.json"
RULES_AUDIT = HERE / "resultado_auditoria_regras_parametros_catalogo_v2.json"
INVENTORY = HERE / "inventario_fontes_teste_a2_run05_catalogo_v2.json"
INVENTORY_AUDIT = HERE / "resultado_auditoria_inventario_fontes_teste_a2_run05_catalogo_v2.json"
CONFIRMATION_MANIFEST = HERE / "manifesto_confirmacao_validacao_a2_run04_catalogo_v2.json"
CONFIRMATION_AUDIT = HERE / "resultado_auditoria_confirmacao_validacao_a2_run04_catalogo_v2.json"
LEVEL_INVENTORY = HERE / "inventario_fontes_extensao_niveis_catalogo_v2.json"
DEVELOPMENT_INVENTORY = HERE / "inventario_fontes_regras_parametros_catalogo_v2.json"
MATERIALIZER = HERE / "materializar_rotulagem_restritiva_run05_catalogo_v2.py"
SHARED_MATERIALIZER = HERE / "materializar_rotulagem_restritiva_catalogo_v2.py"
CHARACTERIZER = HERE / "caracterizar_regras_parametros_catalogo_v2.py"
REEXTRACTOR = ROOT / "analises/ntlflowlyzer/reextrair_ntlflowlyzer_teste_run05_catalogo_v2.py"
REEXTRACTION = ROOT / "analises/ntlflowlyzer/execucoes/ntlflowlyzer_run05_catalog_v2_test"
OUTPUT = HERE / "execucoes/materializacao_restritiva_run05_catalogo_v2"
FINAL_MANIFEST = HERE / "manifesto_materializacao_restritiva_run05_catalogo_v2.json"
RESULT = HERE / "resultado_auditoria_materializacao_restritiva_run05_catalogo_v2.json"
HASHES = {
    "plan": "6138b6b2b10fc7717de5fc90f59d804b588181e7bff942a90ad771043ecda0b9",
    "plan_audit": "6682b4c00c0bcd630a2956e048e71a1332d55fa471fef561e24265c845d6bfe7",
    "base_plan": "7c50db65cebc36754d28772d4d2d2bbe79e0ac09d709bc034ab7ce7786939db4",
    "rules": "1e5cf3f0a19a8dcab50d93deedcc35eeb3e93029602deed931d0c2b8723188df",
    "rules_audit": "093655eea00028fde8408ce152cb2c2946b3a72ec3226b615b89936c335a09cf",
    "inventory": "ef2aad92087335427335d2865e20e92b2a7bf69026684c447ffad248c8ebbbf6",
    "inventory_audit": "88591f5f2e5ff6f88d14a8faaaf64046dff85c398bd86495ad002e969c265c1f",
    "confirmation_manifest": "0606910b045e26643d10d447bfb40b31d6d7ade1fe670cfb0d704d2f96090d5f",
    "confirmation_audit": "5d9260d81d4c0b6154206ed555d362c0ff10a58cf0297c87ea480a3a776d1afd",
    "level_inventory": "b0b460a0f29eef8c2d1a4ca936b2b8e404a1b1d3d7dcb618060933078a274149",
    "development_inventory": "70c85bfc932fff3ff2a50d7b361b7448638bfc04b74f8b12799058c98db4229a",
    "shared_materializer": "4ad0959d5ab0618b5013531cc25853a320007f46b7e8570ad613cebaee5d1dc6",
    "characterizer": "505e3881dfa5bb59df5fdef91b2af0303c52ea73a4f6f64a3cd14a58166ca6d1",
}
LEVELS = ("L1", "L2", "L3")
PROFILES = ("low", "medium", "high")
RUN = "run05"
TERMINAL = {"completed", "no_positive_under_frozen_rule"}
COMPATIBLE_PREVIOUS_MATERIALIZERS = {
    # Compatibilidade restrita aos 45 artefatos NTL concluídos antes da
    # correção do validador de caminhos Scapy/TShark do meta.json.
    "41943028b74973b7654a0220c7b6791d4d89e18a221b696230a8c7cabf23cbb4",
}
REQUIRED = {
    "source_row_number", "source_part", "time_relative_seconds", "phase", "condition",
    "provenance", "row_label", "label_scheme", "analysis_included", "attack_id",
    "family_id", "level", "run_id", "campaign_id", "service_id", "benign_profile",
    "extractor", "eligibility_decision", "rule_group", "rule_identity", "rule_sha256",
}
FORBIDDEN = {
    "frame.number", "frame.time_epoch", "eth.src", "eth.dst", "ip.src", "ip.dst",
    "ip.proto", "_ws.col.protocol", "tcp.srcport", "tcp.dstport", "udp.srcport",
    "udp.dstport", "pkt_index", "time_epoch", "eth_src", "eth_dst", "ip_src",
    "ip_dst", "ip_proto", "l4", "src_port", "dst_port", "flow_id", "timestamp",
    "src_ip", "dst_ip", "protocol", "label",
}
DOMAINS = {
    "phase": {"warmup", "attack", "cooldown"},
    "condition": {"attack_present", "benign_control"},
    "provenance": {"attacker_generated", "target_response", "benign_probe_or_client", "indeterminate"},
    "row_label": {"attack", "benign", "indeterminate"},
    "label_scheme": {"restrictive"},
    "level": set(LEVELS),
    "run_id": {RUN},
    "extractor": {"tshark", "scapy", "ntlflowlyzer"},
}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--batch-rows", type=int, default=100000)
    parser.add_argument("--rerun-checkpoints", action="store_true")
    return parser.parse_args(argv)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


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


def canonical_sha(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def lexical(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def from_portable(value: str) -> Path:
    return lexical(ROOT / value)


def portable(path: Path) -> str:
    return Path(os.path.relpath(lexical(path), ROOT)).as_posix()


def atomic_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def expected_specs(
    plan: dict[str, Any], inventory: dict[str, Any], levels: dict[str, Any],
    development: dict[str, Any], rules: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    sources = {item["identity"]: item for item in inventory["sources"]}
    pairs = {item["identity"]: item for item in levels["attack_pairs"]}
    rule_index = {item["identity"]: item for item in rules["rules"]}
    result: dict[str, dict[str, Any]] = {}
    strata: set[tuple[str, str]] = set()
    for pair_id in plan["validation_materialization_contract"]["allowed_pairs"]:
        pair = pairs[pair_id]
        attack, extractor = pair_id.split("/", 1)
        strata.add((pair["matched_benign_service"], extractor))
        rule = rule_index[pair_id]
        template = next(
            case for case in pair["cases"]
            if case["level"] == "L2" and case["run_id"] == "run01"
        )
        for level in LEVELS:
            inventory_id = f"attack/{attack}/{extractor}/{level}/{RUN}"
            identity = f"attack/{extractor}/{attack}/{level}/{RUN}"
            result[identity] = {
                "identity": identity,
                "inventory_identity": inventory_id,
                "inventory_source": sources[inventory_id],
                "condition": "attack_present",
                "extractor": extractor,
                "attack_id": attack,
                "family_id": pair["family_id"],
                "service_id": pair["matched_benign_service"],
                "benign_profile": None,
                "level": level,
                "eligibility_decision": pair["eligibility_decision"],
                "rule_group": pair["rule_group"],
                "rule_identity": pair_id,
                "rule_sha256": canonical_sha(rule),
                "rule": rule,
                "timing_path": str(template["timing"]["path"]).replace(
                    "/L2/run01/", f"/{level}/{RUN}/"
                ),
            }
    declared = {(item["service"], item["extractor"]) for item in plan["scope"]["service_extractor_strata"]}
    if strata != declared or len(strata) != 19:
        raise ValueError("estratos benignos divergentes")
    benign_rule_sha = canonical_sha({"active": "recorded_client_interval"})
    benign_cases = {
        (item["service"], item["profile"], item["run_id"]): item
        for item in development["benign_cases"]
    }
    for service, extractor in sorted(strata):
        for profile in PROFILES:
            inventory_id = f"benign/{service}/{extractor}/{profile}/{RUN}"
            identity = f"benign/{extractor}/{service}/{profile}/{RUN}"
            result[identity] = {
                "identity": identity,
                "inventory_identity": inventory_id,
                "inventory_source": sources[inventory_id],
                "condition": "benign_control",
                "extractor": extractor,
                "attack_id": f"benign_{service}_{profile}",
                "family_id": "benign_control",
                "service_id": service,
                "benign_profile": profile,
                "level": "L1",
                "eligibility_decision": "benign_control",
                "rule_group": "benign_active_interval",
                "rule_identity": "benign_active_interval",
                "rule_sha256": benign_rule_sha,
                "rule": None,
                "timing_path": str(benign_cases[(service, profile, "run01")]["report"]["path"]).replace(
                    "/run01/report.json", f"/{RUN}/report.json"
                ),
            }
    partitions = Counter(item["condition"] for item in result.values())
    if len(result) != 234 or partitions != {"attack_present": 177, "benign_control": 57}:
        raise ValueError(f"denominador esperado divergente: {len(result)}/{dict(partitions)}")
    if any(
        RUN not in item["identity"]
        or RUN not in item["inventory_source"]["path"]
        or "run04" in item["identity"]
        or "run04" in item["inventory_source"]["path"]
        for item in result.values()
    ):
        raise ValueError("split divergente nas tarefas run05")
    return result


def code_hashes() -> dict[str, str]:
    return {
        "materializer_sha256": sha(MATERIALIZER),
        "shared_materializer_sha256": HASHES["shared_materializer"],
        "characterizer_sha256": HASHES["characterizer"],
        "reextractor_sha256": sha(REEXTRACTOR),
    }


def compatible_code_hashes(
    observed: Any, current: dict[str, str], spec: dict[str, Any],
) -> bool:
    if observed == current:
        return True
    if not isinstance(observed, dict):
        return False
    previous = observed.get("materializer_sha256")
    normalized = dict(observed)
    normalized["materializer_sha256"] = current["materializer_sha256"]
    return (
        spec["condition"] == "attack_present"
        and spec["extractor"] == "ntlflowlyzer"
        and previous in COMPATIBLE_PREVIOUS_MATERIALIZERS
        and normalized == current
    )


def values(batch: Any, column: str) -> set[str]:
    return {str(value.as_py()) for value in pc.unique(batch[column]) if value.as_py() is not None}


def file_record(path: Path) -> dict[str, Any]:
    status = path.stat()
    return {"path": str(path), "bytes": status.st_size, "mtime_ns": status.st_mtime_ns}


def fingerprints(report_path: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    paths = [report_path]
    for item in report.get("sources", []):
        paths.append(from_portable(str(item["path"])))
    for key in ("inventory_source", "timing", "reextraction_report", "output"):
        item = report.get(key)
        if isinstance(item, dict) and item.get("path"):
            paths.append(from_portable(str(item["path"])))
    unique = sorted({lexical(path) for path in paths}, key=str)
    return [file_record(path) for path in unique]


def valid_checkpoint(
    path: Path, identity: str, report_sha: str, auditor_sha: str,
    files: list[dict[str, Any]], expected_record_binding: dict[str, Any],
) -> Optional[dict[str, Any]]:
    try:
        checkpoint = load(path)
        record = checkpoint.get("record", {})
        if (
            checkpoint.get("identity") == identity
            and checkpoint.get("report_sha256") == report_sha
            and checkpoint.get("auditor_sha256") == auditor_sha
            and checkpoint.get("file_fingerprints") == files
            and checkpoint.get("errors") == []
            and isinstance(record, dict)
            and set(record) == {
                "identity", "inventory_identity", "status", "materialization_status",
                "rows", "bytes", "included_rows", "label_counts", "report_sha256",
                "output_sha256", "materializer_sha256",
            }
            and record.get("identity") == identity
            and record.get("status") == "approved"
            and all(record.get(key) == value for key, value in expected_record_binding.items())
            and all(type(record.get(key)) is int and record[key] >= 0 for key in ("rows", "bytes", "included_rows"))
            and isinstance(record.get("label_counts"), dict)
        ):
            return record
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError):
        pass
    return None


def guard_status(guards: dict[str, Any], declared_output_bytes: int) -> dict[str, Any]:
    memory: dict[str, int] = {}
    with Path("/proc/meminfo").open() as handle:
        for line in handle:
            key, raw = line.split(":", 1)
            memory[key] = int(raw.strip().split()[0]) * 1024
    total, available = memory["MemTotal"], memory["MemAvailable"]
    rss = 0
    with Path(f"/proc/{os.getpid()}/status").open() as handle:
        for line in handle:
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1]) * 1024
                break
    gib = 1024**3
    snapshot = {
        "checked_at_utc": now(),
        "free_gib": round(shutil.disk_usage(ROOT).free / gib, 3),
        "load1": round(os.getloadavg()[0], 3),
        "available_memory_gib": round(available / gib, 3),
        "used_memory_percent": round(100 * (total - available) / total, 3),
        "process_rss_gib": round(rss / gib, 3),
        "declared_materialization_output_gib": round(declared_output_bytes / gib, 3),
        "violations": [],
    }
    tests = (
        (snapshot["free_gib"] < guards["min_free_gib"], "min_free_gib"),
        (snapshot["load1"] > guards["max_load1"], "max_load1"),
        (snapshot["available_memory_gib"] < guards["min_available_memory_gib"], "min_available_memory_gib"),
        (snapshot["used_memory_percent"] > guards["max_used_memory_percent"], "max_used_memory_percent"),
        (snapshot["process_rss_gib"] > guards["max_process_rss_gib"], "max_process_rss_gib"),
        (snapshot["declared_materialization_output_gib"] > guards["max_output_gib"], "max_output_gib"),
    )
    snapshot["violations"] = [name for failed, name in tests if failed]
    return snapshot


def add_once(errors: list[str], message: str) -> None:
    if message not in errors:
        errors.append(message)


def validate_aggregation(report: dict[str, Any], spec: dict[str, Any], errors: list[str]) -> None:
    context = report.get("aggregation")
    if spec["condition"] == "benign_control" or spec["rule_group"] == "direct_tcp_flag_signature":
        if context is not None:
            errors.append(f"{spec['identity']}: agregação inesperada")
        return
    if not isinstance(context, dict):
        errors.append(f"{spec['identity']}: contexto agregado ausente")
        return
    rule = spec["rule"]
    seconds = int(rule["window"]["value"])
    thresholds = {key: int(value) for key, value in rule["thresholds"].items()}
    if context.get("window_seconds") != seconds or context.get("thresholds") != thresholds:
        errors.append(f"{spec['identity']}: regra agregada divergente")
        return
    windows = context.get("active_window_statistics")
    if not isinstance(windows, list):
        errors.append(f"{spec['identity']}: estatísticas agregadas inválidas")
        return
    aliases = {"ip_protocol_diversity": "represented_protocol_diversity"}
    reproduced = []
    for index, window in enumerate(windows):
        if not isinstance(window, dict):
            errors.append(f"{spec['identity']}: janela agregada inválida")
            return
        normalized = dict(window)
        for legacy, current in aliases.items():
            if legacy in thresholds and legacy not in normalized and current in normalized:
                normalized[legacy] = normalized[current]
        try:
            if any(int(normalized[name]) >= threshold for name, threshold in thresholds.items()):
                reproduced.append(index)
        except (KeyError, TypeError, ValueError):
            errors.append(f"{spec['identity']}: componente agregado ausente")
            return
    if context.get("positive_window_indexes") != reproduced:
        errors.append(f"{spec['identity']}: janelas positivas não reproduzidas")
    if context.get("no_positive_under_frozen_rule") is not (not reproduced):
        errors.append(f"{spec['identity']}: indicador de ausência de positivo divergente")


def audit_report(
    report_path: Path, report: dict[str, Any], spec: dict[str, Any], codes: dict[str, str],
    batch_rows: int,
) -> tuple[dict[str, Any], list[str]]:
    identity = spec["identity"]
    errors: list[str] = []
    terminal_status = report.get("status")
    if terminal_status not in TERMINAL:
        errors.append(f"{identity}: status terminal inválido")
    normative = {
        "plan_sha256": HASHES["plan"],
        "base_materialization_plan_sha256": HASHES["base_plan"],
        "rules_sha256": HASHES["rules"],
        "inventory_sha256": HASHES["inventory"],
        "inventory_audit_sha256": HASHES["inventory_audit"],
        "confirmation_manifest_sha256": HASHES["confirmation_manifest"],
        "confirmation_audit_sha256": HASHES["confirmation_audit"],
    }
    if any(report.get(key) != value for key, value in normative.items()):
        errors.append(f"{identity}: proveniência normativa divergente")
    if not compatible_code_hashes(report.get("code_hashes"), codes, spec):
        errors.append(f"{identity}: hashes do mecanismo divergentes")
    fields = (
        "identity", "inventory_identity", "condition", "extractor", "attack_id", "family_id",
        "service_id", "benign_profile", "level", "eligibility_decision", "rule_group",
        "rule_identity", "rule_sha256",
    )
    if any(report.get(field) != spec[field] for field in fields):
        errors.append(f"{identity}: identidade ou parâmetros congelados divergentes")
    if report.get("run_id") != RUN or report.get("inventory_source") != spec["inventory_source"]:
        errors.append(f"{identity}: split ou fonte inventariada divergente")
    expected_interpretation = (
        "tcp_subset_only" if str(spec["eligibility_decision"]).startswith("partial_protocol")
        else "full_declared_transport_support"
    )
    if report.get("interpretation") != expected_interpretation:
        errors.append(f"{identity}: interpretação científica divergente")
    if "run04" in json.dumps(report, sort_keys=True):
        errors.append(f"{identity}: referência run04 encontrada")
    inventory_path = from_portable(spec["inventory_source"]["path"])
    expected_direct_source = {
        key: spec["inventory_source"][key] for key in ("path", "bytes", "sha256")
    }
    if (
        not inventory_path.is_file()
        or inventory_path.stat().st_size != spec["inventory_source"]["bytes"]
        or sha(inventory_path) != spec["inventory_source"]["sha256"]
    ):
        errors.append(f"{identity}: integridade da fonte inventariada divergente")
    timing = report.get("timing", {})
    timing_path = from_portable(str(timing.get("path", "")))
    if (
        timing.get("role") != "supporting_interval_metadata_not_predictor"
        or timing.get("path") != spec["timing_path"]
        or RUN not in timing_path.parts
        or "run04" in timing_path.parts
        or not timing_path.is_file()
        or sha(timing_path) != timing.get("sha256")
    ):
        errors.append(f"{identity}: metadado temporal divergente")
    sources = report.get("sources")
    if not isinstance(sources, list) or not sources:
        errors.append(f"{identity}: fontes materiais ausentes")
        sources = []
    for source in sources:
        path = from_portable(str(source.get("path", "")))
        if RUN not in path.as_posix() or "run04" in path.as_posix() or not path.is_file() or path.stat().st_size != source.get("bytes") or sha(path) != source.get("sha256"):
            errors.append(f"{identity}: integridade de fonte material divergente")
    reextraction = report.get("reextraction_report")
    if spec["condition"] == "attack_present" and spec["extractor"] == "ntlflowlyzer":
        expected_path = REEXTRACTION / "cases" / spec["level"] / RUN / f"{spec['attack_id']}.json"
        if not isinstance(reextraction, dict) or from_portable(str(reextraction.get("path", ""))) != expected_path:
            errors.append(f"{identity}: relatório de reextração divergente")
        else:
            wrapper = load(expected_path)
            results = wrapper.get("evaluator_report", {}).get("results", [])
            campaign_scan = wrapper.get("evaluator_report", {}).get("campaign_linktype_scan", {})
            result = results[0] if isinstance(results, list) and len(results) == 1 else {}
            conversion = result.get("conversion", {})
            packet_counts = conversion.get("packet_counts", {})
            extraction = result.get("ntlflowlyzer", {})
            logical = extraction.get("logical_configuration", {})
            parts = extraction.get("persistent_csv_parts", [])
            expected_source_pcap = inventory_path.relative_to(CAMPAIGN).as_posix()
            declared_outputs = [
                {"path": item["path"], "bytes": item["csv_bytes"], "sha256": item["csv_sha256"]}
                for item in parts
            ]
            if (
                sha(expected_path) != reextraction.get("sha256")
                or wrapper.get("status") != "completed"
                or wrapper.get("outputs") != sources
                or declared_outputs != sources
                or wrapper.get("case", {}).get("inventory_identity") != spec["inventory_identity"]
                or wrapper.get("case", {}).get("source_sha256") != spec["inventory_source"]["sha256"]
                or wrapper.get("required_interpretation") != expected_interpretation
                or wrapper.get("operational_interpretation") != "tcp_subset_only"
                or wrapper.get("configuration", {}).get("plan_sha256") != HASHES["plan"]
                or wrapper.get("configuration", {}).get("inventory_sha256") != HASHES["inventory"]
                or wrapper.get("configuration", {}).get("inventory_audit_sha256") != HASHES["inventory_audit"]
                or wrapper.get("configuration", {}).get("confirmation_manifest_sha256") != HASHES["confirmation_manifest"]
                or wrapper.get("configuration", {}).get("confirmation_audit_sha256") != HASHES["confirmation_audit"]
                or wrapper.get("configuration", {}).get("test_run") != RUN
                or wrapper.get("configuration", {}).get("threads") != 8
                or wrapper.get("configuration", {}).get("packet_filter") != "ipv4_tcp_only"
                or wrapper.get("configuration", {}).get("no_cross_protocol_imputation") is not True
                or wrapper.get("code_hashes", {}).get("controller_sha256") != codes["reextractor_sha256"]
                or campaign_scan.get("status") != "not_performed"
                or campaign_scan.get("reason") != "explicitly_disabled_for_split_protection"
                or campaign_scan.get("pcap_count") != 0
                or result.get("interpretation") != "tcp_subset_only"
                or result.get("attack_id") != spec["attack_id"]
                or result.get("level") != spec["level"]
                or result.get("run_id") != RUN
                or result.get("source_pcap") != expected_source_pcap
                or result.get("source_bytes") != spec["inventory_source"]["bytes"]
                or result.get("source_sha256") != spec["inventory_source"]["sha256"]
                or conversion.get("packet_filter") != "ipv4_tcp_only"
                or conversion.get("source_linktype") != 276
                or conversion.get("destination_linktype") != 1
                or packet_counts.get("packets") != packet_counts.get("source_ipv4_tcp")
                or int(packet_counts.get("packets", 0)) < 1
                or logical.get("number_of_threads") != 8
                or canonical_sha(logical) != extraction.get("logical_configuration_sha256")
                or extraction.get("returncode") != 0
                or not parts
                or extraction.get("csv_schema_consistent") is not True
                or extraction.get("csv_rows") != extraction.get("persistent_csv_rows")
                or extraction.get("csv_rows") != extraction.get("stdout_summary", {}).get("reported_flows")
            ):
                errors.append(f"{identity}: vínculo da reextração divergente")
    else:
        if reextraction is not None or sources != [expected_direct_source]:
            errors.append(f"{identity}: vínculo direto com inventário divergente")
    validate_aggregation(report, spec, errors)
    output = report.get("output", {})
    artifact = from_portable(str(output.get("path", "")))
    profile = spec["benign_profile"] or "none"
    expected_artifact = (
        OUTPUT / "data" / f"extractor={spec['extractor']}" / f"condition={spec['condition']}"
        / f"attack_id={spec['attack_id']}" / f"profile={profile}" / f"level={spec['level']}"
        / f"run_id={RUN}" / "data.parquet"
    )
    if artifact != expected_artifact:
        errors.append(f"{identity}: caminho do Parquet divergente")
    if not artifact.is_relative_to(lexical(OUTPUT)):
        errors.append(f"{identity}: Parquet fora da saída permitida")
    if not artifact.is_file():
        return {
            "identity": identity, "status": "rejected", "materialization_status": terminal_status,
            "rows": 0, "bytes": 0, "included_rows": 0,
        }, errors + [f"{identity}: Parquet ausente"]
    actual_sha = sha(artifact)
    if artifact.stat().st_size != output.get("bytes") or actual_sha != output.get("sha256"):
        errors.append(f"{identity}: integridade do Parquet divergente")
    parquet = pq.ParquetFile(artifact)
    names = parquet.schema_arrow.names
    schema = set(names)
    if len(names) != len(schema):
        errors.append(f"{identity}: colunas duplicadas")
    if not REQUIRED <= schema:
        errors.append(f"{identity}: metadados ausentes {sorted(REQUIRED - schema)}")
    if FORBIDDEN & schema:
        errors.append(f"{identity}: preditores proibidos {sorted(FORBIDDEN & schema)}")
    if output.get("schema") != names or output.get("feature_columns") != [name for name in names if name not in REQUIRED]:
        errors.append(f"{identity}: declaração de esquema divergente")
    if parquet.metadata.num_rows != output.get("rows") or parquet.metadata.num_row_groups != output.get("row_groups"):
        errors.append(f"{identity}: dimensões do Parquet divergentes")
    counts: Counter[str] = Counter()
    provenances: Counter[str] = Counter()
    phases: Counter[str] = Counter()
    included = 0
    expected_row = 1
    source_parts: set[int] = set()
    constant_fields = {
        "condition": spec["condition"], "attack_id": spec["attack_id"], "family_id": spec["family_id"],
        "level": spec["level"], "run_id": RUN,
        "campaign_id": "benign_campaign_v1" if spec["condition"] == "benign_control" else "all_5runs_4levels",
        "service_id": spec["service_id"], "extractor": spec["extractor"],
        "eligibility_decision": spec["eligibility_decision"], "rule_group": spec["rule_group"],
        "rule_identity": spec["rule_identity"], "rule_sha256": spec["rule_sha256"],
        "label_scheme": "restrictive",
    }
    columns = sorted(REQUIRED & schema)
    for batch in parquet.iter_batches(batch_size=batch_rows, columns=columns):
        for column, domain in DOMAINS.items():
            unexpected = values(batch, column) - domain
            if unexpected:
                add_once(errors, f"{identity}: domínio {column} inválido {sorted(unexpected)}")
        for column, expected in constant_fields.items():
            if values(batch, column) != {str(expected)}:
                add_once(errors, f"{identity}: constante {column} divergente")
        profiles = values(batch, "benign_profile")
        expected_profiles = set() if spec["benign_profile"] is None else {str(spec["benign_profile"])}
        if profiles != expected_profiles:
            add_once(errors, f"{identity}: benign_profile divergente")
        row_numbers = batch[batch.schema.get_field_index("source_row_number")].to_pylist()
        if any(value != expected_row + offset for offset, value in enumerate(row_numbers)):
            add_once(errors, f"{identity}: source_row_number não contíguo")
        expected_row += len(row_numbers)
        part_values = batch[batch.schema.get_field_index("source_part")].to_pylist()
        try:
            source_parts.update(int(value) for value in part_values)
        except (TypeError, ValueError):
            add_once(errors, f"{identity}: source_part inválido")
        relative = batch[batch.schema.get_field_index("time_relative_seconds")]
        if relative.null_count or not pc.all(pc.is_finite(relative)).as_py():
            add_once(errors, f"{identity}: tempo relativo inválido")
        labels = batch[batch.schema.get_field_index("row_label")].to_pylist()
        provenance = batch[batch.schema.get_field_index("provenance")].to_pylist()
        flags = batch[batch.schema.get_field_index("analysis_included")].to_pylist()
        batch_phases = batch[batch.schema.get_field_index("phase")].to_pylist()
        for label, origin, flag, phase in zip(labels, provenance, flags, batch_phases):
            expected_label = {
                "attacker_generated": "attack", "target_response": "attack",
                "benign_probe_or_client": "benign", "indeterminate": "indeterminate",
            }.get(str(origin))
            if expected_label != label or bool(flag) != (label != "indeterminate"):
                add_once(errors, f"{identity}: coerência rótulo/proveniência/inclusão violada")
            if bool(flag) and phase != "attack":
                add_once(errors, f"{identity}: linha incluída fora da fase ativa")
        counts.update(str(value) for value in labels)
        provenances.update(str(value) for value in provenance)
        phases.update(str(value) for value in batch_phases)
        included += sum(bool(value) for value in flags)
    if expected_row - 1 != parquet.metadata.num_rows:
        errors.append(f"{identity}: numeração de linhas divergente")
    if source_parts != set(range(1, len(sources) + 1)):
        errors.append(f"{identity}: partição de fontes divergente")
    if counts != Counter(output.get("label_counts", {})):
        errors.append(f"{identity}: contagens de rótulo divergentes")
    if provenances != Counter(output.get("provenance_counts", {})):
        errors.append(f"{identity}: contagens de proveniência divergentes")
    if phases != Counter(output.get("phase_counts", {})):
        errors.append(f"{identity}: contagens de fase divergentes")
    if spec["condition"] == "attack_present":
        if counts["benign"] or provenances["benign_probe_or_client"]:
            errors.append(f"{identity}: classe benigna em artefato adversarial")
        if terminal_status == "completed" and counts["attack"] == 0:
            errors.append(f"{identity}: concluído sem positivo")
        if terminal_status == "no_positive_under_frozen_rule" and (counts["attack"] or included):
            errors.append(f"{identity}: ausência de positivo contraditória")
    else:
        if terminal_status != "completed" or counts["benign"] == 0 or counts["attack"]:
            errors.append(f"{identity}: contrato benigno violado")
        if provenances["attacker_generated"] or provenances["target_response"]:
            errors.append(f"{identity}: proveniência adversarial em controle")
    return {
        "identity": identity,
        "inventory_identity": spec["inventory_identity"],
        "status": "approved" if not errors else "rejected",
        "materialization_status": terminal_status,
        "rows": parquet.metadata.num_rows,
        "bytes": artifact.stat().st_size,
        "included_rows": included,
        "label_counts": dict(sorted(counts.items())),
        "report_sha256": sha(report_path),
        "output_sha256": actual_sha,
        "materializer_sha256": report.get("code_hashes", {}).get("materializer_sha256"),
    }, errors


def write_progress(
    status: str, records: list[dict[str, Any]], errors: list[str], guard: Optional[dict[str, Any]],
) -> None:
    atomic_json(OUTPUT / "audit_summary.json", {
        "schema_version": 1,
        "status": status,
        "phase": "finished" if status in {"approved", "rejected"} else "auditing",
        "planned_checkpoints": 234,
        "completed_checkpoints": len(records),
        "approved_checkpoints": sum(item.get("status") == "approved" for item in records),
        "rejected_checkpoints": sum(item.get("status") == "rejected" for item in records),
        "errors": len(errors),
        "guard_snapshot": guard,
        "test_run": RUN,
        "test_values_accessed": bool(records),
        "validation_accessed": False,
        "run04_accessed": False,
        "updated_at_utc": now(),
    })


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    errors: list[str] = []
    records: list[dict[str, Any]] = []
    lock = None
    try:
        normative = {
            "plan": PLAN, "plan_audit": PLAN_AUDIT, "base_plan": BASE_PLAN,
            "rules": RULES, "rules_audit": RULES_AUDIT, "inventory": INVENTORY,
            "inventory_audit": INVENTORY_AUDIT,
            "confirmation_manifest": CONFIRMATION_MANIFEST,
            "confirmation_audit": CONFIRMATION_AUDIT,
            "level_inventory": LEVEL_INVENTORY,
            "development_inventory": DEVELOPMENT_INVENTORY,
            "shared_materializer": SHARED_MATERIALIZER, "characterizer": CHARACTERIZER,
        }
        for name, path in normative.items():
            if sha(path) != HASHES[name]:
                raise ValueError(f"hash normativo divergente: {name}")
        plan, inventory, levels, development, rules = (
            load(PLAN), load(INVENTORY), load(LEVEL_INVENTORY),
            load(DEVELOPMENT_INVENTORY), load(RULES),
        )
        plan_audit, rules_audit = load(PLAN_AUDIT), load(RULES_AUDIT)
        confirmation, confirmation_audit = load(CONFIRMATION_MANIFEST), load(CONFIRMATION_AUDIT)
        if (
            plan.get("status") != "frozen_before_run04_access"
            or plan.get("scope", {}).get("validation_run") != "run04"
            or plan.get("split_protection", {}).get("protected_test_run") != RUN
            or plan.get("split_protection", {}).get("run05_accessed") is not False
            or plan_audit.get("status") != "approved"
            or plan_audit.get("run05_accessed") is not False
            or rules_audit.get("status") != "approved"
            or rules.get("status_counts") != {"frozen": 63}
        ):
            raise ValueError("auditoria normativa não aprovada")
        inventory_audit = load(INVENTORY_AUDIT)
        if (
            inventory.get("status") != "complete"
            or inventory.get("summary", {}).get("sources") != 234
            or inventory.get("split_protection", {}).get("test_run") != RUN
            or inventory.get("split_protection", {}).get("run05_accessed") is not True
            or inventory.get("split_protection", {}).get("run05_feature_values_parsed") is not False
            or inventory.get("split_protection", {}).get("run05_schemas_parsed") is not False
            or len(inventory.get("sources", [])) != 234
            or any(
                set(item) != {"identity", "path", "exists", "bytes", "sha256"}
                or item.get("exists") is not True
                or type(item.get("bytes")) is not int
                or item["bytes"] <= 0
                for item in inventory.get("sources", [])
            )
            or inventory_audit.get("status") != "approved"
            or inventory_audit.get("summary", {}).get("approved_sources") != 234
            or inventory_audit.get("inventory", {}).get("sha256") != HASHES["inventory"]
            or inventory_audit.get("split_protection", {}).get("test_run") != RUN
            or inventory_audit.get("split_protection", {}).get("run05_accessed") is not True
            or inventory_audit.get("split_protection", {}).get("run05_feature_values_parsed") is not False
            or inventory_audit.get("split_protection", {}).get("run05_schemas_parsed") is not False
        ):
            raise ValueError("inventário run05 ou sua auditoria divergente")
        if (
            confirmation.get("status") != "frozen"
            or confirmation.get("correction_round") != 1
            or confirmation.get("run05_accessed") is not False
            or confirmation.get("run04_model_fit") is not False
            or len(confirmation.get("pairs", [])) != 59
            or confirmation_audit.get("status") != "approved"
            or confirmation_audit.get("approved_pairs") != 59
            or confirmation_audit.get("rejected_pairs") != 0
            or confirmation_audit.get("confirmation_manifest_sha256") != HASHES["confirmation_manifest"]
            or confirmation_audit.get("run05_accessed") is not False
            or {item["pair_identity"] for item in confirmation["pairs"]}
            != set(plan["validation_materialization_contract"]["allowed_pairs"])
        ):
            raise ValueError("pipelines finais não estão congelados e auditados")
        expected = expected_specs(plan, inventory, levels, development, rules)
        codes = code_hashes()
        if args.dry_run:
            print(json.dumps({
                "schema_version": 1,
                "mode": "dry_run",
                "status": "approved",
                "planned_tasks": 234,
                "attack_tasks": 177,
                "benign_tasks": 57,
                "output_files_opened": 0,
                "run05_source_paths_opened": 0,
                "test_values_accessed": False,
                "validation_accessed": False,
                "code_hashes": codes,
            }, indent=2, sort_keys=True))
            return 0
        runtime_manifest = load(OUTPUT / "manifest.json")
        summary = load(OUTPUT / "summary.json")
        final_manifest = load(FINAL_MANIFEST)
        manifest_contract = {
            "pipeline_id": "qp4_restrictive_test_materialization_run05_catalog_v2",
            "plan_sha256": HASHES["plan"],
            "base_materialization_plan_sha256": HASHES["base_plan"],
            "rules_sha256": HASHES["rules"],
            "inventory_sha256": HASHES["inventory"],
            "inventory_audit_sha256": HASHES["inventory_audit"],
            "confirmation_manifest_sha256": HASHES["confirmation_manifest"],
            "confirmation_audit_sha256": HASHES["confirmation_audit"],
            "code_hashes": codes,
            "planned_tasks": 234,
            "attack_tasks": 177,
            "benign_tasks": 57,
            "ntlflowlyzer_attack_tasks": 45,
            "test_run": RUN,
            "test_values_accessed": True,
            "validation_accessed": False,
            "run04_accessed": False,
            "interface_exposes_run_selector": False,
            "excluded_pairs_accessed": False,
        }
        if any(runtime_manifest.get(key) != value for key, value in manifest_contract.items()):
            errors.append("manifesto de execução divergente")
        if (
            summary.get("status") != "completed"
            or summary.get("planned_tasks") != 234
            or summary.get("test_run") != RUN
            or summary.get("test_values_accessed") is not True
            or summary.get("validation_accessed") is not False
            or summary.get("run04_accessed") is not False
        ):
            errors.append("resumo de materialização não concluído")
        summary_ids = [
            str(item.get("identity")) for item in summary.get("tasks", [])
            if item.get("status") in TERMINAL
        ]
        if len(summary_ids) != len(set(summary_ids)) or set(summary_ids) != set(expected):
            errors.append("identidades terminais divergem das 234 esperadas")
        if (
            final_manifest.get("status") != "completed"
            or final_manifest.get("plan_sha256") != HASHES["plan"]
            or final_manifest.get("rules_sha256") != HASHES["rules"]
            or final_manifest.get("inventory_sha256") != HASHES["inventory"]
            or final_manifest.get("inventory_audit_sha256") != HASHES["inventory_audit"]
            or final_manifest.get("confirmation_manifest_sha256") != HASHES["confirmation_manifest"]
            or final_manifest.get("confirmation_audit_sha256") != HASHES["confirmation_audit"]
            or final_manifest.get("code_hashes") != codes
            or final_manifest.get("manifest_id") != "qp4_restrictive_test_materialization_run05_catalog_v2"
            or final_manifest.get("summary", {}).get("artifacts") != 234
            or final_manifest.get("mechanism_compatibility") != {
                "accepted_previous_materializer_sha256": sorted(COMPATIBLE_PREVIOUS_MATERIALIZERS),
                "scope": "attack_present_ntlflowlyzer_only",
                "reason": "path_validation_fix_does_not_affect_ntlflowlyzer_materialization",
            }
            or final_manifest.get("split_protection") != {
                "test_run": RUN,
                "test_values_accessed": True,
                "validation_accessed": False,
                "run04_accessed": False,
                "excluded_pairs_accessed": False,
            }
        ):
            errors.append("manifesto final divergente")
        final_items = {item.get("identity"): item for item in final_manifest.get("artifacts", [])}
        if len(final_items) != 234 or set(final_items) != set(expected):
            errors.append("artefatos do manifesto final divergentes")
        final_versions = Counter(
            str(item.get("materializer_sha256")) for item in final_items.values()
        )
        if final_manifest.get("summary", {}).get("materializer_sha256_counts") != dict(sorted(final_versions.items())):
            errors.append("contagens de versões do materializador divergentes")
        declared_output_bytes = sum(int(item.get("output", {}).get("bytes", 0)) for item in final_items.values())
        guards = load(BASE_PLAN)["guardrails"]
        guard = guard_status(guards, declared_output_bytes)
        if guard["violations"]:
            write_progress("paused_guardrail", records, errors, guard)
            print(f"[audit] pause guardrail={guard['violations']}", flush=True)
            return 75
        checkpoints = OUTPUT / "audit_checkpoints"
        checkpoints.mkdir(parents=True, exist_ok=True)
        lock = (OUTPUT / ".audit.lock").open("a+", encoding="utf-8")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("outra auditoria está em execução") from exc
        auditor_sha = sha(Path(__file__))
        for index, identity in enumerate(sorted(expected), 1):
            guard = guard_status(guards, declared_output_bytes)
            if guard["violations"]:
                write_progress("paused_guardrail", records, errors, guard)
                print(f"[audit] pause guardrail={guard['violations']}", flush=True)
                return 75
            report_path = OUTPUT / "reports" / f"{identity}.json"
            try:
                report = load(report_path)
                report_sha = sha(report_path)
                files = fingerprints(report_path, report)
                checkpoint_path = checkpoints / f"{identity}.json"
                expected_record_binding = {
                    "inventory_identity": report.get("inventory_identity"),
                    "materialization_status": report.get("status"),
                    "report_sha256": report_sha,
                    "output_sha256": report.get("output", {}).get("sha256"),
                    "materializer_sha256": report.get("code_hashes", {}).get("materializer_sha256"),
                }
                saved = None if args.rerun_checkpoints else valid_checkpoint(
                    checkpoint_path, identity, report_sha, auditor_sha, files,
                    expected_record_binding,
                )
                if saved is not None:
                    record, found = saved, []
                    print(f"[{index}/234] skip-approved {identity}", flush=True)
                else:
                    record, found = audit_report(report_path, report, expected[identity], codes, args.batch_rows)
                    atomic_json(checkpoint_path, {
                        "schema_version": 1,
                        "identity": identity,
                        "report_sha256": report_sha,
                        "auditor_sha256": auditor_sha,
                        "file_fingerprints": files,
                        "record": record,
                        "errors": found,
                        "audited_at_utc": now(),
                    })
                    print(f"[{index}/234] {record['status']} {identity}", flush=True)
                final_item = final_items.get(identity, {})
                if (
                    final_item.get("inventory_identity") != expected[identity]["inventory_identity"]
                    or final_item.get("status") != report.get("status")
                    or final_item.get("materializer_sha256") != report.get("code_hashes", {}).get("materializer_sha256")
                    or final_item.get("report") != {"path": portable(report_path), "sha256": report_sha}
                    or final_item.get("output") != report.get("output")
                ):
                    found.append(f"{identity}: entrada do manifesto final divergente")
                    record["status"] = "rejected"
                records.append(record)
                errors.extend(found)
                write_progress("running", records, errors, guard)
            except Exception as exc:
                message = f"{identity}: {type(exc).__name__}: {exc}"
                errors.append(message)
                records.append({
                    "identity": identity, "status": "rejected", "materialization_status": None,
                    "rows": 0, "bytes": 0, "included_rows": 0,
                })
                print(f"[{index}/234] rejected {message}", flush=True)
                write_progress("running", records, errors, guard)
    except Exception as exc:
        errors.append(f"falha estrutural: {type(exc).__name__}: {exc}")
    finally:
        if lock is not None:
            lock.close()
    materialization_statuses = Counter(str(item.get("materialization_status")) for item in records)
    mechanism_versions = Counter(str(item.get("materializer_sha256")) for item in records)
    approved = sum(item.get("status") == "approved" for item in records)
    total_bytes = sum(int(item.get("bytes", 0)) for item in records)
    if total_bytes > 100 * 1024**3:
        errors.append("saídas excedem max_output_gib=100")
    status = "approved" if not errors and approved == 234 else "rejected"
    result = {
        "schema_version": 1,
        "audit_id": "qp4_restrictive_test_materialization_run05_catalog_v2_audit",
        "audited_at_utc": now(),
        "status": status,
        "expected_tasks": 234,
        "audited_tasks": len(records),
        "approved_tasks": approved,
        "rejected_tasks": len(records) - approved,
        "materialization_statuses": dict(sorted(materialization_statuses.items())),
        "materializer_sha256_counts": dict(sorted(mechanism_versions.items())),
        "rows": sum(int(item.get("rows", 0)) for item in records),
        "bytes": total_bytes,
        "included_rows": sum(int(item.get("included_rows", 0)) for item in records),
        "plan_sha256": HASHES["plan"],
        "rules_sha256": HASHES["rules"],
        "inventory_sha256": HASHES["inventory"],
        "inventory_audit_sha256": HASHES["inventory_audit"],
        "confirmation_manifest_sha256": HASHES["confirmation_manifest"],
        "confirmation_audit_sha256": HASHES["confirmation_audit"],
        "code_hashes": code_hashes() if MATERIALIZER.is_file() else None,
        "runtime_manifest_sha256": sha(OUTPUT / "manifest.json") if (OUTPUT / "manifest.json").is_file() else None,
        "summary_sha256": sha(OUTPUT / "summary.json") if (OUTPUT / "summary.json").is_file() else None,
        "materialization_manifest_sha256": sha(FINAL_MANIFEST) if FINAL_MANIFEST.is_file() else None,
        "records": records,
        "errors": errors,
        "split_protection": {
            "test_run": RUN,
            "test_values_accessed": bool(records),
            "validation_accessed": False,
            "run04_accessed": False,
            "excluded_pairs_accessed": False,
        },
    }
    atomic_json(RESULT, result)
    write_progress(status, records, errors, None)
    print(f"[audit] status={status} approved={approved}/234 errors={len(errors)} result={RESULT}")
    return 0 if status == "approved" else 1


if __name__ == "__main__":
    raise SystemExit(main())

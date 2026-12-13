#!/usr/bin/env python3
"""Derive compact, reproducible evidence from two completed IDS pilot runs."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import re
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_REFERENCE = SCRIPT_DIR / "execucoes" / "piloto_l1_run01"
DEFAULT_CLEAN = SCRIPT_DIR / "execucoes" / "comparacao_limpa_l1_run01"
DEFAULT_OUTPUT = SCRIPT_DIR / "comparacao_ambientes"
EXPECTED_ENGINES = ("snort", "suricata", "zeek")
ACCEPTED_STATUSES = {"completed", "completed_with_warnings"}
ALERT_RE = re.compile(
    r"\[\*\*\]\s+\[(?P<signature>\d+:\d+:\d+)\]\s+"
    r'"?(?P<message>.*?)"?\s+\[\*\*\]'
)


def load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compara os resultados compactos de dois pilotos IDS concluídos."
    )
    parser.add_argument("--reference-dir", type=Path, default=DEFAULT_REFERENCE)
    parser.add_argument("--clean-dir", type=Path, default=DEFAULT_CLEAN)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    return parser.parse_args()


def summary_tasks(run_dir: Path) -> tuple[dict[str, Any], dict[tuple[str, str], dict[str, Any]]]:
    summary = load_json(run_dir / "summary.json")
    tasks: dict[tuple[str, str], dict[str, Any]] = {}
    for item in summary.get("tasks", []):
        key = (item["attack_id"], item["engine"])
        if key in tasks:
            raise ValueError(f"tarefa duplicada em {run_dir}: {key}")
        report = load_json(run_dir / item["report"])
        if report.get("status") not in ACCEPTED_STATUSES:
            raise ValueError(f"tarefa não concluída em {run_dir}: {key}")
        tasks[key] = report
    return summary, tasks


def signal_class(engine: str, signature: str, message: str) -> str:
    if engine == "snort" and signature.startswith("116:"):
        return "decoder_or_diagnostic"
    if engine == "suricata" and message.upper().startswith("SURICATA "):
        return "decoder_or_diagnostic"
    if engine == "zeek" and (
        signature == "Intel_Framework_Ready" or signature.startswith("CaptureLoss::")
    ):
        return "decoder_or_diagnostic"
    return "candidate_detection"


def parse_text_alerts(path: Path, engine: str) -> Counter[tuple[str, str, str]]:
    result: Counter[tuple[str, str, str]] = Counter()
    if not path.exists():
        return result
    with path.open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            match = ALERT_RE.search(line)
            if not match:
                if line.strip():
                    raise ValueError(f"alerta não reconhecido: {path}:{number}")
                continue
            signature = match.group("signature")
            message = match.group("message").strip().strip('"')
            result[(signature, message, signal_class(engine, signature, message))] += 1
    return result


def parse_zeek_notices(path: Path) -> Counter[tuple[str, str, str]]:
    result: Counter[tuple[str, str, str]] = Counter()
    if not path.exists():
        return result
    with path.open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"notice JSON inválido: {path}:{number}: {error}") from error
            note = str(record.get("note", "missing_note"))
            # Zeek messages may embed addresses. Only the stable Notice type is exported.
            result[(note, note, signal_class("zeek", note, note))] += 1
    return result


def signals_for(report_path: Path, engine: str) -> Counter[tuple[str, str, str]]:
    engine_output = report_path.parent / "engine_output"
    if engine == "snort":
        return parse_text_alerts(engine_output / "alert_fast.txt", engine)
    if engine == "suricata":
        return parse_text_alerts(engine_output / "fast.log", engine)
    return parse_zeek_notices(engine_output / "notice.log")


def observed_records(report: dict[str, Any]) -> int:
    metrics = report.get("metrics", {})
    if report["engine"] == "zeek":
        return int(metrics.get("notice_records", 0))
    return int(metrics.get("alerts", 0))


def total_artifact_bytes(tasks: Iterable[dict[str, Any]]) -> int:
    return sum(
        int(artifact.get("size_bytes", 0))
        for report in tasks
        for artifact in report.get("artifacts", [])
    )


def elapsed_wall_seconds(tasks: Iterable[dict[str, Any]]) -> float:
    reports = list(tasks)
    started = min(dt_value(report["started_at"]) for report in reports)
    finished = max(dt_value(report["finished_at"]) for report in reports)
    return round((finished - started).total_seconds(), 3)


def dt_value(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value)


def main() -> int:
    args = parse_args()
    profiles = {
        "custom_reference": args.reference_dir.resolve(),
        "clean_upstream": args.clean_dir.resolve(),
    }
    loaded: dict[str, tuple[dict[str, Any], dict[tuple[str, str], dict[str, Any]]]] = {
        name: summary_tasks(path) for name, path in profiles.items()
    }
    reference_keys = set(loaded["custom_reference"][1])
    expected_attacks = {attack for attack, _ in reference_keys}
    expected_keys = {(attack, engine) for attack in expected_attacks for engine in EXPECTED_ENGINES}
    if reference_keys != expected_keys or len(reference_keys) != 36:
        raise ValueError("a referência não contém exatamente 12 ataques × 3 motores")
    if set(loaded["clean_upstream"][1]) != reference_keys:
        raise ValueError("os dois pilotos não possuem o mesmo conjunto de tarefas")

    signature_rows: list[dict[str, Any]] = []
    task_rows: list[dict[str, Any]] = []
    aggregate: dict[str, Any] = {}
    sources_by_profile: dict[str, dict[str, dict[str, Any]]] = {}

    for profile, (summary, tasks) in loaded.items():
        sources_by_profile[profile] = {}
        profile_signal_totals: Counter[str] = Counter()
        engine_totals: dict[str, Counter[str]] = defaultdict(Counter)
        for key in sorted(tasks):
            attack_id, engine = key
            report = tasks[key]
            report_item = next(item for item in summary["tasks"] if (item["attack_id"], item["engine"]) == key)
            report_path = profiles[profile] / report_item["report"]
            source = report["source"]
            source_identity = {
                "sha256": source["sha256"],
                "size_bytes": source["size_bytes"],
                "packet_count": source["packet_count"],
            }
            prior = sources_by_profile[profile].setdefault(attack_id, source_identity)
            if prior != source_identity:
                raise ValueError(f"fonte divergente entre motores: {profile}/{attack_id}")

            signals = signals_for(report_path, engine)
            parsed_records = sum(signals.values())
            if parsed_records != observed_records(report):
                raise ValueError(
                    f"contagem de alertas divergente em {profile}/{attack_id}/{engine}: "
                    f"relatório={observed_records(report)}, log={parsed_records}"
                )
            classes: Counter[str] = Counter()
            for (signature, message, classification), count in sorted(signals.items()):
                classes[classification] += count
                signature_rows.append(
                    {
                        "profile": profile,
                        "attack_id": attack_id,
                        "family_id": report["family_id"],
                        "engine": engine,
                        "signal_class": classification,
                        "signature": signature,
                        "message_or_notice_type": message,
                        "records": count,
                    }
                )
            profile_signal_totals.update(classes)
            engine_totals[engine].update(classes)
            metrics = report.get("metrics", {})
            resources = report.get("resource_telemetry", {})
            task_rows.append(
                {
                    "profile": profile,
                    "attack_id": attack_id,
                    "family_id": report["family_id"],
                    "engine": engine,
                    "status": report["status"],
                    "elapsed_seconds": report["elapsed_seconds"],
                    "records": parsed_records,
                    "candidate_detection_records": classes["candidate_detection"],
                    "decoder_or_diagnostic_records": classes["decoder_or_diagnostic"],
                    "unique_signatures": len(signals),
                    "duplicate_revision_warnings": metrics.get("duplicate_revision_warnings", 0),
                    "reporter_errors": metrics.get("reporter_errors", 0),
                    "peak_memory_bytes_observed": resources.get("peak_memory_bytes_observed"),
                    "peak_cpu_percent_observed": resources.get("peak_cpu_percent_observed"),
                    "source_sha256": source["sha256"],
                    "source_packets": source["packet_count"],
                    "source_bytes": source["size_bytes"],
                    "image_id": report["image_id"],
                }
            )

        aggregate[profile] = {
            "run_status": summary["status"],
            "status_counts": summary["status_counts"],
            "started_at": summary["started_at"],
            "finished_at": max(report["finished_at"] for report in tasks.values()),
            "wall_elapsed_seconds": elapsed_wall_seconds(tasks.values()),
            "task_elapsed_seconds_sum": round(sum(float(r["elapsed_seconds"]) for r in tasks.values()), 3),
            "artifact_bytes_from_reports": total_artifact_bytes(tasks.values()),
            "signals": dict(sorted(profile_signal_totals.items())),
            "engines": {
                engine: {
                    "task_elapsed_seconds_sum": round(
                        sum(float(report["elapsed_seconds"]) for report in tasks.values() if report["engine"] == engine),
                        3,
                    ),
                    "task_elapsed_seconds_median": round(
                        statistics.median(
                            float(report["elapsed_seconds"])
                            for report in tasks.values()
                            if report["engine"] == engine
                        ),
                        3,
                    ),
                    "records": sum(observed_records(report) for report in tasks.values() if report["engine"] == engine),
                    "duplicate_revision_warnings": sum(
                        int(report.get("metrics", {}).get("duplicate_revision_warnings", 0))
                        for report in tasks.values()
                        if report["engine"] == engine
                    ),
                    "reporter_errors": sum(
                        int(report.get("metrics", {}).get("reporter_errors", 0))
                        for report in tasks.values()
                        if report["engine"] == engine
                    ),
                    "peak_memory_bytes_observed_max": max(
                        (
                            int(report.get("resource_telemetry", {}).get("peak_memory_bytes_observed"))
                            for report in tasks.values()
                            if report["engine"] == engine
                            and report.get("resource_telemetry", {}).get("peak_memory_bytes_observed") is not None
                        ),
                        default=None,
                    ),
                    "signals": dict(sorted(engine_totals[engine].items())),
                }
                for engine in EXPECTED_ENGINES
            },
        }

    if sources_by_profile["custom_reference"] != sources_by_profile["clean_upstream"]:
        raise ValueError("os perfis não processaram fontes byte a byte idênticas")

    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    csv_specs = (
        ("comparacao_por_tarefa.csv", task_rows),
        ("assinaturas_observadas.csv", signature_rows),
    )
    for filename, rows in csv_specs:
        if not rows:
            raise ValueError(f"nenhuma linha produzida para {filename}")
        with (output_dir / filename).open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(
                handle,
                fieldnames=list(rows[0]),
                lineterminator="\n",
            )
            writer.writeheader()
            writer.writerows(rows)

    payload = {
        "schema_version": 1,
        "scope": "Exploratory L1/run01 pilot; not the confirmatory QP5 matrix.",
        "profiles": {name: path.name for name, path in profiles.items()},
        "integrity": {
            "task_count_per_profile": 36,
            "attack_count": len(expected_attacks),
            "sources_identical_between_profiles": True,
            "source_bytes": sum(item["size_bytes"] for item in sources_by_profile["custom_reference"].values()),
            "source_packets": sum(item["packet_count"] for item in sources_by_profile["custom_reference"].values()),
            "source_sha256_by_attack": {
                attack: item["sha256"]
                for attack, item in sorted(sources_by_profile["custom_reference"].items())
            },
        },
        "classification_note": (
            "candidate_detection separates signatures/notices from decoder and diagnostic events; "
            "it does not establish correctness or attack coverage. Semantic assessment remains manual."
        ),
        "aggregate": aggregate,
    }
    write_json(output_dir / "comparacao_pilotos.json", payload)
    print(f"Comparação validada e gravada em {output_dir}")
    print(f"Tarefas: {len(task_rows)}; assinaturas/tipos únicos: {len(signature_rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

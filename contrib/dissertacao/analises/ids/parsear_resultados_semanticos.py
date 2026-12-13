#!/usr/bin/env python3
"""Normalize IDS output and apply a versioned semantic mapping conservatively."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import ipaddress
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
DEFAULT_RUN = SCRIPT_DIR / "execucoes" / "comparacao_limpa_l1_run01"
DEFAULT_ENVIRONMENT = SCRIPT_DIR / "containers_limpos" / "ambiente_ids_limpos_v1.json"
DEFAULT_MAPPING = SCRIPT_DIR / "mapeamento_semantico_piloto_v1.json"
DEFAULT_OUTPUT = SCRIPT_DIR / "resultados_semanticos" / "piloto_limpo_l1_run01"
ACCEPTED_STATUSES = {"completed", "completed_with_warnings"}
FINAL_OUTCOMES = (
    "specific_detection",
    "generic_semantically_related_detection",
    "unrelated_alert",
    "visibility_only",
    "no_evidence",
)
TEXT_ALERT_RE = re.compile(
    r"^(?P<timestamp>\S+)\s+\[\*\*\]\s+\[(?P<signature>\d+:\d+:\d+)\]\s+"
    r'"?(?P<message>.*?)"?\s+\[\*\*\].*?'
    r"(?:\{(?P<protocol>[^}]+)\}\s+(?P<src>\S+)\s+->\s+(?P<dst>\S+))?$"
)
IP_RE = re.compile(r"(?<![0-9A-Fa-f:.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Fa-f:.])")


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, default=DEFAULT_RUN)
    parser.add_argument("--environment-file", type=Path, default=DEFAULT_ENVIRONMENT)
    parser.add_argument("--mapping-file", type=Path, default=DEFAULT_MAPPING)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    return parser.parse_args(argv)


def load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def portable_path(path: Path) -> str:
    resolved = path.resolve()
    for root in (OVERLEAF_ROOT, WORKSPACE_ROOT):
        try:
            return str(resolved.relative_to(root))
        except ValueError:
            continue
    return str(resolved)


def split_endpoint(value: str | None) -> tuple[str | None, int | None]:
    if not value:
        return None, None
    candidate = value.strip()
    if candidate.startswith("[") and "]:" in candidate:
        host, port = candidate[1:].rsplit("]:", 1)
    elif candidate.count(":") == 1:
        host, port = candidate.rsplit(":", 1)
    else:
        return candidate, None
    try:
        return str(ipaddress.ip_address(host)), int(port)
    except (ValueError, TypeError):
        return host, None


def parse_text_timestamp(value: str, year: int) -> float:
    cleaned = value.strip()
    if "/" in cleaned.split("-")[0] and cleaned.count("/") == 2:
        parsed = dt.datetime.strptime(cleaned, "%m/%d/%Y-%H:%M:%S.%f")
    else:
        parsed = dt.datetime.strptime(f"{year}/{cleaned}", "%Y/%m/%d-%H:%M:%S.%f")
    return parsed.replace(tzinfo=dt.timezone.utc).timestamp()


def expected_endpoints(meta: dict[str, Any]) -> set[str]:
    values: set[str] = set()
    hook = str(meta.get("attack_start_hook", ""))
    for candidate in IP_RE.findall(hook):
        try:
            values.add(str(ipaddress.ip_address(candidate)))
        except ValueError:
            pass
    return values


def meta_for_report(report: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    source = Path(report["source"]["path"])
    path = source.parent / "meta.json"
    meta = load_json(path)
    return path, meta


def diagnostic_class(engine: str, signature: str, message: str, rules: dict[str, Any]) -> bool:
    if engine == "snort":
        return any(signature.startswith(prefix) for prefix in rules["snort_signature_prefixes"])
    if engine == "suricata":
        return any(message.upper().startswith(prefix.upper()) for prefix in rules["suricata_message_prefixes"])
    return signature in rules["zeek_notice_exact"] or any(
        signature.startswith(prefix) for prefix in rules["zeek_notice_prefixes"]
    )


def text_events(path: Path, engine: str, year: int) -> Iterable[dict[str, Any]]:
    if not path.is_file():
        return
    with path.open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            match = TEXT_ALERT_RE.match(line.rstrip("\n"))
            if not match:
                raise ValueError(f"unrecognized {engine} alert at {path}:{number}")
            src_ip, src_port = split_endpoint(match.group("src"))
            dst_ip, dst_port = split_endpoint(match.group("dst"))
            yield {
                "timestamp": parse_text_timestamp(match.group("timestamp"), year),
                "signature": match.group("signature"),
                "message": match.group("message").strip().strip('"'),
                "protocol": match.group("protocol") or "",
                "src_ip": src_ip or "",
                "src_port": src_port,
                "dst_ip": dst_ip or "",
                "dst_port": dst_port,
            }


def zeek_notice_events(path: Path) -> Iterable[dict[str, Any]]:
    if not path.is_file():
        return
    with path.open(encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid Zeek JSON at {path}:{number}: {exc}") from exc
            yield {
                "timestamp": float(item["ts"]),
                "signature": str(item.get("note", "missing_note")),
                "message": str(item.get("msg", "")),
                "protocol": "",
                "src_ip": str(item.get("src", "")),
                "src_port": item.get("p"),
                "dst_ip": str(item.get("dst", "")),
                "dst_port": "",
            }


def count_zeek_visibility(output: Path) -> int:
    ignored = {
        "capture_loss.log", "loaded_scripts.log", "notice.log", "packet_filter.log",
        "reporter.log", "stats.log", "telemetry.log",
    }
    total = 0
    for path in output.glob("*.log"):
        if path.name in ignored:
            continue
        with path.open(encoding="utf-8", errors="replace") as handle:
            total += sum(1 for line in handle if line.strip())
    return total


def write_csv(path: Path, rows: list[dict[str, Any]], fields: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    run_dir = args.run_dir.resolve()
    environment_path = args.environment_file.resolve()
    mapping_path = args.mapping_file.resolve()
    environment = load_json(environment_path)
    mapping = load_json(mapping_path)
    summary = load_json(run_dir / "summary.json")
    if mapping["environment_id"] != environment["inventory_id"]:
        raise ValueError("semantic mapping and IDS environment differ")
    lookup: dict[tuple[str, str, str], str] = {}
    for item in mapping["mappings"]:
        key = (item["attack_id"], item["engine"], item["signature"])
        if key in lookup:
            raise ValueError(f"duplicate semantic mapping: {key}")
        if item["outcome"] not in mapping["allowed_outcomes"]:
            raise ValueError(f"invalid mapped outcome: {item['outcome']}")
        lookup[key] = item["outcome"]

    event_rows: list[dict[str, Any]] = []
    task_rows: list[dict[str, Any]] = []
    outcome_counts: Counter[str] = Counter()
    for task in summary.get("tasks", []):
        report_path = run_dir / task["report"]
        report = load_json(report_path)
        engine = task["engine"]
        if report.get("status") not in ACCEPTED_STATUSES:
            raise ValueError(f"unfinished task: {task['attack_id']}/{engine}")
        frozen_id = environment["engines"][engine]["image_id"]
        if report.get("image_id") != frozen_id:
            raise ValueError(f"non-frozen image in {task['attack_id']}/{engine}")
        meta_path, meta = meta_for_report(report)
        started = dt.datetime.fromisoformat(meta["started_at_utc"]).timestamp()
        attack_start = started + float(meta["warmup_s"])
        attack_end = attack_start + float(meta["attack_s"])
        tolerance = 1.0
        endpoints = expected_endpoints(meta)
        output = report_path.parent / "engine_output"
        if engine == "snort":
            events = text_events(output / "alert_fast.txt", engine, dt.datetime.fromtimestamp(started, dt.timezone.utc).year)
        elif engine == "suricata":
            events = text_events(output / "fast.log", engine, dt.datetime.fromtimestamp(started, dt.timezone.utc).year)
        else:
            events = zeek_notice_events(output / "notice.log")

        aggregate: dict[tuple[str, str, str, str], Counter[str]] = defaultdict(Counter)
        first_ts: dict[tuple[str, str, str, str], float] = {}
        last_ts: dict[tuple[str, str, str, str], float] = {}
        for event in events:
            diagnostic = diagnostic_class(
                engine, event["signature"], event["message"], mapping["diagnostic_rules"]
            )
            mapped = lookup.get((task["attack_id"], engine, event["signature"]))
            temporal = attack_start - tolerance <= event["timestamp"] <= attack_end + tolerance
            endpoint = bool(endpoints.intersection({event["src_ip"], event["dst_ip"]}))
            if diagnostic:
                classification = "decoder_or_diagnostic"
            elif mapped and temporal and endpoint:
                classification = mapped
            else:
                classification = "unrelated_alert"
            key = (event["signature"], event["message"], classification, event["protocol"])
            aggregate[key]["records"] += 1
            aggregate[key]["time_match_records"] += int(temporal)
            aggregate[key]["endpoint_match_records"] += int(endpoint)
            aggregate[key]["full_match_records"] += int(temporal and endpoint)
            first_ts[key] = min(first_ts.get(key, event["timestamp"]), event["timestamp"])
            last_ts[key] = max(last_ts.get(key, event["timestamp"]), event["timestamp"])

        classes: Counter[str] = Counter()
        for key, counts in sorted(aggregate.items()):
            signature, message, classification, protocol = key
            classes[classification] += counts["records"]
            event_rows.append({
                "attack_id": task["attack_id"], "family_id": task["family_id"],
                "engine": engine, "signature": signature, "message": message,
                "protocol": protocol, "classification": classification,
                "records": counts["records"],
                "time_match_records": counts["time_match_records"],
                "endpoint_match_records": counts["endpoint_match_records"],
                "full_match_records": counts["full_match_records"],
                "first_timestamp_utc": dt.datetime.fromtimestamp(first_ts[key], dt.timezone.utc).isoformat(),
                "last_timestamp_utc": dt.datetime.fromtimestamp(last_ts[key], dt.timezone.utc).isoformat(),
            })

        parsed_records = sum(classes.values())
        expected_records = int(
            report.get("metrics", {}).get(
                "notice_records" if engine == "zeek" else "alerts", 0
            )
        )
        if parsed_records != expected_records:
            raise ValueError(
                f"record count differs in {task['attack_id']}/{engine}: "
                f"parsed={parsed_records}, report={expected_records}"
            )

        if classes["specific_detection"]:
            outcome = "specific_detection"
        elif classes["generic_semantically_related_detection"]:
            outcome = "generic_semantically_related_detection"
        elif classes["unrelated_alert"]:
            outcome = "unrelated_alert"
        else:
            visibility = (
                count_zeek_visibility(output) if engine == "zeek"
                else int(report.get("metrics", {}).get("packets_received", report["source"]["packet_count"]))
            )
            outcome = "visibility_only" if visibility else "no_evidence"
        outcome_counts[outcome] += 1
        task_rows.append({
            "attack_id": task["attack_id"], "family_id": task["family_id"], "engine": engine,
            "outcome": outcome, "specific_records": classes["specific_detection"],
            "generic_related_records": classes["generic_semantically_related_detection"],
            "unrelated_records": classes["unrelated_alert"],
            "decoder_or_diagnostic_records": classes["decoder_or_diagnostic"],
            "source_sha256": report["source"]["sha256"], "meta_path": portable_path(meta_path),
        })

    output = args.output_dir.resolve()
    write_csv(output / "eventos_semanticos.csv", event_rows, list(event_rows[0]))
    write_csv(output / "desfechos_por_tarefa.csv", task_rows, list(task_rows[0]))
    result = {
        "schema_version": 1,
        "scope": mapping["scope"],
        "run_dir": portable_path(run_dir),
        "environment_id": environment["inventory_id"],
        "environment_sha256": sha256_file(environment_path),
        "mapping_id": mapping["mapping_id"],
        "mapping_sha256": sha256_file(mapping_path),
        "tasks": len(task_rows),
        "outcome_counts": dict(sorted(outcome_counts.items())),
        "classification_precedence": list(FINAL_OUTCOMES),
        "decoder_or_diagnostic_is_not_an_outcome": True,
    }
    output.mkdir(parents=True, exist_ok=True)
    with (output / "resumo_semantico.json").open("w", encoding="utf-8") as handle:
        json.dump(result, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
    print(f"Semantic parser OK: {len(task_rows)} tasks; outcomes={dict(outcome_counts)}")
    print(f"Results written to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

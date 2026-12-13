#!/usr/bin/env python3
"""Run a resumable, offline IDS pilot over the fixed L1/run01 sample."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Optional, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
DEFAULT_CAMPAIGN_DIR = (
    WORKSPACE_ROOT / "attackzoo-sbseg26" / "experiments" / "all_5runs_4levels"
)
DEFAULT_SELECTION = SCRIPT_DIR / "amostra_piloto_l1_run01.json"
DEFAULT_ENVIRONMENT = SCRIPT_DIR / "ambiente_ids_v1.json"
DEFAULT_OUTPUT_DIR = SCRIPT_DIR / "execucoes" / "piloto_l1_run01"
ENGINE_ORDER = ("snort", "suricata", "zeek")
COMPLETED_STATUSES = {"completed", "completed_with_warnings"}

PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", "microsecond"),
    b"\xa1\xb2\xc3\xd4": (">", "microsecond"),
    b"\x4d\x3c\xb2\xa1": ("<", "nanosecond"),
    b"\xa1\xb2\x3c\x4d": (">", "nanosecond"),
}
DLT_LINUX_SLL2 = 276
DLT_EN10MB = 1


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def atomic_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, path)


def load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(8 * 1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Executa o piloto offline Snort/Suricata/Zeek somente em L1/run01, "
            "com retomada, telemetria e validação por motor."
        )
    )
    parser.add_argument("--campaign-dir", type=Path, default=DEFAULT_CAMPAIGN_DIR)
    parser.add_argument("--selection-file", type=Path, default=DEFAULT_SELECTION)
    parser.add_argument("--environment-file", type=Path, default=DEFAULT_ENVIRONMENT)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument(
        "--engine",
        action="append",
        choices=ENGINE_ORDER,
        help="Motor a executar; repetir para mais de um. O padrão executa os três.",
    )
    parser.add_argument(
        "--attack",
        action="append",
        help="Ataque da amostra a executar; repetir para mais de um. Útil em smoke tests.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        help="Limita a quantidade de ataques, apenas para smoke test.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Valida entradas e imagens e mostra as tarefas sem executar os IDSs.",
    )
    parser.add_argument(
        "--rerun-completed",
        action="store_true",
        help="Cria nova tentativa inclusive para tarefas já concluídas.",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Interrompe após a primeira tarefa com falha; o padrão continua.",
    )
    return parser.parse_args(argv)


def validate_selection(selection: dict[str, Any]) -> list[dict[str, str]]:
    if selection.get("campaign_id") != "all_5runs_4levels":
        raise ValueError("a seleção não referencia a campanha canônica")
    if selection.get("level") != "L1" or selection.get("run_id") != "run01":
        raise ValueError("este controlador aceita exclusivamente L1/run01")
    attacks = selection.get("attacks")
    if not isinstance(attacks, list) or not attacks:
        raise ValueError("a seleção não contém ataques")
    normalized: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in attacks:
        if not isinstance(item, dict):
            raise ValueError("entrada de ataque inválida")
        attack_id = item.get("attack_id")
        family_id = item.get("family_id")
        if not isinstance(attack_id, str) or not re.fullmatch(r"[a-z0-9_]+", attack_id):
            raise ValueError(f"attack_id inválido: {attack_id!r}")
        if not isinstance(family_id, str) or not family_id:
            raise ValueError(f"family_id ausente em {attack_id}")
        if attack_id in seen:
            raise ValueError(f"attack_id duplicado: {attack_id}")
        seen.add(attack_id)
        normalized.append(
            {
                "attack_id": attack_id,
                "family_id": family_id,
                "reason": str(item.get("reason", "")),
            }
        )
    return normalized


def locate_pcap(campaign_dir: Path, attack_id: str) -> Path:
    run_dir = campaign_dir / attack_id / attack_id / "L1" / "run01"
    matches = sorted(run_dir.glob("*.pcap"))
    if len(matches) != 1:
        raise ValueError(f"esperado um PCAP em {run_dir}, encontrados {len(matches)}")
    return matches[0].resolve()


def inspect_pcap(path: Path) -> dict[str, Any]:
    digest = hashlib.sha256()
    packets = 0
    captured_bytes = 0
    with path.open("rb") as handle:
        header = handle.read(24)
        digest.update(header)
        if len(header) != 24 or header[:4] not in PCAP_MAGIC:
            raise ValueError(f"PCAP clássico inválido ou truncado: {path}")
        endian, precision = PCAP_MAGIC[header[:4]]
        linktype = struct.unpack(f"{endian}I", header[20:24])[0]
        packet_header = struct.Struct(f"{endian}IIII")
        while raw := handle.read(packet_header.size):
            digest.update(raw)
            if len(raw) != packet_header.size:
                raise ValueError(f"cabeçalho de pacote truncado: {path}")
            _, _, captured_length, _ = packet_header.unpack(raw)
            frame = handle.read(captured_length)
            digest.update(frame)
            if len(frame) != captured_length:
                raise ValueError(f"payload de pacote truncado: {path}")
            packets += 1
            captured_bytes += captured_length
    stat = path.stat()
    return {
        "path": str(path),
        "size_bytes": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
        "sha256": digest.hexdigest(),
        "packet_count": packets,
        "captured_bytes": captured_bytes,
        "linktype": linktype,
        "timestamp_precision": precision,
    }


def convert_sll2_to_ethernet(source: Path, destination: Path) -> dict[str, Any]:
    """Replace the 20-byte SLL2 header by a synthetic 14-byte Ethernet header."""
    with source.open("rb") as reader:
        global_header = reader.read(24)
        if len(global_header) != 24 or global_header[:4] not in PCAP_MAGIC:
            raise ValueError(f"PCAP clássico inválido ou truncado: {source}")
        endian, precision = PCAP_MAGIC[global_header[:4]]
        linktype = struct.unpack(f"{endian}I", global_header[20:24])[0]
        if linktype != DLT_LINUX_SLL2:
            raise ValueError(f"Snort esperava SLL2 ({DLT_LINUX_SLL2}), recebeu {linktype}")
        packet_header = struct.Struct(f"{endian}IIII")
        counts: Counter[str] = Counter()
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open("wb") as writer:
            writer.write(global_header[:20])
            writer.write(struct.pack(f"{endian}I", DLT_EN10MB))
            while raw := reader.read(packet_header.size):
                if len(raw) != packet_header.size:
                    raise ValueError("cabeçalho de pacote truncado durante a conversão")
                ts_sec, ts_fraction, captured_length, original_length = packet_header.unpack(raw)
                frame = reader.read(captured_length)
                if len(frame) != captured_length:
                    raise ValueError("payload truncado durante a conversão")
                if len(frame) < 20:
                    counts["short_sll2_skipped"] += 1
                    continue
                ethertype = frame[:2]
                converted = (b"\x00" * 12) + ethertype + frame[20:]
                writer.write(
                    packet_header.pack(
                        ts_sec,
                        ts_fraction,
                        len(converted),
                        max(len(converted), original_length - 6),
                    )
                )
                writer.write(converted)
                counts["packets_converted"] += 1
    return {
        "source_linktype": linktype,
        "destination_linktype": DLT_EN10MB,
        "timestamp_precision": precision,
        **dict(sorted(counts.items())),
        "semantic_limit": (
            "Os endereços MAC Ethernet são sintéticos e não podem sustentar "
            "inferências ou correspondências semânticas de camada 2."
        ),
    }


def image_id(reference: str) -> str:
    completed = subprocess.run(
        ["docker", "image", "inspect", reference, "--format", "{{.Id}}"],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"imagem Docker indisponível: {reference}: {completed.stderr.strip()}")
    return completed.stdout.strip()


def validate_environment(environment: dict[str, Any], engines: Sequence[str]) -> dict[str, Any]:
    configured = environment.get("engines", {})
    observed: dict[str, Any] = {}
    for engine in engines:
        definition = configured.get(engine)
        if not isinstance(definition, dict):
            raise ValueError(f"motor ausente do inventário: {engine}")
        expected = definition.get("image_id")
        actual = image_id(str(expected))
        if actual != expected:
            raise RuntimeError(f"imagem divergente para {engine}: esperado {expected}, obtido {actual}")
        observed[engine] = {
            "version": definition.get("version"),
            "expected_image_id": expected,
            "observed_image_id": actual,
            "configuration_sha256": definition.get("configuration_sha256"),
            "rules_aggregate_sha256": definition.get("rules_aggregate_sha256"),
        }
    return observed


def build_command(
    engine: str,
    image: str,
    input_pcap: Path,
    engine_output: Path,
    environment: dict[str, Any],
    container_name: str,
) -> list[str]:
    uid = os.getuid()
    gid = os.getgid()
    command = [
        "docker",
        "run",
        "--rm",
        "--init",
        "--network",
        "none",
        "--name",
        container_name,
        "--user",
        f"{uid}:{gid}",
        "--env",
        "HOME=/tmp",
        "-v",
        f"{input_pcap.resolve()}:/input.pcap:ro",
        "-v",
        f"{engine_output.resolve()}:/out",
    ]
    if engine == "suricata" and "supplementary_group_id" in environment["engines"]["suricata"]:
        group_id = environment["engines"]["suricata"]["supplementary_group_id"]
        command.extend(["--group-add", str(group_id)])
    if engine == "zeek":
        command.extend(["--workdir", "/out"])

    clean_profile = environment.get("execution_profile") == "clean_upstream_v1"
    if clean_profile and engine == "snort":
        command.extend(
            [
                "--entrypoint",
                "/home/snorty/snort3/bin/snort",
                image,
                "-c",
                "/opt/dissertacao/snort/clean.lua",
                "-R",
                "/home/snorty/snort3/etc/rules/snort3-community.rules",
                "-k",
                "none",
                "-r",
                "/input.pcap",
                "-l",
                "/out",
            ]
        )
    elif clean_profile and engine == "suricata":
        command.extend(
            [
                "--entrypoint",
                "/usr/bin/suricata",
                image,
                "-c",
                "/etc/suricata/suricata.yaml",
                "-k",
                "none",
                "-r",
                "/input.pcap",
                "-l",
                "/out",
            ]
        )
    elif clean_profile and engine == "zeek":
        command.extend(
            [
                "--entrypoint",
                "/usr/local/zeek/bin/zeek",
                image,
                "-C",
                "-r",
                "/input.pcap",
                "/opt/dissertacao/zeek/clean.zeek",
            ]
        )
    elif engine == "snort":
        command.extend(
            [
                "--entrypoint",
                "/opt/snort3/bin/snort",
                image,
                "-c",
                "/opt/snort3/etc/snort/snort.lua",
                "-r",
                "/input.pcap",
                "-l",
                "/out",
            ]
        )
    elif engine == "suricata":
        command.extend(
            [
                "--entrypoint",
                "/usr/bin/suricata",
                image,
                "-c",
                "/etc/suricata/suricata.yaml",
                "-r",
                "/input.pcap",
                "-l",
                "/out",
            ]
        )
    elif engine == "zeek":
        command.extend(
            [
                "--entrypoint",
                "/usr/local/zeek/bin/zeek",
                image,
                "-C",
                "-r",
                "/input.pcap",
                "/usr/local/zeek/share/zeek/site/local.zeek",
            ]
        )
    else:
        raise ValueError(f"motor desconhecido: {engine}")
    return command


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def count_json_lines(path: Path, key: str, value: str) -> int:
    count = 0
    if not path.is_file():
        return count
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get(key) == value:
                count += 1
    return count


def validate_engine_output(engine: str, attempt_dir: Path, returncode: int) -> dict[str, Any]:
    stdout = read_text(attempt_dir / "stdout.log")
    stderr = read_text(attempt_dir / "stderr.log")
    output = attempt_dir / "engine_output"
    warnings: list[str] = []
    errors: list[str] = []
    metrics: dict[str, Any] = {}

    if returncode != 0:
        errors.append(f"engine_returncode={returncode}")

    if engine == "snort":
        bad_codec = "No codec" in stdout or "No codec" in stderr
        received = re.findall(r"^\s*received:\s+(\d+)", stdout, flags=re.MULTILINE)
        alerts = re.findall(r"^\s*total_alerts:\s+(\d+)", stdout, flags=re.MULTILINE)
        metrics["packets_received"] = int(received[-1]) if received else 0
        metrics["alerts"] = int(alerts[-1]) if alerts else 0
        if bad_codec:
            errors.append("snort_no_codec")
        if not received or int(received[-1]) <= 0:
            errors.append("snort_no_packets_processed")
    elif engine == "suricata":
        suricata_log = read_text(output / "suricata.log")
        combined = suricata_log if suricata_log else "\n".join((stdout, stderr))
        packets = re.findall(r"pcap: read 1 file,\s*(\d+) packets", combined)
        alerts = re.findall(r"counters: Alerts:\s*(\d+)", combined)
        metrics["packets_read"] = int(packets[-1]) if packets else 0
        metrics["alerts"] = (
            int(alerts[-1]) if alerts else count_json_lines(output / "eve.json", "event_type", "alert")
        )
        duplicate_revisions = len(re.findall(r"newer revision", combined, flags=re.IGNORECASE))
        metrics["duplicate_revision_warnings"] = duplicate_revisions
        if duplicate_revisions:
            warnings.append(f"suricata_duplicate_signature_revision={duplicate_revisions}")
        if not packets or int(packets[-1]) <= 0:
            errors.append("suricata_no_packets_processed")
    elif engine == "zeek":
        reporter = read_text(output / "reporter.log")
        reporter_errors = reporter.count('"level":"Reporter::ERROR"')
        if not reporter_errors:
            reporter_errors = stderr.count("expression error")
        data_logs = [
            path
            for path in output.glob("*.log")
            if path.name not in {"reporter.log", "packet_filter.log"} and path.stat().st_size > 0
        ]
        metrics["notice_records"] = sum(1 for _ in (output / "notice.log").open()) if (output / "notice.log").is_file() else 0
        metrics["reporter_errors"] = reporter_errors
        metrics["non_diagnostic_logs"] = sorted(path.name for path in data_logs)
        if reporter_errors:
            warnings.append(f"zeek_reporter_errors={reporter_errors}")
        if not data_logs:
            errors.append("zeek_no_non_diagnostic_logs")

    if errors:
        status = "failed"
    elif warnings:
        status = "completed_with_warnings"
    else:
        status = "completed"
    return {"status": status, "metrics": metrics, "warnings": warnings, "errors": errors}


def output_manifest(attempt_dir: Path) -> list[dict[str, Any]]:
    manifest: list[dict[str, Any]] = []
    for path in sorted(attempt_dir.rglob("*")):
        if not path.is_file() or path.name == "report.json":
            continue
        manifest.append(
            {
                "path": path.relative_to(attempt_dir).as_posix(),
                "size_bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    return manifest


def sample_container_stats(container_name: str) -> Optional[dict[str, Any]]:
    try:
        completed = subprocess.run(
            ["docker", "stats", "--no-stream", "--format", "{{json .}}", container_name],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        # Resource telemetry is secondary and must not invalidate an IDS replay.
        return None
    if completed.returncode != 0 or not completed.stdout.strip():
        return None
    try:
        record = json.loads(completed.stdout.splitlines()[-1])
    except json.JSONDecodeError:
        return None
    record["sampled_at"] = now_iso()
    return record


def parse_size_bytes(value: str) -> Optional[float]:
    match = re.fullmatch(r"\s*([0-9.]+)\s*([KMGT]?i?B)\s*", value, flags=re.IGNORECASE)
    if not match:
        return None
    number = float(match.group(1))
    unit = match.group(2).lower()
    factors = {
        "b": 1,
        "kb": 1000,
        "mb": 1000**2,
        "gb": 1000**3,
        "tb": 1000**4,
        "kib": 1024,
        "mib": 1024**2,
        "gib": 1024**3,
        "tib": 1024**4,
    }
    return number * factors[unit]


def summarize_container_stats(records: Sequence[dict[str, Any]]) -> dict[str, Any]:
    cpu_values: list[float] = []
    memory_values: list[float] = []
    for record in records:
        cpu = str(record.get("CPUPerc", "")).strip().removesuffix("%")
        try:
            cpu_values.append(float(cpu))
        except ValueError:
            pass
        usage = str(record.get("MemUsage", "")).split("/", maxsplit=1)[0]
        parsed_memory = parse_size_bytes(usage)
        if parsed_memory is not None:
            memory_values.append(parsed_memory)
    return {
        "sample_count": len(records),
        "peak_cpu_percent_observed": max(cpu_values) if cpu_values else None,
        "peak_memory_bytes_observed": int(max(memory_values)) if memory_values else None,
        "sampling_note": (
            "Amostras docker stats em intervalos de aproximadamente 1 s; picos entre "
            "amostras podem não ter sido observados. time.txt mede o cliente Docker no host."
        ),
    }


def next_attempt_dir(task_dir: Path) -> Path:
    task_dir.mkdir(parents=True, exist_ok=True)
    indices = []
    for candidate in task_dir.glob("attempt-*"):
        match = re.fullmatch(r"attempt-(\d+)", candidate.name)
        if match:
            indices.append(int(match.group(1)))
    attempt = task_dir / f"attempt-{max(indices, default=0) + 1:03d}"
    attempt.mkdir()
    (attempt / "engine_output").mkdir()
    return attempt


def load_latest(task_dir: Path) -> Optional[dict[str, Any]]:
    latest = task_dir / "latest.json"
    if not latest.is_file():
        return None
    try:
        record = load_json(latest)
    except (OSError, json.JSONDecodeError):
        return None
    return record if isinstance(record, dict) else None


def summarize(
    output_dir: Path,
    attacks: Sequence[dict[str, str]],
    engines: Sequence[str],
    sources: dict[str, Any],
    started_at: str,
) -> dict[str, Any]:
    counts: Counter[str] = Counter()
    tasks: list[dict[str, Any]] = []
    for attack in attacks:
        attack_id = attack["attack_id"]
        for engine in engines:
            latest = load_latest(output_dir / "tasks" / attack_id / engine)
            status = str(latest.get("status")) if latest else "pending"
            counts[status] += 1
            tasks.append(
                {
                    "attack_id": attack_id,
                    "family_id": attack["family_id"],
                    "engine": engine,
                    "status": status,
                    "report": latest.get("attempt_report") if latest else None,
                }
            )
    total = len(tasks)
    terminal = sum(counts[name] for name in COMPLETED_STATUSES | {"failed", "interrupted"})
    if counts["failed"] or counts["interrupted"]:
        run_status = "completed_with_failures" if terminal == total else "running_with_failures"
    elif terminal == total:
        run_status = "completed_with_warnings" if counts["completed_with_warnings"] else "completed"
    else:
        run_status = "running"
    return {
        "schema_version": 1,
        "status": run_status,
        "started_at": started_at,
        "updated_at": now_iso(),
        "tasks_total": total,
        "status_counts": dict(sorted(counts.items())),
        "source_count": len(sources),
        "source_bytes": sum(item["size_bytes"] for item in sources.values()),
        "source_packets": sum(item["packet_count"] for item in sources.values()),
        "tasks": tasks,
    }


def run_task(
    engine: str,
    attack: dict[str, str],
    source: Path,
    source_info: dict[str, Any],
    environment: dict[str, Any],
    output_dir: Path,
) -> dict[str, Any]:
    attack_id = attack["attack_id"]
    task_dir = output_dir / "tasks" / attack_id / engine
    attempt_dir = next_attempt_dir(task_dir)
    attempt_relative = attempt_dir.relative_to(output_dir).as_posix()
    started_at = now_iso()
    started_monotonic = time.monotonic()
    conversion: Optional[dict[str, Any]] = None
    input_pcap = source
    temporary_pcap: Optional[Path] = None
    if engine == "snort":
        work_dir = output_dir / "work"
        work_dir.mkdir(parents=True, exist_ok=True)
        temporary_pcap = work_dir / f"{attack_id}-{os.getpid()}-{attempt_dir.name}.ethernet.pcap"
        conversion = convert_sll2_to_ethernet(source, temporary_pcap)
        if conversion.get("packets_converted") != source_info["packet_count"]:
            raise RuntimeError(
                f"conversão incompleta em {attack_id}: "
                f"{conversion.get('packets_converted')} de {source_info['packet_count']}"
            )
        input_pcap = temporary_pcap

    image = environment["engines"][engine]["image_id"]
    container_name = f"ids-pilot-{engine}-{os.getpid()}-{int(time.time())}"
    command = build_command(
        engine,
        image,
        input_pcap,
        attempt_dir / "engine_output",
        environment,
        container_name,
    )
    timed_command = ["/usr/bin/time", "-v", "-o", str(attempt_dir / "time.txt"), *command]
    returncode = -1
    interrupted = False
    stats_records: list[dict[str, Any]] = []
    try:
        with (attempt_dir / "stdout.log").open("wb") as stdout, (
            attempt_dir / "stderr.log"
        ).open("wb") as stderr:
            process = subprocess.Popen(
                timed_command,
                stdout=stdout,
                stderr=stderr,
                start_new_session=True,
            )
            try:
                # Give Docker enough time to register the named container so
                # even short replays can yield one resource sample.
                time.sleep(0.1)
                while process.poll() is None:
                    sample = sample_container_stats(container_name)
                    if sample is not None:
                        stats_records.append(sample)
                    try:
                        process.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        continue
                returncode = process.returncode
            except KeyboardInterrupt:
                interrupted = True
                try:
                    subprocess.run(
                        ["docker", "stop", "--time", "30", container_name],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=40,
                        check=False,
                    )
                finally:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                returncode = process.returncode
    finally:
        if temporary_pcap is not None:
            temporary_pcap.unlink(missing_ok=True)

    with (attempt_dir / "docker_stats.jsonl").open("w", encoding="utf-8") as handle:
        for record in stats_records:
            json.dump(record, handle, ensure_ascii=False, sort_keys=True)
            handle.write("\n")

    validation = validate_engine_output(engine, attempt_dir, returncode)
    if interrupted:
        validation["status"] = "interrupted"
        validation["errors"].append("execution_interrupted")
    report = {
        "schema_version": 1,
        "attack_id": attack_id,
        "family_id": attack["family_id"],
        "engine": engine,
        "status": validation["status"],
        "started_at": started_at,
        "finished_at": now_iso(),
        "elapsed_seconds": round(time.monotonic() - started_monotonic, 3),
        "returncode": returncode,
        "source": source_info,
        "image_id": image,
        "command": command,
        "conversion": conversion,
        "metrics": validation["metrics"],
        "resource_telemetry": summarize_container_stats(stats_records),
        "warnings": validation["warnings"],
        "errors": validation["errors"],
    }
    report["artifacts"] = output_manifest(attempt_dir)
    atomic_json(attempt_dir / "report.json", report)
    atomic_json(
        task_dir / "latest.json",
        {
            "attack_id": attack_id,
            "engine": engine,
            "status": report["status"],
            "finished_at": report["finished_at"],
            "attempt_report": f"{attempt_relative}/report.json",
        },
    )
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.limit is not None and args.limit <= 0:
        raise ValueError("--limit deve ser positivo")
    if shutil.which("docker") is None:
        raise RuntimeError("docker não encontrado no PATH")
    if shutil.which("/usr/bin/time") is None:
        raise RuntimeError("/usr/bin/time não encontrado")

    selection = load_json(args.selection_file.resolve())
    environment = load_json(args.environment_file.resolve())
    attacks = validate_selection(selection)
    if args.attack and args.limit is not None:
        raise ValueError("--attack e --limit não podem ser combinados")
    if args.attack:
        requested = list(dict.fromkeys(args.attack))
        available = {item["attack_id"] for item in attacks}
        unknown = sorted(set(requested) - available)
        if unknown:
            raise ValueError(f"ataques fora da amostra: {', '.join(unknown)}")
        requested_set = set(requested)
        attacks = [item for item in attacks if item["attack_id"] in requested_set]
    if args.limit is not None:
        attacks = attacks[: args.limit]
    engines = tuple(dict.fromkeys(args.engine or ENGINE_ORDER))
    campaign_dir = args.campaign_dir.resolve()
    output_dir = args.output_dir.resolve()
    if not campaign_dir.is_dir():
        raise FileNotFoundError(f"campanha não encontrada: {campaign_dir}")

    sources = {item["attack_id"]: locate_pcap(campaign_dir, item["attack_id"]) for item in attacks}
    observed_environment = validate_environment(environment, engines)
    print(f"Seleção: {len(attacks)} ataques; motores: {', '.join(engines)}", flush=True)
    print(f"Tarefas: {len(attacks) * len(engines)}", flush=True)
    for attack in attacks:
        source = sources[attack["attack_id"]]
        print(f"  {attack['attack_id']}: {source.stat().st_size} bytes", flush=True)
    if args.dry_run:
        print("Dry-run concluído; nenhuma saída experimental foi criada.", flush=True)
        return 0

    output_dir.mkdir(parents=True, exist_ok=True)
    lock_path = output_dir / "pilot.lock"
    lock_handle = lock_path.open("w", encoding="utf-8")
    try:
        fcntl.flock(lock_handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise RuntimeError(f"já existe uma execução ativa em {output_dir}") from exc
    lock_handle.write(f"pid={os.getpid()} started_at={now_iso()}\n")
    lock_handle.flush()

    invocation_started_at = now_iso()
    context_path = output_dir / "run_context.json"
    selection_sha256 = sha256_file(args.selection_file.resolve())
    environment_sha256 = sha256_file(args.environment_file.resolve())
    immutable_context = {
        "campaign_dir": str(campaign_dir),
        "selection_sha256": selection_sha256,
        "environment_sha256": environment_sha256,
        "engines": list(engines),
        "attack_ids": [item["attack_id"] for item in attacks],
    }
    existing_context = load_json(context_path) if context_path.is_file() else None
    if existing_context:
        for key, expected in immutable_context.items():
            if existing_context.get(key) != expected:
                raise RuntimeError(
                    f"contexto incompatível em {output_dir}: campo {key}; "
                    "use outro --output-dir"
                )
        started_at = existing_context.get("initial_started_at", existing_context.get("started_at"))
        invocation_count = int(existing_context.get("invocation_count", 1)) + 1
    else:
        started_at = invocation_started_at
        invocation_count = 1
    atomic_json(
        context_path,
        {
            "schema_version": 1,
            "initial_started_at": started_at,
            "last_invocation_at": invocation_started_at,
            "invocation_count": invocation_count,
            **immutable_context,
            "selection_file": str(args.selection_file.resolve()),
            "environment_file": str(args.environment_file.resolve()),
            "observed_environment": observed_environment,
            "host": {
                "uid": os.getuid(),
                "gid": os.getgid(),
                "cpu_count": os.cpu_count(),
            },
        },
    )

    cached_sources_path = output_dir / "sources.json"
    cached_sources = load_json(cached_sources_path) if cached_sources_path.is_file() else {}
    source_records: dict[str, Any] = {}
    for attack in attacks:
        attack_id = attack["attack_id"]
        path = sources[attack_id]
        stat = path.stat()
        cached = cached_sources.get(attack_id) if isinstance(cached_sources, dict) else None
        if (
            isinstance(cached, dict)
            and cached.get("path") == str(path)
            and cached.get("size_bytes") == stat.st_size
            and cached.get("mtime_ns") == stat.st_mtime_ns
        ):
            record = cached
            print(f"Fonte verificada em cache: {attack_id}", flush=True)
        else:
            print(f"Calculando hash e pacotes: {attack_id}", flush=True)
            record = inspect_pcap(path)
            if record["linktype"] != DLT_LINUX_SLL2:
                raise ValueError(
                    f"linktype inesperado em {attack_id}: {record['linktype']} (esperado 276)"
                )
        source_records[attack_id] = record
        atomic_json(cached_sources_path, source_records)

    failures = 0
    interrupted = False
    for attack in attacks:
        attack_id = attack["attack_id"]
        for engine in engines:
            task_dir = output_dir / "tasks" / attack_id / engine
            latest = load_latest(task_dir)
            if (
                latest
                and latest.get("status") in COMPLETED_STATUSES
                and not args.rerun_completed
            ):
                print(f"SKIP {attack_id}/{engine}: {latest['status']}", flush=True)
                continue
            print(f"START {attack_id}/{engine} em {now_iso()}", flush=True)
            try:
                report = run_task(
                    engine,
                    attack,
                    sources[attack_id],
                    source_records[attack_id],
                    environment,
                    output_dir,
                )
            except KeyboardInterrupt:
                interrupted = True
                print(f"INTERRUPTED {attack_id}/{engine}", flush=True)
                break
            except Exception as exc:  # preserve batch progress and make the failure explicit
                failures += 1
                print(f"ERROR {attack_id}/{engine}: {type(exc).__name__}: {exc}", flush=True)
                task_dir.mkdir(parents=True, exist_ok=True)
                atomic_json(
                    task_dir / "latest.json",
                    {
                        "attack_id": attack_id,
                        "engine": engine,
                        "status": "failed",
                        "finished_at": now_iso(),
                        "attempt_report": None,
                        "controller_error": f"{type(exc).__name__}: {exc}",
                    },
                )
                if args.fail_fast:
                    break
            else:
                print(
                    f"DONE {attack_id}/{engine}: {report['status']} "
                    f"({report['elapsed_seconds']} s)",
                    flush=True,
                )
                if report["status"] == "interrupted":
                    interrupted = True
                elif report["status"] == "failed":
                    failures += 1
                    if args.fail_fast:
                        break
            atomic_json(
                output_dir / "summary.json",
                summarize(output_dir, attacks, engines, source_records, started_at),
            )
        if interrupted or (args.fail_fast and failures):
            break

    summary = summarize(output_dir, attacks, engines, source_records, started_at)
    atomic_json(output_dir / "summary.json", summary)
    print(
        f"Resumo: {summary['status']} — {json.dumps(summary['status_counts'], ensure_ascii=False)}",
        flush=True,
    )
    if interrupted:
        return 130
    return 2 if failures or summary["status"] in {"completed_with_failures", "running_with_failures"} else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FileNotFoundError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        raise SystemExit(2)

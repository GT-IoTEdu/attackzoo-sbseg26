#!/usr/bin/env python3
"""Run resumable NTLFlowLyzer extraction over eligible development cases."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parents[1]
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
ATTACKZOO_ROOT = WORKSPACE_ROOT / "attackzoo-sbseg26"
DEFAULT_CAMPAIGN_DIR = ATTACKZOO_ROOT / "experiments" / "all_5runs_4levels"
DEFAULT_MATRIX = SCRIPT_DIR / "matriz_elegibilidade.json"
DEFAULT_OUTPUT_DIR = SCRIPT_DIR / "execucoes" / "ntlflowlyzer_l1_development"
DEFAULT_PARTIAL_OUTPUT_DIR = SCRIPT_DIR / "execucoes" / "ntlflowlyzer_partial_l1_development"
EVALUATOR = SCRIPT_DIR / "avaliar_ntlflowlyzer.py"
GNU_TIME = Path("/usr/bin/time")
DEVELOPMENT_RUNS = ("run01", "run02", "run03")
LEVEL = "L1"

ACTIVE_PROCESS: Optional[subprocess.Popen[Any]] = None
STOP_SIGNAL = signal.SIGINT


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Process eligible L1 development captures one at a time with atomic "
            "checkpoints. run04 and run05 cannot be selected."
        ),
    )
    parser.add_argument("--campaign-dir", type=Path, default=DEFAULT_CAMPAIGN_DIR)
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument(
        "--run",
        action="append",
        dest="runs",
        choices=DEVELOPMENT_RUNS,
        help="Development run to include; repeat as needed. Defaults to run01-run03.",
    )
    parser.add_argument(
        "--attack",
        action="append",
        dest="attacks",
        help="Eligible attack to include; repeat as needed. Defaults to all eligible attacks.",
    )
    parser.add_argument(
        "--include-partial",
        action="store_true",
        help=(
            "Admit attacks classified as partial by the NTL matrix. This is an "
            "explicit diagnostic mode and requires an output directory different "
            "from the fully eligible development campaign."
        ),
    )
    parser.add_argument(
        "--limit",
        type=int,
        help="Restrict the ordered plan to the first N cases; intended for smoke tests.",
    )
    parser.add_argument("--overwrite", action="store_true", help="Reprocess valid cases.")
    parser.add_argument("--fail-fast", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(8 * 1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def atomic_write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def portable_path(path: Path) -> str:
    return Path(os.path.relpath(path, OVERLEAF_ROOT)).as_posix()


def locate_pcap(campaign_dir: Path, attack_id: str, run_id: str) -> Path:
    run_dir = campaign_dir / attack_id / attack_id / LEVEL / run_id
    matches = sorted(run_dir.glob("*.pcap"))
    if len(matches) != 1:
        raise FileNotFoundError(f"expected one PCAP under {run_dir}, found {len(matches)}")
    return matches[0]


def load_eligible_attacks(
    matrix_path: Path,
    include_partial: bool = False,
) -> tuple[list[str], dict[str, Any]]:
    matrix = read_json(matrix_path)
    results = matrix.get("results")
    if not isinstance(results, list):
        raise ValueError("matrix does not contain a results array")
    admitted = {"eligible", "partial"} if include_partial else {"eligible"}
    attacks = sorted(
        str(result["attack_id"])
        for result in results
        if isinstance(result, dict) and result.get("eligibility") in admitted
    )
    if not attacks:
        raise ValueError("matrix has no attacks in the admitted eligibility scope")
    return attacks, matrix


def build_plan(
    campaign_dir: Path,
    eligible_attacks: list[str],
    selected_attacks: Optional[list[str]],
    runs: list[str],
    limit: Optional[int],
) -> list[dict[str, Any]]:
    attacks = sorted(selected_attacks or eligible_attacks)
    unknown = sorted(set(attacks) - set(eligible_attacks))
    if unknown:
        raise ValueError(f"attacks are not eligible or unknown: {unknown}")
    if len(attacks) != len(set(attacks)):
        raise ValueError("duplicate attack IDs were selected")

    plan: list[dict[str, Any]] = []
    for run_id in runs:
        run_cases: list[dict[str, Any]] = []
        for attack_id in attacks:
            source = locate_pcap(campaign_dir, attack_id, run_id)
            run_cases.append(
                {
                    "case_id": f"{LEVEL}-{run_id}-{attack_id}",
                    "attack_id": attack_id,
                    "level": LEVEL,
                    "run_id": run_id,
                    "source_pcap": source.relative_to(campaign_dir).as_posix(),
                    "source_bytes": source.stat().st_size,
                }
            )
        # Small captures run first so an interrupted campaign still yields broad coverage.
        plan.extend(sorted(run_cases, key=lambda item: (item["source_bytes"], item["attack_id"])))
    return plan[:limit] if limit is not None else plan


def case_paths(output_dir: Path, case: dict[str, Any]) -> dict[str, Path]:
    run_id = str(case["run_id"])
    attack_id = str(case["attack_id"])
    return {
        "report": output_dir / "cases" / run_id / f"{attack_id}.json",
        "log_dir": output_dir / "logs" / run_id,
        "telemetry_dir": output_dir / "telemetry" / run_id,
    }


def valid_case_report(path: Path, case: dict[str, Any]) -> Optional[dict[str, Any]]:
    if not path.is_file():
        return None
    try:
        report = read_json(path)
        results = report.get("results")
        if not isinstance(results, list) or len(results) != 1:
            return None
        result = results[0]
        if not isinstance(result, dict):
            return None
        extraction = result.get("ntlflowlyzer")
        if not isinstance(extraction, dict):
            return None
        csv_rows = extraction.get("csv_rows")
        reported_flows = extraction.get("stdout_summary", {}).get("reported_flows")
        persistent_csv_bytes = extraction.get("persistent_csv_bytes")
        if (
            not isinstance(csv_rows, int)
            or csv_rows < 1
            or not isinstance(reported_flows, int)
            or csv_rows != reported_flows
            or not isinstance(persistent_csv_bytes, int)
            or extraction.get("csv_schema_consistent") is False
        ):
            return None

        persistent_parts = extraction.get("persistent_csv_parts")
        if isinstance(persistent_parts, list) and persistent_parts:
            part_rows = 0
            part_bytes = 0
            part_indexes: list[int] = []
            part_schemas: set[str] = set()
            part_columns: set[int] = set()
            for part in persistent_parts:
                if not isinstance(part, dict):
                    return None
                part_path = part.get("path")
                part_size = part.get("csv_bytes")
                part_row_count = part.get("csv_rows")
                part_index = part.get("part_index")
                part_schema = part.get("csv_schema_sha256")
                part_column_count = part.get("csv_columns")
                if not all(
                    (
                        isinstance(part_path, str),
                        isinstance(part_size, int),
                        isinstance(part_row_count, int),
                        isinstance(part_index, int),
                        isinstance(part_schema, str),
                        isinstance(part_column_count, int),
                    )
                ):
                    return None
                persistent_csv = (OVERLEAF_ROOT / part_path).resolve()
                if not persistent_csv.is_file() or persistent_csv.stat().st_size != part_size:
                    return None
                part_rows += part_row_count
                part_bytes += part_size
                part_indexes.append(part_index)
                part_schemas.add(part_schema)
                part_columns.add(part_column_count)
            persistent_set_valid = (
                part_rows == csv_rows
                and part_bytes == persistent_csv_bytes
                and part_indexes == list(range(len(persistent_parts)))
                and len(part_schemas) == 1
                and part_schemas == {extraction.get("csv_schema_sha256")}
                and part_columns == {extraction.get("csv_columns")}
                and extraction.get("persistent_csv_part_count") == len(persistent_parts)
                and extraction.get("persistent_csv_rows") == csv_rows
                and extraction.get("csv_part_count") == len(persistent_parts)
            )
        else:
            persistent_csv_path = extraction.get("persistent_csv_path")
            if not isinstance(persistent_csv_path, str):
                return None
            persistent_csv = (OVERLEAF_ROOT / persistent_csv_path).resolve()
            persistent_set_valid = (
                persistent_csv.is_file()
                and persistent_csv.stat().st_size == persistent_csv_bytes
            )
        expected = (
            result.get("attack_id") == case["attack_id"]
            and result.get("level") == case["level"]
            and result.get("run_id") == case["run_id"]
            and extraction.get("returncode") == 0
            and persistent_set_valid
        )
        return report if expected else None
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def parse_gnu_time(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if not path.is_file():
        return result
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if line.startswith("Maximum resident set size (kbytes):"):
            result["maximum_resident_set_kib"] = int(line.rsplit(":", 1)[1].strip())
        elif line.startswith("User time (seconds):"):
            result["user_seconds"] = float(line.rsplit(":", 1)[1].strip())
        elif line.startswith("System time (seconds):"):
            result["system_seconds"] = float(line.rsplit(":", 1)[1].strip())
        elif line.startswith("Percent of CPU this job got:"):
            result["cpu_percent_text"] = line.rsplit(":", 1)[1].strip()
    return result


def append_attempt(path: Path, attempt: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(attempt, sort_keys=True) + "\n"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())


def load_attempts(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    attempts: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            if not raw_line.strip():
                continue
            try:
                value = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid attempts.jsonl line {line_number}: {exc}") from exc
            if not isinstance(value, dict):
                raise ValueError(f"invalid attempts.jsonl object at line {line_number}")
            attempts.append(value)
    return attempts


def build_summary(
    output_dir: Path,
    plan: list[dict[str, Any]],
    attempts: list[dict[str, Any]],
    metadata: dict[str, Any],
    state: str,
) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    total_flows = 0
    total_packets = 0
    total_ntlflowlyzer_seconds = 0.0
    total_csv_bytes = 0
    completed = 0
    for case in plan:
        paths = case_paths(output_dir, case)
        report = valid_case_report(paths["report"], case)
        item = dict(case)
        item["report"] = portable_path(paths["report"])
        if report:
            result = report["results"][0]
            extraction = result["ntlflowlyzer"]
            timing = result.get("timing_seconds", {})
            item.update(
                {
                    "status": "completed",
                    "flows": extraction["csv_rows"],
                    "csv_bytes": extraction["persistent_csv_bytes"],
                    "packets": result["conversion"]["packet_counts"]["packets"],
                    "ntlflowlyzer_seconds": timing.get("ntlflowlyzer"),
                }
            )
            completed += 1
            total_flows += int(extraction["csv_rows"])
            total_csv_bytes += int(extraction["persistent_csv_bytes"])
            total_packets += int(result["conversion"]["packet_counts"]["packets"])
            if isinstance(timing.get("ntlflowlyzer"), (int, float)):
                total_ntlflowlyzer_seconds += float(timing["ntlflowlyzer"])
        else:
            item["status"] = "pending"
        cases.append(item)

    failures = [attempt for attempt in attempts if attempt.get("status") == "failed"]
    completed_case_ids = {
        str(item["case_id"])
        for item in cases
        if item.get("status") == "completed"
    }
    maximum_rss = max(
        (
            int(attempt["gnu_time"]["maximum_resident_set_kib"])
            for attempt in attempts
            if isinstance(attempt.get("gnu_time"), dict)
            and isinstance(attempt["gnu_time"].get("maximum_resident_set_kib"), int)
        ),
        default=None,
    )
    return {
        "schema_version": "1.0",
        "state": state,
        "updated_at_utc": utc_now(),
        "pid": os.getpid(),
        **metadata,
        "counts": {
            "planned": len(plan),
            "completed": completed,
            "pending": len(plan) - completed,
            "failed_attempts": len(failures),
            "attempts": len(attempts),
        },
        "totals_completed": {
            "source_bytes": sum(
                int(case["source_bytes"])
                for case in plan
                if str(case["case_id"]) in completed_case_ids
            ),
            "packets": total_packets,
            "flows": total_flows,
            "csv_bytes": total_csv_bytes,
            "ntlflowlyzer_seconds": round(total_ntlflowlyzer_seconds, 6),
            "maximum_resident_set_kib_observed": maximum_rss,
        },
        "cases": cases,
    }


def write_summary(
    output_dir: Path,
    plan: list[dict[str, Any]],
    attempts: list[dict[str, Any]],
    metadata: dict[str, Any],
    state: str,
) -> dict[str, Any]:
    summary = build_summary(output_dir, plan, attempts, metadata, state)
    atomic_write_json(output_dir / "summary.json", summary)
    return summary


def handle_stop(signum: int, _frame: Any) -> None:
    global STOP_SIGNAL
    STOP_SIGNAL = signum
    raise KeyboardInterrupt


def run_case(
    campaign_dir: Path,
    output_dir: Path,
    case: dict[str, Any],
    threads: int,
) -> dict[str, Any]:
    global ACTIVE_PROCESS

    paths = case_paths(output_dir, case)
    paths["report"].parent.mkdir(parents=True, exist_ok=True)
    paths["log_dir"].mkdir(parents=True, exist_ok=True)
    paths["telemetry_dir"].mkdir(parents=True, exist_ok=True)
    attempt_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = paths["log_dir"] / f"{case['attack_id']}.{attempt_id}.log"
    time_path = paths["telemetry_dir"] / f"{case['attack_id']}.{attempt_id}.time.txt"

    evaluator_command = [
        sys.executable,
        "-B",
        str(EVALUATOR),
        "--campaign-dir",
        str(campaign_dir),
        "--attack",
        str(case["attack_id"]),
        "--level",
        str(case["level"]),
        "--run-id",
        str(case["run_id"]),
        "--threads",
        str(threads),
        "--output",
        str(paths["report"]),
        "--keep-csv-dir",
        str(output_dir / "csvs" / str(case["run_id"])),
        "--overwrite",
    ]
    command = [str(GNU_TIME), "-v", "-o", str(time_path), *evaluator_command]
    started_at = utc_now()
    wall_started = time.perf_counter()
    returncode: Optional[int] = None
    interrupted = False
    environment = dict(os.environ)
    environment["LC_ALL"] = "C"

    with log_path.open("w", encoding="utf-8") as log_handle:
        log_handle.write(f"command={json.dumps(command)}\n")
        log_handle.flush()
        ACTIVE_PROCESS = subprocess.Popen(
            command,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            text=True,
            env=environment,
            start_new_session=True,
        )
        try:
            returncode = ACTIVE_PROCESS.wait()
        except KeyboardInterrupt:
            interrupted = True
            if ACTIVE_PROCESS.poll() is None:
                os.killpg(ACTIVE_PROCESS.pid, STOP_SIGNAL)
                try:
                    ACTIVE_PROCESS.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(ACTIVE_PROCESS.pid, signal.SIGKILL)
                    ACTIVE_PROCESS.wait()
            raise
        finally:
            ACTIVE_PROCESS = None

    valid_report = valid_case_report(paths["report"], case)
    status = "completed" if returncode == 0 and valid_report else "failed"
    return {
        "attempt_id": attempt_id,
        "case_id": case["case_id"],
        "attack_id": case["attack_id"],
        "level": case["level"],
        "run_id": case["run_id"],
        "started_at_utc": started_at,
        "finished_at_utc": utc_now(),
        "wall_seconds": round(time.perf_counter() - wall_started, 6),
        "returncode": returncode,
        "status": status,
        "interrupted": interrupted,
        "report": portable_path(paths["report"]),
        "log": portable_path(log_path),
        "telemetry": portable_path(time_path),
        "gnu_time": parse_gnu_time(time_path),
    }


def acquire_lock(output_dir: Path) -> Any:
    output_dir.mkdir(parents=True, exist_ok=True)
    lock_path = output_dir / "runner.lock"
    handle = lock_path.open("a+", encoding="utf-8")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        handle.close()
        raise RuntimeError(f"another runner holds {lock_path}") from exc
    handle.seek(0)
    handle.truncate()
    handle.write(f"pid={os.getpid()} started_at_utc={utc_now()}\n")
    handle.flush()
    return handle


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    campaign_dir = args.campaign_dir.resolve()
    matrix_path = args.matrix.resolve()
    output_dir = args.output_dir.resolve()
    runs = list(dict.fromkeys(args.runs or DEVELOPMENT_RUNS))

    if args.threads < 3:
        print("[ERROR] NTLFlowLyzer requires at least three threads", file=sys.stderr)
        return 2
    if args.limit is not None and args.limit < 1:
        print("[ERROR] --limit must be at least one", file=sys.stderr)
        return 2
    if not campaign_dir.is_dir() or not matrix_path.is_file() or not EVALUATOR.is_file():
        print("[ERROR] campaign, matrix or evaluator is missing", file=sys.stderr)
        return 2
    if not GNU_TIME.is_file():
        print(f"[ERROR] GNU time is required: {GNU_TIME}", file=sys.stderr)
        return 2
    if args.include_partial and output_dir == DEFAULT_OUTPUT_DIR.resolve():
        print(
            "[ERROR] --include-partial requires --output-dir outside the fully "
            f"eligible campaign; suggested: {DEFAULT_PARTIAL_OUTPUT_DIR}",
            file=sys.stderr,
        )
        return 2
    if args.include_partial and not args.attacks:
        print(
            "[ERROR] --include-partial requires at least one explicit --attack selection",
            file=sys.stderr,
        )
        return 2

    try:
        eligible, matrix = load_eligible_attacks(matrix_path, args.include_partial)
        plan = build_plan(campaign_dir, eligible, args.attacks, runs, args.limit)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    metadata = {
        "campaign_id": campaign_dir.name,
        "campaign_dir": portable_path(campaign_dir),
        "matrix": portable_path(matrix_path),
        "matrix_sha256": sha256_file(matrix_path),
        "matrix_generated_at_utc": matrix.get("summary", {}).get("generated_at_utc"),
        "eligible_attack_count": sum(
            1
            for result in matrix.get("results", [])
            if isinstance(result, dict) and result.get("eligibility") == "eligible"
        ),
        "partial_attack_count": sum(
            1
            for result in matrix.get("results", [])
            if isinstance(result, dict) and result.get("eligibility") == "partial"
        ),
        "admitted_attack_count": len(eligible),
        "eligibility_scope": ["eligible", "partial"] if args.include_partial else ["eligible"],
        "partial_mode": bool(args.include_partial),
        "selected_attack_count": len({case["attack_id"] for case in plan}),
        "level": LEVEL,
        "runs": runs,
        "threads_per_case": args.threads,
        "execution_order": "run_then_source_size_ascending",
        "run04_accessed": False,
        "run05_accessed": False,
    }
    if args.dry_run:
        print(
            json.dumps(
                {
                    **metadata,
                    "planned_cases": len(plan),
                    "planned_source_bytes": sum(case["source_bytes"] for case in plan),
                    "cases": plan,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    try:
        lock_handle = acquire_lock(output_dir)
        attempts_path = output_dir / "attempts.jsonl"
        attempts = load_attempts(attempts_path)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    signal.signal(signal.SIGINT, handle_stop)
    signal.signal(signal.SIGTERM, handle_stop)
    write_summary(output_dir, plan, attempts, metadata, "running")
    print(
        f"[runner] plan={len(plan)} cases attacks={metadata['selected_attack_count']} "
        f"runs={','.join(runs)} output={output_dir}",
        flush=True,
    )

    interrupted = False
    try:
        for index, case in enumerate(plan, start=1):
            paths = case_paths(output_dir, case)
            if not args.overwrite and valid_case_report(paths["report"], case):
                print(f"[runner] {index}/{len(plan)} skip {case['case_id']}", flush=True)
                continue
            print(f"[runner] {index}/{len(plan)} start {case['case_id']}", flush=True)
            try:
                attempt = run_case(campaign_dir, output_dir, case, args.threads)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                attempt = {
                    "attempt_id": dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
                    "case_id": case["case_id"],
                    "attack_id": case["attack_id"],
                    "level": case["level"],
                    "run_id": case["run_id"],
                    "finished_at_utc": utc_now(),
                    "returncode": None,
                    "status": "failed",
                    "interrupted": False,
                    "controller_error": str(exc),
                }
            attempts.append(attempt)
            append_attempt(attempts_path, attempt)
            summary = write_summary(output_dir, plan, attempts, metadata, "running")
            print(
                f"[runner] {index}/{len(plan)} {attempt['status']} {case['case_id']} "
                f"wall={attempt['wall_seconds']:.1f}s "
                f"completed={summary['counts']['completed']}/{summary['counts']['planned']}",
                flush=True,
            )
            if attempt["status"] == "failed" and args.fail_fast:
                break
    except KeyboardInterrupt:
        interrupted = True
        print("[runner] interruption received; active process stopped safely", file=sys.stderr, flush=True)
    finally:
        state = "interrupted" if interrupted else "finished"
        summary = write_summary(output_dir, plan, attempts, metadata, state)
        if not interrupted:
            state = "complete" if summary["counts"]["pending"] == 0 else "finished_with_pending"
            summary = write_summary(output_dir, plan, attempts, metadata, state)
        lock_handle.close()

    counts = summary["counts"]
    print(
        f"[runner] state={summary['state']} completed={counts['completed']} "
        f"pending={counts['pending']} failed_attempts={counts['failed_attempts']}",
        flush=True,
    )
    if interrupted:
        return 130
    return 0 if counts["pending"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

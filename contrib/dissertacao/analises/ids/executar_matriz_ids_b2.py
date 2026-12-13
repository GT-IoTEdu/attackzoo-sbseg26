#!/usr/bin/env python3
"""Executor SEQUENCIAL da matriz confirmatória de replay IDS (B2/B5).

Generaliza o piloto fixo em L1/run01 (`executar_piloto_ids_desassistido.py`) para a
campanha canônica completa (60 ataques x 4 niveis x 5 runs = 1200 casos) x motores,
REUTILIZANDO toda a lógica validada daquele controlador (conversao SLL2->Ethernet
para o Snort, build_command por motor, run_task, validacao de saida, latest.json
retomavel, inspect_pcap com SHA-256/linktype). Nada da mecanica por tarefa e
reimplementado aqui.

Acrescenta o que o B2/B5 exige:
  * enumeracao da matriz completa (todos os niveis/runs), nao so L1/run01;
  * GUARDRAIL DE CARGA: antes de cada tarefa, espera ate o load average de 1 min
    cair abaixo de --max-load (default 16.0), pois o servidor e compartilhado no
    virtualizador e nao se pode degradar os vizinhos. Execucao e sequencial
    (um motor/um caso por vez), mesmo que fique mais longa.

B2  = condicao de base:        --environment-file containers_limpos/ambiente_ids_limpos_v1.json
B5  = condicao institucional:  --environment-file <inventario institucional>

Retomavel: reexecute o mesmo comando; casos ja 'completed' sao pulados.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
PILOT_PATH = SCRIPT_DIR / "executar_piloto_ids_desassistido.py"

# Importa o controlador-piloto como modulo, reutilizando suas funcoes validadas.
_spec = importlib.util.spec_from_file_location("pilot_ids", PILOT_PATH)
pilot = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pilot)  # type: ignore[union-attr]

CAMPAIGN_ID = "all_5runs_4levels"
LEVELS = ("L0", "L1", "L2", "L3")
RUNS = ("run01", "run02", "run03", "run04", "run05")


def discover_attacks(campaign_dir: Path) -> list[str]:
    # Um ataque real tem a estrutura aninhada <attack>/<attack>/L*/run*/; isso
    # exclui diretorios utilitarios do topo (_campaign, reports, datasets, ...).
    out = []
    for child in sorted(campaign_dir.iterdir()):
        if child.is_dir() and not child.name.startswith("_") and (child / child.name).is_dir():
            out.append(child.name)
    return out


def locate_case_pcap(campaign_dir: Path, attack_id: str, level: str, run_id: str) -> Optional[Path]:
    run_dir = campaign_dir / attack_id / attack_id / level / run_id
    matches = sorted(run_dir.glob("*.pcap"))
    if len(matches) == 1:
        return matches[0].resolve()
    return None  # ausente ou ambiguo -> registrado e pulado


def wait_for_load(max_load: float, poll_seconds: float) -> None:
    """Bloqueia enquanto o load average de 1 min estiver acima do teto."""
    while True:
        load1 = os.getloadavg()[0]
        if load1 <= max_load:
            return
        print(f"  [guardrail] load1={load1:.2f} > {max_load:.1f}; aguardando {poll_seconds:.0f}s...",
              flush=True)
        time.sleep(poll_seconds)


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--campaign-dir", type=Path, default=pilot.DEFAULT_CAMPAIGN_DIR)
    p.add_argument("--environment-file", type=Path, required=True,
                   help="Inventario congelado do ambiente (B2=limpo, B5=institucional).")
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--engine", action="append", choices=list(pilot.ENGINE_ORDER),
                   help="Repetir para subconjunto de motores; default = todos.")
    p.add_argument("--levels", nargs="+", default=list(LEVELS), choices=list(LEVELS))
    p.add_argument("--runs", nargs="+", default=list(RUNS), choices=list(RUNS))
    p.add_argument("--attack", action="append", help="Restringe a ataques especificos (repetir).")
    p.add_argument("--max-load", type=float, default=16.0,
                   help="Teto do load average de 1 min antes de iniciar cada tarefa (default 16).")
    p.add_argument("--load-poll-seconds", type=float, default=15.0)
    p.add_argument("--rerun-completed", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    import shutil
    if shutil.which("docker") is None:
        raise RuntimeError("docker nao encontrado no PATH")
    if shutil.which("/usr/bin/time") is None:
        raise RuntimeError("/usr/bin/time nao encontrado")

    campaign_dir = args.campaign_dir.resolve()
    output_dir = args.output_dir.resolve()
    if not campaign_dir.is_dir():
        raise FileNotFoundError(f"campanha nao encontrada: {campaign_dir}")
    environment = pilot.load_json(args.environment_file.resolve())
    engines = tuple(dict.fromkeys(args.engine or pilot.ENGINE_ORDER))

    attacks = discover_attacks(campaign_dir)
    if args.attack:
        want = set(args.attack)
        unknown = sorted(want - set(attacks))
        if unknown:
            raise ValueError(f"ataques inexistentes na campanha: {', '.join(unknown)}")
        attacks = [a for a in attacks if a in want]

    # Enumera a matriz de casos (attack x level x run), localizando o PCAP de cada um.
    cases: list[dict[str, Any]] = []
    missing: list[str] = []
    for attack_id in attacks:
        for level in args.levels:
            for run_id in args.runs:
                pcap = locate_case_pcap(campaign_dir, attack_id, level, run_id)
                case_id = f"{attack_id}__{level}__{run_id}"
                if pcap is None:
                    missing.append(case_id)
                    continue
                cases.append({
                    "attack_id": case_id,          # identidade da tarefa (task_dir / temp pcap)
                    "family_id": attack_id,        # agrupador legivel
                    "base_attack": attack_id, "level": level, "run_id": run_id,
                    "pcap": pcap,
                })

    print(f"Campanha: {campaign_dir}", flush=True)
    print(f"Casos localizados: {len(cases)}  (ausentes: {len(missing)})  motores: {', '.join(engines)}",
          flush=True)
    print(f"Tarefas totais: {len(cases) * len(engines)}   | guardrail load1 <= {args.max_load}", flush=True)
    if missing:
        print(f"  (casos ausentes, pulados: {', '.join(missing[:6])}{' ...' if len(missing) > 6 else ''})",
              flush=True)
    if args.dry_run:
        total_bytes = sum(c["pcap"].stat().st_size for c in cases)
        print(f"Dry-run: {total_bytes/1073741824:.2f} GiB de PCAP na selecao. Nenhuma execucao criada.",
              flush=True)
        return 0

    # So valida ambiente (confere image IDs locais) em execucao real.
    observed_environment = pilot.validate_environment(environment, engines)
    output_dir.mkdir(parents=True, exist_ok=True)
    pilot.atomic_json(output_dir / "run_context.json", {
        "schema_version": 1, "kind": "matriz_b2_b5",
        "campaign_dir": str(campaign_dir), "engines": list(engines),
        "levels": list(args.levels), "runs": list(args.runs),
        "max_load": args.max_load, "cases": len(cases),
        "environment_file": str(args.environment_file.resolve()),
        "observed_environment": observed_environment,
        "host": {"cpu_count": os.cpu_count()}, "updated_at": pilot.now_iso(),
    })

    started_at = pilot.now_iso()
    failures = 0
    interrupted = False
    source_records: dict[str, Any] = {}
    sources_path = output_dir / "sources.json"
    if sources_path.is_file():
        source_records = pilot.load_json(sources_path)

    done = 0
    total_tasks = len(cases) * len(engines)
    for case in cases:
        case_id = case["attack_id"]
        pcap: Path = case["pcap"]
        # source_info (SHA-256 + packet_count + linktype), calculado uma vez por caso e cacheado
        rec = source_records.get(case_id)
        st = pcap.stat()
        if not (isinstance(rec, dict) and rec.get("path") == str(pcap)
                and rec.get("size_bytes") == st.st_size and rec.get("mtime_ns") == st.st_mtime_ns):
            print(f"Inspecionando PCAP {case_id} ({st.st_size/1048576:.1f} MiB)...", flush=True)
            rec = pilot.inspect_pcap(pcap)
            if rec["linktype"] != pilot.DLT_LINUX_SLL2:
                print(f"  AVISO: linktype {rec['linktype']} != 276 em {case_id}", flush=True)
            source_records[case_id] = rec
            pilot.atomic_json(sources_path, source_records)

        for engine in engines:
            task_dir = output_dir / "tasks" / case_id / engine
            latest = pilot.load_latest(task_dir)
            if latest and latest.get("status") in pilot.COMPLETED_STATUSES and not args.rerun_completed:
                done += 1
                continue
            wait_for_load(args.max_load, args.load_poll_seconds)   # <-- GUARDRAIL
            done += 1
            print(f"[{done}/{total_tasks}] START {case_id}/{engine} load1={os.getloadavg()[0]:.2f}",
                  flush=True)
            try:
                report = pilot.run_task(engine, case, pcap, source_records[case_id], environment, output_dir)
            except KeyboardInterrupt:
                interrupted = True
                print(f"INTERRUPTED {case_id}/{engine}", flush=True)
                break
            except Exception as exc:
                failures += 1
                print(f"ERROR {case_id}/{engine}: {type(exc).__name__}: {exc}", flush=True)
                task_dir.mkdir(parents=True, exist_ok=True)
                pilot.atomic_json(task_dir / "latest.json", {
                    "attack_id": case_id, "engine": engine, "status": "failed",
                    "finished_at": pilot.now_iso(), "attempt_report": None,
                    "controller_error": f"{type(exc).__name__}: {exc}",
                })
            else:
                print(f"DONE {case_id}/{engine}: {report['status']} ({report['elapsed_seconds']} s)",
                      flush=True)
                if report["status"] == "failed":
                    failures += 1
        if interrupted:
            break

    # Resumo compacto
    counts: Counter[str] = Counter()
    for case in cases:
        for engine in engines:
            latest = pilot.load_latest(output_dir / "tasks" / case["attack_id"] / engine)
            counts[str(latest.get("status")) if latest else "pending"] += 1
    pilot.atomic_json(output_dir / "summary.json", {
        "schema_version": 1, "kind": "matriz_b2_b5",
        "started_at": started_at, "updated_at": pilot.now_iso(),
        "tasks_total": total_tasks, "status_counts": dict(sorted(counts.items())),
        "cases": len(cases), "missing_cases": missing,
    })
    print(f"Resumo: {dict(sorted(counts.items()))}", flush=True)
    if interrupted:
        return 130
    return 2 if failures else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        raise SystemExit(2)

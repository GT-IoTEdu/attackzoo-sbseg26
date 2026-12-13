#!/usr/bin/env python3
"""FP institucional — Etapa 1: coleta (protocolo/criterio_fp_institucional.md).

Roda Snort, Suricata e Zeek na condicao institucional do B5 (mesmo inventario
`ambiente_ids_institucional_clean_v1.json`, mesmas funcoes `run_task`/`build_command` de
`executar_piloto_ids_desassistido.py`, sem regras B7) sobre as capturas benignas ja existentes:

  - aplicacao:      attackzoo-sbseg26/experiments/benign_135/<servico>/<perfil>/runNN/*.pcap (135)
  - infraestrutura: attackzoo-sbseg26/experiments/benign_infra/<servico>/runNN.pcap        (9)

Unica diferenca operacional em relacao ao B5 (declarada no protocolo, secao 3): as capturas
benignas ja sao Ethernet (DLT 1), entao a conversao SLL2->Ethernet do Snort e substituida por uma
copia byte a byte (verificada por contagem de pacotes). Suricata e Zeek recebem a captura original.

Saidas brutas no layout do B5 (`execucoes/fp_institucional/tasks/<caso>/<motor>/attempt-NNN/`),
retomavel (pula tarefas ja concluidas). A agregacao fica em `fp_institucional_analisar.py`.

Uso:
  python3 fp_institucional_coletar.py --dry-run
  python3 fp_institucional_coletar.py [--only app|infra] [--max-load 16]
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import time
from pathlib import Path
from typing import Any

IDS = Path(__file__).resolve().parent
ROOT = IDS.parents[2]  # claude-projects/
CAMP_APP = ROOT / "attackzoo-sbseg26" / "experiments" / "benign_135"
CAMP_INFRA = ROOT / "attackzoo-sbseg26" / "experiments" / "benign_infra"
# Etapa 2 (Adendo A do protocolo): DNS exposto ao sensor
CAMP_APP_DNS = ROOT / "attackzoo-sbseg26" / "experiments" / "benign_135_dns"
CAMP_INFRA_DNS = ROOT / "attackzoo-sbseg26" / "experiments" / "benign_infra_dns"
# Adendo B: T-Rex SFR em tres escalas (experiments/benign_trex/<escala>/sfr.pcap)
CAMP_TREX = ROOT / "attackzoo-sbseg26" / "experiments" / "benign_trex"
ORIGINS = ("app", "infra", "appdns", "infradns", "trex")
ENV_FILE = IDS / "ambiente_ids_institucional_clean_v1.json"
OUT = IDS / "execucoes" / "fp_institucional"
DLT_EN10MB = 1

_spec = importlib.util.spec_from_file_location("pilot_ids", IDS / "executar_piloto_ids_desassistido.py")
pilot = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pilot)  # type: ignore[union-attr]


def copy_ethernet(source: Path, destination: Path) -> dict[str, Any]:
    """Substitui pilot.convert_sll2_to_ethernet: capturas benignas ja sao Ethernet."""
    info = pilot.inspect_pcap(source)
    if info["linktype"] != DLT_EN10MB:
        raise ValueError(f"esperava Ethernet (DLT 1), recebeu {info['linktype']}: {source}")
    shutil.copyfile(source, destination)
    if pilot.inspect_pcap(destination)["sha256"] != info["sha256"]:
        raise RuntimeError(f"copia divergente de {source}")
    return {"mode": "copy_no_conversion", "source_linktype": DLT_EN10MB,
            "destination_linktype": DLT_EN10MB, "packets_converted": info["packet_count"]}


pilot.convert_sll2_to_ethernet = copy_ethernet  # run_task resolve o nome no momento da chamada


def discover_cases(only: str | None) -> list[dict[str, Any]]:
    """Sem --only: so a Etapa 1 (app + infra), como no pre-registro original."""
    cases: list[dict[str, Any]] = []
    wanted = [only] if only else ["app", "infra"]
    for origin, camp in (("app", CAMP_APP), ("appdns", CAMP_APP_DNS)):
        if origin in wanted and camp.is_dir():
            for pcap in sorted(camp.rglob("*.pcap")):
                service, profile, run_id = pcap.relative_to(camp).parts[:3]
                cases.append({"origin": origin, "service": service, "profile": profile, "run_id": run_id,
                              "pcap": pcap})
    for origin, camp in (("infra", CAMP_INFRA), ("infradns", CAMP_INFRA_DNS)):
        if origin in wanted and camp.is_dir():
            for pcap in sorted(camp.rglob("*.pcap")):
                cases.append({"origin": origin, "service": pcap.parent.name, "profile": "infra",
                              "run_id": pcap.stem, "pcap": pcap})
    if "trex" in wanted and CAMP_TREX.is_dir():
        for pcap in sorted(CAMP_TREX.glob("*/sfr.pcap")):
            cases.append({"origin": "trex", "service": "sfr", "profile": pcap.parent.name,
                          "run_id": "run01", "pcap": pcap})
    for c in cases:
        cid = f"{c['origin']}__{c['service']}__{c['profile']}__{c['run_id']}"
        c.update({"attack_id": cid, "family_id": f"benign_{c['origin']}", "base_attack": cid,
                  "level": c["profile"]})
    return cases


def wait_for_load(max_load: float, poll: float = 15.0) -> None:
    while os.getloadavg()[0] > max_load:
        print(f"  load1={os.getloadavg()[0]:.2f} > {max_load}; aguardando...", flush=True)
        time.sleep(poll)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", choices=ORIGINS)
    ap.add_argument("--max-load", type=float, default=16.0)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    cases = discover_cases(args.only)
    engines = pilot.ENGINE_ORDER
    por_origem = {o: sum(1 for c in cases if c["origin"] == o) for o in ORIGINS}
    print(f"Casos: {len(cases)} {por_origem}  tarefas: {len(cases)*len(engines)}", flush=True)
    if args.dry_run:
        print(f"Dry-run: {sum(c['pcap'].stat().st_size for c in cases)/1048576:.1f} MiB. Nada executado.")
        return 0

    environment = pilot.load_json(ENV_FILE)
    if environment.get("execution_profile") == "clean_upstream_v1":
        raise RuntimeError("inventario errado: esperado o institucional (iotedu_on_clean_v1)")
    observed = pilot.validate_environment(environment, engines)
    OUT.mkdir(parents=True, exist_ok=True)
    pilot.atomic_json(OUT / "run_context.json", {
        "schema_version": 1, "kind": "fp_institucional_etapa1",
        "protocol": "protocolo/criterio_fp_institucional.md",
        "environment_file": str(ENV_FILE), "observed_environment": observed,
        "snort_input": "copia byte a byte (capturas benignas ja Ethernet; sem conversao SLL2)",
        "cases": len(cases), "engines": list(engines), "updated_at": pilot.now_iso(),
    })

    sources_path = OUT / "sources.json"
    sources = pilot.load_json(sources_path) if sources_path.is_file() else {}
    failures = done = 0
    total = len(cases) * len(engines)
    for case in cases:
        cid, pcap = case["attack_id"], case["pcap"]
        rec = sources.get(cid)
        st = pcap.stat()
        if not (isinstance(rec, dict) and rec.get("path") == str(pcap) and rec.get("size_bytes") == st.st_size
                and rec.get("mtime_ns") == st.st_mtime_ns):
            rec = pilot.inspect_pcap(pcap)
            rec.update({k: case[k] for k in ("origin", "service", "profile", "run_id")})
            sources[cid] = rec
            pilot.atomic_json(sources_path, sources)
        for engine in engines:
            done += 1
            task_dir = OUT / "tasks" / cid / engine
            latest = pilot.load_latest(task_dir)
            if latest and latest.get("status") in pilot.COMPLETED_STATUSES:
                continue
            wait_for_load(args.max_load)
            try:
                report = pilot.run_task(engine, case, pcap, sources[cid], environment, OUT)
            except Exception as exc:  # registra e segue
                failures += 1
                print(f"[{done}/{total}] ERROR {cid}/{engine}: {type(exc).__name__}: {exc}", flush=True)
                task_dir.mkdir(parents=True, exist_ok=True)
                pilot.atomic_json(task_dir / "latest.json", {
                    "attack_id": cid, "engine": engine, "status": "failed", "attempt_report": None,
                    "finished_at": pilot.now_iso(), "controller_error": f"{type(exc).__name__}: {exc}"})
                continue
            if report["status"] not in pilot.COMPLETED_STATUSES:
                failures += 1
            print(f"[{done}/{total}] {cid}/{engine}: {report['status']} ({report['elapsed_seconds']} s)",
                  flush=True)
    work = OUT / "work"
    if work.is_dir():
        shutil.rmtree(work, ignore_errors=True)
    print(f"FIM: {total} tarefas, {failures} falhas. Saida: {OUT}", flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())

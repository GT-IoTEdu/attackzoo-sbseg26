#!/usr/bin/env python3
"""E2 — reextração NTLFlowLyzer das capturas L0 dos 15 ataques TCP da frente C (run01–run05).

Pré-registro: protocolo/criterio_teste_cenario_l0_e2.md (fixado antes desta execução).

Usa o mesmo avaliador (avaliar_ntlflowlyzer.py), a mesma fonte do NTLFlowLyzer e as mesmas opções da
reextração de run05 (conversão SLL2 -> Ethernet, só IPv4/TCP, 8 threads, sem varredura de tipos de
enlace). Interrompe se os hashes do avaliador ou da fonte divergirem dos registrados em run05.
Retomada por caso: um caso com relatório concluído e saídas íntegras não é refeito.

Uso:  python3 -u -B reextrair_ntlflowlyzer_l0_e2.py [--attacks a,b] [--runs run05]
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parents[1]
sys.path.insert(0, str(SCRIPT_DIR))
import executar_reextracao_niveis_catalogo_v2 as engine  # noqa: E402  (só source_tree_hash)

CAMPAIGN = ROOT.parent / "attackzoo-sbseg26/experiments/all_5runs_4levels"
NTL_HOME = Path("/home/leonardo/Dissertacao/attackzoo-sbseg26")  # instalação usada na reextração de run05
NTL_SOURCE = NTL_HOME / "NTLFlowLyzer"
NTL_PYTHON = NTL_HOME / ".venv/bin/python"
EVALUATOR = SCRIPT_DIR / "avaliar_ntlflowlyzer.py"
RUN05_CASES = SCRIPT_DIR / "execucoes/ntlflowlyzer_run05_catalog_v2_test/cases"
TEST_PAIRS = ROOT / "analises/preparacao_qp4/execucoes/teste_final_a2_run05_catalogo_v2/application/pairs"
PRE_REG = ROOT / "protocolo/criterio_teste_cenario_l0_e2.md"
OUTPUT = SCRIPT_DIR / "execucoes/ntlflowlyzer_l0_e2"
EXPECTED_EVALUATOR = "5ddc7a6a40389da86c02e1ab3c7f98ebfd26f65b6866b0673410a17408121891"
EXPECTED_SOURCE = "61c2d6c4e56b147b0b0c09470a2c031d320ce8c644656cd2fb7e7485f60eae7f"
RUNS = ("run01", "run02", "run03", "run04", "run05")
THREADS = 8
TIMEOUT_S = 6 * 3600


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] [ntl-l0] {msg}", flush=True)


def sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 23):
            h.update(chunk)
    return h.hexdigest()


def guard() -> None:
    while True:
        load1 = os.getloadavg()[0]
        avail = int(open("/proc/meminfo").read().split("MemAvailable:")[1].split()[0]) / 2**20
        free = shutil.disk_usage(OUTPUT).free / 2**30
        if load1 < 30 and avail > 8 and free > 50:
            return
        log(f"guarda: load1={load1:.1f} mem_disp={avail:.1f} GiB livre={free:.0f} GiB; aguardando")
        time.sleep(60)


def run05_ntl_configuration() -> tuple[set[str], set[str]]:
    """Configuração lógica (sem caminhos) e esquemas de CSV registrados na reextração de run05."""
    logical, schemas = set(), set()
    for f in RUN05_CASES.glob("*/run05/*.json"):
        rep = json.load(open(f))
        for res in rep["evaluator_report"].get("results", []):
            ntl = res.get("ntlflowlyzer", {})
            if ntl.get("logical_configuration_sha256"):
                logical.add(ntl["logical_configuration_sha256"])
            if ntl.get("csv_schema_sha256"):
                schemas.add(ntl["csv_schema_sha256"])
    return logical, schemas


def outputs_expected(ntl: dict) -> bool:
    return bool(ntl.get("persistent_csv_parts"))


def report_path(attack: str, run: str) -> Path:
    return OUTPUT / "cases" / "L0" / run / f"{attack}.json"


def valid(attack: str, run: str) -> bool:
    p = report_path(attack, run)
    if not p.is_file():
        return False
    try:
        rep = json.load(open(p))
        return rep.get("status") == "completed" and all(
            Path(o["path"]).is_file() and sha(Path(o["path"])) == o["sha256"] for o in rep["outputs"])
    except (OSError, KeyError, ValueError, json.JSONDecodeError):
        return False


def execute(attack: str, run: str, context: dict) -> dict:
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    root = OUTPUT / "artifacts" / "L0" / run / attack / stamp
    csv_dir = root / "csvs"
    root.mkdir(parents=True)
    temp_dir = Path(tempfile.mkdtemp(prefix="ntle2-", dir="/tmp"))  # caminho curto (socket AF_UNIX)
    raw_report, log_path = root / "evaluator.json", root / "evaluator.log"
    command = [str(NTL_PYTHON), "-B", str(EVALUATOR), "--campaign-dir", str(CAMPAIGN),
               "--ntlflowlyzer-python", str(NTL_PYTHON), "--ntlflowlyzer-source", str(NTL_SOURCE),
               "--attack", attack, "--level", "L0", "--run-id", run, "--threads", str(THREADS),
               "--ipv4-tcp-only", "--skip-campaign-linktype-scan", "--output", str(raw_report),
               "--keep-csv-dir", str(csv_dir), "--overwrite"]
    env = dict(os.environ, LC_ALL="C", TMPDIR=str(temp_dir))
    t0 = time.monotonic()
    try:
        with log_path.open("w", encoding="utf-8") as lf:
            lf.write("command=" + json.dumps(command) + "\n")
            lf.flush()
            proc = subprocess.run(command, stdout=lf, stderr=subprocess.STDOUT, env=env, timeout=TIMEOUT_S)
        rc = proc.returncode
    except subprocess.TimeoutExpired:
        rc = -9
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
    rep = {"schema_version": "1", "experiment": "E2", "attack_id": attack, "level": "L0", "run_id": run,
           "command": command, "returncode": rc, "wall_seconds": round(time.monotonic() - t0, 3),
           "finished_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
           "log": str(log_path), **context}
    if rc != 0 or not raw_report.is_file():
        rep["status"] = "failed"
        return rep
    ev = json.load(open(raw_report))
    res = ev.get("results", [{}])[0]
    ntl = res.get("ntlflowlyzer", {})
    parts = ntl.get("persistent_csv_parts", [])
    outputs = []
    for it in parts:
        p = Path(it["path"])
        p = p if p.is_absolute() else (ROOT / p)
        outputs.append({"path": str(p.resolve()), "bytes": it["csv_bytes"], "sha256": it["csv_sha256"],
                        "rows": it.get("csv_rows")})
    rep.update({"status": "completed", "outputs": outputs, "source_pcap": res.get("source_pcap"),
                "source_sha256": res.get("source_sha256"), "conversion": res.get("conversion"),
                "interpretation": res.get("interpretation"),
                "ntl_logical_configuration_sha256": ntl.get("logical_configuration_sha256"),
                "ntl_logical_configuration_matches_run05":
                    ntl.get("logical_configuration_sha256") in context["run05_ntl_logical_configuration"],
                "csv_schema_sha256": ntl.get("csv_schema_sha256"),
                "csv_schema_matches_run05": (ntl.get("csv_schema_sha256") in context["run05_csv_schemas"]
                                             if outputs_expected(ntl) else None),
                "evaluator_report": str(raw_report)})
    if not outputs:  # captura sem fluxo TCP extraível: registrado como concluído sem saídas
        rep["note"] = "sem partes CSV persistidas pelo avaliador"
    return rep


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attacks", default="")
    ap.add_argument("--runs", default=",".join(RUNS))
    a = ap.parse_args()
    if not PRE_REG.is_file():
        log("pré-registro ausente; abortando"); return 2
    OUTPUT.mkdir(parents=True, exist_ok=True)
    ev_sha, src_sha = sha(EVALUATOR), engine.source_tree_hash(NTL_SOURCE)
    if ev_sha != EXPECTED_EVALUATOR or src_sha != EXPECTED_SOURCE or not NTL_PYTHON.is_file():
        log(f"ferramentas divergentes: avaliador={ev_sha} fonte={src_sha}; abortando"); return 2
    run05_logical, run05_schemas = run05_ntl_configuration()
    if len(run05_logical) != 1:
        log(f"configuração lógica de run05 não é única: {sorted(run05_logical)}; abortando"); return 2
    context = {"pre_registro": str(PRE_REG.relative_to(ROOT)), "pre_registro_sha256": sha(PRE_REG),
               "evaluator_sha256": ev_sha, "ntlflowlyzer_source_sha256": src_sha,
               "ntlflowlyzer_python": str(NTL_PYTHON), "threads": THREADS,
               "options": ["--ipv4-tcp-only", "--skip-campaign-linktype-scan"],
               "run05_ntl_logical_configuration": sorted(run05_logical),
               "run05_csv_schemas": sorted(run05_schemas)}
    attacks = sorted(f.parent.name for f in TEST_PAIRS.glob("*/ntlflowlyzer.json"))
    if len(attacks) != 15:
        log(f"esperados 15 ataques NTL, encontrados {len(attacks)}; abortando"); return 2
    if a.attacks:
        attacks = [x for x in attacks if x in set(a.attacks.split(","))]
    runs = [r for r in a.runs.split(",") if r in RUNS]
    cases = [(atk, run) for run in runs for atk in attacks]
    log(f"casos: {len(cases)}  (configuração lógica NTL de run05: {sorted(run05_logical)}; "
        f"esquemas CSV de run05: {len(run05_schemas)})")
    failed = 0
    for i, (atk, run) in enumerate(cases, 1):
        if valid(atk, run):
            log(f"[{i}/{len(cases)}] SKIP {run}/{atk}")
            continue
        guard()
        rep = execute(atk, run, context)
        report_path(atk, run).parent.mkdir(parents=True, exist_ok=True)
        tmp = report_path(atk, run).with_suffix(".tmp")
        json.dump(rep, open(tmp, "w"), indent=1)
        os.replace(tmp, report_path(atk, run))
        failed += rep["status"] != "completed"
        log(f"[{i}/{len(cases)}] {rep['status']} {run}/{atk} rc={rep['returncode']} {rep['wall_seconds']}s "
            f"fluxos={sum((o.get('rows') or 0) for o in rep.get('outputs', []))} "
            f"conf_run05={rep.get('ntl_logical_configuration_matches_run05')} "
            f"esquema_run05={rep.get('csv_schema_matches_run05')}")
        if rep["status"] == "completed" and rep.get("ntl_logical_configuration_matches_run05") is not True:
            log("configuração lógica do NTLFlowLyzer divergente de run05; abortando"); return 2
    log(f"fim: {len(cases) - failed} concluídos, {failed} falhas")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

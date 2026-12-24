# Artifacts: environment fidelity of network attack experiments

Artifacts of the paper *Evaluating the Fidelity of Network Attack Experiments across Local Containers, Kubernetes, and
a Distributed Testbed* (submitted to SBRC 2027). The paper runs the same AttackZoo artifact on a single Docker host, a
local Kubernetes cluster, and the MENTORED Testbed, and asks whether a classifier can tell which environment a flow
came from. This directory holds what is specific to the paper:

- the classifier two-sample test (C2ST) and its three preregistered rounds;
- the local single-factor variants (MTU 1450, same-length addresses, `nikto -nolookup`);
- the kernel experiment on the excess pure ACKs;
- the per-window and per-pair results.

The three-environment campaign itself is published in [`../dissertacao/`](../dissertacao/README.md):

- MENTORED definition files and the local orchestrator simulator in `artefatos/a7_mentored/`;
- the local-cluster runner in `artefatos/cluster_ufrgs/`;
- the link-emulation envelope in `artefatos/a6_sensibilidade/`.

File and folder names are in English. The content of documents, comments, and log messages is mostly in Portuguese,
the language in which the study was run and preregistered.

## Layout

| Path | Content | Paper |
|---|---|---|
| `analysis/c2st/extract_flows.py` | Runs NTLFlowLyzer on every attack window (sources A–E) and writes `window_manifest.csv` and `extraction_status.csv` | §4 |
| `analysis/c2st/c2st_analysis.py` | Round 1 of the C2ST: random forest, leave-one-run-out folds, run-level permutation test, group importance | §4, §5.3 |
| `analysis/c2st/c2st_phase2.py` | Rounds 2 (`--estudo fase2`) and 3 (`--estudo nomes`) on top of the same core | §5.3.1–5.3.3 |
| `analysis/c2st/summarize_*.py` | Build the `SUMMARY_*.md` tables from the result CSVs | — |
| `analysis/c2st/results_c2st*.csv` | One row per pair × attack × feature set: n, AUC, CI, per-fold AUCs, p, decision | Table 3 |
| `analysis/c2st/group_importance*.csv` | AUC drop when each feature group is permuted | §5.3 |
| `analysis/c2st/ttl_*.csv`, `ttl_per_arm.py` | Attacker TTL seen at the target, per window and arm | §5.3.4 |
| `analysis/c2st/PREREG_*.md`, `*.sha256` | Preregistrations of the three rounds and their frozen digests | §4 |
| `analysis/c2st/RESULTS_*.md`, `SUMMARY_*.md` | Evaluation of each round against its predictions, and the full tables | §5.3 |
| `analysis/c2st/AGGREGATE_FIX.md`, `before_aggregate_fix/` | Correction of the training order in the aggregate rows (22/12/2026) and the files as they were before it | — |
| `experiments/network_mitigation/` | Round 2 runner (`run_phase2.sh`), Docker simulator with network options (`simulate_mentored_network.py --mtu --subnet`), window cutter (`cut_windows.py`), per-run network evidence (`runs/*/*/r*/network.json`), image digests, window status | §5.3.1–5.3.2 |
| `experiments/name_resolution/` | Round 3 runner (`run_names.sh`), definition file with `nikto -nolookup` (`a7-go-go-nolookup.yaml`), `Host` header check (`check_host.py`, `windows/host_check.csv`), per-run network evidence | §5.3.3 |
| `experiments/ack_origin/` | Pure-ACK origin: step 0 (`tcp_backlog_ack_defer`, refuted) and step 1 (VMs on the same hardware that differ only in kernel 5.4, 5.15, 6.8), with predictions (`PREREG_STEP*.md`), results (`RESULTS_STEP*.md`), scripts and per-condition counts (`runs/step*/…/result.csv`) | §5.1 |

**Pair codes used in the result files and in Table 3 of the paper:**

| Code | Comparison | Table 3 column |
|---|---|---|
| `C2s` | Docker × Docker, two sessions four weeks apart | control |
| `R1` | Docker × MENTORED, original configuration | original |
| `M1` | Docker with MTU 1450 × MENTORED | + MTU 1450 |
| `E2` | Docker with MTU 1450 and same-length addresses × MENTORED | + addresses |
| `N2` | as `E2`, with `nikto -nolookup` (round 3) | + name |
| `P3a` | MENTORED × local cluster, attacker and target on different nodes (round 1 data, current rule) | MENTORED × local cluster |

The remaining codes are defined in `c2st_analysis.py` (round 1) and in each `PREREG_*.md`:

- `M3`, `E1`, `N1`: single-factor pairs;
- `C1`: the local cluster in two sessions;
- `C2`: halves of one Docker arm;
- `C3`: session control of round 3;
- `E2r`: replication of `E2`;
- `P*`: round-1 pairs.

**Identifiers kept as recorded.** Arm names, scenario names, run labels and command-line options keep their original
form, because they are values in the data, in the preregistrations and in `../dissertacao/`:

- `k8s` is MENTORED;
- `docker-s2` and `docker-end-s3`: `s2`/`s3` mean the second and third collection sessions;
- `-end` means *endereços*, the same-length addresses;
- `ufrgs-mesmo-no` / `ufrgs-nos-distintos`: the local cluster on the same node / on different nodes;
- scenario names: `a7-estrat-*` is *estratificado* (stratified) and `a7-piloto-*` is *piloto* (pilot);
- `--estudo fase2|nomes`: rounds 2 and 3.

## Preregistrations

| File | Approved | SHA-256 of the approved text | Verifies here? |
|---|---|---|---|
| `analysis/c2st/PREREG_C2ST.md` (round 1) | 20/12/2026 21:58 | `8df0acf1…74ef6ec7` (`PREREG_C2ST.sha256`) | no: generalized, see below |
| `analysis/c2st/PREREG_C2ST_PHASE2.md` (round 2) | 21/12/2026 15:37 | `c3cb3563…aef96a09ad` (`PREREG_C2ST_PHASE2.sha256`) | no: generalized, see below |
| `analysis/c2st/PREREG_C2ST_NAMES.md` (round 3) | 23/12/2026 11:22 | `9d6b475c…cd18ccea5f` (`PREREG_C2ST_NAMES.sha256`) | yes: `sha256sum -c PREREG_C2ST_NAMES.sha256` |
| `experiments/ack_origin/PREREG_STEP0.md` | 20/12/2026 20:41, before the step-0 runs | not frozen | — |
| `experiments/ack_origin/PREREG_STEP1.md` | 20/12/2026 20:47, before the VMs were created | not frozen | — |

The execution scripts of the three C2ST rounds abort if the digest of the preregistration does not match:
`analysis/c2st/run_c2st.sh`, `experiments/network_mitigation/run_phase2.sh` and `experiments/name_resolution/run_names.sh`.
The ACK steps were registered before measurement but without a frozen digest. The preregistrations of the
three-environment comparison and of emulation versus the real network belong to the dissertation (`../dissertacao/`).

Refuted predictions and deviations are reported in the `RESULTS_*.md` files:

- the training-order correction of 22/12 (`AGGREGATE_FIX.md`);
- the interrupted first attempt of round 3, caused by a container-name length change after a reboot
  (`RESULTS_C2ST_NAMES.md`, §5).

## Changes made for publication

- **Name of the local cluster.** The internal name was generalized as in `../dissertacao/` (arms `ufrgs-mesmo-no`,
  `ufrgs-nos-distintos`, `ufrgs-netem-rtt0`, `ufrgs-netem-rtt30`, `ufrgs-l2-*`; folder `cluster_ufrgs`). This changed
  17 files, among them two preregistrations, so their `.sha256` files no longer verify against the published text:

  | File | SHA-256 of the original |
  |---|---|
  | `PREREG_C2ST.md` | `8df0acf102e038bac513a9a5583e30639c5563d1296a65cfecb6926c74ef6ec7` |
  | `PREREG_C2ST_PHASE2.md` | `c3cb3563572d61f78751d51f2538d2017d98405f08da6dfcbdfaf1aef96a09ad` |
  | `PREREG_STEP0.md` | `ee84d82ab144ed0b46d3b88e0185926808c22cea792575ef758b4761ad953b7b` |

  For the same reason, three files in `before_aggregate_fix/` do not match `before_aggregate_fix/SHA256SUMS`:
  `SUMMARY_C2ST.md`, `SUMMARY_C2ST_PHASE2.md` and `c2st_analysis.py`. The other six do; run the check from
  `analysis/c2st/`.
- **File and folder names.** They were translated from Portuguese.
  - The scripts and the documents written after the experiments refer to the new names, including the output folders
    they create.
  - The preregistrations and `before_aggregate_fix/` keep their text as frozen and still cite the original names. Their
    `.sha256` and `SHA256SUMS` files were updated only in the file names.
  - The correspondence:

  | Original | Published |
  |---|---|
  | `analises/c2st/`, `antes_correcao_agregados/` | `analysis/c2st/`, `before_aggregate_fix/` |
  | `experimentos/mitigacao_rede/`, `resolucao_nomes/`, `item6_acks/` | `experiments/network_mitigation/`, `name_resolution/`, `ack_origin/` |
  | `execucoes/`, `janelas/`, `fluxos/` | `runs/`, `windows/`, `flows/` |
  | `passo0/`, `passo1/`, `medicao1/`, `medicao2/`, `passo1_m2/` | `step0/`, `step1/`, `measurement1/`, `measurement2/`, `step1_m2/` |
  | `PREVISAO_*`, `RESULTADO_*`, `RESUMO_*` (`FASE2`, `NOMES`, `PASSO`) | `PREREG_*`, `RESULTS_*`, `SUMMARY_*` (`PHASE2`, `NAMES`, `STEP`) |
  | `CORRECAO_AGREGADOS.md` | `AGGREGATE_FIX.md` |
  | `extrair_fluxos.py`, `c2st_analise.py`, `c2st_fase2.py` | `extract_flows.py`, `c2st_analysis.py`, `c2st_phase2.py` |
  | `resumir_c2st.py`, `resumir_c2st_fase2.py`, `resumir_nomes.py` | `summarize_c2st.py`, `summarize_c2st_phase2.py`, `summarize_names.py` |
  | `comparar_agregados.py`, `recalcular_agregados.sh` | `compare_aggregates.py`, `recompute_aggregates.sh` |
  | `manifesto_janelas.csv`, `extracao_status.csv` | `window_manifest.csv`, `extraction_status.csv` |
  | `resultados_c2st*.csv`, `importancia_grupos*.csv` | `results_c2st*.csv`, `group_importance*.csv` |
  | `ttl_por_braco.py`/`.csv`, `ttl_fase2.csv` | `ttl_per_arm.py`/`.csv`, `ttl_phase2.csv` |
  | `cortar_janelas.py`, `rodar_fase2.sh`, `simular_mentored_rede.py` | `cut_windows.py`, `run_phase2.sh`, `simulate_mentored_network.py` |
  | `rodar_nomes.sh`, `verificar_host.py`, `verificacao_host.csv` | `run_names.sh`, `check_host.py`, `host_check.csv` |
  | `janelas_status.csv`, `imagens_antes.txt`, `imagens_depois.txt`, `rede.json` | `window_status.csv`, `images_before.txt`, `images_after.txt`, `network.json` |
  | `medir_acks.py`, `posicao_acks.py`, `imagens_ids.txt` | `measure_acks.py`, `ack_position.py`, `image_ids.txt` |
  | `passo1_vm.sh`, `passo1_pipeline.sh`, `passo1_medicao2.sh` | `step1_vm.sh`, `step1_pipeline.sh`, `step1_measurement2.sh` |
  | `ambiente.txt`, `resultado.csv`, `<vm>.imagens.txt` | `environment.txt`, `result.csv`, `<vm>.images.txt` |

- **Paths.** The scripts preserve the original layout: this folder next to the dissertation repository and to
  `attackzoo-sbseg26`, with absolute paths of the author's machine in some of them (Python virtual environment,
  NTLFlowLyzer, capture folders). Paths into the dissertation keep its Portuguese names (for example
  `artefatos/a7_mentored/experimentos-piloto/`), as published in `../dissertacao/`. Adjust them to re-run.

## What is not here, and why

- **Captures:** the attack-window captures of the local variants (2.9 GB) and the raw captures of each run (3.5 GB).
  This follows the repository policy of not versioning captures.
- **Per-flow features:** the NTLFlowLyzer output of every window (`analysis/c2st/flows/`, 1.2 GB). They are
  regenerable from the captures with `extract_flows.py`.
- **Logs and VM images:** execution logs, PID files, and the image archive loaded into the VMs of the ACK experiment.
  The image digests are listed in `experiments/ack_origin/vm/image_ids.txt` and in `runs/images_*.txt`.

## Re-running

**Requirements:**
- Docker (29.9 here) on Linux, with kernel 6.8.0-147 for the local variants;
- `tshark` 4.2;
- Python 3.12 with numpy 2.5, pandas 3.0, scikit-learn 1.9 and scipy 1.18;
- NTLFlowLyzer as vendored in `attackzoo-sbseg26`.

**Steps:**
1. Collect the captures with the runners: `../dissertacao/artefatos/a7_mentored/` for MENTORED and the original Docker
   arm, `../dissertacao/artefatos/cluster_ufrgs/` for the local cluster, and `experiments/network_mitigation/run_phase2.sh`
   and `experiments/name_resolution/run_names.sh` for the local variants. The local-variant runners are unattended
   (`setsid nohup …`), check the preregistration digest and the image IDs (round 3 also the kernel), and record the
   network configuration of every run.
2. Cut the attack windows with `experiments/network_mitigation/cut_windows.py`.
3. Extract flows with `analysis/c2st/extract_flows.py --workers N`.
4. Run the C2ST:
   - round 1: `analysis/c2st/run_c2st.sh`;
   - rounds 2 and 3: `c2st_phase2.py --estudo fase2|nomes --jobs N`.
5. Rebuild the tables with `summarize_c2st.py`, `summarize_c2st_phase2.py` and `summarize_names.py`.

`SHA256SUMS` lists the digest of every file in this directory as published, except this README.

## License

Code under the BSD 3-Clause license, like the rest of this repository.

#!/usr/bin/env python3
"""Inventory real CSV schemas and sampled value types for each extractor."""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Optional, Sequence


SCRIPT_DIR = Path(__file__).resolve().parent
OVERLEAF_ROOT = SCRIPT_DIR.parent
WORKSPACE_ROOT = OVERLEAF_ROOT.parent
DEFAULT_CAMPAIGN = WORKSPACE_ROOT / "attackzoo-sbseg26" / "experiments" / "all_5runs_4levels"
DEFAULT_NTL_RUN = SCRIPT_DIR / "ntlflowlyzer" / "execucoes" / "ntlflowlyzer_l1_development"
DEFAULT_OUTPUT = SCRIPT_DIR / "dicionarios_atributos"
EXPECTED_CAMPAIGN_FILES = 1200
SAMPLE_ROWS_PER_FILE = 5


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign-dir", type=Path, default=DEFAULT_CAMPAIGN)
    parser.add_argument("--ntl-run-dir", type=Path, default=DEFAULT_NTL_RUN)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--sample-rows-per-file", type=int, default=SAMPLE_ROWS_PER_FILE)
    parser.add_argument("--overwrite", action="store_true")
    return parser.parse_args(argv)


def portable(path: Path) -> str:
    try:
        return Path(os.path.relpath(path, OVERLEAF_ROOT)).as_posix()
    except ValueError:
        return str(path)


def schema_sha256(header: list[str]) -> str:
    return hashlib.sha256(",".join(header).encode("utf-8")).hexdigest()


def classify_value(value: str) -> str:
    stripped = value.strip()
    if not stripped:
        return "missing"
    lowered = stripped.lower()
    if lowered in {"nan", "+nan", "-nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"}:
        return "non_finite"
    if lowered in {"true", "false"}:
        return "boolean"
    try:
        int(stripped)
        return "integer"
    except ValueError:
        pass
    try:
        number = float(stripped)
        return "float" if math.isfinite(number) else "non_finite"
    except ValueError:
        return "string"


def inferred_type(counts: Counter[str]) -> str:
    substantive = set(counts) - {"missing", "non_finite"}
    if not substantive:
        return "unknown"
    if substantive <= {"integer", "float"}:
        return "numeric"
    if substantive == {"boolean"}:
        return "boolean"
    if substantive == {"string"}:
        return "string"
    return "mixed"


def source_files(campaign_dir: Path, ntl_run_dir: Path) -> dict[str, list[Path]]:
    return {
        "ntlflowlyzer": sorted(
            path for path in (ntl_run_dir / "csvs").glob("run*/*") if path.is_file()
        ),
        "tshark": sorted(campaign_dir.glob("*/features/tshark-*.csv")),
        "scapy": sorted(campaign_dir.glob("*/features/scapy-*.csv")),
    }


def inspect_extractor(
    extractor: str,
    paths: list[Path],
    sample_rows: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    schemas: dict[str, dict[str, Any]] = {}
    attribute_files: dict[str, int] = Counter()
    attribute_schemas: dict[str, set[str]] = defaultdict(set)
    attribute_positions: dict[str, list[int]] = defaultdict(list)
    attribute_types: dict[str, Counter[str]] = defaultdict(Counter)
    empty_files: list[str] = []
    unreadable_files: list[dict[str, str]] = []
    files_with_header = 0

    for path in paths:
        try:
            if path.stat().st_size == 0:
                empty_files.append(portable(path))
                continue
            with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
                reader = csv.reader(handle)
                header = next(reader, [])
                if not header:
                    empty_files.append(portable(path))
                    continue
                files_with_header += 1
                digest = schema_sha256(header)
                schema = schemas.setdefault(
                    digest,
                    {
                        "schema_sha256": digest,
                        "column_count": len(header),
                        "columns": header,
                        "file_count": 0,
                        "example_paths": [],
                    },
                )
                schema["file_count"] += 1
                if len(schema["example_paths"]) < 3:
                    schema["example_paths"].append(portable(path))

                seen: set[str] = set()
                for index, name in enumerate(header):
                    attribute_positions[name].append(index)
                    attribute_schemas[name].add(digest)
                    if name not in seen:
                        attribute_files[name] += 1
                        seen.add(name)

                for row_number, row in enumerate(reader):
                    if row_number >= sample_rows:
                        break
                    for index, name in enumerate(header):
                        value = row[index] if index < len(row) else ""
                        attribute_types[name][classify_value(value)] += 1
        except (OSError, csv.Error) as exc:
            unreadable_files.append({"path": portable(path), "error": str(exc)})

    schema_list = sorted(
        schemas.values(),
        key=lambda item: (-int(item["file_count"]), str(item["schema_sha256"])),
    )
    attributes: list[dict[str, Any]] = []
    for name in sorted(attribute_files, key=lambda item: (min(attribute_positions[item]), item)):
        types = attribute_types[name]
        attributes.append(
            {
                "extractor": extractor,
                "attribute_name": name,
                "inferred_type_from_sample": inferred_type(types),
                "sampled_value_type_counts": dict(sorted(types.items())),
                "sample_has_missing": bool(types.get("missing") or types.get("non_finite")),
                "present_in_files": attribute_files[name],
                "total_files_with_header": files_with_header,
                "present_in_schema_variants": len(attribute_schemas[name]),
                "total_schema_variants": len(schema_list),
                "minimum_zero_based_position": min(attribute_positions[name]),
                "maximum_zero_based_position": max(attribute_positions[name]),
                "semantic_description_status": "pending_manual_review",
            }
        )

    summary = {
        "extractor": extractor,
        "source_file_count": len(paths),
        "files_with_header": files_with_header,
        "empty_file_count": len(empty_files),
        "empty_file_examples": empty_files[:10],
        "unreadable_file_count": len(unreadable_files),
        "unreadable_files": unreadable_files,
        "schema_variant_count": len(schema_list),
        "attribute_union_count": len(attributes),
        "schemas": schema_list,
    }
    return summary, attributes


def atomic_write_text(path: Path, text: str) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def write_outputs(
    output_dir: Path,
    summary: dict[str, Any],
    attributes: list[dict[str, Any]],
    overwrite: bool,
) -> None:
    summary_path = output_dir / "esquemas_atributos.json"
    csv_path = output_dir / "dicionario_atributos.csv"
    markdown_path = output_dir / "DICIONARIO_ATRIBUTOS.md"
    existing = [path for path in (summary_path, csv_path, markdown_path) if path.exists()]
    if existing and not overwrite:
        raise FileExistsError("outputs already exist; use --overwrite")
    output_dir.mkdir(parents=True, exist_ok=True)

    atomic_write_text(summary_path, json.dumps(summary, indent=2, sort_keys=True) + "\n")

    csv_tmp = csv_path.with_suffix(".csv.tmp")
    fields = [
        "extractor",
        "attribute_name",
        "inferred_type_from_sample",
        "sampled_value_type_counts",
        "sample_has_missing",
        "present_in_files",
        "total_files_with_header",
        "present_in_schema_variants",
        "total_schema_variants",
        "minimum_zero_based_position",
        "maximum_zero_based_position",
        "semantic_description_status",
    ]
    with csv_tmp.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for item in attributes:
            row = dict(item)
            row["sampled_value_type_counts"] = json.dumps(
                row["sampled_value_type_counts"], sort_keys=True, separators=(",", ":")
            )
            writer.writerow(row)
    csv_tmp.replace(csv_path)

    lines = [
        "# Inventário real de atributos",
        "",
        f"**Gerado em:** {summary['generated_at_utc']}",
        "",
        "Este inventário lê os cabeçalhos de todos os CSVs disponíveis e até "
        f"{summary['sample_rows_per_file']} linhas por arquivo somente para inferência preliminar de tipo. "
        "A descrição semântica de cada atributo permanece pendente de revisão manual.",
        "",
        "| Extrator | Arquivos-fonte | Com cabeçalho | Vazios | Esquemas | União de atributos |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for extractor in ("ntlflowlyzer", "tshark", "scapy"):
        item = summary["extractors"][extractor]
        lines.append(
            f"| {extractor} | {item['source_file_count']} | {item['files_with_header']} | "
            f"{item['empty_file_count']} | {item['schema_variant_count']} | "
            f"{item['attribute_union_count']} |"
        )
    lines.extend(
        [
            "",
            "## Interpretação",
            "",
            "- NTLFlowLyzer usa somente os CSVs reparados e persistidos da execução "
            "`L1/run01-run03`; os 1.200 CSVs originais vazios permanecem documentados no manifesto.",
            "- TShark e Scapy usam os 1.200 arquivos da campanha canônica.",
            "- Variações de esquema são preservadas; a união de atributos não autoriza preencher "
            "protocolos estruturalmente ausentes como se fossem observações zero.",
            "- Tipos inferidos derivam de uma amostra operacional e devem ser confirmados pelo "
            "pipeline de preparação em leitura por blocos.",
            "",
            "Os nomes, frequências de presença, posições e tipos amostrados estão em "
            "`dicionario_atributos.csv`; os cabeçalhos completos de cada variante estão em "
            "`esquemas_atributos.json`.",
            "",
        ]
    )
    atomic_write_text(markdown_path, "\n".join(lines))


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    campaign_dir = args.campaign_dir.resolve()
    ntl_run_dir = args.ntl_run_dir.resolve()
    output_dir = args.output_dir.resolve()
    if args.sample_rows_per_file < 0:
        raise SystemExit("--sample-rows-per-file must be non-negative")
    if not campaign_dir.is_dir():
        raise SystemExit(f"campaign directory not found: {campaign_dir}")

    sources = source_files(campaign_dir, ntl_run_dir)
    for extractor in ("tshark", "scapy"):
        if len(sources[extractor]) != EXPECTED_CAMPAIGN_FILES:
            raise SystemExit(
                f"expected {EXPECTED_CAMPAIGN_FILES} {extractor} files, "
                f"found {len(sources[extractor])}"
            )
    if not sources["ntlflowlyzer"]:
        raise SystemExit(f"no repaired NTLFlowLyzer CSVs found under {ntl_run_dir / 'csvs'}")

    all_attributes: list[dict[str, Any]] = []
    extractor_summaries: dict[str, Any] = {}
    for extractor in ("ntlflowlyzer", "tshark", "scapy"):
        extractor_summary, attributes = inspect_extractor(
            extractor,
            sources[extractor],
            args.sample_rows_per_file,
        )
        extractor_summaries[extractor] = extractor_summary
        all_attributes.extend(attributes)

    summary = {
        "schema_version": "1.0",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "campaign_id": campaign_dir.name,
        "method": "all_headers_plus_first_rows_type_sample",
        "sample_rows_per_file": args.sample_rows_per_file,
        "source_artifacts_modified": False,
        "extractors": extractor_summaries,
    }
    try:
        write_outputs(output_dir, summary, all_attributes, args.overwrite)
    except (FileExistsError, OSError) as exc:
        raise SystemExit(str(exc)) from exc

    print(
        "Attribute inventory OK: "
        + ", ".join(
            f"{name}={item['attribute_union_count']} attributes/"
            f"{item['schema_variant_count']} schemas"
            for name, item in extractor_summaries.items()
        )
    )
    print(f"Outputs: {output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

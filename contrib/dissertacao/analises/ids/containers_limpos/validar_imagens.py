#!/usr/bin/env python3
"""Validate clean IDS image IDs and the embedded configuration/rules hashes."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
INVENTORY = SCRIPT_DIR / "ambiente_ids_limpos_v1.json"


def command_output(command: list[str]) -> str:
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            f"comando falhou ({completed.returncode}): {' '.join(command)}: "
            f"{completed.stderr.strip()}"
        )
    return completed.stdout.strip()


def hash_inside_image(image_id: str, path: str) -> str:
    output = command_output(
        ["docker", "run", "--rm", "--entrypoint", "/usr/bin/sha256sum", image_id, path]
    )
    return output.split()[0]


def main() -> int:
    inventory: dict[str, Any] = json.loads(INVENTORY.read_text(encoding="utf-8"))
    failures: list[str] = []
    for engine, definition in inventory["engines"].items():
        tag = definition["image_tag"]
        expected_id = definition["image_id"]
        try:
            observed_id = command_output(
                ["docker", "image", "inspect", tag, "--format", "{{.Id}}"]
            )
        except RuntimeError as exc:
            failures.append(f"{engine}: {exc}")
            continue
        if observed_id != expected_id:
            failures.append(
                f"{engine}: image ID divergente: esperado {expected_id}, obtido {observed_id}"
            )
            continue

        checks = [
            (
                definition["configuration_path"],
                definition["configuration_sha256"],
                "configuração",
            ),
            (
                definition["rules_path"],
                definition["rules_aggregate_sha256"],
                "regras/política",
            ),
        ]
        for path, expected_hash, label in checks:
            try:
                observed_hash = hash_inside_image(expected_id, path)
            except RuntimeError as exc:
                failures.append(f"{engine}/{label}: {exc}")
                continue
            if observed_hash != expected_hash:
                failures.append(
                    f"{engine}/{label}: SHA-256 esperado {expected_hash}, obtido {observed_hash}"
                )
        print(f"OK {engine}: {definition['version']} {expected_id}")

    if failures:
        for failure in failures:
            print(f"FALHA {failure}", file=sys.stderr)
        return 2
    print("Clean IDS images OK: IDs, configurations and rules/policies match inventory.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

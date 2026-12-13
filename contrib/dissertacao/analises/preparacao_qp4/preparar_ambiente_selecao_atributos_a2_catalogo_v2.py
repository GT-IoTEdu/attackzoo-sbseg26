#!/usr/bin/env python3
"""Instala e registra o ambiente congelado da selecao de atributos A2."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib
import importlib.metadata
import io
import json
import os
import platform
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(__file__).resolve()
PLAN = ROOT / "analises/preparacao_qp4/plano_selecao_atributos_a2_catalogo_v2.json"
PLAN_AUDIT = ROOT / "analises/preparacao_qp4/resultado_auditoria_plano_selecao_atributos_a2_catalogo_v2.json"
REQUIREMENTS = ROOT / "analises/preparacao_qp4/requirements_selecao_atributos_a2_catalogo_v2.txt"
OUTPUT = ROOT / "analises/preparacao_qp4/ambiente_selecao_atributos_a2_catalogo_v2.json"

EXPECTED_HASHES = {
    PLAN: "0ff4ee58cc913504c037cef950424a89cd7edce33b1cd3d5764da0525f27cdc7",
    PLAN_AUDIT: "7ac4194e8ddacc26d12da1274e5d3173be69ed01cd59189c3ec2cc5a8366df5f",
    REQUIREMENTS: "fdc1f74fd3b5832a88f4a933b2aee12799e481e96dc27e57e0f75b8d64246d1c",
}
EXPECTED_PACKAGES = {
    "cloudpickle": "3.1.2",
    "joblib": "1.6.0",
    "numpy": "2.5.0",
    "pandas": "3.0.4",
    "pyarrow": "24.0.0",
    "scikit-learn": "1.9.1",
    "scipy": "1.18.0",
    "threadpoolctl": "3.7.0",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def atomic_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, path)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise


def check_normative_hashes() -> None:
    for path, expected in EXPECTED_HASHES.items():
        observed = sha256(path)
        if observed != expected:
            raise RuntimeError(f"hash divergente: {path.relative_to(ROOT)}: {observed} != {expected}")


def observed_versions() -> dict[str, str | None]:
    versions: dict[str, str | None] = {}
    for package in EXPECTED_PACKAGES:
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = None
    return versions


def verify_versions(versions: dict[str, str | None]) -> None:
    mismatches = {
        package: {"expected": expected, "observed": versions.get(package)}
        for package, expected in EXPECTED_PACKAGES.items()
        if versions.get(package) != expected
    }
    if mismatches:
        raise RuntimeError(f"versoes ausentes ou divergentes: {json.dumps(mismatches, sort_keys=True)}")


def install() -> None:
    command = [
        sys.executable,
        "-m",
        "pip",
        "install",
        "--no-deps",
        "--require-hashes",
        "-r",
        str(REQUIREMENTS),
    ]
    print("[environment] instalando somente wheels congelados com hashes", flush=True)
    subprocess.run(command, check=True)
    importlib.invalidate_caches()


def build_manifest(versions: dict[str, str | None]) -> dict[str, object]:
    # As variaveis sao registradas e tambem impostas pelos launchers analiticos.
    thread_environment = {
        "MKL_NUM_THREADS": "1",
        "OMP_NUM_THREADS": "1",
        "OPENBLAS_NUM_THREADS": "1",
    }
    for name, value in thread_environment.items():
        os.environ[name] = value

    import sklearn

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        sklearn.show_versions()

    return {
        "manifest_id": "qp4_a2_feature_selection_environment_catalog_v2",
        "schema_version": 1,
        "status": "ready",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "python": {
            "executable": str(Path(sys.executable).resolve()),
            "implementation": platform.python_implementation(),
            "version": platform.python_version(),
        },
        "platform": {
            "machine": platform.machine(),
            "platform": platform.platform(),
            "system": platform.system(),
        },
        "packages": versions,
        "expected_packages": EXPECTED_PACKAGES,
        "sklearn_show_versions": buffer.getvalue(),
        "thread_environment": thread_environment,
        "installation_contract": {
            "dependency_resolution": False,
            "hash_verification": True,
            "requirements_path": str(REQUIREMENTS.relative_to(ROOT)),
            "requirements_sha256": sha256(REQUIREMENTS),
        },
        "normative_inputs": {
            str(path.relative_to(ROOT)): digest for path, digest in EXPECTED_HASHES.items()
        },
        "mechanism": {
            "path": str(SCRIPT.relative_to(ROOT)),
            "sha256": sha256(SCRIPT),
        },
        "split_protection": {
            "development_runs": ["run01", "run02", "run03"],
            "validation_run04_accessed": False,
            "protected_test_run05_accessed": False,
        },
    }


def verify_existing_manifest(versions: dict[str, str | None]) -> None:
    if not OUTPUT.is_file():
        raise RuntimeError("manifesto do ambiente ausente; execute --install para registrá-lo")
    with OUTPUT.open(encoding="utf-8") as stream:
        manifest = json.load(stream)
    expected_normative = {
        str(path.relative_to(ROOT)): digest for path, digest in EXPECTED_HASHES.items()
    }
    if (
        manifest.get("status") != "ready"
        or manifest.get("packages") != versions
        or manifest.get("expected_packages") != EXPECTED_PACKAGES
        or manifest.get("normative_inputs") != expected_normative
        or manifest.get("mechanism")
        != {"path": str(SCRIPT.relative_to(ROOT)), "sha256": sha256(SCRIPT)}
        or manifest.get("installation_contract", {}).get("requirements_sha256") != sha256(REQUIREMENTS)
    ):
        raise RuntimeError("manifesto do ambiente diverge do mecanismo, das versões ou das entradas congeladas")


def main() -> int:
    parser = argparse.ArgumentParser()
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--dry-run", action="store_true")
    action.add_argument("--install", action="store_true")
    action.add_argument("--verify", action="store_true")
    args = parser.parse_args()

    check_normative_hashes()
    versions = observed_versions()
    if args.dry_run:
        ready = all(versions.get(name) == expected for name, expected in EXPECTED_PACKAGES.items())
        print(json.dumps({"state": "ready" if ready else "not_ready", "packages": versions}, sort_keys=True))
        return 0

    if args.install:
        install()
        versions = observed_versions()

    verify_versions(versions)
    if platform.python_version() != "3.12.3" or platform.machine() != "x86_64":
        raise RuntimeError(
            f"plataforma divergente: Python {platform.python_version()}, maquina {platform.machine()}"
        )
    # Importa explicitamente toda a pilha antes de declarar o ambiente pronto.
    for module in ("cloudpickle", "joblib", "numpy", "pandas", "pyarrow", "scipy", "sklearn", "threadpoolctl"):
        importlib.import_module(module)
    if args.verify:
        verify_existing_manifest(versions)
        print(f"[environment] state=ready manifest={OUTPUT.relative_to(ROOT)} sha256={sha256(OUTPUT)}")
        return 0
    manifest = build_manifest(versions)
    atomic_json(OUTPUT, manifest)
    print(f"[environment] state=ready manifest={OUTPUT.relative_to(ROOT)} sha256={sha256(OUTPUT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

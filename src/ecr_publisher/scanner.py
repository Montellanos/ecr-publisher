"""Busca vulnerabilidades y secretos con Trivy."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from .errors import PublisherError

# Trivy sale con 1 si él mismo falla; un código propio permite distinguirlo
FOUND = 10


def require_trivy() -> None:
    if not shutil.which("trivy"):
        raise PublisherError(
            "No se encontró Trivy, necesario para el escaneo: "
            "https://trivy.dev/docs/latest/getting-started/installation/"
        )


def scan(image: str, severity: str, ignore_file: Path | None = None) -> None:
    """Muestra el reporte y falla si hay hallazgos de esa severidad."""
    args = ["trivy", "image", "--severity", severity, "--exit-code", str(FOUND)]
    if ignore_file and ignore_file.is_file():
        args += ["--ignorefile", str(ignore_file)]
    code = subprocess.run([*args, image]).returncode
    if code == FOUND:
        raise PublisherError(f"El escaneo encontró problemas de severidad {severity}")
    if code != 0:
        raise PublisherError(f"Trivy no pudo completar el escaneo (código {code})")

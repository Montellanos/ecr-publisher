"""Busca vulnerabilidades y secretos con Trivy.

Las vulnerabilidades se informan, no impiden publicar. Los secretos sí.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .errors import PublisherError


@dataclass(frozen=True)
class Vulnerability:
    id: str
    package: str
    installed: str
    fixed: str  # vacío si no hay corrección
    severity: str


def require_trivy() -> None:
    if not shutil.which("trivy"):
        raise PublisherError(
            "No se encontró Trivy, necesario para el escaneo: "
            "https://trivy.dev/docs/latest/getting-started/installation/"
        )


def scan(image: str, severity: str, ignore_file: Path | None = None) -> list[Vulnerability]:
    """Devuelve las vulnerabilidades de esa severidad. Falla si hay secretos."""
    args = ["trivy", "image", "--severity", severity, "--format", "json"]
    if ignore_file and ignore_file.is_file():
        args += ["--ignorefile", str(ignore_file)]
    # stderr no se captura, para ver el progreso
    result = subprocess.run([*args, image], stdout=subprocess.PIPE, encoding="utf-8")
    if result.returncode != 0:
        raise PublisherError(f"Trivy no pudo completar el escaneo (código {result.returncode})")
    try:
        results = json.loads(result.stdout).get("Results") or []
    except ValueError:
        raise PublisherError("Trivy devolvió un reporte que no se pudo leer")

    secrets = [f"{s['Title']} en {r['Target']}" for r in results for s in r.get("Secrets") or []]
    if secrets:
        raise PublisherError(f"La imagen contiene secretos: {'; '.join(secrets)}")

    # El mismo paquete puede estar en varias rutas; se cuenta una vez
    found = {
        Vulnerability(v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"],
                      v.get("FixedVersion") or "", v["Severity"])
        for r in results for v in r.get("Vulnerabilities") or []
    }
    return sorted(found, key=lambda v: (v.package, v.installed, v.id))


def summary(found: list[Vulnerability]) -> str:
    if not found:
        return "sin vulnerabilidades"
    fixable = sum(1 for v in found if v.fixed)
    return f"vulnerabilidades: {len(found)} ({fixable} con corrección, {len(found) - fixable} sin corrección)"


def by_package(found: list[Vulnerability]) -> list[tuple[str, str, str, list[str]]]:
    """Agrupa en filas: paquete con versión, severidades, corrección y CVE."""
    groups: dict[tuple[str, str], list[Vulnerability]] = {}
    for v in found:
        groups.setdefault((v.package, v.installed), []).append(v)
    return [
        (
            f"{package} {installed}",
            ", ".join(sorted({v.severity for v in group})),
            ", ".join(sorted({v.fixed for v in group if v.fixed})) or "sin corrección",
            [v.id for v in group],
        )
        for (package, installed), group in groups.items()
    ]


def to_markdown(tag: str, severity: str, found: list[Vulnerability] | None,
                with_ids: bool = True) -> str:
    """Sección de una versión para la ficha pública. None: no se escaneó."""
    if found is None:
        return f"### {tag}\n\nPublicada sin escanear."
    text = f"### {tag}\n\nSeveridades revisadas: {severity}. Resultado: {summary(found)}."
    if not found:
        return text
    rows = [
        f"| {package} | {severities} | {fixed} | {', '.join(ids) if with_ids else len(ids)} |"
        for package, severities, fixed, ids in by_package(found)
    ]
    header = "| Paquete | Severidad | Corregido en | CVE |\n|---|---|---|---|"
    return "\n".join([text, "", header, *rows])

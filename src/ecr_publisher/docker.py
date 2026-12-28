"""Ejecuta el Docker instalado en la máquina."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .errors import PublisherError

REGISTRY = "public.ecr.aws"
VALID_REPO = re.compile(r"[a-z0-9]+([._-]+[a-z0-9]+)*(/[a-z0-9]+([._-]+[a-z0-9]+)*)*")
VALID_TAG = re.compile(r"\w[\w.-]{0,127}", re.ASCII)


def parse_image(image: str) -> tuple[str, str]:
    """Separa repositorio y tag: "localhost:5000/app:1.0" -> ("app", "1.0")."""
    if "@" in image:
        raise PublisherError("Usa un tag, no un digest (@sha256:...).")
    first, slash, rest = image.partition("/")
    # Igual que Docker: es un registro si tiene punto, puerto o es localhost
    if slash and ("." in first or ":" in first or first == "localhost"):
        image = rest
    repo, _, tag = image.partition(":")
    return repo, tag or "latest"


def validate_target(repo: str, tag: str) -> None:
    if not VALID_REPO.fullmatch(repo):
        raise PublisherError(f"Nombre de repositorio inválido: {repo}")
    if not VALID_TAG.fullmatch(tag):
        raise PublisherError(f"Tag inválido: {tag}")


def _run(*args: str, stdin: str | None = None, capture: bool = True) -> None:
    try:
        result = subprocess.run(
            ["docker", *args],
            input=stdin,
            capture_output=capture,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError:
        raise PublisherError("No se encontró Docker. Instálalo e inténtalo de nuevo.")
    if result.returncode != 0:
        detail = (result.stderr or "").strip()
        raise PublisherError(f"Falló 'docker {args[0]}'. {detail}".strip())


def require_image(image: str) -> None:
    """Falla si la imagen no existe localmente o Docker no está corriendo."""
    _run("image", "inspect", "--", image)


def require_daemon() -> None:
    _run("version")


def build(folder: Path, image: str, file: Path | None = None,
          platform: str | None = None, fresh: bool = False) -> None:
    """Con fresh, ignora la caché y descarga de nuevo la imagen base."""
    args = ["build", "--tag", image]
    if file:
        args += ["--file", str(file)]
    if platform:
        args += ["--platform", platform]
    if fresh:
        args += ["--no-cache", "--pull"]
    _run(*args, "--", str(folder), capture=False)


def login(user: str, password: str) -> None:
    # La contraseña va por stdin para que no aparezca en la lista de procesos
    _run("login", "--username", user, "--password-stdin", REGISTRY, stdin=password)


def tag(source: str, target: str) -> None:
    _run("tag", "--", source, target)


def push(target: str) -> None:
    _run("push", target, capture=False)  # sin capturar, para ver el progreso

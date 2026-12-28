"""Ejecuta el Docker instalado en la máquina."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .errors import PublisherError

REGISTRY = "public.ecr.aws"
PLATFORM = "linux/amd64"  # todas las imágenes se publican solo para esta plataforma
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


def _run(*args: str, stdin: str | None = None, capture: bool = True) -> str:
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
    return result.stdout or ""


def require_image(image: str) -> None:
    """Falla si la imagen no existe localmente o no es de la plataforma correcta."""
    found = _run("image", "inspect", "--format", "{{.Os}}/{{.Architecture}}", "--", image).strip()
    if found != PLATFORM:
        raise PublisherError(
            f"{image} es {found} y solo se publica {PLATFORM}. "
            "Constrúyela con --build <carpeta>."
        )


def require_daemon() -> None:
    _run("version")


def build(folder: Path, image: str, file: Path | None = None,
          fresh: bool = False) -> None:
    """Con fresh, ignora la caché y descarga de nuevo la imagen base."""
    args = ["build", "--tag", image, "--platform", PLATFORM]
    # En una máquina ARM, "FROM --platform=$BUILDPLATFORM" traería una base ARM
    args += ["--build-arg", f"BUILDPLATFORM={PLATFORM}"]
    # Con provenance se subiría un índice con dos manifiestos, no solo la imagen
    args += ["--provenance=false", "--progress=plain"]
    if file:
        args += ["--file", str(file)]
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

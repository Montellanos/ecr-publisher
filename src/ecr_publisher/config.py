"""Recuerda tus preferencias y guarda llaves nuevas en el archivo estándar de AWS."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import typer

from .errors import PublisherError

VALID_PROFILE = re.compile(r"[\w.@+-]+")


def config_path() -> Path:
    return Path(typer.get_app_dir("ecr-publisher")) / "config.json"


def load() -> dict:
    path = config_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise PublisherError(f"Configuración dañada, bórrala e inténtalo de nuevo: {path}")
    return data


def save(key: str, value: str) -> None:
    """Guarda una preferencia. Nunca se usa para las llaves."""
    path = config_path()
    data = load() | {key: value}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def credentials_path() -> Path:
    custom = os.environ.get("AWS_SHARED_CREDENTIALS_FILE")
    return Path(custom).expanduser() if custom else Path.home() / ".aws" / "credentials"


def validate_profile_name(profile: str) -> None:
    if not VALID_PROFILE.fullmatch(profile):
        raise PublisherError(f"Nombre de perfil inválido: {profile}")


def add_credentials(profile: str, access_key: str, secret_key: str, token: str | None) -> Path:
    """Agrega un perfil nuevo al final del archivo, sin tocar los que ya existen."""
    validate_profile_name(profile)
    lines = [
        f"[{profile}]",
        f"aws_access_key_id = {access_key}",
        f"aws_secret_access_key = {secret_key}",
    ]
    if token:
        lines.append(f"aws_session_token = {token}")

    path = credentials_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    # 0600 solo se aplica si el archivo se crea aquí
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write("\n" + "\n".join(lines) + "\n")
    return path

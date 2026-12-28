"""Encuentra las imágenes de un repositorio. No imprime nada.

Convención: images/<nombre>/<tag>/Dockerfile. Si el nombre ocupa varias
carpetas, se unen con guion: images/go/runtime/1.27/ -> go-runtime:1.27
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from . import scanner
from .errors import PublisherError

DESCRIPTION = re.compile(r'^\s*LABEL\s+description="([^"]*)"', re.MULTILINE | re.IGNORECASE)
MAX_ABOUT = 25_600  # límite de ECR Public para aboutText
IGNORED = {"node_modules", "__pycache__"}


@dataclass
class Image:
    name: str
    tag: str
    folder: Path  # carpeta del Dockerfile

    @property
    def docs(self) -> Path:
        """Carpeta con README.md, USAGE.md y logo.png, común a todas las versiones."""
        return self.folder.parent


def find_dockerfiles(path: Path) -> list[Path]:
    found = []
    for folder, subfolders, files in os.walk(path):
        subfolders[:] = [d for d in subfolders if d not in IGNORED and not d.startswith(".")]
        if "Dockerfile" in files:
            found.append(Path(folder))
    return sorted(found)


def to_image(folder: Path, base: Path) -> Image:
    # La carpeta "images" más cercana marca el inicio del nombre, así el
    # resultado es el mismo desde la raíz del repo o desde images/nginx
    root = next((p for p in folder.parents if p.name == "images"), base)
    parts = folder.relative_to(root).parts if folder.is_relative_to(root) else ()
    if len(parts) < 2:
        raise PublisherError(f"{folder} no sigue la estructura images/<nombre>/<tag>/Dockerfile")
    return Image("-".join(parts[:-1]), parts[-1], folder)


def discover(path: Path, only: list[str] | None = None) -> list[Image]:
    base = path.resolve()
    images = [to_image(folder, base) for folder in find_dockerfiles(base)]
    if only:
        unknown = sorted(set(only) - {i.name for i in images})
        if unknown:
            raise PublisherError(f"No se encontró: {', '.join(unknown)}")
        images = [i for i in images if i.name in only]
    if not images:
        raise PublisherError(f"No hay ningún Dockerfile en {base}")

    seen: dict[tuple[str, str], Path] = {}
    for i in images:
        if (i.name, i.tag) in seen:
            raise PublisherError(
                f"{i.folder} y {seen[i.name, i.tag]} publicarían la misma imagen: {i.name}:{i.tag}"
            )
        seen[i.name, i.tag] = i.folder
    return images


def catalog_data(image: Image) -> dict:
    """Arma la ficha de la galería con los archivos que existan."""
    data = {}
    dockerfile = (image.folder / "Dockerfile").read_text(encoding="utf-8")
    if match := DESCRIPTION.search(dockerfile):
        data["description"] = match.group(1)
    for key, filename in (("aboutText", "README.md"), ("usageText", "USAGE.md")):
        file = image.docs / filename
        if file.is_file():
            data[key] = file.read_text(encoding="utf-8")
    logo = image.docs / "logo.png"
    if logo.is_file():
        data["logoImageBlob"] = logo.read_bytes()
    return data


def add_security(data: dict, scans: dict, severity: str, day: date) -> None:
    """Agrega el resultado del escaneo de cada versión al final de aboutText.

    Sin README.md no agrega nada, para no reemplazar el texto ya publicado.
    """
    if "aboutText" not in data:
        return
    title = f"## Vulnerabilidades conocidas\n\nEscaneo con Trivy del {day.isoformat()}."
    for with_ids in (True, False):  # si no cabe, muestra cantidades en vez de los CVE
        sections = [scanner.to_markdown(t, severity, f, with_ids) for t, f in scans.items()]
        text = "\n\n".join([data["aboutText"].rstrip(), title, *sections]) + "\n"
        if len(text) <= MAX_ABOUT:
            break
    data["aboutText"] = text

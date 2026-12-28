"""Recibe los comandos."""

from __future__ import annotations

import os
import sys
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from typing import Annotated, Optional

import boto3
import typer
from botocore.exceptions import BotoCoreError, ClientError

from . import aws, config, docker, project, scanner, spanish
from .errors import PublisherError

app = typer.Typer(cls=spanish.Group, no_args_is_help=True, pretty_exceptions_show_locals=False)


@app.callback()
def main():
    """Publica tus imágenes Docker en Amazon ECR Public."""


EXPECTED_ERRORS = (PublisherError, BotoCoreError, ClientError, OSError)

Profile = Annotated[Optional[str], typer.Option(help="Perfil de AWS")]
Yes = Annotated[bool, typer.Option("--yes", "-y", help="No pedir confirmación")]
Severity = Annotated[str, typer.Option(help="Severidades que se informan")]
SkipScan = Annotated[bool, typer.Option("--skip-scan", help="No escanear con Trivy")]


@contextmanager
def friendly_errors():
    """Muestra los errores esperados en una línea, sin traceback."""
    try:
        yield
    except EXPECTED_ERRORS as e:
        typer.secho(f"Error: {e}", fg="red", err=True)
        raise typer.Exit(code=1)


def is_interactive() -> bool:
    return sys.stdin.isatty()


def ask_credentials() -> str:
    """Pide un perfil, o las llaves si es nuevo. Las verifica antes de guardar."""
    profiles = boto3.Session().available_profiles
    if profiles:
        typer.echo(f"Perfiles de AWS disponibles: {', '.join(profiles)}")
    profile = typer.prompt("Perfil a usar (un nombre nuevo te pedirá las llaves)").strip()

    if profile in profiles:
        identity = aws.get_identity(boto3.Session(profile_name=profile))
    else:
        config.validate_profile_name(profile)
        typer.echo(f"El perfil '{profile}' no existe. Vamos a crearlo.")
        access_key = typer.prompt("AWS Access Key ID").strip()
        secret_key = typer.prompt("AWS Secret Access Key", hide_input=True).strip()
        token = None
        if access_key.startswith("ASIA"):  # llaves temporales
            token = typer.prompt("AWS Session Token", hide_input=True).strip()
        identity = aws.get_identity(
            boto3.Session(
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
                aws_session_token=token,
            )
        )
        path = config.add_credentials(profile, access_key, secret_key, token)
        typer.echo(f"Llaves guardadas en {path}")

    config.save("profile", profile)
    typer.secho(f"Listo: perfil '{profile}', cuenta {identity.account}", fg="green")
    return profile


def open_session(profile: str | None) -> boto3.Session:
    """Prioridad: --profile, variables de entorno, perfil guardado, preguntar."""
    if profile:
        return boto3.Session(profile_name=profile)
    if os.environ.get("AWS_ACCESS_KEY_ID") or os.environ.get("AWS_PROFILE"):
        return boto3.Session()
    saved = config.load().get("profile")
    if saved:
        return boto3.Session(profile_name=saved)
    if is_interactive():
        return boto3.Session(profile_name=ask_credentials())
    return boto3.Session()  # en CI, boto3 busca un rol por su cuenta


@app.command(cls=spanish.Command)
def configure():
    """Elige la cuenta de AWS o ingresa tus llaves."""
    with friendly_errors():
        ask_credentials()


def get_namespace(option: str | None) -> str:
    """Prefijo de los repositorios. Se pregunta una vez y se recuerda."""
    if option is not None:
        return option.strip("/")
    saved = config.load().get("namespace")
    if saved is not None:
        return saved
    if not is_interactive():
        raise PublisherError("Indica el prefijo de los repositorios con --namespace")
    namespace = typer.prompt(
        "Prefijo de tus repositorios, por ejemplo tu nombre (Enter para ninguno)",
        default="", show_default=False,
    ).strip().strip("/")
    config.save("namespace", namespace)
    return namespace


def show_report(found: list[scanner.Vulnerability]) -> None:
    typer.secho(f"Escaneo: {scanner.summary(found)}", fg="yellow" if found else "green")
    for package, severities, fixed, ids in scanner.by_package(found):
        solution = fixed if fixed == "sin corrección" else f"corregido en {fixed}"
        typer.echo(f"  {package}  {severities}  {solution}  ({', '.join(ids)})")


def upload(ecr, source: str, repo: str, tag: str) -> str:
    """Crea el repositorio si falta y sube la imagen. Docker ya debe tener login."""
    uri = aws.find_repository(ecr, repo) or aws.create_repository(ecr, repo)
    target = f"{uri}:{tag}"
    docker.tag(source, target)
    docker.push(target)
    return target


@app.command(cls=spanish.Command)
def push(
    image: Annotated[str, typer.Argument(metavar="imagen", help="Imagen local, por ejemplo mi-app:1.0")],
    build: Annotated[
        Optional[Path], typer.Option(metavar="<carpeta>", help="Construir antes la imagen desde esta carpeta")
    ] = None,
    file: Annotated[Optional[Path], typer.Option(metavar="<archivo>", help="Dockerfile para --build")] = None,
    repo: Annotated[
        Optional[str], typer.Option(help="Repositorio destino (por defecto, el de la imagen)")
    ] = None,
    tag: Annotated[
        Optional[str], typer.Option(help="Tag destino (por defecto, el de la imagen)")
    ] = None,
    severity: Severity = "HIGH,CRITICAL",
    skip_scan: SkipScan = False,
    profile: Profile = None,
    yes: Yes = False,
):
    """Escanea y publica una sola imagen. Quedará visible para todo el mundo."""
    with friendly_errors():
        if build is None and file:
            raise PublisherError("--file necesita --build")
        image_repo, image_tag = docker.parse_image(image)
        repo, tag = repo or image_repo, tag or image_tag
        docker.validate_target(repo, tag)
        if not skip_scan:
            scanner.require_trivy()
        if build is None:
            docker.require_image(image)
        else:
            docker.require_daemon()

        session = open_session(profile)
        identity = aws.get_identity(session)
        ecr = aws.ecr_client(session)
        uri = aws.find_repository(ecr, repo)

        typer.echo(f"Cuenta:      {identity.account} ({identity.arn})")
        typer.echo(f"Repositorio: {uri or f'{repo} (se creará)'}")
        typer.echo(f"Tag:         {tag}")
        if not yes:
            spanish.confirm("La imagen será PÚBLICA. ¿Continuar?")

        if build is not None:
            docker.build(build, image, file)
        if not skip_scan:
            show_report(scanner.scan(image, severity))
        docker.login(*aws.get_docker_login(ecr))
        target = upload(ecr, image, repo, tag)
        typer.secho(f"Publicada: {target}", fg="green")


@app.command(cls=spanish.Command)
def publish(
    path: Annotated[
        Path, typer.Argument(
            exists=True, file_okay=False, metavar="carpeta", help="Carpeta con las imágenes"
        )
    ] = Path("."),
    only: Annotated[
        Optional[list[str]], typer.Option(help="Solo esta imagen; se puede repetir")
    ] = None,
    namespace: Annotated[
        Optional[str], typer.Option(help="Prefijo de los repositorios (se recuerda)")
    ] = None,
    severity: Severity = "HIGH,CRITICAL",
    skip_scan: SkipScan = False,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Construir y escanear, sin publicar ni usar AWS")
    ] = False,
    profile: Profile = None,
    yes: Yes = False,
):
    """Reconstruye desde cero, escanea y publica todas las imágenes de un repositorio.

    Espera la estructura images/<nombre>/<tag>/Dockerfile. También actualiza la
    ficha de la galería con README.md, USAGE.md, logo.png y las vulnerabilidades
    encontradas. Las vulnerabilidades no impiden publicar; los secretos sí.
    """
    with friendly_errors():
        images = project.discover(path, only)
        prefix = get_namespace(namespace)
        repos = [f"{prefix}/{i.name}" if prefix else i.name for i in images]
        for repo, image in zip(repos, images):
            docker.validate_target(repo, image.tag)
        docker.require_daemon()
        if not skip_scan:
            scanner.require_trivy()

        ecr = None
        if dry_run:
            typer.echo("Simulación: se construye y escanea, no se publica nada.")
            for repo, image in zip(repos, images):
                typer.echo(f"  {repo}:{image.tag}")
        else:
            session = open_session(profile)
            identity = aws.get_identity(session)
            ecr = aws.ecr_client(session)
            typer.echo(f"Cuenta: {identity.account} ({identity.arn})")
            for repo, image in zip(repos, images):
                if aws.find_repository(ecr, repo) is None:
                    state = "repositorio nuevo"
                elif aws.tag_exists(ecr, repo, image.tag):
                    state = "REEMPLAZA el tag publicado"
                else:
                    state = "tag nuevo"
                typer.echo(f"  {repo}:{image.tag}  ({state})")
            if not yes:
                spanish.confirm(f"Se publicarán {len(images)} imágenes PÚBLICAS. ¿Continuar?")
            docker.login(*aws.get_docker_login(ecr))

        # Si una imagen falla, las demás siguen; al final se resume todo
        results = []
        scans: dict[str, dict] = {}  # por repositorio: las versiones comparten ficha
        for repo, image in zip(repos, images):
            source = f"{repo}:{image.tag}"
            typer.secho(f"\n== {source}", bold=True)
            done = ""
            try:
                docker.build(image.folder, source, fresh=True)
                done = "construida"
                found = None
                if not skip_scan:
                    found = scanner.scan(source, severity, image.folder / ".trivyignore")
                    show_report(found)
                    done = "construida y escaneada"
                if not dry_run:
                    upload(ecr, source, repo, image.tag)
                    done = "publicada"
                    scans.setdefault(repo, {})[image.tag] = found
                    data = project.catalog_data(image)
                    project.add_security(data, scans[repo], severity, date.today())
                    aws.update_catalog(ecr, repo, data, docker.PLATFORM)
                report = "sin escanear" if found is None else scanner.summary(found)
                results.append((source, True, f"{done}, {report}"))
            except EXPECTED_ERRORS as e:
                typer.secho(f"Error: {e}", fg="red", err=True)
                results.append((source, False, f"{done}, pero falló: {e}" if done else str(e)))

        typer.secho("\nResumen", bold=True)
        for source, ok, detail in results:
            typer.secho(f"  {'OK   ' if ok else 'ERROR'} {source}  {detail}",
                        fg="green" if ok else "red")
        if not all(ok for _, ok, _ in results):
            raise typer.Exit(code=1)


if __name__ == "__main__":
    app()

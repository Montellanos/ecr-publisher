"""Habla con AWS. No imprime nada: solo devuelve resultados."""

from __future__ import annotations

import base64
from dataclasses import dataclass

import boto3
from botocore.exceptions import ClientError

REGION = "us-east-1"  # la API de ECR Public se autentica en esta región


# Nombres que usa la galería para sus filtros
ARCHITECTURES = {"amd64": "x86-64", "arm64": "ARM 64", "386": "x86"}


@dataclass
class Identity:
    account: str
    arn: str


def get_identity(session: boto3.Session) -> Identity:
    """Dice a qué cuenta pertenecen las credenciales."""
    data = session.client("sts", region_name=REGION).get_caller_identity()
    return Identity(data["Account"], data["Arn"])


def ecr_client(session: boto3.Session):
    return session.client("ecr-public", region_name=REGION)


def find_repository(ecr, name: str) -> str | None:
    """Devuelve la URI del repositorio, o None si no existe."""
    try:
        data = ecr.describe_repositories(repositoryNames=[name])
    except ClientError as e:
        if e.response["Error"]["Code"] == "RepositoryNotFoundException":
            return None
        raise
    return data["repositories"][0]["repositoryUri"]


def create_repository(ecr, name: str) -> str:
    return ecr.create_repository(repositoryName=name)["repository"]["repositoryUri"]


def tag_exists(ecr, repo: str, tag: str) -> bool:
    try:
        ecr.describe_images(repositoryName=repo, imageIds=[{"imageTag": tag}])
    except ClientError as e:
        if e.response["Error"]["Code"] == "ImageNotFoundException":
            return False
        raise
    return True


def update_catalog(ecr, repo: str, data: dict, platform: str) -> None:
    """Actualiza la ficha de la galería y conserva lo que `data` no define."""
    try:
        current = ecr.get_repository_catalog_data(repositoryName=repo)["catalogData"]
    except ClientError as e:
        if e.response["Error"]["Code"] != "RepositoryCatalogDataNotFoundException":
            raise
        current = {}
    allowed = ecr.meta.service_model.shape_for("RepositoryCatalogDataInput").members
    merged = {k: v for k, v in current.items() if k in allowed} | data

    system, _, arch = platform.partition("/")
    for key, value in (
        ("operatingSystems", system.capitalize()),
        ("architectures", ARCHITECTURES.get(arch, arch)),
    ):
        merged[key] = sorted({*merged.get(key, []), value})
    ecr.put_repository_catalog_data(repositoryName=repo, catalogData=merged)


def get_docker_login(ecr) -> tuple[str, str]:
    """Devuelve usuario y contraseña temporales para Docker."""
    token = ecr.get_authorization_token()["authorizationData"]["authorizationToken"]
    user, _, password = base64.b64decode(token).decode().partition(":")
    return user, password

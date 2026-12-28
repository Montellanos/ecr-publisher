import subprocess

import pytest

from ecr_publisher import docker
from ecr_publisher.errors import PublisherError


@pytest.mark.parametrize("image, expected", [
    ("app", ("app", "latest")),
    ("app:1.0", ("app", "1.0")),
    ("org/app:1.0", ("org/app", "1.0")),
    ("localhost:5000/app", ("app", "latest")),
    ("localhost/app:2", ("app", "2")),
    ("ghcr.io/org/app:v1", ("org/app", "v1")),
])
def test_parse_image(image, expected):
    assert docker.parse_image(image) == expected


def test_digest_is_rejected():
    with pytest.raises(PublisherError):
        docker.parse_image("app@sha256:abc")


@pytest.mark.parametrize("repo, tag", [
    ("App", "1"), ("", "1"), ("a//b", "1"), ("app/", "1"),
    ("app", "-1"), ("app", "a b"), ("app", "a" * 129), ("app", "1:2"),
])
def test_invalid_target(repo, tag):
    with pytest.raises(PublisherError):
        docker.validate_target(repo, tag)


def test_password_goes_through_stdin_only(monkeypatch):
    calls = []

    def fake_run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    docker.login("AWS", "secreto")
    args, kwargs = calls[0]
    assert not any("secreto" in a for a in args)
    assert kwargs["input"] == "secreto"


def test_docker_not_installed(monkeypatch):
    def missing(*a, **k):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    with pytest.raises(PublisherError, match="No se encontró Docker"):
        docker.require_image("app")


def test_docker_error_detail_is_shown(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda args, **k:
                        subprocess.CompletedProcess(args, 1, "", "No such image: app"))
    with pytest.raises(PublisherError, match="No such image: app"):
        docker.require_image("app")


@pytest.mark.parametrize("fresh", [True, False])
def test_fresh_build_ignores_cache_and_pulls_base(monkeypatch, tmp_path, fresh):
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda args, **k:
                        calls.append(args) or subprocess.CompletedProcess(args, 0))
    docker.build(tmp_path, "app:1", fresh=fresh)
    assert ("--no-cache" in calls[0]) is fresh
    assert ("--pull" in calls[0]) is fresh


def test_builds_are_always_amd64(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda args, **k:
                        calls.append(args) or subprocess.CompletedProcess(args, 0))
    docker.build(tmp_path, "app:1")
    args = calls[0]
    assert args[args.index("--platform") + 1] == "linux/amd64"
    assert args[args.index("--build-arg") + 1] == "BUILDPLATFORM=linux/amd64"
    assert "--provenance=false" in args  # un solo manifiesto en ECR
    assert "--progress=plain" in args


@pytest.mark.parametrize("found, accepted", [
    ("linux/amd64\n", True), ("linux/arm64\n", False), ("windows/amd64\n", False), ("", False),
])
def test_only_amd64_images_are_accepted(monkeypatch, found, accepted):
    monkeypatch.setattr(subprocess, "run", lambda args, **k:
                        subprocess.CompletedProcess(args, 0, found, ""))
    if accepted:
        docker.require_image("app:1")
    else:
        with pytest.raises(PublisherError, match="solo se publica linux/amd64"):
            docker.require_image("app:1")

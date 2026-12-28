import boto3
import pytest
from botocore.exceptions import ClientError
from typer.testing import CliRunner

from ecr_publisher import aws, cli, config, docker, scanner
from ecr_publisher.errors import PublisherError

runner = CliRunner()
URI = "public.ecr.aws/abc/app"


@pytest.fixture
def calls(monkeypatch):
    """Reemplaza AWS y Docker, y anota lo que cambiaría algo."""
    log = []
    monkeypatch.setattr(aws, "get_identity", lambda s: aws.Identity("123", "arn:yo"))
    monkeypatch.setattr(aws, "ecr_client", lambda s: None)
    monkeypatch.setattr(aws, "find_repository", lambda e, n: URI)
    monkeypatch.setattr(aws, "create_repository",
                        lambda e, n: log.append(("create", n)) or f"public.ecr.aws/abc/{n}")
    monkeypatch.setattr(aws, "get_docker_login", lambda e: ("AWS", "pw"))
    monkeypatch.setattr(aws, "tag_exists", lambda e, r, t: False)
    monkeypatch.setattr(aws, "update_catalog",
                        lambda e, r, data, p: log.append(("catalog", r, data)))
    monkeypatch.setattr(docker, "require_image", lambda i: None)
    monkeypatch.setattr(docker, "require_daemon", lambda: None)
    monkeypatch.setattr(docker, "build",
                        lambda folder, image, *a, **k: log.append(("build", image)))
    monkeypatch.setattr(scanner, "require_trivy", lambda: None)
    monkeypatch.setattr(scanner, "scan", lambda i, s, f=None: log.append(("scan", i)) or [])
    monkeypatch.setattr(docker, "login", lambda u, p: log.append(("login",)))
    monkeypatch.setattr(docker, "tag", lambda s, t: log.append(("tag", s, t)))
    monkeypatch.setattr(docker, "push", lambda t: log.append(("push", t)))
    return log


def test_push_existing_repo(calls):
    result = runner.invoke(cli.app, ["push", "app:1.0", "--yes"])
    assert result.exit_code == 0, result.output
    assert calls == [("scan", "app:1.0"), ("login",), ("tag", "app:1.0", f"{URI}:1.0"), ("push", f"{URI}:1.0")]


def test_push_creates_missing_repo_with_overrides(calls, monkeypatch):
    monkeypatch.setattr(aws, "find_repository", lambda e, n: None)
    result = runner.invoke(cli.app, ["push", "app:1", "--repo", "otro", "--tag", "v2", "-y"])
    assert result.exit_code == 0, result.output
    assert ("create", "otro") in calls
    assert calls[-1] == ("push", "public.ecr.aws/abc/otro:v2")


@pytest.mark.parametrize("answer", ["n\n", ""])
def test_without_confirmation_nothing_changes(calls, monkeypatch, answer):
    monkeypatch.setattr(aws, "find_repository", lambda e, n: None)
    result = runner.invoke(cli.app, ["push", "app"], input=answer)
    assert result.exit_code == 1
    assert calls == []


def test_failed_push_is_not_reported_as_published(calls, monkeypatch):
    def fail(target):
        raise PublisherError("denied")

    monkeypatch.setattr(docker, "push", fail)
    result = runner.invoke(cli.app, ["push", "app", "-y"])
    assert result.exit_code == 1
    assert "Publicada" not in result.output


def test_unknown_profile_is_a_clean_error(calls):
    result = runner.invoke(cli.app, ["push", "app", "-y", "--profile", "nada"])
    assert result.exit_code == 1
    assert "nada" in result.output
    assert calls == []


def test_configure_new_keys_preserves_existing_file(calls, isolated):
    creds = isolated / "credentials"
    original = "# mi nota\n[viejo]\naws_access_key_id = A\naws_secret_access_key = B"
    creds.write_text(original)
    result = runner.invoke(cli.app, ["configure"], input="nuevo\nAKIA1\nsecreto\n")
    assert result.exit_code == 0, result.output
    assert "secreto" not in result.output
    assert creds.read_text().startswith(original)
    assert boto3.Session(profile_name="viejo").get_credentials().secret_key == "B"
    assert boto3.Session(profile_name="nuevo").get_credentials().secret_key == "secreto"
    assert config.load()["profile"] == "nuevo"
    assert "secreto" not in config.config_path().read_text()


def test_configure_temporary_keys_ask_for_token(calls):
    result = runner.invoke(cli.app, ["configure"], input="tmp\nASIA1\nsecreto\ntok\n")
    assert result.exit_code == 0, result.output
    assert boto3.Session(profile_name="tmp").get_credentials().token == "tok"


def test_configure_rejected_keys_are_not_saved(isolated, monkeypatch):
    def reject(session):
        raise ClientError({"Error": {"Code": "InvalidClientTokenId", "Message": "mal"}}, "sts")

    monkeypatch.setattr(aws, "get_identity", reject)
    result = runner.invoke(cli.app, ["configure"], input="nuevo\nAKIA1\nsecreto\n")
    assert result.exit_code == 1
    assert not (isolated / "credentials").exists()
    assert config.load() == {}


def test_session_priority(monkeypatch, isolated):
    (isolated / "credentials").write_text("".join(
        f"[{p}]\naws_access_key_id = {p}\naws_secret_access_key = x\n"
        for p in ("opcion", "guardado")))
    key = lambda profile: cli.open_session(profile).get_credentials().access_key

    config.save("profile", "guardado")
    assert key(None) == "guardado"
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "entorno")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    assert key(None) == "entorno"
    assert key("opcion") == "opcion"


def test_first_push_asks_for_credentials(calls, monkeypatch):
    monkeypatch.setattr(cli, "is_interactive", lambda: True)
    result = runner.invoke(cli.app, ["push", "app", "-y"], input="nuevo\nAKIA1\nsecreto\n")
    assert result.exit_code == 0, result.output
    assert config.load()["profile"] == "nuevo"
    assert calls[-1] == ("push", f"{URI}:latest")


def test_push_builds_then_scans_then_pushes(calls):
    result = runner.invoke(cli.app, ["push", "app:1", "--build", ".", "-y"])
    assert result.exit_code == 0, result.output
    assert [c[0] for c in calls] == ["build", "scan", "login", "tag", "push"]


def test_push_with_failed_scan_never_reaches_aws(calls, monkeypatch):
    def vulnerable(*a):
        raise PublisherError("CVE")

    monkeypatch.setattr(scanner, "scan", vulnerable)
    monkeypatch.setattr(aws, "find_repository", lambda e, n: None)
    assert runner.invoke(cli.app, ["push", "app", "-y"]).exit_code == 1
    assert calls == []


def test_file_without_build_is_rejected(calls):
    assert runner.invoke(cli.app, ["push", "app", "--file", "x", "-y"]).exit_code == 1
    assert calls == []


@pytest.fixture
def repo_dir(tmp_path):
    for folder in ("go/runtime/1.27", "nginx/1.30"):
        d = tmp_path / "repo" / "images" / folder
        d.mkdir(parents=True)
        (d / "Dockerfile").write_text("FROM x\n")
    return str(tmp_path / "repo")


def test_publish_all(calls, monkeypatch, repo_dir):
    monkeypatch.setattr(aws, "find_repository", lambda e, n: f"public.ecr.aws/abc/{n}")
    result = runner.invoke(cli.app, ["publish", repo_dir, "--namespace", "yo", "-y"])
    assert result.exit_code == 0, result.output
    assert [c[1] for c in calls if c[0] == "push"] == [
        "public.ecr.aws/abc/yo/go-runtime:1.27", "public.ecr.aws/abc/yo/nginx:1.30"]
    assert [c[1] for c in calls if c[0] == "catalog"] == ["yo/go-runtime", "yo/nginx"]


def test_publish_skips_only_the_image_with_secrets(calls, monkeypatch, repo_dir):
    def scan(image, severity, ignore_file):
        if "go-runtime" in image:
            raise PublisherError("secreto")
        return []

    monkeypatch.setattr(scanner, "scan", scan)
    result = runner.invoke(cli.app, ["publish", repo_dir, "--namespace", "", "-y"])
    assert result.exit_code == 1
    assert len([c for c in calls if c[0] == "push"]) == 1
    assert [c[1] for c in calls if c[0] == "catalog"] == ["nginx"]


def test_publish_dry_run_does_not_touch_aws(calls, monkeypatch, repo_dir):
    def forbidden(*a):
        raise AssertionError("no debe usar AWS")

    monkeypatch.setattr(aws, "get_identity", forbidden)
    monkeypatch.setattr(aws, "ecr_client", forbidden)
    result = runner.invoke(cli.app, ["publish", repo_dir, "--namespace", "yo", "--dry-run"])
    assert result.exit_code == 0, result.output
    assert {c[0] for c in calls} == {"build", "scan"}


def test_publish_warns_about_replaced_tags_and_can_be_cancelled(calls, monkeypatch, repo_dir):
    monkeypatch.setattr(aws, "tag_exists", lambda e, r, t: True)
    result = runner.invoke(cli.app, ["publish", repo_dir, "--namespace", "yo"], input="n\n")
    assert result.exit_code == 1
    assert "REEMPLAZA" in result.output
    assert calls == []


def test_namespace_is_asked_once(calls, monkeypatch, repo_dir):
    config.save("profile", "p")
    monkeypatch.setattr(cli, "is_interactive", lambda: True)
    args = ["publish", repo_dir, "--only", "nginx", "--dry-run"]
    assert runner.invoke(cli.app, args, input="yo\n").exit_code == 0
    assert runner.invoke(cli.app, args).exit_code == 0
    assert config.load() == {"profile": "p", "namespace": "yo"}
    assert calls[0] == calls[2] == ("build", "yo/nginx:1.30")


def test_publish_always_builds_fresh(calls, monkeypatch, repo_dir):
    fresh = []
    monkeypatch.setattr(docker, "build", lambda *a, **k: fresh.append(k.get("fresh")))
    result = runner.invoke(cli.app, ["publish", repo_dir, "--namespace", "yo", "-y"])
    assert result.exit_code == 0, result.output
    assert fresh == [True, True]


def test_push_rejected_platform_changes_nothing(calls, monkeypatch):
    def wrong_platform(image):
        raise PublisherError("es linux/arm64")

    monkeypatch.setattr(docker, "require_image", wrong_platform)
    assert runner.invoke(cli.app, ["push", "app", "-y"]).exit_code == 1
    assert calls == []


VULNERABLE = [scanner.Vulnerability("CVE-1", "tar", "7", "8", "HIGH"),
              scanner.Vulnerability("CVE-2", "promzard", "4", "", "HIGH")]


def test_vulnerable_images_are_published_and_reported(calls, monkeypatch, repo_dir, tmp_path):
    images = tmp_path / "repo" / "images"
    (images / "nginx" / "README.md").write_text("Hola", encoding="utf-8")
    (images / "nginx" / "1.31").mkdir()
    (images / "nginx" / "1.31" / "Dockerfile").write_text("FROM x\n")
    monkeypatch.setattr(scanner, "scan",
                        lambda i, s, f: VULNERABLE if i.endswith("1.30") else [])
    result = runner.invoke(cli.app, ["publish", repo_dir, "--namespace", "", "-y"])
    assert result.exit_code == 0, result.output
    assert len([c for c in calls if c[0] == "push"]) == 3
    assert "1 con corrección, 1 sin corrección" in result.output
    # La ficha es una por repositorio: la última no debe borrar la versión anterior
    about = [c[2] for c in calls if c[0] == "catalog"][-1]["aboutText"]
    assert about.startswith("Hola")
    assert "### 1.30" in about and "### 1.31" in about and "CVE-2" in about


def test_push_publishes_vulnerable_image(calls, monkeypatch):
    monkeypatch.setattr(scanner, "scan", lambda i, s: VULNERABLE)
    result = runner.invoke(cli.app, ["push", "app:1", "-y"])
    assert result.exit_code == 0, result.output
    assert "CVE-1" in result.output
    assert calls[-1] == ("push", f"{URI}:1")

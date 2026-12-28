import json
import subprocess

import pytest

from ecr_publisher import scanner
from ecr_publisher.errors import PublisherError


def vuln(id, package="tar", fixed=None):
    data = {"VulnerabilityID": id, "PkgName": package, "InstalledVersion": "7", "Severity": "HIGH"}
    return data | ({"FixedVersion": fixed} if fixed else {})


@pytest.fixture
def trivy(monkeypatch):
    """Simula Trivy: permite fijar su salida y ver los argumentos recibidos."""
    class Fake:
        code, stdout, args = 0, "{}", None

        def run(self, args, **kwargs):
            self.args = args
            return subprocess.CompletedProcess(args, self.code, self.stdout)

    fake = Fake()
    monkeypatch.setattr(subprocess, "run", fake.run)
    return fake


@pytest.mark.parametrize("code, stdout, message", [
    (1, "", "no pudo completar"),
    (0, "no es json", "no se pudo leer"),
])
def test_broken_scan_blocks(trivy, code, stdout, message):
    trivy.code, trivy.stdout = code, stdout
    with pytest.raises(PublisherError, match=message):
        scanner.scan("app:1", "HIGH")


def test_secrets_block_without_showing_their_value(trivy):
    trivy.stdout = json.dumps({"Results": [{"Target": "/app/.env", "Secrets": [
        {"Title": "AWS Access Key", "Match": "AKIA123"}]}]})
    with pytest.raises(PublisherError, match="/app/.env") as error:
        scanner.scan("app:1", "HIGH")
    assert "AKIA123" not in str(error.value)


def test_vulnerabilities_are_returned_once(trivy):
    trivy.stdout = json.dumps({"Results": [
        {"Target": "a", "Vulnerabilities": [vuln("CVE-2", fixed="8"), vuln("CVE-1", fixed="9")]},
        {"Target": "b", "Vulnerabilities": [vuln("CVE-2", fixed="8"), vuln("CVE-3", "promzard")]},
        {"Target": "c", "Vulnerabilities": None},
    ]})
    found = scanner.scan("app:1", "HIGH")
    assert [v.id for v in found] == ["CVE-3", "CVE-1", "CVE-2"]
    assert scanner.summary(found) == "vulnerabilidades: 3 (2 con corrección, 1 sin corrección)"
    assert scanner.by_package(found) == [
        ("promzard 7", "HIGH", "sin corrección", ["CVE-3"]),
        ("tar 7", "HIGH", "8, 9", ["CVE-1", "CVE-2"]),
    ]


def test_image_without_results(trivy):
    assert scanner.scan("app:1", "HIGH") == []


def test_unscanned_is_not_reported_as_clean():
    assert "sin escanear" in scanner.to_markdown("1", "HIGH", None)
    assert "sin vulnerabilidades" in scanner.to_markdown("1", "HIGH", [])


def test_ignore_file_is_used_only_if_it_exists(trivy, tmp_path):
    file = tmp_path / ".trivyignore"
    scanner.scan("app:1", "HIGH", file)
    assert "--ignorefile" not in trivy.args
    file.write_text("CVE-1")
    scanner.scan("app:1", "HIGH", file)
    assert str(file) in trivy.args

import subprocess

import pytest

from ecr_publisher import scanner
from ecr_publisher.errors import PublisherError


@pytest.mark.parametrize("code, message", [
    (scanner.FOUND, "encontró problemas"),
    (1, "no pudo completar"),  # un escaneo roto tampoco permite publicar
])
def test_failures(monkeypatch, code, message):
    monkeypatch.setattr(subprocess, "run", lambda a: subprocess.CompletedProcess(a, code))
    with pytest.raises(PublisherError, match=message):
        scanner.scan("app:1", "HIGH")


def test_ignore_file_is_used_only_if_it_exists(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(subprocess, "run",
                        lambda a: seen.append(a) or subprocess.CompletedProcess(a, 0))
    file = tmp_path / ".trivyignore"
    scanner.scan("app:1", "HIGH", file)
    file.write_text("CVE-1")
    scanner.scan("app:1", "HIGH", file)
    assert "--ignorefile" not in seen[0]
    assert str(file) in seen[1]

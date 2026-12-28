import re

import pytest
import typer
from typer.testing import CliRunner

from ecr_publisher import cli, spanish

runner = CliRunner()
ENGLISH = re.compile(
    r"\b(usage|options|arguments?|commands?|show|install|this|required|default|missing|"
    r"such|invalid|try|does|requires|unexpected|directory|dir|path|image|str|bool|list|is|aborted|error: invalid)\b", re.I)


def english_in(output):
    # Opciones como --install-completion y archivos como USAGE.md no se traducen
    return ENGLISH.findall(re.sub(r"--[\w-]+|\w+\.md", "", output))


@pytest.mark.parametrize("args", [
    [], ["--help"], ["push", "--help"], ["publish", "--help"], ["configure", "--help"],
])
def test_help_is_in_spanish(args):
    output = runner.invoke(cli.app, args).output
    assert "Uso:" in output
    assert english_in(output) == []


@pytest.mark.parametrize("args, expected", [
    (["push"], "Falta el argumento"),
    (["nada"], "No existe el comando"),
    (["push", "app", "--nada"], "No existe la opción"),
    (["push", "app", "--profil", "x"], "Opciones parecidas"),
    (["push", "app", "--tag"], "necesita un valor"),
    (["push", "app", "--yes=1"], "no lleva valor"),
    (["push", "app", "otra"], "Sobran argumentos"),
    (["publish", "no-existe"], "no existe la carpeta"),
    (["publish", "pyproject.toml"], "es un archivo"),
])
def test_usage_errors_are_in_spanish(args, expected):
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 2
    assert expected in " ".join(result.output.replace("│", " ").split())
    assert english_in(result.output) == []


@pytest.mark.parametrize("answer, accepted", [
    ("s\n", True), ("SÍ\n", True), ("y\n", True), ("quizás\ns\n", True),
    ("n\n", False), ("\n", False), ("", False),
])
def test_confirm(answer, accepted):
    app = typer.Typer()

    @app.command()
    def ask():
        spanish.confirm("¿Continuar?")
        typer.echo("ACEPTADO")

    result = runner.invoke(app, input=answer)
    assert ("ACEPTADO" in result.output) is accepted
    assert result.exit_code == (0 if accepted else 1)

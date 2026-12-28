"""Traduce los textos de Typer, que solo vienen en inglés.

Si una versión nueva de Typer cambia un texto, se verá en inglés, sin fallar.
"""

from __future__ import annotations

import re

import typer
from typer import rich_utils
from typer.core import TyperCommand, TyperGroup

# Clase base de los errores de uso; Typer no la expone directamente
UsageError = typer.BadParameter.__bases__[0]

PANELS = {
    "ARGUMENTS_PANEL_TITLE": "Argumentos",
    "OPTIONS_PANEL_TITLE": "Opciones",
    "COMMANDS_PANEL_TITLE": "Comandos",
    "ERRORS_PANEL_TITLE": "Error",
    "ABORTED_TEXT": "Cancelado.",
    "DEFAULT_STRING": "[por defecto: {}]",
    "REQUIRED_LONG_STRING": "[obligatorio]",
    "RICH_HELP": "Usa [blue]'{command_path} {help_option}'[/] para ver la ayuda.",
}
for name, text in PANELS.items():
    setattr(rich_utils, name, text)

OPTIONS = {
    "help": "Muestra esta ayuda y sale.",
    "install_completion": "Instala el autocompletado en la terminal actual.",
    "show_completion": "Muestra el script de autocompletado, para copiarlo o adaptarlo.",
}

USAGE = (("Usage: ", "Uso: "), ("[OPTIONS]", "[OPCIONES]"), ("COMMAND [ARGS]", "COMANDO [ARGS]"))

ERRORS = [(re.compile(pattern), text) for pattern, text in (
    (r"^Missing argument (.+)\.$", r"Falta el argumento \1."),
    (r"^Missing option (.+)\.$", r"Falta la opción \1."),
    (r"^Missing command\.$", "Falta el comando."),
    (r"^No such command (.+)\.$", r"No existe el comando \1."),
    (r"^No such option: (\S+)", r"No existe la opción: \1"),
    (r"\(Possible options: (.+)\)$", r"(Opciones parecidas: \1)"),
    (r"^Option (.+) requires an argument\.?$", r"La opción \1 necesita un valor."),
    (r"^Option (.+) does not take a value\.$", r"La opción \1 no lleva valor."),
    (r"^Got unexpected extra arguments?(?:\(s\))? \((.+)\)$", r"Sobran argumentos: \1"),
    (r"^Invalid value for (.+?): ", r"Valor inválido para \1: "),
    (r"(?:[Dd]irectory|[Dd]ir|[Pp]ath|[Ff]ile) ('.+') does not exist\.$", r"no existe la carpeta \1."),
    (r"(?:[Dd]irectory|[Dd]ir|[Pp]ath) ('.+') is a file\.$", r"\1 es un archivo, no una carpeta."),
)]


def translate_error(message: str) -> str:
    for pattern, text in ERRORS:
        message = pattern.sub(text, message)
    return message


class Spanish:
    def get_usage(self, ctx):
        usage = super().get_usage(ctx)
        for english, spanish in USAGE:
            usage = usage.replace(english, spanish)
        return usage

    def get_params(self, ctx):
        params = super().get_params(ctx)
        for param in params:
            if param.name in OPTIONS:
                param.help = OPTIONS[param.name]
            if param.param_type_name == "option" and param.metavar is None:
                param.metavar = "" if getattr(param, "is_flag", False) else "<texto>"
            if param.param_type_name == "argument":
                # Oculta el tipo ("<str>"): el nombre y la ayuda ya lo explican
                param.display_type_rich = lambda ctx: None
        return params

    def make_context(self, *args, **kwargs):
        return self._translated(super().make_context, *args, **kwargs)

    def invoke(self, ctx):
        return self._translated(super().invoke, ctx)

    @staticmethod
    def _translated(call, *args, **kwargs):
        try:
            return call(*args, **kwargs)
        except UsageError as e:
            message = translate_error(e.format_message())
            e.format_message = lambda: message
            raise


class Command(Spanish, TyperCommand):
    pass


class Group(Spanish, TyperGroup):
    pass


def confirm(question: str) -> None:
    """Pregunta sí o no, y cancela si la respuesta es no."""
    while True:
        answer = typer.prompt(f"{question} [s/N]", default="n", show_default=False)
        answer = answer.strip().lower()
        if answer in ("s", "si", "sí", "y", "yes"):
            return
        if answer in ("n", "no"):
            raise typer.Abort()
        typer.echo("Responde s o n.")

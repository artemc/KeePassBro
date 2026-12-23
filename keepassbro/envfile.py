"""Read KeePass references from a ``.env`` file."""

import re


REFERENCE_PREFIX = "keepassbro://"
_MAX_FILE_BYTES = 1024 * 1024
_ASSIGNMENT_RE = re.compile(r"(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*=")
_QUOTED_RE = re.compile(
    r"[ \t]*(?:\"((?:[^\"\\]|\\.)*)\"|'([^']*)'|`([^`]*)`)[ \t]*(?:#[^\n]*)?(?=\n|\Z)",
    re.DOTALL,
)
_ESCAPE_RE = re.compile(r"\\(.)", re.DOTALL)
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}


class EnvFileError(ValueError):
    """The file cannot be used; the message never has its content."""


def strip_prefix(value):
    """Return the reference without ``keepassbro://`` if it starts with that."""
    return value.removeprefix(REFERENCE_PREFIX)


def _unescape(match):
    return _ESCAPES.get(match.group(1), match.group(0))


def _assignments(text):
    """Yield ``(name, value, line number)`` for each assignment."""
    position = 0
    counted = 0
    line_number = 1
    while position < len(text):
        line_number += text.count("\n", counted, position)
        counted = position
        line_end = text.find("\n", position)
        if line_end < 0:
            line_end = len(text)
        line = text[position:line_end]
        if not line.strip() or line.lstrip().startswith("#"):
            position = line_end + 1
            continue
        start = position + len(line) - len(line.lstrip())
        assignment = _ASSIGNMENT_RE.match(text, start, line_end)
        if assignment is None:
            raise EnvFileError(f"line {line_number} is not NAME=VALUE")
        value = text[assignment.end() : line_end]
        if value.lstrip()[:1] in ('"', "'", "`"):
            # A quoted value may take several lines.
            quoted = _QUOTED_RE.match(text, assignment.end())
            if quoted is None:
                raise EnvFileError(f"line {line_number} has a wrong quoted value")
            double, single, backtick = quoted.groups()
            if double is not None:
                value = _ESCAPE_RE.sub(_unescape, double)
            else:
                value = single if single is not None else backtick
            position = quoted.end() + 1
        else:
            value = re.split(r"[ \t]#", value, maxsplit=1)[0].strip()
            position = line_end + 1
        yield assignment.group(1), value, line_number


def parse(text):
    """Split the text of a ``.env`` file into references and other variables.

    Returns two dicts, name to KeePass reference (without ``keepassbro://``) and
    name to literal value. A name defined twice is an error if one of the
    definitions is a reference: which one counts would be a guess.
    """
    references = {}
    literals = {}
    for name, value, line_number in _assignments(text.replace("\r\n", "\n")):
        is_reference = value.startswith(REFERENCE_PREFIX)
        if name in references or (is_reference and name in literals):
            raise EnvFileError(f"line {line_number} defines {name} again")
        if not is_reference and value.lower().startswith("keepassbro:"):
            raise EnvFileError(
                f"line {line_number}: {name} must be {REFERENCE_PREFIX}ENTRY/PATH/FIELD"
            )
        if not is_reference:
            literals[name] = value
            continue
        reference = strip_prefix(value)
        entry, _, field = reference.rpartition("/")
        if not entry or not field or "\0" in reference:
            raise EnvFileError(
                f"line {line_number}: {name} must be {REFERENCE_PREFIX}ENTRY/PATH/FIELD"
            )
        references[name] = reference
    return references, literals


def read(path):
    """Read and ``parse`` the file at ``path``."""
    try:
        with open(path, "rb") as source:
            data = source.read(_MAX_FILE_BYTES + 1)
    except OSError as error:
        raise EnvFileError(error.strerror or "cannot be read") from None
    if len(data) > _MAX_FILE_BYTES:
        raise EnvFileError("the file is over 1 MiB")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise EnvFileError("the file is not UTF-8 text") from None
    return parse(text)

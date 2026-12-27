"""Find the script file a command runs and take a snapshot of its content.

Recognized are an executable with a shebang line and the file argument of a
common interpreter. Files that the script itself loads are not covered, nor is
a script behind a wrapper such as ``env``, ``sudo`` or ``timeout``.
"""

import hashlib
import os
import re
import stat
import time

MAX_SCRIPT_BYTES = 1024 * 1024
_READ_BYTES = 64 * 1024
_MAX_LINKS = 40
# The kernel reads 256 bytes of a shebang line and cuts the rest.
_MAX_SHEBANG_BYTES = 255
_SYSTEM_DIRECTORIES = frozenset(
    ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
)

_FAMILIES = (
    ("shell", re.compile(r"(?:ba|da)?sh\Z")),
    ("python", re.compile(r"python(?:\d[\w.-]*)?\Z")),
    ("perl", re.compile(r"perl(?:\d[\w.-]*)?\Z")),
    ("node", re.compile(r"node(?:js|\d[\w.-]*)?\Z")),
    ("ruby", re.compile(r"ruby(?:\d[\w.-]*)?\Z")),
    # Their options are not parsed, so the script is never known.
    ("other", re.compile(r"(?:busybox|ash|ksh|mksh|rbash|zsh|lua|php|tclsh)[\w.-]*\Z")),
    ("other", re.compile(r"(?:make|gmake|[gmn]?awk|original-awk|expect)[\d.]*\Z")),
)
# Options known to load no other code: letters without a value, letters with a
# value, long options. After any other option the script counts as unknown, so
# a missing entry costs the owner a 15-minute grant and never hides code.
_OPTIONS = {
    "shell": (
        "abefhkmnptuvxBCEHPT",
        "oO",
        {"--norc", "--noprofile", "--posix", "--verbose"},
    ),
    "python": ("bBdEIOPqRsSuvx", "WX", set()),
    # Not -n, -p or -a: with them perl starts programs named by arguments.
    "perl": ("cstTuUwWX", "", set()),
    "node": (
        "",
        "",
        {"--trace-warnings", "--no-warnings", "--enable-source-maps"},
    ),
    "ruby": ("svwU", "", set()),
}
# With these variables an interpreter can find more code before the script or in
# place of it, for example packages in the user's home. The names in _SAFE_NAMES
# only look alike.
_CODE_VARIABLES = re.compile(r"HOME\Z|XDG_|GEM_|BUNDLE_|NODE_|PERL|PYTHON|RUBY")
_SAFE_NAMES = frozenset(("NODE_ENV", "NODE_AUTH_TOKEN", "GEM_HOST_API_KEY"))
# Other -X values can load code: pycache_prefix names a directory of modules.
_PYTHON_X_VALUES = frozenset(("dev", "importtime", "utf8", "utf8=0", "utf8=1"))


class Script:
    """Content of one script file, read once."""

    def __init__(self, path, content, info):
        self.path = path
        self.content = content
        self.digest = hashlib.sha256(content).hexdigest()
        # The change time counts too: a program can set only the first one.
        self.changed_at = max(info.st_mtime, info.st_ctime)
        directory = os.path.dirname(path)
        # The broker runs as the same user as the agent; an owner can chmod.
        self.writable = (
            info.st_uid == os.geteuid()
            or os.access(path, os.W_OK)
            or os.access(directory, os.W_OK)
            or os.stat(directory).st_uid == os.geteuid()
        )

    @property
    def key(self):
        """What a grant and the check before the run compare."""
        return self.path, self.digest

    def age(self):
        return max(time.time() - self.changed_at, 0)


def _resolve(path):
    """Resolve symlinks like ``realpath``, but refuse a way through /proc or /dev.

    There one path can mean another file for the broker than for the command,
    for example ``/proc/self/cwd/x.sh``.
    """
    pending = path.split("/")[::-1]
    current = "/"
    links = 0
    while pending:
        part = pending.pop()
        if part in ("", "."):
            continue
        if part == "..":
            current = os.path.dirname(current)
            continue
        current = os.path.join(current, part)
        if current in ("/proc", "/dev"):
            raise ValueError("path depends on the process")
        if stat.S_ISLNK(os.lstat(current).st_mode):
            links += 1
            if links > _MAX_LINKS:
                raise ValueError("too many symbolic links")
            target = os.readlink(current)
            current = "/" if target.startswith("/") else os.path.dirname(current)
            pending += target.split("/")[::-1]
    return current


def _read(path, only_shebang=False):
    """Return a ``Script`` with the content of a resolved path.

    With ``only_shebang`` a file without a shebang line gives None. Raises
    ``OSError`` if the file cannot be read and ``ValueError`` if it is not
    regular or over the size limit.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not a regular file")
        content = bytearray()
        if only_shebang:
            content += os.read(fd, 2)
            if content != b"#!":
                return None
        while chunk := os.read(fd, _READ_BYTES):
            content += chunk
            if len(content) > MAX_SCRIPT_BYTES:
                raise ValueError("script is too large")
    finally:
        os.close(fd)
    return Script(path, bytes(content), info)


def _script_argument(family, arguments):
    """Return the script argument of an interpreter and its option letters.

    The argument is None if it is unknown which code would run.
    """
    unknown = None, set()
    if family not in _OPTIONS:
        return unknown
    plain, valued, long_options = _OPTIONS[family]
    signs = "-+" if family == "shell" else "-"
    seen = set()
    remaining = list(arguments)
    while remaining and remaining[0] and remaining[0][0] in signs:
        argument = remaining.pop(0)
        if argument == "--":
            break
        if argument in long_options:
            continue
        letters = argument[1:]
        if not letters:
            return unknown
        for position, letter in enumerate(letters):
            if letter in valued:
                value = letters[position + 1 :] if family != "shell" else ""
                if not value:
                    if not remaining:
                        return unknown
                    value = remaining.pop(0)
                if letter == "X" and value not in _PYTHON_X_VALUES:
                    return unknown
                if family != "shell":
                    break
            elif letter in plain:
                seen.add(letter)
            else:
                return unknown
    if not remaining or not remaining[0]:
        return unknown
    argument = remaining[0]
    if family == "node" and (
        # The debugger command; and node cuts "link/.." without following it.
        argument == "inspect" or ".." in argument.split("/")
    ):
        return unknown
    return argument, seen


def _family(*names):
    for name in names:
        for family, pattern in _FAMILIES:
            if pattern.match(os.path.basename(name)):
                return family
    return None


def _in_system_directory(path):
    """True for a name on the fixed PATH, not reached through another link.

    Elsewhere files beside the interpreter, such as ``pyvenv.cfg``, can make
    it load more code, even when it is a link to the system one.
    """
    return "/" not in path or (
        os.path.dirname(path) in _SYSTEM_DIRECTORIES and "//" not in path
    )


def _shebang_family(script):
    """Return the interpreter family and option letters of the shebang line.

    The family is None unless the line starts a known interpreter on this
    file only.
    """
    unknown = None, set()
    line, newline, _rest = script.content[:_MAX_SHEBANG_BYTES].partition(b"\n")
    if not newline:
        return unknown
    try:
        parts = line[2:].decode("ascii").strip(" \t").split(None, 1)
    except UnicodeDecodeError:
        return unknown
    if not parts or "/" not in parts[0] or not _in_system_directory(parts[0]):
        return unknown
    interpreter, *options = parts
    if os.path.basename(interpreter) == "env":
        if len(options) != 1 or not re.fullmatch(r"[a-z][\w.]*", options[0]):
            return unknown
        interpreter, options = options[0], []
    family = _family(interpreter)
    if family is None:
        return unknown
    # The kernel passes everything after the interpreter as one argument.
    argument, letters = _script_argument(family, [*options, script.path])
    return (family, letters) if argument == script.path else unknown


def _grant_allowed(family, letters, script, names):
    """True if ``family`` started on ``script`` runs no other code by itself."""
    risky = {
        name
        for name in names
        if _CODE_VARIABLES.match(name) and name not in _SAFE_NAMES
    }
    if family == "python" and letters & {"I", "s"}:
        # HOME matters to Python only for the user's site-packages.
        risky.discard("HOME")
    if risky and family != "shell":
        return False
    if family in {"perl", "ruby"}:
        # They obey a "#!" line themselves, even one that is not the first or
        # does not start the file, and even to start another program. Allow
        # only their own harmless line at the very start.
        text = script.content
        if text.startswith(b"#!"):
            if _shebang_family(script)[0] != family:
                return False
            text = text[2:]
        return b"#!" not in text and b"\0" not in text
    return family is not None


def identify(argv, executable, cwd, names=()):
    """Return ``(script, grant_allowed)`` for a command.

    ``script`` is a ``Script`` or None. ``grant_allowed`` is False when an
    interpreter may run code outside that file, for example ``sh -c`` or an
    unknown option: a grant is bound to the script content, so it would not
    notice a change of the other code. ``executable`` is a resolved path,
    ``names`` are all variable names chosen by the agent, secrets included.
    """
    try:
        script = _read(executable, only_shebang=True)
    except (OSError, ValueError):
        # The kernel obeys a shebang line even in a file nobody can read.
        return None, False
    if script is not None:
        family, letters = _shebang_family(script)
        return script, _grant_allowed(family, letters, script, names)
    family = _family(executable, argv[0])
    if family is None:
        return None, True
    argument, letters = _script_argument(family, argv[1:])
    if argument is None:
        return None, False
    try:
        script = _read(_resolve(os.path.join(cwd, argument)))
    except (OSError, ValueError):
        return None, False
    # A leading "-" starts a login shell, which reads its profile files.
    allowed = _in_system_directory(argv[0]) and not argv[0].startswith("-")
    return script, allowed and _grant_allowed(family, letters, script, names)

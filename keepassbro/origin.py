"""Which agent asks, and from which project and branch.

This is a hint for the owner, not a check: any program of the same user can
choose its name, its directory and the contents of ``.git``. Git itself is not
run, because the configuration of a repository can make it start programs.
"""

import os
import re
import stat


_AGENTS = {
    "claude": "Claude",
    "codex": "Codex",
    "gemini": "Gemini",
    "agy": "Antigravity",
    "antigravity": "Antigravity",
}
_INTERPRETERS = {"node", "nodejs", "bun"}
_MAX_ANCESTORS = 32
_MAX_FILE_BYTES = 4096


def _process(pid):
    """Return the names a process goes by and its parent PID."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as source:
            head, tail = source.read().rsplit(b")", 1)
        with open(f"/proc/{pid}/cmdline", "rb") as source:
            argv = source.read(_MAX_FILE_BYTES).split(b"\0")
        parent = int(tail.split()[1])
    except (OSError, IndexError, ValueError):
        return [], 0
    names = [os.path.basename(os.fsdecode(part)) for part in argv[:2]]
    if names and names[0] not in _INTERPRETERS:
        names = names[:1]
    comm = os.fsdecode(head.split(b"(", 1)[-1])
    names = [name.removesuffix(".js") for name in (comm, *names)]
    return names, parent


def agent_name(pid):
    """Return the name of the closest known agent above ``pid``, or None."""
    _, pid = _process(pid)
    for _ in range(_MAX_ANCESTORS):
        if pid <= 1:
            return None
        names, parent = _process(pid)
        for name in names:
            if name in _AGENTS:
                return _AGENTS[name]
        pid = parent
    return None


def _read(path):
    """Return the text of a small regular file, or None; never blocks on a FIFO."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
    except (OSError, ValueError):
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.fsdecode(os.read(fd, _MAX_FILE_BYTES)).strip()
    except OSError:
        return None
    finally:
        os.close(fd)


def _repository(top):
    """Return (project, branch) if ``top`` is the root of a work tree."""
    git_dir = os.path.join(top, ".git")
    project = os.path.basename(top)
    if not os.path.isdir(git_dir):
        link = _read(git_dir)
        if link is None or not link.startswith("gitdir:"):
            return None
        git_dir = os.path.normpath(os.path.join(top, link[len("gitdir:") :].strip()))
        common = _read(os.path.join(git_dir, "commondir"))
        if common:
            # A linked worktree: name the project, not the worktree directory.
            common = os.path.normpath(os.path.join(git_dir, common))
            name = os.path.basename(common)
            if name == ".git":
                name = os.path.basename(os.path.dirname(common))
            project = name.removesuffix(".git") or project
    head = _read(os.path.join(git_dir, "HEAD"))
    if head is None:
        return None
    if head.startswith("ref: refs/heads/"):
        return project, head[len("ref: refs/heads/") :]
    if re.fullmatch(r"[0-9a-f]{40,64}", head):
        return project, head[:7]  # No branch: a commit is checked out.
    return project, None


def place(cwd):
    """Return ``project/branch`` for ``cwd``, or the directory outside Git."""
    cwd = os.path.realpath(cwd)
    top = cwd
    while True:
        found = _repository(top)
        if found is not None:
            return "/".join(part for part in found if part)
        parent = os.path.dirname(top)
        if parent == top:
            break
        top = parent
    home = os.path.expanduser("~")
    if cwd == home or cwd.startswith(home + "/"):
        return "~" + cwd[len(home) :]
    return cwd

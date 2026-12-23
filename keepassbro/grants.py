"""Time-limited grants for exact fields, command, cwd, and executable."""
import threading
import time


class Grants:
    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._grants = []
        self._lock = threading.Lock()

    def add(
        self,
        fields: frozenset,
        argv: tuple,
        cwd,
        exe,
        ttl,
        exe_identity=None,
        pass_env=None,
    ):
        fields = frozenset(fields)
        argv = tuple(argv)
        pass_env = tuple(sorted((pass_env or {}).items()))
        with self._lock:
            expires_at = self._clock() + ttl
            self._grants.append(
                (fields, argv, cwd, exe, exe_identity, pass_env, expires_at)
            )

    def check(
        self,
        fields: frozenset,
        argv: tuple,
        cwd,
        exe,
        exe_identity=None,
        pass_env=None,
    ) -> bool:
        fields = frozenset(fields)
        argv = tuple(argv)
        pass_env = tuple(sorted((pass_env or {}).items()))
        with self._lock:
            now = self._clock()
            self._grants = [
                grant for grant in self._grants if grant[6] > now
            ]
            return any(
                grant_fields == fields
                and grant_argv == argv
                and grant_cwd == cwd
                and grant_exe == exe
                and grant_identity == exe_identity
                and grant_pass_env == pass_env
                for (
                    grant_fields,
                    grant_argv,
                    grant_cwd,
                    grant_exe,
                    grant_identity,
                    grant_pass_env,
                    _,
                ) in self._grants
            )

    def active(self):
        """Return ``(fields, argv, seconds_left)`` for unexpired grants."""
        with self._lock:
            now = self._clock()
            self._grants = [
                grant for grant in self._grants if grant[6] > now
            ]
            return [
                (grant[0], grant[1], grant[6] - now) for grant in self._grants
            ]

    def clear(self):
        """Revoke every grant and return how many were active."""
        with self._lock:
            now = self._clock()
            count = sum(1 for grant in self._grants if grant[6] > now)
            self._grants = []
            return count

# SPDX-License-Identifier: Apache-2.0
"""An atomic, locked, versioned key/value state file.

Guarantees
  * **Atomic replace.**  Every write goes to a temp file in the same directory, is flushed and
    ``fsync``-ed, then ``os.replace``-d over the target (and the directory is fsync-ed).  A
    reader, or the next start after ``kill -9`` mid-write, sees either the whole old file or the
    whole new one, never a torn mix.  Orphaned temp files of dead writers are swept.
  * **Locking.**  A sidecar ``<name>.lock`` is held with ``flock`` around every read-modify-write,
    so two processes updating different keys never lose each other's update.
  * **Schema version.**  The file is ``{"schema_version": N, "data": {...}}``.  Older versions
    are upgraded through the ``migrations`` mapping; a file from a *newer* writer raises
    :class:`StateVersionError` rather than being guessed at.
  * **Corrupt file quarantine.**  Unparseable content is renamed to ``<name>.corrupt-<stamp>``
    and the store starts empty, so one bad file cannot crash a scheduled check forever.  Each
    quarantine is logged (logger ``homelabnext.state``, WARNING) with the reason.  Only decode
    and shape errors quarantine; anything else (permissions, I/O) raises.  A store that would
    rather stop than start empty passes ``quarantine=False`` and gets a :class:`StateCorruptError`
    instead (the file is left in place for the operator).
  * **Pre-store formats.**  A file a module wrote before it moved onto this library is read
    through ``legacy``: a function that recognises the old document and returns its data (as
    schema version 1, so ``migrations`` still apply), or ``None`` when it does not recognise it.
    The next write rewrites the file in the current format.
  * **Permissions.**  A replaced file keeps the mode of the file it replaces; a new file is
    created ``0600`` (state often holds tokens or cursors that are nobody else's business).

``.json`` is the default; ``.yml``/``.yaml`` use PyYAML (imported lazily).

The two primitives underneath are public for any other writer of a file several processes may
touch: :func:`file_lock` (the ``flock`` on a sidecar lock file) and :func:`atomic_write_text`
(temp file, ``fsync``, then ``os.replace``, or with ``exclusive=True`` a hard link that fails when
the name exists, so a create never overwrites).
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

try:  # POSIX only; the fallback keeps the library importable elsewhere (no cross-process lock)
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

SCHEMA_VERSION = 1
NEW_FILE_MODE = 0o600
log = logging.getLogger("homelabnext.state")
_MISSING = object()
_TMP_RE = re.compile(r"^\.(?P<name>.+)\.(?P<pid>\d+)\.[0-9a-f]+\.tmp$")


class StateError(Exception):
    """Base class for state-file problems."""


class StateVersionError(StateError):
    """The file was written by a newer schema version than this code understands."""


class StateLockBusy(StateError):
    """The store's lock stayed held past ``lock_timeout``; nothing was read or written."""


class StateCorruptError(StateError):
    """The file is unusable and the store was built with ``quarantine=False``."""


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def quarantined_files(path: str | os.PathLike) -> list[Path]:
    """Quarantined copies of ``path`` (oldest first)."""
    p = Path(path)
    return sorted(p.parent.glob(p.name + ".corrupt-*"))


@contextlib.contextmanager
def file_lock(lock_path: str | os.PathLike, *, timeout: float | None = None) -> Iterator[None]:
    """Hold an exclusive ``flock`` on ``lock_path`` (created if missing) for the ``with`` body.

    With ``timeout`` (seconds), the lock is taken without blocking and retried until it has
    passed, then :class:`StateLockBusy` is raised: a process holding the lock forever gets a
    refusal, not a hang.  Without, it blocks until the lock is free."""
    with open(lock_path, "a+b") as fh:
        if fcntl is not None:
            if timeout is None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            else:
                _bounded_flock(fh.fileno(), lock_path, timeout)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@contextlib.contextmanager
def directory_lock(directory: str | os.PathLike, *, timeout: float) -> Iterator[None]:
    """Hold an exclusive ``flock`` on ``directory`` itself for the ``with`` body: no lock file,
    so writers under different users need nothing made for them.  :class:`StateLockBusy` after
    ``timeout`` seconds."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if fcntl is not None:
            _bounded_flock(fd, directory, timeout)
        yield
    finally:
        os.close(fd)  # which releases the lock


def _bounded_flock(fd: int, lock_path: str | os.PathLike, timeout: float) -> None:
    step = 0.05
    waited = 0.0
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if waited >= timeout:
                raise StateLockBusy(
                    f"{lock_path} is locked by another process for more than {timeout:.1f}s; "
                    "nothing was done"
                ) from None
            time.sleep(step)
            waited += step


def _fsync_dir(d: Path) -> None:
    try:
        fd = os.open(d, os.O_RDONLY)
    except OSError:  # pragma: no cover - platforms that cannot open a directory
        return
    try:
        os.fsync(fd)
    except OSError:  # pragma: no cover
        pass
    finally:
        os.close(fd)


def atomic_write_text(
    path: str | os.PathLike,
    text: str,
    *,
    exclusive: bool = False,
    mode: int | None = None,
    new_file_mode: int = NEW_FILE_MODE,
    gid: int | None = None,
) -> Path:
    """Write ``text`` to ``path`` so a reader sees the whole old file or the whole new one.

    The bytes go to ``.<name>.<pid>.<random>.tmp`` beside the target, are ``fsync``-ed, then
    replace the target (``os.replace``).  With ``exclusive=True`` the temp file is hard-linked to
    the target instead, which fails with :class:`FileExistsError` when the name already exists:
    an exclusive create that never overwrites and never leaves a partial file under the name.
    ``mode`` defaults to the replaced file's mode, else ``new_file_mode`` (``0600``); the mode is set
    on the temp file before the rename, so the name never shows another mode.  ``gid`` is set on
    it there too.
    """
    p = Path(path)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.{os.urandom(4).hex()}.tmp")
    if mode is None:
        try:
            mode = p.stat().st_mode & 0o7777
        except FileNotFoundError:
            mode = new_file_mode
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, NEW_FILE_MODE)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            # asked only when it differs: a sandbox may refuse the call itself
            if gid is not None and os.fstat(fh.fileno()).st_gid != gid:
                os.fchown(fh.fileno(), -1, gid)
            if hasattr(os, "fchmod"):
                os.fchmod(fh.fileno(), mode)  # not subject to the umask
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        if exclusive:
            os.link(tmp, p)  # fails if the name exists: never an overwrite
        else:
            os.replace(tmp, p)
    finally:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()  # after a replace it is already gone; after a link it is the 2nd name
    _fsync_dir(p.parent)
    return p


class StateStore:
    """Dict-like persistent store.  Values must be JSON-serialisable."""

    def __init__(
        self,
        path: str | os.PathLike,
        *,
        schema_version: int = SCHEMA_VERSION,
        migrations: Mapping[int, Callable[[dict[str, Any]], dict[str, Any]]] | None = None,
        clock: Callable[[], float] = time.time,
        quarantine: bool = True,
        legacy: Callable[[Any], dict[str, Any] | None] | None = None,
        lock_timeout: float | None = None,
        read_only: bool = False,
        new_file_mode: int = NEW_FILE_MODE,
    ):
        self.path = Path(path)
        #: a reader that never writes: no directory creation, no lock sidecar, no quarantine
        #: rename, and the mutating methods raise.  Lock-free reads are correct because every
        #: write is a temp file + fsync + ``os.replace`` (:func:`atomic_write_text`): a reader
        #: sees the whole old file or the whole new one.  A corrupt file raises
        #: :class:`StateCorruptError` (it is left in place) instead of being quarantined.
        self.read_only = read_only
        #: the mode of a file this store creates (an existing file keeps its own); default 0600
        self.new_file_mode = new_file_mode
        if read_only:
            quarantine = False
        #: seconds to wait for the lock before :class:`StateLockBusy` (None: block)
        self.lock_timeout = lock_timeout
        self.schema_version = schema_version
        # migrations[n] upgrades data from version n to n + 1
        self.migrations = dict(migrations or {})
        self.clock = clock
        self.quarantine = quarantine
        self.legacy = legacy
        if not read_only:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock_path = self.path.with_name(self.path.name + ".lock")

    # ---------------------------------------------------------------- public API
    def get(self, key: str, default: Any = None) -> Any:
        with self._locked():
            return self._load().get(key, default)

    def put(self, key: str, value: Any) -> None:
        self._require_writable()
        with self._locked():
            data = self._load()
            data[key] = value
            self._write(data)

    def delete(self, key: str) -> bool:
        self._require_writable()
        with self._locked():
            data = self._load()
            if key not in data:
                return False
            del data[key]
            self._write(data)
            return True

    def rewrite(self, fn: Callable[[dict[str, Any]], bool]) -> None:
        """Atomic read-modify-write of the whole map under the lock: ``fn`` changes the data in
        place and returns whether it changed anything (only then is the file written)."""
        self._require_writable()
        with self._locked():
            data = self._load()
            if fn(data):
                self._write(data)

    def delete_many(self, keys: Iterable[str]) -> int:
        """Delete every key of ``keys`` that exists in one write; returns how many went."""
        self._require_writable()
        with self._locked():
            data = self._load()
            gone = [k for k in dict.fromkeys(keys) if k in data]
            for k in gone:
                del data[k]
            if gone:
                self._write(data)
            return len(gone)

    def update(self, key: str, fn: Callable[[Any], Any], default: Any = None) -> Any:
        """Atomic read-modify-write of one key under the lock; returns the new value."""
        self._require_writable()
        with self._locked():
            data = self._load()
            new = fn(data.get(key, default))
            data[key] = new
            self._write(data)
            return new

    def keys(self) -> list[str]:
        with self._locked():
            return sorted(self._load())

    def items(self) -> dict[str, Any]:
        with self._locked():
            return dict(self._load())

    def __contains__(self, key: object) -> bool:
        with self._locked():
            return key in self._load()

    # ---------------------------------------------------------------- internals
    def _require_writable(self) -> None:
        if self.read_only:
            raise StateError(f"{self.path}: opened read-only")

    def _locked(self) -> contextlib.AbstractContextManager[None]:
        if self.read_only:
            return contextlib.nullcontext()
        return file_lock(self._lock_path, timeout=self.lock_timeout)

    @property
    def _is_yaml(self) -> bool:
        return self.path.suffix in (".yml", ".yaml")

    def _decode(self, text: str) -> Any:
        if self._is_yaml:
            import yaml

            return yaml.safe_load(text)
        return json.loads(text)

    def _encode(self, doc: dict[str, Any]) -> str:
        if self._is_yaml:
            import yaml

            return yaml.safe_dump(doc, sort_keys=True)
        return json.dumps(doc, sort_keys=True, indent=1) + "\n"

    def _quarantine(self, reason: str) -> None:
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(self.clock()))
        target = self.path.with_name(f"{self.path.name}.corrupt-{stamp}")
        n = 1
        while target.exists():
            n += 1
            target = self.path.with_name(f"{self.path.name}.corrupt-{stamp}-{n}")
        os.replace(self.path, target)
        log.warning("state file %s is unusable (%s); quarantined as %s", self.path, reason, target)

    def _decode_errors(self) -> tuple[type[BaseException], ...]:
        errs: tuple[type[BaseException], ...] = (ValueError, UnicodeDecodeError)
        if self._is_yaml:
            import yaml

            errs += (yaml.YAMLError,)
        return errs

    def _load(self) -> dict[str, Any]:
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return {}
        try:
            doc = self._decode(raw.decode("utf-8"))
            old = self._legacy_data(doc)
            if old is not None:
                doc = {"schema_version": 1, "data": old}
            if not isinstance(doc, dict) or not isinstance(doc.get("data"), dict):
                raise ValueError("not a state document")
            version = doc.get("schema_version")
            if not isinstance(version, int) or isinstance(version, bool) or version < 1:
                raise ValueError("bad schema_version")
        except self._decode_errors() as exc:  # JSON/YAML/shape errors all mean "unusable file"
            if not self.quarantine:
                raise StateCorruptError(
                    f"{self.path} is unusable: {type(exc).__name__}: {str(exc)[:200]}"
                ) from exc
            self._quarantine(f"{type(exc).__name__}: {str(exc)[:200]}")
            return {}
        if version > self.schema_version:
            raise StateVersionError(
                f"{self.path}: schema_version {version} is newer than supported "
                f"{self.schema_version}; refusing to read or overwrite it"
            )
        data = doc["data"]
        while version < self.schema_version:
            step = self.migrations.get(version)
            if step is None:
                raise StateVersionError(f"{self.path}: no migration from version {version}")
            data = step(data)
            version += 1
        return data

    def _legacy_data(self, doc: Any) -> dict[str, Any] | None:
        if self.legacy is None or not isinstance(doc, dict) or "schema_version" in doc:
            return None
        data = self.legacy(doc)
        return data if isinstance(data, dict) else None

    def _sweep_orphans(self) -> None:
        for tmp in self.path.parent.glob(f".{self.path.name}.*.tmp"):
            m = _TMP_RE.match(tmp.name)
            if m and m.group("name") == self.path.name and not _pid_alive(int(m.group("pid"))):
                with contextlib.suppress(FileNotFoundError):
                    tmp.unlink()

    def _write(self, data: dict[str, Any]) -> None:
        self._sweep_orphans()
        doc = {"schema_version": self.schema_version, "data": data}
        atomic_write_text(self.path, self._encode(doc), new_file_mode=self.new_file_mode)

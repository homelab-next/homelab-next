# SPDX-License-Identifier: Apache-2.0
"""Standing exceptions of ``secrets.yml`` (ADR-0045 decision 11): their shape, which rules and
names they cover, and how long after the commit that set it a transitional one may expire.

The date a transitional exception was set is read from git, never from the file: the earliest
commit of the spec's history that holds the same ``match`` with the same ``expires``, so a later
edit of its reason or a reformatting does not restart the 180 days.  Git is given revisions and
paths only; the file holds names and dates, no value.
"""

from __future__ import annotations

import datetime
import fnmatch
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from homelabnext._yaml import safe_load

#: the furthest a transitional exception's ``expires`` may lie after the commit that sets it
MAX_TRANSITIONAL_DAYS = 180
_GLOB = frozenset("*?[")
_TOKEN = re.compile(r"\[[^\]]+\]|.", re.S)
_TIMEOUT = 60


class StandingError(ValueError):
    """An exception that cannot be used; the message names globs, dates and paths only."""


@dataclass(frozen=True)
class StandingException:
    match: str
    why: str
    expires: datetime.date | None = None  # transitional
    replaced_by: str = ""  # transitional

    @property
    def permanent(self) -> bool:
        return self.expires is None


def as_date(value: Any) -> datetime.date | None:
    """``value`` as a date: YAML's own, or the text ``YYYY-MM-DD``; None for anything else."""
    if isinstance(value, datetime.datetime):
        return None
    if isinstance(value, datetime.date):
        return value
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d\d-\d\d", value):
        try:
            return datetime.date.fromisoformat(value)
        except ValueError:
            return None
    return None


def parse(where: str, raw: Any) -> StandingException:
    """One entry of ``exceptions``: ``{match, why, expires, replaced_by}`` (transitional) or
    ``{match, why, permanent: true}``."""
    if not isinstance(raw, dict):
        raise StandingError(f"{where}: a mapping")
    keys = set(raw)
    permanent = keys == {"match", "why", "permanent"}
    if not permanent and keys != {"match", "why", "expires", "replaced_by"}:
        raise StandingError(
            f"{where}: an exception has match, why, expires and replaced_by (transitional), or "
            "match, why and permanent: true"
        )
    for key in ("match", "why", *(() if permanent else ("replaced_by",))):
        if not isinstance(raw[key], str) or not raw[key].strip():
            raise StandingError(f"{where}: {key} is a non-empty string")
    if not raw["match"].strip("*"):
        raise StandingError(f"{where}: match may not be '*' alone: name what is excepted")
    if permanent:
        if raw["permanent"] is not True:
            raise StandingError(f"{where}: permanent is true (or give expires and replaced_by)")
        return StandingException(raw["match"], raw["why"])
    expires = as_date(raw["expires"])
    if expires is None:
        raise StandingError(f"{where}: expires is a date, YYYY-MM-DD")
    return StandingException(raw["match"], raw["why"], expires, raw["replaced_by"])


def covers(outer: str, inner: str) -> bool:
    """True when the glob ``outer`` matches every name the glob ``inner`` matches.  It errs to
    False: equal globs, ``*``, a plain name ``outer`` matches, or a ``prefix*`` over ``inner``."""
    if outer in (inner, "*"):
        return True
    if not _GLOB & set(inner):
        return fnmatch.fnmatchcase(inner, outer)
    head = outer[:-1]
    return outer.endswith("*") and not _GLOB & set(head) and inner.startswith(head)


def overlaps(a: str, b: str) -> bool:
    """True when some name may match both globs.  It errs to True: a ``[...]`` is read as ``?``."""

    def tokens(glob: str) -> list[str]:
        return ["?" if len(t) > 1 else t for t in _TOKEN.findall(glob)]

    x, y = tokens(a), tokens(b)
    todo, seen = [(0, 0)], set()
    while todo:
        i, j = todo.pop()
        if (i, j) in seen:
            continue
        seen.add((i, j))
        if i == len(x) and j == len(y):
            return True
        star_x, star_y = i < len(x) and x[i] == "*", j < len(y) and y[j] == "*"
        if star_x:
            todo += [(i + 1, j)] + ([(i, j + 1)] if j < len(y) else [])
        if star_y:
            todo += [(i, j + 1)] + ([(i + 1, j)] if i < len(x) else [])
        if star_x or star_y or i == len(x) or j == len(y):
            continue
        if "?" in (x[i], y[j]) or x[i] == y[j]:
            todo.append((i + 1, j + 1))
    return False


# ------------------------------------------------------------------------ git: when it was set
#: settings of a checkout's own configuration that would run a program, turned off; no network
_SAFE = (
    "-c", "core.quotePath=false", "-c", "log.showSignature=false", "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null", "-c", "diff.external=", "-c", "protocol.allow=never",
)  # fmt: skip


def _git(where: Path, *args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess:
    # a hook's GIT_DIR or GIT_WORK_TREE would point git at another repository than the spec's
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    env["GIT_NO_LAZY_FETCH"] = "1"
    try:
        return subprocess.run(
            ["git", "--no-pager", "--no-replace-objects", *_SAFE, "-C", str(where), *args],
            capture_output=True,
            check=False,
            timeout=_TIMEOUT,
            env=env,
            input=stdin,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise StandingError(f"git cannot be run: {exc.__class__.__name__}") from None


def _out(where: Path, *args: str) -> str:
    r = _git(where, *args)
    if r.returncode:
        raise StandingError(f"git {args[0]} failed in {where}")
    return r.stdout.decode("utf-8", "replace")


def _objects(top: Path, asked: list[str]) -> list[tuple[str, str, bytes] | None]:
    """``(oid, type, bytes)`` of each object asked for, None for one that is not there: git's
    ``cat-file --batch``, which no setting of a checkout rewrites."""
    if not asked:
        return []
    lines = "".join(f"{a}\n" for a in asked).encode("utf-8", "surrogateescape")
    r = _git(top, "cat-file", "--batch", stdin=lines)
    if r.returncode:
        raise StandingError(f"git cat-file failed in {top}")
    out: list[tuple[str, str, bytes] | None] = []
    at, data = 0, r.stdout
    for one in asked:
        end = data.find(b"\n", at)
        if end < 0:
            raise StandingError(f"git cat-file in {top}: an answer is missing")
        head = data[at:end].split(b" ")
        at = end + 1
        if head[-1] == b"missing":
            out.append(None)
            continue
        if len(head) != 3 or not head[2].isdigit():
            raise StandingError(f"git cat-file in {top}: {one!r} cannot be read")
        size = int(head[2])
        out.append((head[0].decode(), head[1].decode(), data[at : at + size]))
        at += size + 1
    return out


def _graph(top: Path, cut: set[str]) -> dict[str, tuple[int, list[str], str]]:
    """``{commit: (committer time, parents, tree)}`` of everything reachable from HEAD, read from the
    commit objects themselves (no grafts).  A parent that is not there is left out when the
    checkout is shallow at that commit; anywhere else the history cannot be read."""
    todo = _out(top, "rev-list", "HEAD").split()
    seen: dict[str, tuple[int, list[str], str]] = {}
    while todo:
        todo = list(dict.fromkeys(c for c in todo if c not in seen))
        found = _objects(top, todo)
        parents_of: list[str] = []
        for sha, obj in zip(todo, found, strict=True):
            if obj is None or obj[1] != "commit":
                if any(sha in ps and child in cut for child, (_, ps, _) in seen.items()):
                    continue
                raise StandingError(f"the history in {top} cannot be read: {sha[:12]} is missing")
            head = obj[2].partition(b"\n\n")[0].decode("utf-8", "replace").split("\n")
            parents = [h.split(" ", 1)[1] for h in head if h.startswith("parent ")]
            when = [h.split() for h in head if h.startswith("committer ")]
            tree = [h.split(" ", 1)[1] for h in head if h.startswith("tree ")]
            if not tree or not when or not when[0][-2].isdigit():
                raise StandingError(f"the history in {top} cannot be read: {sha[:12]} has no time")
            seen[sha] = (int(when[0][-2]), parents, tree[0])
            parents_of += parents
        todo = parents_of
    return seen


def _matches(text: bytes) -> frozenset[str]:
    """The globs of the transitional exceptions of one file; none for one that does not parse."""
    try:
        doc = safe_load(text.decode("utf-8"))
        return frozenset(
            e["match"]
            for e in doc.get("exceptions") or []
            if isinstance(e, dict)
            and isinstance(e.get("match"), str)
            and as_date(e.get("expires")) is not None
        )
    except Exception:  # an old file may be anything: it then sets nothing
        return frozenset()


def _entries(tree: tuple[str, str, bytes]) -> list[tuple[bytes, bytes, str]]:
    """``(mode, name, oid)`` of a tree object (``<mode> <name>\\0<oid>``, the oid in binary)."""
    oid, _, data = tree
    size, at, out = len(oid) // 2, 0, []
    while at < len(data):
        nul = data.index(b"\x00", at)
        mode, _, name = data[at:nul].partition(b" ")
        out.append((mode, name, data[nul + 1 : nul + 1 + size].hex()))
        at = nul + 1 + size
    return out


def _excepted(top: Path, roots: list[str], suffix: bytes) -> dict[str, frozenset[str]]:
    """``{root tree: the globs any YAML file under it excepts}``.  Every tree and blob is read
    once, by object id, so no rename, copy or diff setting plays a part."""
    ends = (b".yml", b".yaml", b".json", suffix)
    trees: dict[str, list] = {}
    blobs: set[str] = set()
    todo = list(dict.fromkeys(roots))
    while todo:
        found = _objects(top, todo)
        below: list[str] = []
        for oid, obj in zip(todo, found, strict=True):
            if obj is None or obj[1] != "tree":
                raise StandingError(f"the history in {top} cannot be read: {oid[:12]} is missing")
            trees[oid] = _entries(obj)
            for mode, name, child in trees[oid]:
                if mode == b"40000":
                    below.append(child)
                elif mode.startswith(b"100") and name.endswith(ends):
                    blobs.add(child)
        todo = list(dict.fromkeys(t for t in below if t not in trees))
    held: dict[str, frozenset[str]] = {}
    asked = sorted(blobs)
    for start in range(0, len(asked), 200):  # bounded in memory
        part = asked[start : start + 200]
        for oid, obj in zip(part, _objects(top, part), strict=True):
            if obj is None:
                raise StandingError(f"the history in {top} cannot be read: {oid[:12]} is missing")
            held[oid] = _matches(obj[2]) if b"exceptions" in obj[2] else frozenset()
    under: dict[str, frozenset[str]] = {}

    def walk(tree: str) -> frozenset[str]:
        if tree not in under:
            found: set[str] = set()
            for mode, _, child in trees[tree]:
                found |= walk(child) if mode == b"40000" else held.get(child, frozenset())
            under[tree] = frozenset(found)
        return under[tree]

    return {root: walk(root) for root in roots}


def _history(spec: Path) -> tuple[dict[str, int], bool, bool]:
    """``({glob: commit time}, committed, shallow)``: the earliest commit that holds a transitional
    exception with that glob, in any file; whether ``spec`` (a resolved path) is as HEAD has it;
    and whether the history here is cut."""
    top_run = _git(spec.parent, "rev-parse", "--show-toplevel")
    if top_run.returncode:
        raise StandingError(
            f"{spec}: a transitional exception is judged from git, and this file is in no checkout"
        )
    top = Path(top_run.stdout.decode("utf-8", "replace").strip()).resolve()
    if _git(top, "rev-parse", "--verify", "--quiet", "HEAD").returncode:
        return {}, False, False  # no commit yet: every exception is new
    if not spec.is_relative_to(top):
        raise StandingError(f"{spec}: its history cannot be asked for in {top}")
    rel = spec.relative_to(top).as_posix()
    # "./" keeps a name that begins with ":" from being read as pathspec magic
    if _git(top, "check-ignore", "--quiet", "--", f"./{rel}").returncode == 0:
        raise StandingError(
            f"{spec}: a transitional exception is judged from git, and git ignores this file"
        )
    cut: set[str] = set()
    shallow = Path(_out(top, "rev-parse", "--git-path", "shallow").strip())
    if (path := top / shallow).is_file():
        cut = set(path.read_text(encoding="ascii", errors="replace").split())
    graph = _graph(top, cut)
    suffix = spec.suffix.encode("utf-8", "surrogateescape") or b".yml"
    excepted = _excepted(top, [tree for _, _, tree in graph.values()], suffix)
    out: dict[str, int] = {}
    for when, _, tree in graph.values():
        for match in excepted[tree]:
            out[match] = min(when, out.get(match, when))
    head = graph[_out(top, "rev-parse", "HEAD").strip()][2]
    committed = _git(top, "cat-file", "blob", f"HEAD:{rel}")
    same = committed.returncode == 0 and committed.stdout == spec.read_bytes()
    return out, same and bool(head), bool(cut)


def date_problems(
    spec: str | Path, exceptions: tuple[StandingException, ...], today: datetime.date
) -> list[str]:
    """Each transitional exception whose ``expires`` is more than :data:`MAX_TRANSITIONAL_DAYS`
    after the first commit, in any file, with a transitional exception that may cover one of the
    same names: respelling, moving or rewording one does not restart the days.  One not committed
    yet counts from ``today``, as does a commit dated after it.  A shallow checkout cannot say
    what came before, so it is refused."""
    transitional = [e for e in exceptions if not e.permanent]
    if not transitional:
        return []
    history, committed, shallow = _history(Path(spec).resolve())
    problems = []
    for e in transitional:
        assert e.expires is not None
        if shallow:
            problems.append(
                f"exceptions: {e.match!r}: the checkout is shallow, so when it was first set "
                "cannot be seen (fetch the whole history: fetch-depth: 0)"
            )
            continue
        earlier = [when for match, when in history.items() if overlaps(match, e.match)]
        set_on, since = today, "today (it is not committed yet)"
        if not earlier and committed:
            raise StandingError(
                f"{spec}: it is committed, and its history yields no entry for {e.match!r}"
            )
        if earlier:
            on = datetime.datetime.fromtimestamp(min(earlier), datetime.UTC).date()
            set_on = min(on, today)
            since = f"the commit of {set_on} that first excepted such a name"
            if on > today:
                since = f"today (the commit that set it is dated {on}, ahead of today)"
        if (days := (e.expires - set_on).days) > MAX_TRANSITIONAL_DAYS:
            problems.append(
                f"exceptions: {e.match!r}: expires {e.expires}, {days} days after {since}; a "
                f"transitional exception lasts at most {MAX_TRANSITIONAL_DAYS}"
            )
    return problems

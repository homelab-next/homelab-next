# SPDX-License-Identifier: Apache-2.0
# Changed copy of src/brain_surgery/memory/sources.py from AMNESIA, commit 35622c2; see NOTICE.
# hnx-script:
#   id: memory-files-sources
#   kind: tool
#   purpose: List the files of each configured memory source without following links.
#   owner: platform
#   trigger: [manual]
#   inputs: the configured sources
#   outputs: the files, and what could not be taken
#   exit:
#     "0": imported
"""Memory sources: where memory files are, which of their content is always loaded, and which
files are deployed copies of a source kept elsewhere (``managed_by``).

No link found below a configured folder is followed, wherever it points; it is counted. A path the
configuration names itself (a folder, or a file of a ``files`` source without a wildcard) may be a
link, since a person wrote it down.
"""

from __future__ import annotations

import fnmatch
import os
import re
import stat
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from homelabnext._paths import escape

LOADED = ("always", "on_demand", "never")
KINDS = ("claude_memory_dir", "agent_memory_root", "files", "skills", "markdown_dir")
DEFAULT_EXCLUDE = ("*.archive-*.md", "*.scoped.*.md")
_MAGIC = re.compile(r"[*?\[]")


@dataclass(frozen=True)
class SourceConfig:
    """One validated source (``config.py``); every path in it is absolute."""

    id: str
    kind: str
    path: str | None = None
    paths: tuple[str, ...] = ()
    glob: str = "**/*.md"
    loaded: str | None = None
    managed_by: str | None = None
    exclude: tuple[str, ...] = DEFAULT_EXCLUDE
    #: the one file entries may be sent to, and the sources they may come from
    receives: str | None = None
    receives_from: tuple[str, ...] = ()

    def roots(self) -> list[Path]:
        """What is scanned: a folder, a named file, or a pattern's part before its first
        wildcard."""
        if self.kind == "files":
            return sorted({_fixed_part(p) for p in self.paths})
        return [Path(self.path)] if self.path else []


@dataclass(frozen=True)
class MemoryFile:
    source: SourceConfig
    path: Path
    #: the folder below which no link is followed; None for a file the configuration names
    root: Path | None
    loaded: str
    frontmatter_loaded: str | None = None  # a skill's front matter is always loaded

    @property
    def deployed(self) -> bool:
        return self.source.managed_by is not None


@dataclass
class Walk:
    """What a walk could not take, filled while :func:`iter_files` runs."""

    links: int = 0
    unreadable: set[str] = field(default_factory=set)  # source ids


def _fixed_part(pattern: str) -> Path:
    parts = Path(pattern).parts
    fixed = list(parts)
    for i, part in enumerate(parts):
        if _MAGIC.search(part):
            fixed = list(parts[:i])
            break
    return Path(*fixed)


def _glob_regex(pattern: str) -> re.Pattern[str]:
    """``pattern`` over a ``/``-separated relative path: ``**/`` is any depth, ``*`` and ``?``
    stay within one name."""
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:[^/]+/)*")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] in "*?":
            out.append("[^/]*" if pattern[i] == "*" else "[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out), re.DOTALL)


def _excluded(p: Path, patterns: Sequence[str]) -> bool:
    return any(fnmatch.fnmatch(p.name, pat) or fnmatch.fnmatch(str(p), pat) for pat in patterns)


def _walk(src: SourceConfig, root: Path, pattern: str, walk: Walk) -> Iterator[Path]:
    """The regular files below ``root`` whose relative path matches ``pattern``, links left
    out, in name order."""
    want = _glob_regex(pattern)

    def failed(_: OSError) -> None:
        walk.unreadable.add(src.id)

    if not os.path.isdir(root):  # also when it may not be looked at
        walk.unreadable.add(src.id)
        return
    found: list[Path] = []
    for here, dirs, names in os.walk(root, onerror=failed, followlinks=False):
        walk.links += sum(os.path.islink(os.path.join(here, d)) for d in dirs)
        for name in names:
            p = Path(here, name)
            if not want.fullmatch(p.relative_to(root).as_posix()) or _excluded(p, src.exclude):
                continue
            try:
                mode = p.lstat().st_mode
            except OSError:
                walk.unreadable.add(src.id)
                continue
            if stat.S_ISLNK(mode):
                walk.links += 1
            elif stat.S_ISREG(mode):
                found.append(p)
    yield from sorted(found)


def iter_files(src: SourceConfig, walk: Walk) -> Iterator[MemoryFile]:
    loaded = src.loaded
    if src.kind == "files":
        for pattern in src.paths:
            if _MAGIC.search(pattern):
                base = _fixed_part(pattern)
                rest = Path(pattern).relative_to(base).as_posix()
                for p in _walk(src, base, rest, walk):
                    yield MemoryFile(src, p, base, loaded or "always")
                continue
            named = Path(pattern)
            if not os.path.isfile(named):
                walk.unreadable.add(src.id)
            elif not _excluded(named, src.exclude):
                yield MemoryFile(src, named, None, loaded or "always")
        return
    root = Path(src.path or "")
    if src.kind in ("claude_memory_dir", "agent_memory_root"):
        # agent_memory_root: one folder per agent; a file directly in the root is nobody's
        pattern = "**/*.md" if src.kind == "claude_memory_dir" else "*/**/*.md"
        for p in _walk(src, root, pattern, walk):
            level = loaded or ("always" if p.name == "MEMORY.md" else "on_demand")
            yield MemoryFile(src, p, root, level)
    elif src.kind == "skills":
        for p in _walk(src, root, "*/SKILL.md", walk):
            yield MemoryFile(src, p, root, loaded or "on_demand", frontmatter_loaded="always")
    else:  # markdown_dir
        for p in _walk(src, root, src.glob, walk):
            yield MemoryFile(src, p, root, loaded or "on_demand")


def check_outside_roots(
    sources: Sequence[SourceConfig], state_dir: Path, key_file: Path
) -> list[str]:
    """The state must not lie in anything scanned, and nothing scanned may lie in the state
    folder; both are compared resolved, so a link does not hide it. Names source ids only."""
    problems = []
    for src in sources:
        for root in src.roots():
            for label, p in (("state_dir", state_dir), ("key_file", key_file)):
                if escape(root, p, absolute=True) is None:
                    problems.append(f"{label} is inside a folder that source {src.id} scans")
            if escape(state_dir, root, absolute=True) is None:
                problems.append(f"source {src.id} scans a folder inside state_dir")
    return sorted(set(problems))

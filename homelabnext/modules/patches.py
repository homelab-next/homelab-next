# SPDX-License-Identifier: Apache-2.0
"""The patches a provider module carries against the upstream artifact it runs (ADR-0051
decision 12; docs/modules/supply-chain.md, "Patches").

A manifest's ``patches`` lists each one as ``{path, sha256, applies_to, patched_sha256, reason,
upstream}``. Two things hold them to that list:

* :func:`patch_problems`, which the loader runs (``hnx modules check``): a listed patch whose
  file has another digest is refused, and so is a **patch file under the module that no entry
  lists**. A patch file is every file under the module's ``patches/`` directory and every
  ``*.patch`` or ``*.diff`` file anywhere in it, so a patch cannot ride along unreviewed under
  another name's cover.
* :func:`build` (``hnx modules patch-build``): the artifact's sha256 is checked against
  ``applies_to`` **before it is unpacked**; each patch file is checked against its ``sha256``
  again; the patches are applied in the manifest's order by an exact applier (no fuzz, no
  offset: a hunk applies where it says, to the bytes it shows, or the build fails); and after
  each one the tree's digest (:func:`tree_sha256`) must equal that entry's ``patched_sha256``.

The artifact is a tar archive (gzip, bzip2, xz or plain). It is unpacked with the standard
library's ``data`` filter (no absolute path, no path or link leaving the destination, no device).
When it holds one top-level directory and nothing else, as a source archive does, the tree is
that directory's content, so the digest does not move with the directory's name.

:func:`tree_sha256` is sha256 over ``hnx-patched-tree-v1\\n`` and one line per entry, sorted by
path: ``<path>\\0<kind>\\0<sha256>\\n``, where kind is ``f`` (a file), ``x`` (a file with its
owner's executable bit) or ``l`` (a symbolic link, digest of its target text). Unlike a module's
own tree digest (:mod:`homelabnext.modules.supply`) it accepts links, which upstream source trees
hold; like it, it does not cover empty directories, ownership, times or other mode bits.

A patch is a unified diff of text files as ``git diff`` or ``diff -u`` writes it: changed, new
and deleted files. A rename, a copy, a mode change, a binary patch or a path that leaves the tree
is refused.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import stat
import tarfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

try:
    from homelabnext import _paths
except ImportError:  # copied alone to a guest (agent-runtime-hermes), which has no homelabnext: _paths.py lies beside this file
    _spec = importlib.util.spec_from_file_location(
        "hnx_paths", Path(__file__).with_name("_paths.py")
    )
    _paths = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_paths)

__all__ = [
    "PATCH_DIR",
    "PATCH_SUFFIXES",
    "PatchError",
    "apply_patch",
    "build",
    "file_sha256",
    "patch_files",
    "patch_problems",
    "tree_sha256",
    "unpack",
]

PATCH_DIR = "patches"
PATCH_SUFFIXES = (".patch", ".diff")
HEADER = b"hnx-patched-tree-v1\n"
#: the most entries a module directory may hold when it is searched for patch files
MAX_MODULE_ENTRIES = 20_000
#: the most entries and bytes an unpacked artifact may hold
MAX_TREE_ENTRIES = 200_000
MAX_TREE_BYTES = 8 << 30
#: the largest patch file read
MAX_PATCH_BYTES = 4_000_000
_CHUNK = 1 << 20
_HUNK = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_REFUSED = (
    b"rename from ",
    b"rename to ",
    b"copy from ",
    b"copy to ",
    b"old mode ",
    b"new mode ",
    b"GIT binary patch",
    b"Binary files ",
    b"similarity index ",
)
Doc = Mapping[str, Any]


class PatchError(Exception):
    """An artifact, a patch or a patched result is not what the manifest lists."""


def file_sha256(path: str | Path) -> str:
    """A regular file's sha256, never read through a final symbolic link."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        raise PatchError(f"{path}: cannot be opened ({exc.strerror})") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PatchError(f"{path}: not a regular file")
        os.set_blocking(fd, True)
        h = hashlib.sha256()
        while chunk := os.read(fd, _CHUNK):
            h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def patch_files(mod_dir: str | Path) -> list[str]:
    """Every patch file of a module, as sorted module-relative paths: each entry that is not a
    directory under ``patches/``, and each one named ``*.patch`` or ``*.diff`` anywhere. Nothing
    is followed: a link is an entry by its own name."""
    root = Path(mod_dir)
    out: list[str] = []
    seen = 0
    for top, dirs, names in os.walk(root, followlinks=False):
        rel = Path(top).relative_to(root)
        links = [d for d in dirs if (Path(top) / d).is_symlink()]
        seen += len(dirs) + len(names)
        if seen > MAX_MODULE_ENTRIES:
            raise PatchError(f"{root}: more than {MAX_MODULE_ENTRIES} entries")
        in_patches = bool(rel.parts) and rel.parts[0] == PATCH_DIR
        for name in names + links:
            if in_patches or name.endswith(PATCH_SUFFIXES):
                out.append((rel / name).as_posix())
        if not rel.parts and PATCH_DIR in links:
            out.append(PATCH_DIR)
    return sorted(set(out))


def patch_problems(doc: Doc, mod_dir: str | Path) -> list[str]:
    """What ``hnx modules check`` refuses of a manifest's ``patches``: a listed patch that is not
    a plain file of the module, one listed twice, one whose file has another digest, and a patch
    file under the module that no entry lists."""
    root = Path(mod_dir)
    out: list[str] = []
    listed: set[str] = set()
    for i, p in enumerate(doc.get("patches", [])):
        rel = p["path"]
        where = f"patches[{i}] {rel}"
        if rel in listed:
            out.append(f"{where}: listed twice")
            continue
        listed.add(rel)
        hops = [root.joinpath(*Path(rel).parts[: n + 1]) for n in range(len(Path(rel).parts))]
        if any(h.is_symlink() for h in hops):
            out.append(f"{where}: reached through a symbolic link")
            continue
        try:
            st = os.lstat(root / rel)
        except OSError:
            out.append(f"{where}: not a file in the module")
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            out.append(f"{where}: not a plain, single-link file in the module")
            continue
        if st.st_size > MAX_PATCH_BYTES:
            out.append(f"{where}: over {MAX_PATCH_BYTES} bytes")
            continue
        try:
            got = file_sha256(root / rel)
        except PatchError as exc:
            out.append(f"{where}: {exc}")
            continue
        if got != p["sha256"]:
            out.append(f"{where}: the file's sha256 is {got}, the manifest lists {p['sha256']}")
    try:
        found = patch_files(root)
    except (PatchError, OSError) as exc:
        return [*out, f"patches: the module cannot be searched for patch files ({exc})"]
    out += [
        f"{rel}: a patch file the manifest's patches does not list"
        for rel in found
        if rel not in listed
    ]
    return out


# ------------------------------------------------------------------------------- the tree
def tree_sha256(root: str | Path) -> str:
    """The digest of an unpacked (and patched) tree: see the module docstring."""
    top = Path(root)
    if top.is_symlink() or not top.is_dir():
        raise PatchError(f"{top}: not a directory")
    lines: list[bytes] = []
    total = 0
    for here, dirs, names in os.walk(top, followlinks=False):
        rel = Path(here).relative_to(top)
        links = [d for d in dirs if (Path(here) / d).is_symlink()]
        for name in names + links:
            p = Path(here) / name
            shown = (rel / name).as_posix()
            if "\n" in shown or "\0" in shown:
                raise PatchError(f"{top}: an entry's name holds a newline or a NUL")
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                kind, digest = "l", hashlib.sha256(os.fsencode(os.readlink(p))).hexdigest()
            elif stat.S_ISREG(st.st_mode):
                kind, digest = ("x" if st.st_mode & 0o100 else "f"), file_sha256(p)
                total += st.st_size
            else:
                raise PatchError(f"{shown}: not a file, a directory or a symbolic link")
            lines.append(
                os.fsencode(shown) + b"\0" + kind.encode() + b"\0" + digest.encode() + b"\n"
            )
            if len(lines) > MAX_TREE_ENTRIES or total > MAX_TREE_BYTES:
                raise PatchError(
                    f"{top}: more than {MAX_TREE_ENTRIES} entries or {MAX_TREE_BYTES} bytes"
                )
    h = hashlib.sha256(HEADER)
    for line in sorted(lines):
        h.update(line)
    return h.hexdigest()


def unpack(artifact: str | Path, dest: str | Path) -> Path:
    """Unpack a tar archive into the new or empty directory ``dest`` and return the tree's root:
    ``dest``, or its one top-level directory when the archive holds nothing else. The caller has
    already checked the archive's digest (:func:`build` does)."""
    if not hasattr(tarfile, "data_filter"):
        raise PatchError("this Python's tarfile has no extraction filters: refusing to unpack")
    out = Path(dest)
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise PatchError(f"{out}: not an empty directory")
    try:
        with tarfile.open(artifact, mode="r:*") as tar:
            size = 0
            for n, m in enumerate(tar, 1):
                size += max(m.size, 0)
                if n > MAX_TREE_ENTRIES or size > MAX_TREE_BYTES:
                    raise PatchError(
                        f"{artifact}: more than {MAX_TREE_ENTRIES} entries or "
                        f"{MAX_TREE_BYTES} bytes"
                    )
                tar.extract(m, out, filter="data")
    except (tarfile.TarError, OSError) as exc:
        raise PatchError(f"{artifact}: cannot be unpacked ({exc})") from None
    entries = list(out.iterdir())
    if len(entries) == 1 and entries[0].is_dir() and not entries[0].is_symlink():
        return entries[0]
    return out


# ------------------------------------------------------------------------------ the applier
@dataclass
class _File:
    old: str | None  # None: the patch creates the file
    new: str | None  # None: the patch deletes it
    hunks: list[tuple[int, list[bytes]]]
    executable: bool = False  # a new file's mode


def _name(raw: bytes, strip: str) -> str | None:
    """A ``---``/``+++`` line's path (``None`` for /dev/null), without its ``a/`` or ``b/``."""
    text = raw.split(b"\t")[0].strip().decode("utf-8", "strict")
    if text == "/dev/null":
        return None
    if text.startswith(strip):
        text = text[len(strip) :]
    p = PurePosixPath(text)
    if not text or p.is_absolute() or ".." in p.parts or "\\" in text or text.endswith("/"):
        raise PatchError(f"a patch names the path {text!r}, which is not inside the tree")
    return p.as_posix()


def _parse(patch: bytes) -> list[_File]:
    files: list[_File] = []
    lines = patch.split(b"\n")
    i = 0
    executable = False
    while i < len(lines):
        line = lines[i]
        if line.startswith(_REFUSED):
            raise PatchError(
                f"line {i + 1}: {line.split(b' ')[0].decode('ascii', 'replace')}: a rename, a "
                "copy, a mode change or a binary patch is refused (a patch changes, adds or "
                "deletes text files)"
            )
        if line.startswith(b"new file mode "):
            executable = line.strip().endswith(b"755")
        if line.startswith(b"--- ") and i + 1 < len(lines) and lines[i + 1].startswith(b"+++ "):
            try:
                old, new = _name(line[4:], "a/"), _name(lines[i + 1][4:], "b/")
            except UnicodeDecodeError:
                raise PatchError(f"line {i + 1}: a path that is not UTF-8") from None
            if old is None and new is None:
                raise PatchError(f"line {i + 1}: a file diffed from and to /dev/null")
            if old is not None and new is not None and old != new:
                raise PatchError(f"line {i + 1}: {old} becomes {new}: a rename is refused")
            files.append(_File(old, new, [], executable and old is None))
            executable = False
            i += 2
            continue
        m = _HUNK.match(line)
        if m:
            if not files:
                raise PatchError(f"line {i + 1}: a hunk before any file")
            want_old = int(m.group(2)) if m.group(2) is not None else 1
            want_new = int(m.group(4)) if m.group(4) is not None else 1
            body: list[bytes] = []
            i += 1
            while (want_old or want_new) and i < len(lines):
                h = lines[i]
                tag = h[:1]
                if tag == b"\\":
                    body.append(h)
                elif tag in (b" ", b""):
                    body.append(b" " + h[1:])
                    want_old -= 1
                    want_new -= 1
                elif tag == b"-":
                    body.append(h)
                    want_old -= 1
                elif tag == b"+":
                    body.append(h)
                    want_new -= 1
                else:
                    raise PatchError(f"line {i + 1}: not a hunk line")
                if want_old < 0 or want_new < 0:
                    raise PatchError(f"line {i + 1}: the hunk is longer than its header says")
                i += 1
            if want_old or want_new:
                raise PatchError("the patch ends inside a hunk")
            if i < len(lines) and lines[i].startswith(b"\\"):
                body.append(lines[i])
                i += 1
            files[-1].hunks.append((int(m.group(1)), body))
            continue
        i += 1
    if not files:
        raise PatchError("the patch changes no file")
    if any(not f.hunks for f in files):
        raise PatchError("the patch names a file and changes nothing in it")
    return files


def _lines(data: bytes) -> list[bytes]:
    """A file's lines, each with its newline; the last has none when the file does not end in one."""
    out = data.split(b"\n")
    return [x + b"\n" for x in out[:-1]] + ([out[-1]] if out[-1] else [])


def _apply_hunks(name: str, original: list[bytes], hunks: list[tuple[int, list[bytes]]]) -> bytes:
    out: list[bytes] = []
    at = 0  # the next original line not yet copied
    for start, body in hunks:
        first = max(start - 1, 0)
        if first < at:
            raise PatchError(f"{name}: hunks overlap or are out of order at line {start}")
        out += original[at:first]
        at = first
        for n, h in enumerate(body):
            tag, text = h[:1], h[1:] + b"\n"
            if tag == b"\\":
                continue
            if n + 1 < len(body) and body[n + 1][:1] == b"\\":
                text = h[1:]  # "\ No newline at end of file" follows: this line has none
            if tag == b"+":
                out.append(text)
                continue
            if at >= len(original) or original[at] != text:
                raise PatchError(
                    f"{name}: line {at + 1} is not what the patch expects (a patch applies "
                    "exactly, with no fuzz and no offset)"
                )
            if tag == b" ":
                out.append(text)
            at += 1
    out += original[at:]
    return b"".join(out)


def _inside(root: Path, rel: str) -> Path:
    """``root/rel``, refused when any directory on the way, or the file itself, is a link."""
    why = _paths.escape(root, rel, links=_paths.NO_LINKS)
    if why == _paths.LINK:
        raise PatchError(f"{rel}: the patch reaches it through a symbolic link")
    if why:  # _name refuses these first
        raise PatchError(f"a patch names the path {rel!r}, which is not inside the tree")
    return root / PurePosixPath(rel)


def apply_patch(root: str | Path, patch: bytes) -> list[str]:
    """Apply a unified diff to the tree under ``root``, exactly; the paths it changed. Every file
    is checked and computed before any is written, so a patch that does not apply changes
    nothing."""
    top = Path(root)
    plan: list[tuple[Path, str, bytes | None, bool]] = []
    seen: set[str] = set()
    for f in _parse(patch):
        name = f.new or f.old or ""
        if name in seen:
            raise PatchError(f"{name}: changed twice in one patch")
        seen.add(name)
        target = _inside(top, name)
        if f.old is None:
            if os.path.lexists(target):
                raise PatchError(f"{name}: the patch creates it, and it exists")
            original: list[bytes] = []
        else:
            if not target.is_file():
                raise PatchError(f"{name}: not a file of the tree")
            original = _lines(target.read_bytes())
        result = _apply_hunks(name, original, f.hunks)
        if f.new is None:
            if result:
                raise PatchError(f"{name}: the patch deletes it, and lines are left")
            plan.append((target, name, None, False))
        else:
            plan.append((target, name, result, f.executable))
    for target, _, result, executable in plan:
        if result is None:
            target.unlink()
            continue
        fresh = 0o755 if executable else 0o644
        mode = stat.S_IMODE(target.stat().st_mode) if target.exists() else fresh
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(result)
        target.chmod(mode)
    return [name for _, name, _, _ in plan]


# -------------------------------------------------------------------------------- the build
def build(
    patches: Iterable[Doc], mod_dir: str | Path, artifact: str | Path, dest: str | Path
) -> tuple[Path, str]:
    """Verify, unpack and patch: ``(the tree's root, its digest)``.

    ``patches`` is the manifest's list. The artifact's sha256 must be the ``applies_to`` of at
    least one entry, and is checked before the archive is opened. The entries for this artifact
    are applied in order; each patch file must still have its listed ``sha256``, and the tree's
    digest after it must be its ``patched_sha256``. Any difference raises :class:`PatchError`,
    which names the digest found, and leaves ``dest`` to the caller to discard."""
    mod = Path(mod_dir)
    got = file_sha256(artifact)
    mine = [p for p in patches if p["applies_to"] == got]
    if not mine:
        raise PatchError(
            f"{artifact}: its sha256 is {got}, which no patch of the manifest applies to: "
            "not unpacked"
        )
    root = unpack(artifact, dest)
    digest = ""
    for p in mine:
        path = mod / p["path"]
        have = file_sha256(path)
        if have != p["sha256"]:
            raise PatchError(
                f"{p['path']}: the file's sha256 is {have}, the manifest lists {p['sha256']}"
            )
        if path.stat().st_size > MAX_PATCH_BYTES:
            raise PatchError(f"{p['path']}: over {MAX_PATCH_BYTES} bytes")
        try:
            apply_patch(root, path.read_bytes())
        except PatchError as exc:
            raise PatchError(f"{p['path']}: {exc}") from None
        digest = tree_sha256(root)
        if digest != p["patched_sha256"]:
            raise PatchError(
                f"{p['path']}: the patched result's digest is {digest}, the manifest's "
                f"patched_sha256 is {p['patched_sha256']}"
            )
    return root, digest

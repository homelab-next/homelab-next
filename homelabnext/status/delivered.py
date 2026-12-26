# SPDX-License-Identifier: Apache-2.0
"""One file that something delivered into a folder of this host, read safely.

The file is a plain file of the folder itself, never what a link points to, and never more than
``limit`` bytes of it.  Each way it can be wrong has its own plain sentence (:data:`SAID`), so a
page says which one, and nothing of the file is quoted.  A missing file is ``FileNotFoundError``.
:class:`DeliveredSite` is a page over such a file.
"""

from __future__ import annotations

import errno
import json
import os
import stat
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .changes import HTML, OPEN_FLAGS, Response
from .render import nav_html, shell_html

__all__ = ["SAID", "DeliveredSite", "Unusable", "read_json"]

SAID = {
    "missing": "No file has arrived.",
    "link": "What was delivered is not a plain file (a link, or a folder), so it was not read.",
    "large": "The file is larger than this page reads, so it was not read.",
    "unreadable": "The file cannot be read, or is not JSON.",
    "form": "The file does not have the form it should.",
    "future": "The file carries a time that is still to come.",
}


class Unusable(ValueError):
    """The file is there and cannot be used; ``why`` is a key of :data:`SAID`."""

    def __init__(self, why: str) -> None:
        self.why = why
        super().__init__(why)


def read_json(root: str | os.PathLike[str], name: str, limit: int) -> tuple[Any, float]:
    """``(document, the time the file was delivered)`` of ``root/name``."""
    folder = os.open(Path(root), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fd = os.open(name, OPEN_FLAGS, dir_fd=folder)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise Unusable("link" if exc.errno == errno.ELOOP else "unreadable") from None
    finally:
        os.close(folder)
    try:
        info = os.fstat(fd)  # of the file that is read, not of the name
        if not stat.S_ISREG(info.st_mode):
            raise Unusable("link")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise Unusable("large")
    try:
        return json.loads(data.decode("utf-8")), info.st_mtime
    except (ValueError, RecursionError):
        raise Unusable("unreadable") from None


class DeliveredSite:
    """One ``GET`` page over a delivered file.  A subclass names its route and title, makes the
    page's body from the file (``_made``, which raises as :func:`read_json` does) and says what
    the page cannot tell when there is no file to believe."""

    ROUTE: str
    TITLE: str
    HEAD: str
    CANNOT: str

    def __init__(self, root: str | Path, *, clock: Callable[[], float]):
        self.root, self.clock = Path(root), clock

    def _made(self) -> str:
        raise NotImplementedError

    def _cannot(self, why: str) -> str:
        return (
            f'{self.HEAD}<div class="hcard unknown"><span class="k"><span class="s unknown">'
            f'Cannot tell</span></span><b class="t">{SAID[why]}</b><p>{self.CANNOT}</p></div>'
        )

    def _body(self) -> str:
        try:
            return self._made()
        except FileNotFoundError:
            return self._cannot("missing")
        except Unusable as exc:
            return self._cannot(exc.why)
        except Exception as exc:  # a file must never become a 500 for its page
            # its type only: the text of an error may quote the file
            print(f"hnx status serve: {self.ROUTE}: {type(exc).__name__}", file=sys.stderr)
            return self._cannot("unreadable")

    def page(self, doc: Mapping[str, Any], *, live: bool = True) -> str:
        nav = nav_html(doc, live=live, private=True)
        return shell_html(doc, self.TITLE, self._body(), nav=nav, app=live)

    def handle(self, route: str, query: str, doc: Mapping[str, Any]) -> Response | None:
        if route != self.ROUTE:
            return None
        return 200, HTML, self.page(doc).encode("utf-8"), {}

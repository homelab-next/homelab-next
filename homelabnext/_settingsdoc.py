# SPDX-License-Identifier: Apache-2.0
"""The shared first steps of a command's settings file: read it as a mapping, check its listener."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

__all__ = ["check_listener", "read_settings_mapping"]

_PATH = re.compile(r"/[A-Za-z0-9._~/-]*")


def read_settings_mapping(path: str | Path, error: type[Exception]) -> Mapping[str, Any]:
    """The YAML mapping at ``path``; ``error`` is raised (never the file's content) when it cannot be read."""
    import yaml

    from homelabnext._yaml import safe_load

    try:
        doc = safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise error(f"{path} cannot be read as YAML ({type(exc).__name__})") from None
    if not isinstance(doc, Mapping):
        raise error(f"{path}: the settings are a mapping")
    return doc


def check_listener(path: str | Path, doc: Mapping[str, Any], error: type[Exception]) -> None:
    """``listen_host`` one plain address, ``listen_port`` 1024-65535, ``path`` (if given) an absolute URL path."""
    try:
        host = ipaddress.ip_address(str(doc["listen_host"]))
    except ValueError:
        raise error(f"{path}: listen_host is one plain IP address") from None
    if host.is_unspecified or host.is_multicast:
        raise error(f"{path}: listen_host is one plain address, never unspecified or multicast")
    if type(doc["listen_port"]) is not int or not 1024 <= doc["listen_port"] <= 65535:
        raise error(f"{path}: listen_port is an integer from 1024 to 65535")
    if "path" in doc and not (
        isinstance(doc["path"], str) and _PATH.fullmatch(doc["path"]) and ".." not in doc["path"]
    ):
        raise error(f"{path}: path is an absolute URL path")

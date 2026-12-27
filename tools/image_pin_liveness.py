#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: image-pin-liveness
#   kind: tool
#   purpose: Ask each registry whether every image pinned by digest still exists there, and report the dead pins with the digest their tag serves now.
#   owner: maintainers
#   trigger: [ci:image-pin-liveness/check, manual, code:homelabnext/recovery/eol.py]
#   inputs: the tree (role defaults and vars, compose files, Dockerfiles); each registry's manifest API over HTTPS
#   outputs: one line per dead or unmeasured pin, and a Markdown report for the tracking issue with --out
#   exit:
#     "0": every pinned digest is live
#     "1": at least one pinned digest no longer exists upstream
#     "2": usage error or an unwritable --out file
#     "100": a registry could not be asked (network, auth), so liveness is unknown
"""Is the digest the repository pins still served by its registry?

    python tools/image_pin_liveness.py [--root DIR] [--out FILE]

A registry may prune a digest that is no longer the tag's current one; a deploy then fails with a
404 when it pulls.  This asks, for every ``repo[:tag]@sha256:...`` in role defaults and vars, the
compose files and the Dockerfiles, whether that manifest still exists (``HEAD /v2/<repo>/manifests/<digest>``
with the image index and manifest media types), following the registry's own ``WWW-Authenticate``
Bearer challenge anonymously.  A dead pin is reported with the digest its tag serves now.  Images
on ``localhost/`` are built locally and skipped.  The one network call is the injectable fetcher.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = "<!-- hnx:image-pin-liveness -->"
TIMEOUT = 30
EXIT_UNMEASURED = 100
ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)
# the Docker Hub API host is not the name in a reference
HOST_ALIAS = {"docker.io": "registry-1.docker.io", "index.docker.io": "registry-1.docker.io"}

PIN_RE = re.compile(
    r"(?P<name>(?:[a-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9._-]+(?:/[a-z0-9._-]+)*)"
    r"(?::(?P<tag>[A-Za-z0-9._-]+))?@(?P<digest>sha256:[0-9a-f]{64})"
)
CHALLENGE_RE = re.compile(r'(\w+)="([^"]*)"')

# (status, lower-cased headers, body) of one request; raises OSError when there is no answer
Response = tuple[int, dict[str, str], bytes]
Fetcher = Callable[[str, str, dict[str, str]], Response]


@dataclass(frozen=True)
class Pin:
    registry: str
    repo: str
    tag: str | None
    digest: str
    where: str

    @property
    def ref(self) -> str:
        return f"{self.registry}/{self.repo}" + (f":{self.tag}" if self.tag else "")


@dataclass
class Result:
    pin: Pin
    state: str  # live | dead | unknown
    detail: str = ""
    current: str | None = None


def split_ref(name: str) -> tuple[str, str]:
    """Registry host and repository path of an image name (Docker Hub is the default)."""
    first, _, rest = name.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        return first, rest
    return "docker.io", (name if "/" in name else f"library/{name}")


def sources(root: Path) -> list[Path]:
    found: set[Path] = set()
    for pattern in (
        "ansible/roles/*/defaults/*.yml",
        "ansible/roles/*/vars/*.yml",
        "modules/*/roles/*/defaults/*.yml",
        "modules/*/roles/*/vars/*.yml",
        "compose/**/docker-compose*.yml",
        "compose/**/Dockerfile*",
        "modules/*/image*/Dockerfile*",
        "modules/*/image*/docker-bake.hcl",
    ):
        found.update(root.glob(pattern))
    return sorted(found)


def discover(root: Path = ROOT) -> list[Pin]:
    pins: dict[tuple[str, str, str], Pin] = {}
    for path in sources(root):
        for n, line in enumerate(path.read_text().splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            for m in PIN_RE.finditer(line):
                registry, repo = split_ref(m["name"])
                if registry == "localhost" or registry.startswith("localhost:"):
                    continue
                key = (registry, repo, m["digest"])
                pins.setdefault(
                    key,
                    Pin(registry, repo, m["tag"], m["digest"], f"{path.relative_to(root)}:{n}"),
                )
    return sorted(pins.values(), key=lambda p: (p.registry, p.repo, p.digest))


def _challenge(header: str) -> dict[str, str]:
    scheme, _, params = header.partition(" ")
    return dict(CHALLENGE_RE.findall(params)) if scheme.lower() == "bearer" else {}


class Registry:
    """Manifest requests to one registry, with the anonymous Bearer token it asks for."""

    def __init__(self, host: str, fetch: Fetcher):
        self.base = f"https://{HOST_ALIAS.get(host, host)}"
        self.fetch = fetch
        self.tokens: dict[str, str] = {}

    def _token(self, challenge: dict[str, str], repo: str) -> str:
        realm = challenge.get("realm")
        if not realm:
            raise OSError("401 without a Bearer realm")
        query = {"service": challenge["service"]} if "service" in challenge else {}
        query["scope"] = challenge.get("scope") or f"repository:{repo}:pull"
        url = f"{realm}?{urllib.parse.urlencode(query)}"
        if url not in self.tokens:
            status, _, body = self.fetch("GET", url, {})
            if status != 200:
                raise OSError(f"token endpoint answered {status}")
            doc = json.loads(body)
            self.tokens[url] = doc.get("token") or doc.get("access_token") or ""
        return self.tokens[url]

    def manifest(self, repo: str, ref: str) -> Response:
        url = f"{self.base}/v2/{repo}/manifests/{ref}"
        headers = {"Accept": ACCEPT}
        status, hdrs, body = self.fetch("HEAD", url, headers)
        if status == 401:
            challenge = _challenge(hdrs.get("www-authenticate", ""))
            token = self._token(challenge, repo)
            status, hdrs, body = self.fetch(
                "HEAD", url, {**headers, "Authorization": f"Bearer {token}"}
            )
        return status, hdrs, body


def check(pins: list[Pin], fetch: Fetcher) -> list[Result]:
    registries: dict[str, Registry] = {}
    results: list[Result] = []
    for pin in pins:
        reg = registries.setdefault(pin.registry, Registry(pin.registry, fetch))
        try:
            status, _, _ = reg.manifest(pin.repo, pin.digest)
            if status == 200:
                results.append(Result(pin, "live"))
                continue
            if status != 404:
                results.append(Result(pin, "unknown", f"registry answered {status}"))
                continue
            current = None
            if pin.tag:
                try:
                    s2, h2, _ = reg.manifest(pin.repo, pin.tag)
                    if s2 == 200:
                        current = h2.get("docker-content-digest")
                except (OSError, ValueError):
                    pass
            results.append(Result(pin, "dead", "manifest not found", current))
        except (OSError, ValueError, KeyError) as exc:
            results.append(Result(pin, "unknown", f"{type(exc).__name__}: {exc}"[:200]))
    return results


class _DropAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if (
            new is not None
            and urllib.parse.urlparse(newurl).netloc != urllib.parse.urlparse(req.full_url).netloc
        ):
            new.headers.pop("Authorization", None)
        return new


def http_fetch(method: str, url: str, headers: dict[str, str]) -> Response:
    if not url.startswith("https://"):
        raise OSError(f"refusing a non-https url: {url}")
    req = urllib.request.Request(url, method=method, headers=headers)
    opener = urllib.request.build_opener(_DropAuthOnRedirect)
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(1 << 20)
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read(1 << 20)
    except urllib.error.URLError as exc:
        raise OSError(str(exc.reason)) from exc


def render(results: list[Result]) -> str:
    dead = [r for r in results if r.state == "dead"]
    unknown = [r for r in results if r.state == "unknown"]
    out = [MARKER, "# Image pin liveness", ""]
    out.append(
        f"{len(results)} digest pins: {len(results) - len(dead) - len(unknown)} live, "
        f"{len(dead)} dead, {len(unknown)} not checked."
    )
    if dead:
        out += ["", "## Dead pins (the registry no longer serves the digest)", ""]
        for r in dead:
            now = r.current or "tag not resolvable"
            out.append(f"- `{r.pin.ref}@{r.pin.digest}` ({r.pin.where}): tag serves now `{now}`")
    if unknown:
        out += ["", "## Not checked", ""]
        out += [f"- `{r.pin.ref}` ({r.pin.where}): {r.detail}" for r in unknown]
    return "\n".join(out) + "\n"


def exit_code(results: list[Result]) -> int:
    if any(r.state == "dead" for r in results):
        return 1
    return EXIT_UNMEASURED if any(r.state == "unknown" for r in results) else 0


def main(argv: list[str] | None = None, fetch: Fetcher = http_fetch, root: Path = ROOT) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", type=Path, default=root)
    ap.add_argument("--out", type=Path, help="also write the Markdown report here")
    args = ap.parse_args(argv)
    try:
        pins = discover(args.root)
    except OSError as exc:
        print(f"image-pin-liveness: unreadable tree: {exc}", file=sys.stderr)
        return 2
    results = check(pins, fetch)
    report = render(results)
    print(report, end="")
    if args.out:
        try:
            args.out.write_text(report)
        except OSError as exc:
            print(f"image-pin-liveness: cannot write {args.out}: {exc}", file=sys.stderr)
            return 2
    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main())

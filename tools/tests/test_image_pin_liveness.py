# SPDX-License-Identifier: Apache-2.0
"""tools/image_pin_liveness.py: finds digest pins, asks a registry (here a fake fetcher, never the
network) whether each manifest still exists, and reports dead pins with the tag's current digest."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import image_pin_liveness as ipl

D1 = "sha256:" + "a" * 64
D2 = "sha256:" + "b" * 64
D3 = "sha256:" + "c" * 64
DEAD = "sha256:" + "d" * 64


def make_tree(root: Path) -> Path:
    role = root / "modules/scan/roles/scan/defaults"
    role.mkdir(parents=True)
    (role / "main.yml").write_text(
        f'scan_image: "registry.example.test/community/scanner:stable@{DEAD}"\n'
        f'scan_hub: "nginx:1.28@{D1}"\n'
        f'scan_local: "localhost/built:local@{D2}"\n'
        f'# scan_old: "ghcr.io/o/commented:1@{D3}"\n'
        'scan_feed: "registry.example.test/community/feed:community"\n'
    )
    df = root / "modules/scan/image"
    df.mkdir(parents=True)
    (df / "Dockerfile").write_text(f"FROM quay.io/org/base:9@{D3}\n")
    return root


class Fake:
    """A registry: digests it serves, the tag digests, and which hosts demand a token."""

    def __init__(
        self, live: set[str], tags: dict[str, str] | None = None, fail: set[str] | None = None
    ):
        self.live, self.tags, self.fail = live, tags or {}, fail or set()
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def __call__(self, method, url, headers):
        self.calls.append((method, url, headers))
        host = url.split("/")[2]
        if host in self.fail:
            raise OSError("no route")
        if url.startswith("https://auth.test/token"):
            return 200, {}, json.dumps({"token": "T"}).encode()
        if "Authorization" not in headers:
            ch = 'Bearer realm="https://auth.test/token",service="svc"'
            return 401, {"www-authenticate": ch}, b""
        ref = url.rsplit("/manifests/", 1)[1]
        if ref in self.live:
            return 200, {"docker-content-digest": ref}, b""
        if ref in self.tags:
            return 200, {"docker-content-digest": self.tags[ref]}, b""
        return 404, {}, b""


def test_split_ref_defaults_to_docker_hub():
    assert ipl.split_ref("nginx") == ("docker.io", "library/nginx")
    assert ipl.split_ref("acme/widget") == ("docker.io", "acme/widget")
    assert ipl.split_ref("ghcr.io/o/r") == ("ghcr.io", "o/r")
    assert ipl.split_ref("host:5000/r") == ("host:5000", "r")


def test_discover_skips_local_commented_and_floating(tmp_path):
    pins = ipl.discover(make_tree(tmp_path))
    assert {(p.registry, p.repo, p.digest) for p in pins} == {
        ("registry.example.test", "community/scanner", DEAD),
        ("docker.io", "library/nginx", D1),
        ("quay.io", "org/base", D3),
    }


def test_all_live_exits_zero(tmp_path, capsys):
    make_tree(tmp_path)
    fake = Fake({DEAD, D1, D3})
    assert ipl.main(["--root", str(tmp_path)], fetch=fake) == 0
    assert "3 live, 0 dead" in capsys.readouterr().out


def test_dead_pin_reported_with_current_tag_digest(tmp_path, capsys):
    make_tree(tmp_path)
    fake = Fake({D1, D3}, tags={"stable": D2})
    out = tmp_path / "report.md"
    assert ipl.main(["--root", str(tmp_path), "--out", str(out)], fetch=fake) == 1
    text = capsys.readouterr().out
    assert f"scanner:stable@{DEAD}" in text and f"`{D2}`" in text
    assert out.read_text() == text and text.startswith(ipl.MARKER)


def test_bearer_challenge_is_followed_and_token_cached(tmp_path):
    make_tree(tmp_path)
    fake = Fake({DEAD, D1, D3})
    ipl.check(ipl.discover(tmp_path), fake)
    manifests = [h for m, u, h in fake.calls if "/manifests/" in u and "Authorization" in h]
    assert manifests and all(h["Authorization"] == "Bearer T" for h in manifests)
    assert all(h["Accept"] == ipl.ACCEPT for _, u, h in fake.calls if "/manifests/" in u)
    assert "application/vnd.oci.image.index.v1+json" in ipl.ACCEPT
    assert (
        sum(u.startswith("https://auth.test/token?") for _, u, _ in fake.calls) == 3
    )  # one per repository scope


def test_unreachable_registry_is_unmeasured_not_dead(tmp_path, capsys):
    make_tree(tmp_path)
    fake = Fake({DEAD, D1}, fail={"quay.io"})
    assert ipl.main(["--root", str(tmp_path)], fetch=fake) == ipl.EXIT_UNMEASURED
    assert "Not checked" in capsys.readouterr().out


def test_dead_outranks_unmeasured(tmp_path):
    make_tree(tmp_path)
    assert ipl.main(["--root", str(tmp_path)], fetch=Fake({D1}, fail={"quay.io"})) == 1


def test_unexpected_status_is_unmeasured(tmp_path):
    def fetch(method, url, headers):
        return 503, {}, b""

    results = ipl.check(ipl.discover(make_tree(tmp_path)), fetch)
    assert {r.state for r in results} == {"unknown"}


def test_http_fetch_refuses_plain_http():
    with pytest.raises(OSError):
        ipl.http_fetch("HEAD", "http://example.test/v2/", {})


@pytest.mark.static
def test_the_scanner_image_pin_is_the_live_stable_digest():
    text = (
        ROOT / "modules/vulnerability-scanner/roles/vulnerability_scanner/defaults/main.yml"
    ).read_text()
    assert "f5e4e447" not in text  # pruned upstream 2026-11-29
    assert (
        "openvas-scanner:stable@sha256:f1fd24242b56d475bb9494bb0182731983a315c3608b5e98b5b3574aeae92d97"
        in text
    )

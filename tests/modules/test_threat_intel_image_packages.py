# SPDX-License-Identifier: Apache-2.0
"""The package upgrade in the threat-intel module's own image (modules/misp/image/Dockerfile): its
``RUN`` script, run by ``sh`` against fake package tools, ends well only when nothing is left to
upgrade and the fixes the image must carry are in it."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.modules.threat_intel_module import MODULE
from tests.roles.rolerun import fake

TEXT = (MODULE / "image" / "Dockerfile").read_text()
ARGS = dict(re.findall(r"^ARG (\w+)=(\S+)$", TEXT, re.M))
NGINX, PHP, BROTLI = ARGS["NGINX_VERSION"], ARGS["PHP_VERSION"], ARGS["BROTLI_VERSION"]
pytestmark = pytest.mark.skipif(shutil.which("dpkg") is None, reason="dpkg not installed")


def build(tmp_path: Path, pending: str = "", php: str = PHP.split("-")[0], **versions: str):
    """Run the script; ``versions`` replaces what the fake package list holds after the upgrade."""
    have = {"nginx": NGINX, "php8.4": PHP, "brotli": BROTLI, **versions}
    names = {"nginx": "nginx", "php8.4": "php8.4-fpm", "brotli": "libbrotli1"}
    listing = "".join(f"{s} {names[s]} {v} installed\n" for s, v in have.items() if v)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "apt.log"
    fake(
        bindir / "apt-get",
        f"import sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        f"if '-s' in sys.argv:\n    print({pending!r})\n",
    )
    fake(bindir / "dpkg-query", f"print({listing!r}, end='')\n")
    fake(bindir / "php", f"print('PHP {php} (cli)')\n")
    fake(bindir / "rm", "")  # the script cleans the image's package caches: never this machine's
    script = TEXT[TEXT.index("\nRUN ") + 5 :].replace("\\\n", " ").replace("/tmp/", f"{tmp_path}/")
    env = {**ARGS, "PATH": f"{bindir}:{os.environ['PATH']}"}
    r = subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True, timeout=60)
    return r, log.read_text().splitlines()


def test_every_package_is_upgraded_and_a_fixed_image_passes(tmp_path):
    r, apt = build(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert apt[0] == "update --error-on=any" and apt[1].startswith("upgrade -y --with-new-pkgs ")


@pytest.mark.parametrize(
    ("over", "said"),
    [
        ({"nginx": "1.26.3-3+deb13u7"}, "nginx is 1.26.3-3+deb13u7, below"),
        ({"brotli": "1.1.0-2+b7"}, "libbrotli1 is 1.1.0-2+b7, below"),
        ({"php8.4": "8.4.23-1~deb13u1"}, "php8.4-fpm is 8.4.23-1~deb13u1, below"),
        ({"nginx": ""}, "no installed nginx package"),
        ({"php": "8.4.23"}, "php -v says 8.4.23"),
        ({"pending": "Inst sudo [1] (2)"}, "left behind by the upgrade"),
    ],
)
def test_an_image_without_a_fix_is_refused(tmp_path, over, said):
    r, _ = build(tmp_path, **over)
    assert r.returncode != 0 and said in r.stdout, r.stdout + r.stderr

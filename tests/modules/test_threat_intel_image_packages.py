# SPDX-License-Identifier: Apache-2.0
"""The package upgrade in the two own images with a newer PHP (the threat-intel and feed-reader
modules' image/Dockerfile): the ``RUN`` script, run by ``sh`` against fake package tools, ends well
only when nothing is left to upgrade and the fixes the image must carry are in it."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

from tests.modules.feed_reader_module import MODULE as FEEDS
from tests.modules.threat_intel_module import MODULE as INTEL
from tests.roles.rolerun import fake


class Image:
    """One Dockerfile and the web server it serves with, if that is in the same image: source package,
    a binary package of it, the ``ARG`` naming its lowest version, and a version from before that."""

    def __init__(self, module: Path, source: str = "", binary: str = "", arg: str = "", old=""):
        self.name = module.name
        self.text = (module / "image" / "Dockerfile").read_text()
        self.args = dict(re.findall(r"^ARG (\w+)=(\S+)$", self.text, re.M))
        self.source, self.binary, self.old = source, binary, old
        self.web = self.args[arg] if arg else ""
        self.php, self.brotli = (self.args[k] for k in ("PHP_VERSION", "BROTLI_VERSION"))


IMAGES = [
    Image(INTEL),  # its web server is an image of its own
    Image(FEEDS, "apache2", "apache2-bin", "APACHE_VERSION", "2.4.69-1~deb13u1"),
]
pytestmark = pytest.mark.requires_tool("dpkg")


def build(image: Image, tmp_path: Path, pending: str = "", php: str = "", **versions: str):
    """Run the script; ``versions`` replaces what the fake package list holds after the upgrade."""
    php = php or image.php.split("-")[0]
    have = {"php8.4": image.php, "brotli": image.brotli}
    have |= {image.source: image.web} if image.source else {}
    have |= versions
    names = {image.source: image.binary, "php8.4": "php8.4-cli", "brotli": "libbrotli1"}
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
    # the first RUN only: an image may have further steps after its upgrade
    upgrade = image.text[image.text.index("\nRUN ") + 5 :].replace("\\\n", " ").split("\n", 1)[0]
    script = upgrade.replace("/tmp/", f"{tmp_path}/")
    env = {**image.args, "PATH": f"{bindir}:{os.environ['PATH']}"}
    r = subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True, timeout=60)
    return r, log.read_text().splitlines()


@pytest.mark.parametrize("image", IMAGES, ids=lambda i: i.name)
def test_every_package_is_upgraded_and_a_fixed_image_passes(image, tmp_path):
    r, apt = build(image, tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert apt[0] == "update --error-on=any"
    assert apt[1].startswith("upgrade -y --with-new-pkgs ")


CASES = [
    pytest.param(image, case, id=f"{image.name}-{case}")
    for image in IMAGES
    for case in ("web", "no-web", "brotli", "php", "php-v", "pending")
    if image.source or case not in ("web", "no-web")
]


@pytest.mark.parametrize(("image", "case"), CASES)
def test_an_image_without_a_fix_is_refused(image, tmp_path, case):
    over, said = {
        "web": ({image.source: image.old}, f"{image.binary} is {image.old}, below"),
        "no-web": ({image.source: ""}, f"no installed {image.source} package"),
        "brotli": ({"brotli": "1.1.0-2+b7"}, "libbrotli1 is 1.1.0-2+b7, below"),
        "php": ({"php8.4": "8.4.23-1~deb13u1"}, "php8.4-cli is 8.4.23-1~deb13u1, below"),
        "php-v": ({"php": "8.4.23"}, "php -v says 8.4.23"),
        "pending": ({"pending": "Inst sudo [1] (2)"}, "left behind by the upgrade"),
    }[case]
    r, _ = build(image, tmp_path, **over)
    assert r.returncode != 0 and said in r.stdout, r.stdout + r.stderr

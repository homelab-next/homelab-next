# SPDX-License-Identifier: Apache-2.0
"""The package upgrade in the five own images that have one (a module's image/Dockerfile: threat
intel, feed reader, enrichment, research, media automation): the ``RUN`` script, run by ``sh``
against fake package tools, ends well only when nothing is left to upgrade and the fixes the image
must carry are in it."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.modules.feed_reader_module import MODULE as FEEDS
from tests.modules.research_module import MODULE as RESEARCH
from tests.modules.threat_intel_module import MODULE as INTEL
from tests.roles.rolerun import fake

ROOT = Path(__file__).resolve().parents[2]


def provider(slot: str) -> Path:
    """The module that provides ``slot``: the tests name the slot, never the product."""
    (hit,) = [
        p.parent
        for p in (ROOT / "modules").glob("*/module.yml")
        if slot in (yaml.safe_load(p.read_text()).get("provides") or {}).get("slots", {})
    ]
    return hit


class Image:
    """One Dockerfile and its ``ARG`` lines."""

    def __init__(self, module: Path):
        self.name = module.name
        self.text = (module / "image" / "Dockerfile").read_text()
        self.args = dict(re.findall(r"^ARG (\w+)=(\S+)$", self.text, re.M))


class Php(Image):
    """With the web server it serves with, if that is in the same image: source package, a binary
    package of it, the ``ARG`` naming its lowest version, and a version from before that."""

    def __init__(self, module: Path, source: str = "", binary: str = "", arg: str = "", old=""):
        super().__init__(module)
        self.source, self.binary, self.old = source, binary, old
        self.web = self.args[arg] if arg else ""
        self.php, self.brotli = (self.args.get(k, "") for k in ("PHP_VERSION", "BROTLI_VERSION"))


class Python(Image):
    """With the Python packages it upgrades (name to the ``ARG`` prefix), the ones it adds, and the
    application's interpreter; ``system`` is the image's own one when the application has a virtual
    environment."""

    def __init__(self, module: Path, names: list[str], app: str, system: str = "", new=()):
        super().__init__(module)
        self.names, self.app, self.system, self.new = names, app, system, list(new)
        self.brotli = self.args.get("BROTLI_DEB_VERSION", "")

    def wheels(self) -> dict[str, tuple[str, str]]:
        named = {n: n.upper() for n in [*self.names, *self.new]}
        named |= {n: a for n, a in {"authlib": "ALIB", "pip": "INSTALLER"}.items() if n in named}
        return {n: (self.args[f"{a}_VERSION"], self.args[f"{a}_SHA256"]) for n, a in named.items()}


PHP = [
    Php(INTEL),  # its web server is an image of its own
    Php(FEEDS, "apache2", "apache2-bin", "APACHE_VERSION", "2.4.69-1~deb13u1"),
]
PYTHON = [
    Python(
        provider("enrichment"),
        ["brotli", "certifi", "pip", "pyjwt", "gitpython", "pillow", "authlib"],
        "/usr/local/bin/python3",
        new=["joserfc"],
    ),
    Python(
        RESEARCH,
        ["brotli", "certifi", "nltk", "pillow"],
        "/install/.venv/bin/python",
        "/usr/local/bin/python3",
    ),
]
BROWSER = Python(provider("media-automation"), ["certifi"], "/usr/local/bin/python3")
pytestmark = pytest.mark.requires_tool("dpkg")


def run(image: Image, tmp_path: Path, listing: dict, pending: str, held: str, paths: dict):
    """Run the image's first ``RUN`` script with fake package tools; ``listing`` is what dpkg
    holds after the upgrade (binary package to source and version), ``paths`` replaces absolute
    paths of the image with fakes."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    log = tmp_path / "apt.log"
    lines = "".join(f"{s} {b} {v} installed\n" for b, (s, v) in listing.items() if v)
    fake(
        bindir / "apt-get",
        f"import sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        f"if '-s' in sys.argv:\n    print({pending!r})\n",
    )
    fake(bindir / "apt-mark", f"print({held!r}, end='')\n")
    fake(bindir / "dpkg-query", f"print({lines!r}, end='')\n")
    # the script cleans the image's package caches: never this machine's
    for tool in ("rm", "mv", "chown"):
        fake(
            bindir / tool,
            f"import sys\nopen({str(tmp_path / 'files.log')!r}, 'a')"
            f".write({tool!r} + ' ' + ' '.join(sys.argv[1:]) + '\\n')\n",
        )
    # the first RUN only: an image may have further steps after its upgrade
    upgrade = image.text[image.text.index("\nRUN ") + 5 :].replace("\\\n", " ").split("\n", 1)[0]
    script = upgrade.replace("/tmp/", f"{tmp_path}/")
    for real, stand_in in paths.items():
        script = script.replace(real, str(stand_in))
    env = {**image.args, "PATH": f"{bindir}:{os.environ['PATH']}"}
    r = subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True, timeout=60)
    return r, log.read_text().splitlines() if log.exists() else []


def build_php(image: Php, tmp_path: Path, pending: str = "", php: str = "", **versions: str):
    """``versions`` replaces what the fake package list holds after the upgrade."""
    php = php or image.php.split("-")[0]
    have = {"php8.4": image.php, "brotli": image.brotli}
    have |= {image.source: image.web} if image.source else {}
    have |= versions
    names = {image.source: image.binary, "php8.4": "php8.4-cli", "brotli": "libbrotli1"}
    listing = {names[s]: (s, v) for s, v in have.items()}
    (tmp_path / "bin").mkdir()
    fake(tmp_path / "bin" / "php", f"print('PHP {php} (cli)')\n")
    return run(image, tmp_path, listing, pending, "", {})


# A stand-in for both interpreters: pip's check and install, and the script's own ``-c`` code run
# against the distributions of a state file.
PYTHON_FAKE = r"""
import importlib.metadata as m, json, sys, types
S = json.load(open(STATE))
who, a = WHO, sys.argv[1:]
if a[:2] == ["-m", "pip"]:
    a = a[2:]
    if a[0] == "--python":
        who, a = "app", a[2:]
    if a[0] == "check":
        if not S["silent"]:
            print("\n".join(S["check"]) or "No broken requirements found.")
        sys.exit(1 if S["check"] else 0)
    wheels = "".join(open(a[i + 1]).read() for i, x in enumerate(a) if x == "-r")
    open(LOG, "a").write(who + " " + " ".join(a) + "\n" + wheels)
    for line in wheels.splitlines():
        name, version = line.split()[0].split("==")
        if name.lower() != S["stuck"]:
            S[who][name.lower()] = version
    for name, version in S["side"].items():
        S[who].pop(name, None) if version is None else S[who].update({name: version})
    S["check"] += S["new_check"]
    json.dump(S, open(STATE, "w"))
else:
    assert a[:2] == ["-I", "-c"]
    dists = S[who]
    m.distributions = lambda: [
        types.SimpleNamespace(metadata={"Name": n}, version=v) for n, v in dists.items()
    ]
    m.version = lambda name: dists[name.lower()]
    for mod in ("authlib", "brotli", "certifi", "git", "joserfc", "jwt", "nltk", "PIL", "PIL.Image"):
        sys.modules[mod] = None if mod == S["unimportable"] else types.ModuleType(mod)
    if sys.modules["PIL"] and sys.modules["PIL.Image"]:
        sys.modules["PIL"].Image = sys.modules["PIL.Image"]
    sys.argv = ["-c", *a[3:]]
    exec(a[2])
"""


def pythons(image: Python, tmp_path: Path, missing: str = "", **state) -> dict:
    """Fake interpreters for ``image``, and the paths they stand in for; ``state`` changes what
    they hold and do."""
    app = {n: "0.1" for n in image.names if n != missing} | {"django": "4.2"}
    s = {"app": app, "system": {"pip": "26.1.2"}, "check": [], "new_check": [], "side": {}}
    s |= {"silent": False, "stuck": "", "unimportable": ""}
    s["app"] |= state.pop("already", {})
    (tmp_path / "state.json").write_text(json.dumps(s | state))
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    paths = {}
    for real, who in ((image.app, "app"), (image.system, "system")):
        if real:
            body = PYTHON_FAKE.replace("STATE", repr(str(tmp_path / "state.json")))
            body = body.replace("LOG", repr(str(tmp_path / "pip.log"))).replace("WHO", repr(who))
            fake(bindir / f"{who}-python", body)
            paths[real] = bindir / f"{who}-python"
    return paths


def build_python(
    image: Python,
    tmp_path: Path,
    pending: str = "",
    held: str = "",
    deb: str | None = None,
    **state,
):
    paths = pythons(image, tmp_path, **state)
    version = image.brotli if deb is None else deb
    return run(image, tmp_path, {"libbrotli1": ("brotli", version)}, pending, held, paths)


def build_browser(
    tmp_path: Path,
    pending: str = "",
    held: str = "",
    deb: str | None = None,
    browser: str = "",
    driver: str = "",
    line: str = "    options.add_argument('--no-sandbox')\n",
    **state,
):
    floor = BROWSER.args.get("CHROMIUM_VERSION", "")
    version = floor if deb is None else deb
    browser = browser or floor.split("-")[0]
    paths = pythons(BROWSER, tmp_path, **state)
    bindir = tmp_path / "bin"
    fake(bindir / "chromium", f"print('Chromium {browser} built on Debian')\n")
    fake(bindir / "chromedriver", f"print('ChromeDriver {driver or browser} (0)')\n")
    (tmp_path / "utils.py").write_text(line)
    paths |= {
        "/app/chromedriver": bindir / "chromedriver",
        "/app/utils.py": tmp_path / "utils.py",
    }
    listing = dict.fromkeys(("chromium", "chromium-driver"), ("chromium", version))
    return run(BROWSER, tmp_path, listing, pending, held, paths)


def build(image: Image, tmp_path: Path, **state):
    if isinstance(image, Php):
        return build_php(image, tmp_path, **state)
    if image is BROWSER:
        return build_browser(tmp_path, **state)
    return build_python(image, tmp_path, **state)


@pytest.mark.parametrize("image", [*PHP, *PYTHON, BROWSER], ids=lambda i: i.name)
def test_every_package_is_upgraded_and_a_fixed_image_passes(image, tmp_path):
    r, apt = build(image, tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert apt[0] == "update --error-on=any"
    assert apt[1].startswith("upgrade -y --with-new-pkgs --no-install-recommends ")
    assert "--force-confold" in apt[1] and apt[2] == "-s dist-upgrade"


CASES = [
    pytest.param(image, case, id=f"{image.name}-{case}")
    for image in PHP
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
    r, _ = build_php(image, tmp_path, **over)
    assert r.returncode != 0 and said in r.stdout, r.stdout + r.stderr


OTHER = "a Python distribution other than the named ones changed, appeared or went"
BROKEN = "nltk 1 has requirement certifi<2, but you have certifi 3."


WITH_PYTHON = pytest.mark.parametrize("image", [*PYTHON, BROWSER], ids=lambda i: i.name)


@WITH_PYTHON
def test_the_named_python_packages_are_installed_by_hash(image, tmp_path):
    r, _ = build(image, tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    call, *wheels = (tmp_path / "pip.log").read_text().splitlines()
    assert call.startswith("app install ")
    assert "--require-hashes --no-deps --only-binary :all: -r " in call
    got = {w.split("==")[0].lower(): w.split("==")[1] for w in wheels}
    assert got == {n: f"{v} --hash=sha256:{h}" for n, (v, h) in image.wheels().items()}
    assert all(re.fullmatch("[0-9a-f]{64}", h) for _, h in image.wheels().values())


@WITH_PYTHON
def test_a_conflict_the_upstream_image_already_had_passes(image, tmp_path):
    r, _ = build(image, tmp_path, check=[BROKEN])
    assert r.returncode == 0, r.stdout + r.stderr


@WITH_PYTHON
@pytest.mark.parametrize(
    ("over", "said"),
    [
        ({"stuck": "certifi"}, "certifi is 0.1, not "),
        ({"side": {"django": "5.0"}}, OTHER),
        ({"side": {"django": None}}, OTHER),
        ({"side": {"left-pad": "1.0"}}, OTHER),
        ({"missing": "certifi"}, OTHER),
        ({"new_check": [BROKEN]}, "pip check reports a new conflict"),
        ({"silent": True}, "pip check said nothing"),
    ],
    ids=["not-installed", "changed", "vanished", "another", "appeared", "conflict", "no-check"],
)
def test_what_pip_leaves_behind_is_refused(image, tmp_path, over, said):
    r, _ = build(image, tmp_path, **over)
    assert r.returncode != 0 and said in r.stdout, r.stdout + r.stderr


@pytest.mark.parametrize("image", PYTHON, ids=lambda i: i.name)
@pytest.mark.parametrize(
    ("over", "said"),
    [
        ({"deb": "1.0.9-1"}, "libbrotli1 is 1.0.9-1, below"),
        ({"deb": ""}, "no installed brotli package"),
        ({"pending": "Inst sudo [1] (2)"}, "left behind by the upgrade"),
        ({"held": "perl\n"}, "held packages would keep their holes: perl"),
    ],
    ids=["brotli", "no-brotli", "pending", "held"],
)
def test_a_python_image_is_refused(image, tmp_path, over, said):
    r, _ = build_python(image, tmp_path, **over)
    assert r.returncode != 0 and said in r.stdout, r.stdout + r.stderr


NEW = [pytest.param(i, n, id=f"{i.name}-{n}") for i in PYTHON for n in i.new]


@pytest.mark.parametrize(("image", "name"), NEW)
def test_a_new_package_the_image_already_has_is_refused(image, name, tmp_path):
    r, apt = build_python(image, tmp_path, already={name: "1.0"})
    assert r.returncode != 0 and f"{name} is already in the image" in r.stdout, r.stdout
    assert apt == []


IMPORTS = [
    pytest.param(image, module, id=f"{image.name}-{module}")
    for image, modules in (
        (PYTHON[0], ("certifi", "jwt", "git", "PIL.Image", "authlib", "joserfc")),
        (PYTHON[1], ("certifi", "nltk", "PIL.Image")),
        (BROWSER, ("certifi",)),
    )
    for module in modules
]


@pytest.mark.parametrize(("image", "module"), IMPORTS)
def test_a_python_package_that_does_not_import_is_refused(image, module, tmp_path):
    r, _ = build(image, tmp_path, unimportable=module)
    assert r.returncode != 0 and module in r.stderr, r.stdout + r.stderr


def test_the_new_driver_is_moved_and_the_removed_libraries_stay_removed(tmp_path):
    r, _ = build_browser(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    done = (tmp_path / "files.log").read_text().splitlines()
    driver = tmp_path / "bin" / "chromedriver"
    assert f"mv /usr/bin/chromedriver {driver}" in done
    assert f"chown flaresolverr:flaresolverr {driver}" in done
    assert any(d.startswith("rm -f /usr/lib/x86_64-linux-gnu/libmfxhw") for d in done)
    gone = next(d for d in done if d.startswith("rm -r "))  # not -f: a path that moved is an error
    for part in ("linux", "macos", "windows", "selenium-manager.cdx.json"):
        assert f"/selenium/webdriver/common/{part}" in gone
    assert "options.add_argument('about:blank')" in (tmp_path / "utils.py").read_text()


@pytest.mark.parametrize(
    ("over", "said"),
    [
        ({"deb": "156.0.1-1~deb12u1"}, "chromium is 156.0.1-1~deb12u1, below"),
        ({"deb": ""}, "no installed chromium package"),
        ({"pending": "Inst sudo [1] (2)"}, "left behind by the upgrade"),
        ({"held": "chromium\n"}, "held packages would keep their holes: chromium"),
        ({"driver": "999.0.0.0"}, "its driver 999.0.0.0"),
        ({"browser": "156.0.1000.1"}, "the browser says 156.0.1000.1, below"),
        ({"line": "pass\n"}, "the start page line did not go into utils.py"),
    ],
    ids=["chromium", "no-chromium", "pending", "held", "driver", "browser", "start-line"],
)
def test_a_browser_image_is_refused(tmp_path, over, said):
    r, _ = build_browser(tmp_path, **over)
    assert r.returncode != 0 and said in r.stdout, r.stdout + r.stderr

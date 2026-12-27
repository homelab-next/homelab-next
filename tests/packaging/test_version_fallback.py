# SPDX-License-Identifier: Apache-2.0
"""``homelabnext.__version__`` on a checkout that is not installed is the checkout's own version.

It used to fall back to ``0.0.0+local``, which no changelog section names, so anything that looks
the running version up in CHANGELOG.md (``hnx deploy-changed --to``, the events tests) failed on an
uninstalled tree and passed only where the wheel happened to be installed."""

import subprocess
import sys
from pathlib import Path

import homelabnext
from homelabnext import _version

#: the package as an uninstalled checkout has it, imported in a fresh interpreter: this process's
#: ``homelabnext``, import path and finders are shared with every test before this one (a reload
#: here once answered for another copy of the package than the one meant)
_CODE = (
    "import sys; sys.path.insert(0, sys.argv[1]); from importlib import metadata\n"
    "def missing(name): raise metadata.PackageNotFoundError(name)\n"
    "metadata.version = missing\n"
    "import homelabnext\n"
    "for name in sys.argv[2:]: __import__(name)\n"
    "assert homelabnext.__file__.startswith(sys.argv[1]), homelabnext.__file__\n"
    "print(homelabnext.__version__)\n"
)


def _uninstalled_version(tmp_path, files=("__init__.py", "_version.py"), *imports):
    """``__version__`` of a copy of these files of the checkout's package, with no metadata."""
    pkg = tmp_path / "copy" / "homelabnext"
    pkg.mkdir(parents=True)
    src = Path(__file__).resolve().parents[2] / "homelabnext"
    for name in files:
        (pkg / name).write_bytes((src / name).read_bytes())
    r = subprocess.run(
        [sys.executable, "-I", "-c", _CODE, str(pkg.parent), *imports],
        cwd=pkg.parent, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def test_an_uninstalled_checkout_reports_the_single_source_version(tmp_path):
    assert _uninstalled_version(tmp_path) == _version.VERSION


def test_the_fallback_version_has_a_changelog_section(tmp_path):
    changelog = (Path(__file__).resolve().parents[2] / "CHANGELOG.md").read_text()
    assert f"## [{_uninstalled_version(tmp_path)}]" in changelog


def test_a_partial_copy_without_the_version_module_still_imports(tmp_path):
    """config_leak_scan copies only ``__init__.py`` and ``shapes.py`` of the package to the host it
    scans: the package must import there, with no ``_version`` beside it and no metadata."""
    files = ("__init__.py", "shapes.py")
    assert _uninstalled_version(tmp_path, files, "homelabnext.shapes") == "0.0.0+local"


def test_another_copy_of_the_package_on_the_path_does_not_change_the_answer(tmp_path, monkeypatch):
    """A test worker's import path is shared: what stands first on it must not decide what these
    tests read."""
    other = tmp_path / "other" / "homelabnext"
    other.mkdir(parents=True)
    (other / "__init__.py").write_bytes(Path(homelabnext.__file__).read_bytes())
    monkeypatch.syspath_prepend(str(other.parent))
    assert _uninstalled_version(tmp_path) == _version.VERSION

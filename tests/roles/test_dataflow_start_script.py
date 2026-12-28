# SPDX-License-Identifier: Apache-2.0
"""The dataflow role's own ``common.sh``, which stands in for the image's: its replace function keeps
a value off every command line and writes it as it is, the file differs from the image's in that
function only, and the role refuses an image that brings another original."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess

import pytest
from rolerun import fake, run_role
from test_dataflow_role import MID, ROLE, ROLE_DIR, ROLE_VARS, P, secrets, vs

SCRIPT = ROLE_DIR / "files" / "common.sh"
WANT = ROLE_VARS[f"{P}_common_sh_sha256"]


@pytest.mark.parametrize(
    "value",
    [
        "plain.~+=/-value",
        "a/b",
        "a&b",
        "a|b",
        "a\\b",
        'a"b',
        "a$HOME$(id)b",
        "a'b:c",
        "\\1 \\n &|",
        "",
    ],
)
def test_the_replace_function_writes_the_value_as_it_is_and_in_no_argument(tmp_path, value):
    log = tmp_path / "argv.log"
    for tool in ("sed", "awk"):
        fake(
            tmp_path / tool,
            f"import os, sys\nopen({str(log)!r}, 'a').write(repr(sys.argv[1:]) + '\\n')\n"
            f"os.execv('/usr/bin/{tool}', ['{tool}', *sys.argv[1:]])\n",
        )
    target = tmp_path / "props"
    target.write_text("a.key=old\nother=1\n")
    subprocess.run(
        ["sh", "-eu", "-c", f'{P.upper()}_HOME=/nowhere; . "$1"; prop_replace a.key "$VALUE" "$2"',
         "sh", str(SCRIPT), str(target)],
        check=True,
        capture_output=True,
        env={"PATH": f"{tmp_path}:/usr/bin:/bin", "HOME": str(tmp_path), "VALUE": value},
    )  # fmt: skip
    assert target.read_text() == f"a.key={value}\nother=1\n"
    assert not value or value not in log.read_text()


def test_the_file_differs_from_the_images_only_in_that_function():
    text = SCRIPT.read_text()
    # the repository's header (licence and script catalog), up to the first empty line
    text, header = re.subn(
        r"\A(#![^\n]*\n)# SPDX-License-Identifier.*?\n\n", r"\1", text, flags=re.S
    )
    text, notes = re.subn(r"\n# CHANGED FROM THE IMAGE'S OWN FILE.*?\n(?=\n)", "", text, flags=re.S)
    head, rest = text.split("  value=$2\n", 1)
    _, tail = rest.split(
        "  printf '%s\\n' \"s|^$1=.*\\$|$1=${value}|\" | sed -i -f - ${target_file}\n"
    )
    original = head + '  sed -i -e "s|^$1=.*$|$1=$2|"  ${target_file}\n' + tail
    assert header == 1 and notes == 1 and hashlib.sha256(original.encode()).hexdigest() == WANT


def _docker(tmp_path, checksum):
    log = tmp_path / "docker.log"
    fake(
        tmp_path / "bin" / "docker",
        f"import sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        f"print('{checksum}  {ROLE_VARS[f'{P}_common_sh_path']}')\n",
    )
    return log


def _run(tmp_path, checksum, tasks_from, **extra):
    (tmp_path / "bin").mkdir(exist_ok=True)
    log = _docker(tmp_path, checksum)
    env = {**secrets(), "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    v = vs(tmp_path, start=True)
    v.update(extra)
    return run_role(tmp_path, ROLE, tasks_from, v, env=env), log


def test_the_images_own_file_is_proved_before_the_roles_is_written(tmp_path):
    image = {f"{P}_start_scripts_image": "registry.example.com/flow:1"}
    r, log = _run(tmp_path, WANT, "start_scripts", **image)
    assert r.returncode == 0, r.stdout + r.stderr
    written = tmp_path / "app" / "scripts" / "common.sh"
    assert written.read_bytes() == SCRIPT.read_bytes() and written.stat().st_mode & 0o777 == 0o644
    assert "--entrypoint sha256sum registry.example.com/flow:1" in log.read_text()


def test_an_image_with_another_common_sh_is_refused_and_nothing_is_written(tmp_path):
    image = {f"{P}_start_scripts_image": "registry.example.com/flow:2"}
    r, _ = _run(tmp_path, "0" * 64, "start_scripts", **image)
    assert r.returncode != 0 and "brings another" in r.stdout
    assert not (tmp_path / "app" / "scripts").exists()


def test_a_dry_run_pulls_no_image_and_says_what_it_did_not_compare(tmp_path):
    v = {**vs(tmp_path, start=True), f"{P}_start_scripts_image": "registry.example.com/flow:3"}
    env = {**secrets(), "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    log = tmp_path / "docker.log"
    (tmp_path / "bin").mkdir()
    fake(
        tmp_path / "bin" / "docker",
        f"import sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\nsys.exit(125)\n",
    )
    dry = run_role(tmp_path, ROLE, "start_scripts", v, env=env, check=True)
    assert dry.returncode == 0 and "was not compared" in dry.stdout, dry.stdout + dry.stderr
    assert "--pull never" in log.read_text() and "--pull missing" not in log.read_text()
    assert not (tmp_path / "app" / "scripts").exists()
    real = run_role(tmp_path, ROLE, "start_scripts", v, env=env)
    assert real.returncode != 0 and "--pull missing" in log.read_text()


def test_an_upgrade_to_such_an_image_is_refused_before_it_is_recorded(tmp_path):
    target = f"docker.io/apache/{MID}:99.0.0@sha256:{'a' * 64}"
    r, _log = _run(tmp_path, "0" * 64, "upgrade", **{f"{P}_target_image": target})
    assert r.returncode != 0 and "brings another" in r.stdout, r.stdout + r.stderr
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


def test_the_service_mounts_the_roles_file_read_only_over_the_images(tmp_path):
    env = secrets()
    r = run_role(tmp_path, ROLE, "main", vs(tmp_path), env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "app" / "docker-compose.yml").read_text()
    assert f"{tmp_path}/app/scripts/common.sh:{ROLE_VARS[f'{P}_common_sh_path']}:ro" in text
    assert (tmp_path / "app" / "scripts" / "common.sh").is_file()

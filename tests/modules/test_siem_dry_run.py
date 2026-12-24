# SPDX-License-Identifier: Apache-2.0
"""The SIEM module's dry run (``ansible-playbook --check --diff``) names the native rule and
decoder files a real run would change, and leaves the manager alone.

``tasks/rules.yml`` runs for real against a data root under ``tmp_path`` with stand-ins for docker
and the ``hnx`` command."""

from __future__ import annotations

import grp
import os
import pwd
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from homelabnext.registry.model import secret_env_name
from tests.modules.test_siem_module import MODULE, ROLE, ROLE_DIR, P, defaults
from tests.roles.rolerun import calls, fake, logging_fake, run_role

TASKS = ROLE_DIR / "tasks"

RULE = '<group name="site,"><rule level="{level}"/></group>\n'
DECODER = '<decoder name="site"/>\n'
SIGMA = '<group name="sigma,"/>'
HELD = "What the manager would load and remove"


def _tree(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): p.read_text() for p in sorted(root.rglob("*")) if p.is_file()
    } | {str(p.relative_to(root)) + "/": "" for p in root.rglob("*") if p.is_dir()}


def _put(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o640)  # as the role stages and the loader installs: only the content differs


def _run(tmp_path: Path, check: bool = True) -> subprocess.CompletedProcess:
    logging_fake(tmp_path, "docker")
    hnx = fake(
        tmp_path / "hnx",
        "import sys\na = sys.argv[1:]\n"
        "if 'compile' in a: open(a[a.index('--out') + 1], 'w').write('<group name=\"sigma,\"/>')\n",
    )
    return run_role(
        tmp_path,
        ROLE,
        "rules",
        {
            P + "data_root": str(tmp_path / "data"),
            P + "dir": str(tmp_path / "compose"),
            P + "native_dir": str(tmp_path / "site"),
            P + "sigma_roots": [str(tmp_path / "sigma")],
            P + "hnx_cli": [hnx],
            P + "owner": pwd.getpwuid(os.getuid()).pw_name,
            P + "group": grp.getgrgid(os.getgid()).gr_name,
            P + "manager_gid": os.getgid(),
            P + "alert_forward_url": "https://hook.example.com/alerts",
            P + "restart_services": [],
            P + "logical_id": "siem",
        },
        env={
            "ANSIBLE_ROLES_PATH": str(MODULE / "roles"),
            "ANSIBLE_DIFF_ALWAYS": "True",
            secret_env_name(defaults()[P + "alert_auth_ref"]): "Bearer " + "x" * 32,
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
        },
        check=check,
    )


def _result(out: str, task: str) -> str:
    """The output of one task, from its banner to the next."""
    found = re.search(
        rf"TASK \[{ROLE} : {re.escape(task)}\] \*+\n(.*?)(?=\nTASK \[|\nPLAY )", out, re.S
    )
    assert found, f"no task {task!r} in:\n{out}"
    return found.group(1)


def _changed(out: str, task: str) -> list[str]:
    return sorted(
        re.findall(r"^changed: \[localhost\](?: => \(item=(.*)\))?$", _result(out, task), re.M)
    )


def _named(out: str) -> list[str]:
    """The lines the comparison with the manager printed (none when it was skipped)."""
    return re.findall(r'"((?:load|remove) [^"]+)"', _result(out, HELD))


def _site(tmp_path: Path) -> None:
    _put(tmp_path / "site" / "rules" / "same.xml", RULE.format(level=3))
    _put(tmp_path / "site" / "rules" / "edited.xml", RULE.format(level=12))
    _put(tmp_path / "site" / "decoders" / "new.xml", DECODER)


@pytest.mark.requires_tool("ansible-playbook")
def test_a_dry_run_names_every_file_that_would_change_and_writes_nothing(tmp_path):
    _site(tmp_path)
    for base, pre in (("data/config/native", ""), ("data/manager/etc", "hnx-")):
        _put(tmp_path / base / "rules" / f"{pre}same.xml", RULE.format(level=3))
        _put(tmp_path / base / "rules" / f"{pre}edited.xml", RULE.format(level=5))
        _put(tmp_path / base / "rules" / f"{pre}gone.xml", RULE.format(level=7))
    (tmp_path / "data" / "config" / "native" / "decoders").mkdir()
    (tmp_path / "data" / "manager" / "integrations").mkdir()
    before = _tree(tmp_path / "data")

    r = _run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    out = r.stdout
    assert _changed(out, "Stage the native files") == ["decoders/new.xml", "rules/edited.xml"]
    assert 'level="5"' in out and 'level="12"' in out  # the diff of the edited rule
    assert _changed(out, "Stage the compiled Sigma bundles") == ["rules/zz-sigma-0.xml"]
    assert len(_changed(out, "Unstage what the site no longer has")) == 1
    assert "gone.xml" in _result(out, "Unstage what the site no longer has")
    assert _changed(out, "Install the alert integration's files") == [
        "custom-hnx-alert",
        "custom-hnx-alert.py",
    ]
    assert _changed(
        out, "Write the integration's settings (source, TLP label, rule-to-detection map)"
    )
    assert "x" * 32 not in out + r.stderr
    assert _named(out) == [
        "load decoders/new.xml",
        "load rules/edited.xml",
        "load rules/zz-sigma-0.xml",
        "remove rules/gone.xml",
    ]
    assert "skipping:" in _result(
        out, "Test, load and restart (the previous set comes back when either fails)"
    )
    assert calls(tmp_path) == []
    assert _tree(tmp_path / "data") == before


# the site is the same in every case; "held" is what the manager runs with, "staged" the last staging
SITE = {
    "rules/same.xml": RULE.format(level=3),
    "rules/edited.xml": RULE.format(level=12),
    "decoders/new.xml": DECODER,
    "rules/zz-sigma-0.xml": SIGMA,
}


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    ("staged", "held", "named"),
    [
        # an earlier load was refused and put back: the staging already has the new files
        pytest.param(
            SITE,
            {"rules/same.xml": SITE["rules/same.xml"], "rules/edited.xml": RULE.format(level=5),
             "rules/zz-sigma-0.xml": SIGMA},
            ["load decoders/new.xml", "load rules/edited.xml"],
            id="refused-load",
        ),
        # the refused edit and a refused new file were then taken back out of the site
        pytest.param(
            SITE | {"rules/edited.xml": RULE.format(level=15), "rules/refused.xml": "<bad/>"},
            SITE,
            [],
            id="taken-back",
        ),
        # a removal was refused and the old file put back: held, no longer staged
        pytest.param(SITE, SITE | {"rules/old.xml": "<group/>"}, ["remove rules/old.xml"], id="removal"),
    ],
)  # fmt: skip
def test_a_dry_run_compares_the_sites_files_with_what_the_manager_holds(
    tmp_path, staged, held, named
):
    _site(tmp_path)
    for name, text in staged.items():
        _put(tmp_path / "data" / "config" / "native" / name, text)
    etc = tmp_path / "data" / "manager" / "etc"
    for name, text in held.items():
        kind, file = name.split("/")
        _put(etc / kind / f"hnx-{file}", text)
    _put(etc / "rules" / "local_rules.xml", "<group/>")  # the product's own: never compared
    (etc / "decoders").mkdir(exist_ok=True)
    (tmp_path / "data" / "manager" / "integrations").mkdir()

    r = _run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _named(r.stdout) == named
    assert calls(tmp_path) == []


@pytest.mark.requires_tool("ansible-playbook")
def test_after_a_real_run_a_dry_run_counts_only_the_one_changed_rule(tmp_path):
    _site(tmp_path)
    (tmp_path / "data" / "manager" / "etc").mkdir(parents=True)
    (tmp_path / "data" / "manager" / "integrations").mkdir()
    real = _run(tmp_path, check=False)
    assert real.returncode == 0, real.stdout + real.stderr
    assert (tmp_path / "data" / "manager" / "etc" / "rules" / "hnx-edited.xml").is_file()
    called = calls(tmp_path)

    quiet = _run(tmp_path)
    assert quiet.returncode == 0, quiet.stdout + quiet.stderr
    assert re.search(r"localhost +: ok=\d+ +changed=0 ", quiet.stdout), quiet.stdout

    _put(tmp_path / "site" / "rules" / "edited.xml", RULE.format(level=14))
    r = _run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _changed(r.stdout, "Stage the native files") == ["rules/edited.xml"]
    assert _named(r.stdout) == ["load rules/edited.xml"]
    assert re.search(r"localhost +: ok=\d+ +changed=2 ", r.stdout), r.stdout
    assert calls(tmp_path) == called


@pytest.mark.requires_tool("ansible-playbook")
def test_a_dry_run_of_a_first_install_does_not_fail(tmp_path):
    _site(tmp_path)
    r = _run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert _changed(r.stdout, "Stage the native files") == [
        "decoders/new.xml",
        "rules/edited.xml",
        "rules/same.xml",
    ]
    assert _changed(r.stdout, "Stage the compiled Sigma bundles") == ["rules/zz-sigma-0.xml"]
    assert _named(r.stdout) == [f"load {name}" for name in sorted(SITE)]
    assert calls(tmp_path) == []
    assert not (tmp_path / "data").exists()


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    ("check", "start", "loads", "says"),
    [
        (True, True, True, True),
        (False, True, True, False),
        (True, False, False, False),
        (False, False, False, False),
    ],
)
def test_the_loader_is_taken_in_a_dry_run_too(tmp_path, check, start, loads, says):
    main = yaml.safe_load((TASKS / "main.yml").read_text())
    i = next(n for n, t in enumerate(main) if t.get("ansible.builtin.include_tasks") == "rules.yml")
    stand_in = {"ansible.builtin.debug": {"msg": "LOADER"}, "when": main[i]["when"]}
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
             "vars": {P + "start": start}, "tasks": [stand_in, main[i + 1]]}]  # fmt: skip
    (tmp_path / "p.yml").write_text(yaml.safe_dump(play))
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", str(tmp_path / "p.yml"), *(["--check"] * check)],
        capture_output=True, text=True, cwd=tmp_path,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    assert ('"msg": "LOADER"' in r.stdout) is loads
    assert ("not looked at in a dry run: " in r.stdout) is says

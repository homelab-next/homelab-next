# SPDX-License-Identifier: Apache-2.0
"""``clamav_freshclam_enabled: false``: a guest whose signatures are brought from outside keeps freshclam off on every
run, and its health hook still judges their age. The role's own main runs (its package task taken out) against a
``systemctl`` on PATH that holds the units' state, so the real systemd module is what decides to stop or start."""

from __future__ import annotations

import grp
import os
import shutil
from pathlib import Path

import pytest
import yaml
from rolerun import fake, run_role

ROOT = Path(__file__).resolve().parents[2]
ROLES = ROOT / "ansible" / "roles"

SYSTEMCTL = r"""
import os, sys
a = [x for x in sys.argv[1:] if not x.startswith("-")]
if not a:
    sys.exit(0)
verb, unit = a[0], a[1].removesuffix(".service") if len(a) > 1 else ""
en, act = f"{STATE}/{unit}.enabled", f"{STATE}/{unit}.active"
open(f"{STATE}/calls", "a").write(" ".join(sys.argv[1:]) + "\n")
masked = f"{STATE}/{a[1] if len(a) > 1 else unit}.masked"
if verb == "show":
    load = "masked" if os.path.exists(masked) else "loaded"
    print(f"LoadState={load}\nActiveState=" + ("active" if os.path.exists(act) else "inactive"))
elif verb == "mask":
    open(masked, "w").close()
elif verb == "is-enabled" and os.path.exists(masked):
    print("masked")
    sys.exit(1)
elif verb == "is-enabled":
    print("enabled" if os.path.exists(en) else "disabled")
    sys.exit(0 if os.path.exists(en) else 1)
elif verb in ("is-active", "is-failed"):
    on = verb == "is-active" and os.path.exists(act)
    print("active" if on else "inactive")
    sys.exit(0 if on else 3)
elif verb == "enable":
    open(en, "w").close()
    if "--now" in sys.argv:
        open(act, "w").close()
elif verb == "disable" and os.path.exists(en):
    os.remove(en)
elif verb in ("start", "restart"):
    open(act, "w").close()
elif verb == "stop" and os.path.exists(act):
    os.remove(act)
"""


class Guest:
    def __init__(self, tmp: Path):
        self.tmp, self.state = tmp, tmp / "units-state"
        self.state.mkdir()
        (tmp / "path").mkdir()
        cli = fake(tmp / "path" / "systemctl", SYSTEMCTL.replace("{STATE}", str(self.state)))
        self.env = {"PATH": f"{tmp / 'path'}:{os.environ['PATH']}"}
        self.role = tmp / "roles" / "clamav"
        shutil.copytree(ROLES / "clamav", self.role)
        shutil.copytree(ROLES / "last_run", tmp / "roles" / "last_run")
        main = self.role / "tasks" / "main.yml"
        tasks = yaml.safe_load(main.read_text())
        kept = [t for t in tasks if "ansible.builtin.apt" not in t]
        assert len(kept) == len(tasks) - 1
        kept.insert(0, {"ansible.builtin.set_fact": {"clamav_packages": {"changed": False}}})
        main.write_text(yaml.safe_dump(kept, sort_keys=False))
        db = tmp / "clamdb"
        db.mkdir()
        (tmp / "freshclam.conf").write_text("DatabaseMirror database.clamav.net\n")
        self.vars = {
            "ansible_facts": {"os_family": "Debian"},
            "clamav_paths": [str(tmp)],
            "clamav_unit_dir": str(tmp / "units"),
            "clamav_script": str(tmp / "bin" / "scan"),
            "clamav_state_dir": str(tmp / "state"),
            "clamav_systemctl_cli": cli,
            "clamav_database_dir": str(db),
            "clamav_freshclam_config": str(tmp / "freshclam.conf"),
            "clamav_last_run_dir": str(tmp / "last-run"),
            "clamav_last_run_writer": str(tmp / "bin" / "hnx-last-run"),
            "clamav_last_run_group": grp.getgrgid(os.getgid()).gr_name,
        }
        (tmp / "units").mkdir()

    def main(self, **kw):
        env = {**self.env, "ANSIBLE_ROLES_PATH": str(self.tmp / "roles")}
        r = run_role(self.tmp, str(self.role), "main", {**self.vars, **kw}, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        return r.stdout

    def freshclam(self) -> tuple[bool, bool]:
        return tuple((self.state / f"clamav-freshclam.{s}").exists() for s in ("enabled", "active"))


def test_freshclam_stays_off_when_switched_off_and_comes_back(tmp_path):
    guest = Guest(tmp_path)
    guest.main()
    assert guest.freshclam() == (True, True)
    guest.main(clamav_freshclam_enabled=False)
    assert guest.freshclam() == (False, False)
    # a changed mirror notifies the restart handler: it must not start the daemon again
    guest.main(clamav_freshclam_enabled=False, clamav_private_mirror="mirror.example.internal")
    assert guest.freshclam() == (False, False)
    again = guest.main(
        clamav_freshclam_enabled=False, clamav_private_mirror="mirror.example.internal"
    )
    assert "changed=0 " in again, again
    assert guest.freshclam() == (False, False)
    guest.main()
    assert guest.freshclam() == (True, True)


@pytest.mark.parametrize("age_days", [0, 30, None])
def test_health_judges_the_age_of_signatures_that_come_from_outside(tmp_path, age_days):
    state, db = tmp_path / "state", tmp_path / "clamdb"
    state.mkdir()
    db.mkdir()
    (state / "last-run").write_text("0\n")
    if age_days is not None:
        (db / "daily.cld").write_text("")
        then = (db / "daily.cld").stat().st_mtime - age_days * 86400
        os.utime(db / "daily.cld", (then, then))
    values = {
        "clamav_state_dir": str(state),
        "clamav_database_dir": str(db),
        "clamav_freshclam_enabled": False,
    }
    r = run_role(tmp_path, "clamav", "health", values)
    out = " ".join(r.stdout.split())
    assert "the signatures come from outside this guest" in out, out
    assert (r.returncode == 0) is (age_days == 0), out
    assert ("look at the feed that brings them" in out) is (age_days != 0), out

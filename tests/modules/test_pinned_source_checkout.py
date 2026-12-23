# SPDX-License-Identifier: Apache-2.0
"""The source checkout of ``modules/raptor`` and ``modules/caldera`` (tasks/source.yml), run for real
against a throwaway repository: a second run over the shallow tag checkout must work (ansible's git
module crashes there when given ``depth``), change nothing and not need the remote."""

from __future__ import annotations

import grp
import os
import pwd
import subprocess
from pathlib import Path

import pytest

from tests.roles.rolerun import run_role

ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.requires_tool("ansible-playbook", "git")


def _git_env(tmp: Path) -> dict:
    """A git with no configuration of the machine's own; local submodules allowed."""
    return {
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "protocol.file.allow",
        "GIT_CONFIG_VALUE_0": "always",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }


class Upstream:
    """A repository with a submodule and the tags v1 (lightweight) and v2 (annotated)."""

    def __init__(self, tmp: Path, module: str):
        self.tmp, self.module, self.env = tmp, module, _git_env(tmp)
        self.repo, self.plug = tmp / "upstream", tmp / "plug"
        self.src = tmp / "src"
        plug = self.plug
        for repo in (plug, self.repo):
            self.git(tmp, "init", "-q", "-b", "main", str(repo))
        self.commit(plug, "p", "plugin\n")
        self.commit(self.repo, "f", "one\n")
        self.git(self.repo, "submodule", "add", "-q", f"file://{plug}", "plug")
        self.git(self.repo, "commit", "-qm", "plug")
        self.git(self.repo, "tag", "v1")
        self.v1 = self.git(self.repo, "rev-parse", "HEAD")
        self.commit(self.repo, "f", "two\n")
        self.git(self.repo, "tag", "-a", "v2", "-m", "v2")
        self.v2 = self.git(self.repo, "rev-parse", "HEAD")

    def git(self, cwd: Path, *args: str) -> str:
        r = subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True, text=True, check=True, env={**os.environ, **self.env},
        )  # fmt: skip
        return r.stdout.strip()

    def commit(self, repo: Path, name: str, text: str) -> None:
        (repo / name).write_text(text)
        self.git(repo, "add", name)
        self.git(repo, "commit", "-qm", name)

    def run(self, version: str, commit: str, check: bool = False) -> tuple[int, int, str]:
        """(return code, number of changed tasks, output) of one run of the role's source.yml."""
        m = self.module
        extra = {
            f"{m}_source_repository": f"file://{self.repo}",
            f"{m}_version": version,
            f"{m}_source_commit": commit,
            f"{m}_src": str(self.src),
            f"{m}_config_dir": str(self.tmp),
            f"{m}_owner": pwd.getpwuid(os.getuid()).pw_name,
            f"{m}_group": grp.getgrgid(os.getgid()).gr_name,
        }
        role = str(ROOT / "modules" / m / "roles" / m)
        r = run_role(self.tmp, role, "source", extra, env=self.env, check=check)
        out = r.stdout + r.stderr
        changed = [line for line in out.splitlines() if line.startswith("changed:")]
        return r.returncode, len(changed), out


@pytest.fixture(params=["raptor", "caldera"])
def up(request, tmp_path):
    return Upstream(tmp_path, request.param)


def test_a_second_run_changes_nothing_without_the_remote_and_drift_is_put_back(up):
    rc, changed, out = up.run("v1", up.v1)
    assert rc == 0 and changed >= 1, out
    assert up.git(up.src, "rev-parse", "--is-shallow-repository") == "true"
    away = up.repo.rename(up.tmp / "away")  # a sealed guest: any contact with the remote would fail
    rc, changed, out = up.run("v1", up.v1)
    assert rc == 0 and changed == 0, out
    (up.src / "f").write_text("edited\n")
    (up.src / "plug" / "p").write_text("edited\n")
    (up.src / "plug" / "untracked").write_text("kept\n")
    rc, changed, out = up.run("v1", up.v1)
    assert rc == 0 and changed == 1, out
    assert (up.src / "f").read_text() == "one\n" and (
        up.src / "plug" / "p"
    ).read_text() == "plugin\n"
    assert (up.src / "plug" / "untracked").exists()
    rc, changed, out = up.run("v1", up.v1)
    assert rc == 0 and changed == 0, out
    rc, changed, out = up.run("v1", up.v1, check=True)
    assert rc == 0 and changed == 0, out
    away.rename(up.repo)


def test_a_new_pin_upgrades_an_existing_shallow_checkout(up):
    assert up.run("v1", up.v1)[0] == 0
    (up.src / "f").write_text("edited\n")
    rc, changed, out = up.run("v2", up.v2)
    assert rc == 0 and changed >= 1, out
    assert up.git(up.src, "rev-parse", "HEAD") == up.v2
    assert (up.src / "f").read_text() == "two\n" and (up.src / "plug" / "p").exists()
    rc, changed, out = up.run("v2", up.v2)
    assert rc == 0 and changed == 0, out


def test_a_missing_submodule_is_fetched_and_not_taken_for_a_finished_checkout(up):
    assert up.run("v1", up.v1)[0] == 0
    up.git(up.src, "submodule", "deinit", "-q", "-f", "plug")
    rc, _, out = up.run("v1", up.v1)
    assert rc == 0, out
    assert (up.src / "plug" / "p").read_text() == "plugin\n"


def test_a_moved_tag_is_refused_on_a_first_clone_and_on_every_run_after_it(up):
    up.git(up.repo, "tag", "-f", "v1", up.v2)
    for _ in range(2):
        rc, _, out = up.run("v1", up.v1)
        assert rc != 0 and "the tag moved or the pin is wrong" in out, out


def test_a_version_change_to_a_moved_tag_or_with_the_old_commit_is_refused(up):
    assert up.run("v1", up.v1)[0] == 0
    rc, _, out = up.run("v2", up.v1)  # the version was bumped, the commit was not
    assert rc != 0 and "the tag moved or the pin is wrong" in out, out
    if up.module == "raptor":
        assert (up.tmp / "installing").read_text() == f"v1 at {up.v1}\n"  # not marked for v2
        # refused before the fetch: the unchecked release is not put there
        assert up.git(up.src, "rev-parse", "HEAD") == up.v1
        assert (up.src / "f").read_text() == "one\n" and "source was not touched" in out
    up.git(up.repo, "tag", "-f", "v3", up.v2)
    rc, _, out = up.run("v3", up.v1)
    assert rc != 0 and "the tag moved or the pin is wrong" in out, out


def test_an_upgrade_passes_a_release_between_that_recorded_an_unpublished_plugin_commit(up):
    """A later fetch brings that history, and git's default then asks the plugin's remote for every
    commit it records, one the remote no longer has included."""
    assert up.run("v1", up.v1)[0] == 0
    up.git(up.repo, "update-index", "--cacheinfo", f"160000,{'1' * 40},plug")
    up.git(up.repo, "commit", "-qm", "lost")
    up.git(
        up.repo,
        "update-index",
        "--cacheinfo",
        f"160000,{up.git(up.plug, 'rev-parse', 'HEAD')},plug",
    )
    up.git(up.repo, "commit", "-qm", "found")
    up.git(up.repo, "tag", "v3")
    rc, _, out = up.run("v3", up.git(up.repo, "rev-parse", "HEAD"))
    assert rc == 0, out


def test_an_upgrade_cut_short_before_the_plugins_moved_is_finished_by_the_next_run(up):
    assert up.run("v1", up.v1)[0] == 0
    up.commit(up.plug, "p", "newer\n")
    newer = up.git(up.plug, "rev-parse", "HEAD")
    up.git(up.repo, "update-index", "--cacheinfo", f"160000,{newer},plug")
    up.git(up.repo, "commit", "-qm", "newer plugin")
    up.git(up.repo, "tag", "v3")
    v3 = up.git(up.repo, "rev-parse", "HEAD")
    away = up.plug.rename(up.tmp / "away")
    assert up.run("v3", v3)[0] != 0
    assert up.git(up.src, "rev-parse", "HEAD") == v3  # the case: the tree moved, the plugin did not
    away.rename(up.plug)
    rc, changed, out = up.run("v3", v3)
    assert rc == 0 and changed >= 1, out
    assert (up.src / "plug" / "p").read_text() == "newer\n"
    rc, changed, out = up.run("v3", v3)
    assert rc == 0 and changed == 0, out

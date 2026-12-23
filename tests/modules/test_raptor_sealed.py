# SPDX-License-Identifier: Apache-2.0
"""``modules/raptor``: a target from a git bundle, the rule cache, the sample scan, and what a run
leaves when it is stopped or has no network.

Everything around the framework is real: git and its bundles, the wrapper as a process, the
namespaces it puts a scan in.  Only the framework itself is a stand-in (``FRAMEWORK``): like
upstream it reads its rules from the cache, drops a pack that is not there after trying the
network, exits 0 all the same and says so in ``scan_metrics.json`` alone.
"""

from __future__ import annotations

import contextlib
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tests.modules.test_raptor_script import ME, SCRIPT, raptor
from tests.suite_policy import require_tool

pytestmark = pytest.mark.requires_tool("git")

RULE = "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
PACKS = {"security-audit": "security-audit", "python-flask": "flask"}

FRAMEWORK = """\
import json, os, socket, sys, time
here = os.path.dirname(os.path.abspath(__file__))
repo = sys.argv[sys.argv.index("--repo") + 1] if "--repo" in sys.argv else None
out = os.path.join(os.environ["RAPTOR_OUT_DIR"], "scan_x")
os.makedirs(out)
note = {"env": sorted(os.environ), "connected": None}
if os.path.exists(os.path.join(here, "port")):
    try:
        port = int(open(os.path.join(here, "port")).read())
        socket.create_connection(("localhost", port), 3).close()
        note["connected"] = True
    except OSError:
        note["connected"] = False
json.dump(note, open(os.path.join(here, "note.json"), "w"))
if repo is None:
    sys.exit(0)
if os.path.exists(os.path.join(here, "hang")):
    if os.fork() == 0:  # a worker in a session of its own: out of reach of the process group
        os.setsid()
        open(os.path.join(here, "started"), "w").close()
        time.sleep(120)
    time.sleep(120)
rules, dropped = [], []
for pack in ("security-audit", "python-flask"):
    path = os.path.join(here, "cache", f"c.p.{pack}.json")
    if os.path.exists(path):
        rules += [r["id"] for r in json.load(open(path))["rules"]]
    else:
        dropped.append(pack)
files = [os.path.join(b, n) for b, d, names in os.walk(repo) if ".git" not in b for n in names]
found = [
    {"ruleId": "srv.cache." + rule, "level": "error", "message": {"text": line},
     "locations": [{"physicalLocation": {"artifactLocation": {"uri": path},
                                         "region": {"startLine": number}}}]}
    for path in files for number, line in enumerate(open(path), 1)
    for rule in rules if rule.endswith("shell-true") and "shell=True" in line
]
sarif = {"runs": [{"tool": {"driver": {"name": "Semgrep OSS"}}, "results": found}]}
json.dump(sarif, open(os.path.join(out, "combined.sarif"), "w"))
metrics = {"total_files_scanned": len(files), "semgrep_failed_packs": [],
           "dropped_registry_packs": dropped}
override = os.path.join(here, "metrics.json")
if os.path.exists(override):
    metrics |= json.load(open(override))
json.dump(metrics, open(os.path.join(out, "scan_metrics.json"), "w"))
"""

#: upstream's ``cache-packs.py fetch``: a zip of what it could get, exit 0 with some missing
FETCHER = """\
import json, os, sys, zipfile
here = os.path.dirname(os.path.abspath(__file__))
args = sys.argv
assert args[1] == "fetch"
json.dump(dict(os.environ), open(os.path.join(here, "fetch-env.json"), "w"))
registry = json.load(open(os.path.join(here, "registry.json")))
with zipfile.ZipFile(args[args.index("-o") + 1], "w") as z:
    for pack in args[args.index("--packs") + 1].split(","):
        if pack in registry:
            z.writestr(f"c.p.{pack}.json", json.dumps({"rules": registry[pack]}))
    z.writestr("manifest.json", "{}")
"""

SECRET_LINE = "the-content-of-the-private-repository"


def git(cwd: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


CONTAINED = raptor.contained  # the wrapper's own, whatever a fixture puts in its place


def userns_works() -> bool:
    try:
        r = subprocess.run(CONTAINED(["/bin/true"]), capture_output=True)
    except OSError:
        return False
    return r.returncode == 0


class Guest:
    """The directories and configuration the role makes, and a repository with two commits."""

    def __init__(self, root: Path, object_format: str = "sha1"):
        self.root, self.src = root, root / "src"
        self.bundles = root / "bundles"
        for d in ("results", "workspace", "home", "bundles", "src", "src/cache", "repo", "etc"):
            (root / d).mkdir()
        (self.src / "framework.py").write_text(FRAMEWORK)
        (self.src / "cache-packs.py").write_text(FETCHER)
        self.registry({"security-audit": [{"id": RULE}], "flask": [{"id": "python.flask.other"}]})
        self.config = root / "config.json"
        self.cfg = {
            "user": ME, "results": str(root / "results"), "workspace": str(root / "workspace"),
            "home": str(root / "home"), "timeout_s": 60, "selftest_timeout_s": 60,
            "launcher": [sys.executable, str(self.src / "framework.py")],
            "targets": ["bundle:demo", "host:app.example.org", f"repo:{root}/repo"],
            "bundles": str(self.bundles), "bundle_owners": ["root", ME],
            "installing": str(root / "etc" / "installing"),
            "rules": {
                "packs": PACKS, "cache": str(self.src / "cache"), "record": str(root / "rules.json"),
                "fetcher": [sys.executable, str(self.src / "cache-packs.py")],
            },
        }  # fmt: skip
        self.write()
        repo = root / "repo"
        git(root, "init", "-q", "-b", "main", f"--object-format={object_format}", str(repo))
        (repo / "app.py").write_text(f"# {SECRET_LINE}\ncall(x, shell=True)\n")
        git(repo, "add", ".")
        git(repo, "commit", "-qm", "one")
        self.first = git(repo, "rev-parse", "HEAD")
        (repo / "app.py").write_text("call(x)\n")
        git(repo, "commit", "-qam", "two")
        self.second = git(repo, "rev-parse", "HEAD")
        self.bundle = self.bundles / "demo.bundle"
        git(repo, "bundle", "create", "-q", str(self.bundle), "HEAD")
        self.bundle.chmod(0o440)
        self.bundles.chmod(0o550)

    def write(self, **over) -> None:
        self.cfg.update(over)
        self.config.write_text(json.dumps(self.cfg))

    def registry(self, packs: dict) -> None:
        (self.src / "registry.json").write_text(json.dumps(packs))

    @contextlib.contextmanager
    def folder(self):
        """The bundle folder, open for the test to change (as root would)."""
        self.bundles.chmod(0o750)
        yield self.bundles
        self.bundles.chmod(0o550)

    def __call__(self, *args: str) -> int:
        return raptor.main(["hnx-raptor", *args])

    def start(self, *args: str) -> subprocess.Popen:
        return subprocess.Popen(
            [sys.executable, str(SCRIPT), *args],
            env={**os.environ, raptor.CONFIG_ENV: str(self.config)},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )  # fmt: skip

    def records(self) -> list[dict]:
        return [
            json.loads(p.read_text())
            for p in sorted((self.root / "results").glob("*/summary.json"))
        ]

    def last(self) -> dict:
        """The run that ended last (two of one second do not sort by their id)."""
        return json.loads((self.root / "results" / "index.jsonl").read_text().splitlines()[-1])

    def left_in_workspace(self) -> list[str]:
        return sorted(p.name for p in (self.root / "workspace").iterdir() if p.is_dir())


@pytest.fixture
def guest(tmp_path, monkeypatch, request):
    g = Guest(tmp_path, getattr(request, "param", "sha1"))
    monkeypatch.setenv(raptor.CONFIG_ENV, str(g.config))
    if not userns_works():  # what the containment itself does has its own tests, which need it
        monkeypatch.setattr(raptor, "contained", lambda argv, network=False: argv)
    assert g("rules", "fetch") == 0
    yield g
    g.bundles.chmod(0o750)


@pytest.fixture
def contained_guest(guest):
    require_tool(
        "unshare",
        available=userns_works,
        search_path="/usr/bin:/bin",
        unusable="unshare cannot create a user and network namespace (not available)",
    )
    return guest


# ----------------------------------------------------------------------------- a bundle


@pytest.mark.parametrize(
    ("guest", "length"), [("sha1", 40), ("sha256", 64)], indirect=["guest"], ids=["sha1", "sha256"]
)
def test_a_bundle_is_scanned_at_exactly_the_commit_asked_for_and_the_checkout_removed(
    guest, length, capsys
):
    assert len(guest.first) == length
    assert guest("run", f"bundle:demo@{guest.first}") == 0
    out = capsys.readouterr().out
    (record,) = guest.records()
    assert record["target"] == f"bundle:demo@{guest.first}"
    assert record["outcome"] == "succeeded" and record["mode"] == "scan"
    assert record["tools"]["semgrep"]["findings"] == {"high": 1, "medium": 0, "low": 0}
    assert guest.left_in_workspace() == []
    # nothing of the repository's text in what is printed, in the summary or in the index
    index = (guest.root / "results" / "index.jsonl").read_text()
    assert json.loads(index) == record == json.loads(out.splitlines()[-1])
    assert SECRET_LINE not in out + index and "shell=True" not in out + index
    # the newer commit of the same bundle has no finding: the commit named is the one read
    assert guest("run", f"bundle:demo@{guest.second}") == 0
    assert guest.last()["tools"]["semgrep"]["findings"]["high"] == 0


@pytest.mark.parametrize("length", [41, 63, 65])
def test_a_commit_id_of_another_length_is_refused(guest, capsys, length):
    assert guest("run", "bundle:demo@" + "a" * length) == 2
    assert "40 or 64 hex commit" in capsys.readouterr().err
    assert guest.records() == []


def test_a_bundle_target_that_may_not_be_read_is_refused_before_anything_is_written(guest, capsys):
    def refused(spec: str, why: str) -> None:
        capsys.readouterr()
        assert guest("run", spec) == 2, spec
        assert why in capsys.readouterr().err, why
        assert guest.records() == [] and guest.left_in_workspace() == []

    at = f"@{guest.first}"
    refused(f"bundle:other{at}", "bundle:other is not on the allowlist")
    refused("bundle:demo", "name the commit")
    refused(f"bundle:demo@{guest.first[:12]}", "40 or 64 hex commit")
    refused(f"bundle:../demo{at}", "a bundle target is bundle:<name>@<40 or 64 hex commit>")
    with guest.folder():
        guest.bundle.chmod(0o640)
    refused(f"bundle:demo{at}", "demo.bundle can be written by the service user")
    with guest.folder() as folder:
        guest.bundle.chmod(0o440)
        guest.bundle.rename(folder / "real.bundle")
        guest.bundle.symlink_to("real.bundle")
    refused(f"bundle:demo{at}", "demo.bundle is a link or not a regular file")
    with guest.folder():
        guest.bundle.unlink()
    refused(f"bundle:demo{at}", "demo.bundle is not there")
    with guest.folder() as folder:
        (folder / "real.bundle").rename(guest.bundle)
    guest.write(bundle_owners=["root"])
    refused(f"bundle:demo{at}", f"belongs to {ME}, not to root")
    guest.write(bundle_owners=["root", ME])
    with guest.folder():
        refused(f"bundle:demo{at}", "the bundle folder can be written by the service user")


def test_a_damaged_bundle_and_a_commit_not_in_it_are_refused_each_with_its_own_message(
    guest, capsys
):
    other = "0123456789abcdef0123456789abcdef01234567"
    assert guest("run", f"bundle:demo@{other}") == 2
    assert f"commit {other} is not in demo.bundle" in capsys.readouterr().err
    tree = git(guest.root / "repo", "rev-parse", "HEAD^{tree}")
    assert guest("run", f"bundle:demo@{tree}") == 2  # an object of it, but not a commit
    assert "is not in demo.bundle" in capsys.readouterr().err
    whole = guest.bundle.read_bytes()
    for broken in (whole[:-30], b"not a bundle\n", whole[:-40] + bytes(20) + whole[-20:]):
        with guest.folder():
            guest.bundle.chmod(0o640)
            guest.bundle.write_bytes(broken)
            guest.bundle.chmod(0o440)
        assert guest("run", f"bundle:demo@{guest.first}") == 2
        assert "demo.bundle is damaged or incomplete" in capsys.readouterr().err
    assert {r["outcome"] for r in guest.records()} == {"refused"}
    assert guest.left_in_workspace() == []


def test_a_tag_of_the_bundle_is_not_taken_for_the_commit_it_points_at(guest, capsys):
    """git would follow it, and the record would name an id that is not what was scanned."""
    repo = guest.root / "repo"
    git(repo, "tag", "-a", "v1", "-m", "v1")
    tag = git(repo, "rev-parse", "v1")
    with guest.folder():
        guest.bundle.unlink()
        git(repo, "bundle", "create", "-q", str(guest.bundle), "HEAD", "v1")
        guest.bundle.chmod(0o440)
    assert guest("run", f"bundle:demo@{tag}") == 2
    assert f"{tag} is a tag in demo.bundle, not a commit" in capsys.readouterr().err
    assert guest("run", f"bundle:demo@{git(repo, 'rev-parse', 'v1^{commit}')}") == 0


def test_a_git_step_that_says_nothing_about_the_bundle_is_named_with_its_exit_code(
    guest, monkeypatch, capsys
):
    real = raptor.tool_process
    for step, where in (("init", 0), ("rev-parse", 2), ("checkout", 2)):

        def broken(argv, *args, _step=step, _where=where, **kw):
            git_args = [a for a in argv[1:] if a != "-c" and "=" not in a]
            if argv[0] == "git" and git_args[_where] == _step:
                return 128, "", "fatal: " + SECRET_LINE
            return real(argv, *args, **kw)

        monkeypatch.setattr(raptor, "tool_process", broken)
        assert guest("run", f"bundle:demo@{guest.first}") == 1
        assert guest.last()["outcome"] == "failed"
        assert guest.last()["detail"] == f"git {step} ended with 128"
    out = capsys.readouterr()
    assert SECRET_LINE not in out.out + out.err


def test_a_link_in_a_checkout_is_not_followed_out_of_it(guest):
    """Committed links to a file and to a directory outside, whose content would be a finding."""
    repo = guest.root / "repo"
    outside = guest.root / "home" / "outside"
    outside.mkdir()
    (outside / "earlier.py").write_text("call(x, shell=True)\n")
    (repo / "file.py").symlink_to(outside / "earlier.py")
    (repo / "folder").symlink_to(outside)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "links")
    with guest.folder():
        guest.bundle.unlink()
        git(repo, "bundle", "create", "-q", str(guest.bundle), "HEAD")
        guest.bundle.chmod(0o440)
    assert guest("run", f"bundle:demo@{git(repo, 'rev-parse', 'HEAD')}") == 0
    assert guest.last()["tools"]["semgrep"]["findings"]["high"] == 0
    # the same files as a path of the guest, where the links are real: the finding would be made
    assert guest("run", f"repo:{repo}") == 0
    assert guest.last()["tools"]["semgrep"]["findings"]["high"] == 1


def test_a_bundle_that_needs_commits_it_does_not_hold_is_refused(guest, capsys):
    repo = guest.root / "repo"
    with guest.folder():
        guest.bundle.unlink()
        git(repo, "bundle", "create", "-q", str(guest.bundle), f"{guest.first}..main")
        guest.bundle.chmod(0o440)
    assert guest("run", f"bundle:demo@{guest.second}") == 2
    assert "demo.bundle is damaged or incomplete" in capsys.readouterr().err


def test_a_commit_in_an_allowlist_entry_is_a_broken_configuration(guest):
    guest.write(targets=[f"bundle:demo@{guest.first}"])
    assert guest("list") == 2


# ----------------------------------------------------------------------------- the result


@pytest.mark.parametrize(
    ("metrics", "why"),
    [
        ({"total_files_scanned": 0}, "no file was scanned"),
        ({"total_files_scanned": None}, "no readable scan_metrics.json"),
        ({"semgrep_failed_packs": ["p-one"]}, "1 rule pack(s) failed and 0 dropped"),
        ({"dropped_registry_packs": None}, "no readable scan_metrics.json"),
        ({"dropped_registry_packs": "p-one"}, "no readable scan_metrics.json"),
    ],
)
def test_a_run_whose_metrics_are_partial_or_say_nothing_was_read_is_degraded(
    guest, capsys, metrics, why
):
    (guest.src / "metrics.json").write_text(json.dumps(metrics))
    assert guest("run", f"bundle:demo@{guest.first}") == 1
    (record,) = guest.records()
    assert record["outcome"] == "degraded" and record["exit_code"] == 0
    assert why in record["detail"]


def test_a_run_with_a_pack_not_cached_as_installed_is_degraded_and_names_it(guest):
    spec = f"bundle:demo@{guest.first}"
    cached = guest.src / "cache" / "c.p.python-flask.json"
    assert guest("rules", "check") == 0
    content = cached.read_text()
    cached.write_text(content + "\n")
    assert guest("run", spec) == 1 and guest("rules", "check") == 1
    assert "python-flask differs from the content installed" in guest.last()["detail"]
    cached.unlink()
    assert guest("run", spec) == 1 and guest("rules", "check") == 1
    record = guest.last()
    assert record["outcome"] == "degraded"
    assert "python-flask is not in the rule cache" in record["detail"]
    assert record["dropped_registry_packs"]["names"] == ["python-flask"]
    cached.write_text(content)
    (guest.root / "rules.json").unlink()
    assert guest("run", spec) == 1 and guest("rules", "check") == 1
    assert "no readable record of the installed rules" in guest.last()["detail"]


def test_rules_that_change_while_a_scan_uses_them_make_it_degraded(guest):
    """The framework of this run rewrites a pack it was given, as anything that can write there."""
    late = guest.src / "late.py"
    late.write_text(
        FRAMEWORK
        + 'open(os.path.join(here, "cache", "c.p.security-audit.json"), "a").write("\\n")\n'
    )
    guest.write(launcher=[sys.executable, str(late)])
    assert guest("run", f"bundle:demo@{guest.first}") == 1
    assert guest.last()["detail"] == "security-audit differs from the content installed"


@pytest.mark.parametrize("runs", ["[]", '[{"tool": {"driver": {"name": "other"}}, "results": []}]'])
def test_a_report_without_a_semgrep_run_is_not_read_as_no_finding(guest, runs):
    (guest.src / "framework.py").write_text(
        FRAMEWORK.replace("json.dump(sarif,", f"json.dump({{'runs': {runs}}},")
    )
    assert guest("run", f"bundle:demo@{guest.first}") == 1
    record = guest.last()
    assert record["outcome"] == "degraded"
    assert record["detail"] == "no Semgrep run in combined.sarif"
    assert "findings" not in record["tools"]["semgrep"]


# ----------------------------------------------------------------------------- an unfinished install


def test_no_run_starts_while_an_install_is_unfinished_but_its_self_test_does(guest, capsys):
    marker = guest.root / "etc" / "installing"
    marker.write_text("v3.2.0\n")
    for target in (f"bundle:demo@{guest.first}", "host:app.example.org"):
        assert guest("run", target) == 2
        assert "run the install again to its end" in capsys.readouterr().err
    assert guest.records() == [] and not (guest.src / "note.json").exists()
    assert guest("rules", "check") == 0 and guest("rules", "fetch") == 0  # what an install calls
    assert guest("selftest") == 0
    marker.unlink()
    assert guest("run", f"bundle:demo@{guest.first}") == 0


@pytest.mark.parametrize("finished", [False, True])
@pytest.mark.parametrize("target", ["repo", "host:app.example.org"])
def test_a_run_during_which_an_install_began_is_degraded(guest, target, finished):
    """Also where the install was over before the run was: its marker is gone by then."""
    during = guest.src / "during.py"
    marker = guest.root / "etc" / "installing"
    during.write_text(
        FRAMEWORK.replace("if repo is None:", "MARK\nif repo is None:").replace(
            "MARK",
            f"open({str(marker)!r}, 'w').close()" + f"; os.unlink({str(marker)!r})" * finished,
        )
    )
    guest.write(launcher=[sys.executable, str(during)])
    assert guest("run", f"repo:{guest.root}/repo" if target == "repo" else target) == 1
    assert marker.exists() != finished
    assert guest.last()["outcome"] == "degraded"
    assert guest.last()["detail"].startswith("an install ran during the scan")


# ----------------------------------------------------------------------------- the rules


def test_the_rules_are_not_replaced_under_a_run(guest, capsys):
    before = (guest.root / "rules.json").read_bytes()
    with raptor.locked(guest.cfg):  # as a run holds it
        assert guest("rules", "fetch") == 2 and guest("rules", "check") == 0
        assert guest("run", f"bundle:demo@{guest.first}") == 2
    assert "another run is going" in capsys.readouterr().err
    assert (guest.root / "rules.json").read_bytes() == before and guest.records() == []
    assert guest("rules", "fetch") == 0
    assert list((guest.root / "workspace").iterdir()) == []  # no lock file to put something else at


def test_the_rules_are_fetched_whole_or_not_at_all_and_their_content_is_recorded(guest, capsys):
    record = json.loads((guest.root / "rules.json").read_text())
    assert set(record["packs"]) == set(PACKS)  # each under the name the framework asks for
    assert all(p["rules"] == 1 and len(p["sha256"]) == 64 for p in record["packs"].values())
    before = {p.name: p.read_bytes() for p in (guest.src / "cache").iterdir()}
    new = [{"id": "new"}]
    for registry in ({"flask": new}, {"flask": new, "security-audit": []}):
        guest.registry(registry)
        assert guest("rules", "fetch") == 1
        assert "security-audit" in capsys.readouterr().err
        assert {p.name: p.read_bytes() for p in (guest.src / "cache").iterdir()} == before
        assert guest("rules", "check") == 0
    guest.registry({"flask": new, "security-audit": new})
    assert guest("rules", "fetch") == 0 and guest("rules", "check") == 0
    assert (guest.src / "cache" / "c.p.python-flask.json").read_bytes() != before[
        "c.p.python-flask.json"
    ]
    assert guest.left_in_workspace() == []


def test_a_proxy_reaches_the_rule_fetch_and_never_a_scan(guest, monkeypatch):
    for name in ("https_proxy", "HTTPS_PROXY", "http_proxy", "all_proxy"):
        monkeypatch.setenv(name, "http://proxy.example.org")
    assert guest("rules", "fetch") == 0
    env = json.loads((guest.src / "fetch-env.json").read_text())
    assert env["https_proxy"] == env["http_proxy"] == "http://proxy.example.org"
    for spec in (f"bundle:demo@{guest.first}", "host:app.example.org"):
        assert guest("run", spec) == 0
        seen = json.loads((guest.src / "note.json").read_text())["env"]
        assert not [n for n in seen if "proxy" in n.lower()], spec


# ----------------------------------------------------------------------------- the sample


def test_the_sample_scan_finds_the_known_finding_and_is_not_a_run(guest, capsys):
    assert guest("selftest") == 0
    assert RULE.rsplit(".", 1)[-1] in capsys.readouterr().out
    assert guest.records() == [] and guest.left_in_workspace() == []


def test_the_sample_scan_fails_on_empty_rules_even_where_they_are_as_recorded(guest, capsys):
    cache = guest.src / "cache"
    record = json.loads((guest.root / "rules.json").read_text())
    for name in PACKS:
        (cache / f"c.p.{name}.json").write_text('{"rules": []}')
        record["packs"][name]["sha256"] = raptor.file_sha256(str(cache / f"c.p.{name}.json"))
    (guest.root / "rules.json").write_text(json.dumps(record))
    assert guest("rules", "check") == 0
    assert guest("selftest") == 1
    assert "the known finding was not found" in capsys.readouterr().err
    for name in PACKS:
        (cache / f"c.p.{name}.json").unlink()
    assert guest("selftest") == 1
    assert "is not in the rule cache" in capsys.readouterr().err


def test_the_sample_scan_fails_where_the_framework_does_not_run(guest, capsys):
    guest.write(launcher=[sys.executable, "-c", "import sys; sys.exit('it broke')"])
    assert guest("selftest") == 1
    assert "it broke" in capsys.readouterr().err
    assert guest.left_in_workspace() == []


# ----------------------------------------------------------------------------- no network


def test_a_repository_scan_cannot_connect_even_to_a_port_that_answers(contained_guest):
    """The listener is real and on this machine: the scan of a repository fails to reach it, a
    ``host:`` target, whose whole work is a connection, does (so the test can tell)."""
    guest = contained_guest
    with socket.create_server(("localhost", 0)) as server:
        (guest.src / "port").write_text(str(server.getsockname()[1]))
        reached = {}
        for spec in (
            "host:app.example.org",
            f"bundle:demo@{guest.first}",
            f"repo:{guest.root}/repo",
        ):
            assert guest("run", spec) == 0
            reached[spec.split(":")[0]] = json.loads((guest.src / "note.json").read_text())[
                "connected"
            ]
        assert reached == {"host": True, "bundle": False, "repo": False}
        assert guest("selftest") == 0  # and it still passes
        assert json.loads((guest.src / "note.json").read_text())["connected"] is False


def test_where_the_kernel_refuses_the_namespaces_nothing_is_scanned(guest, monkeypatch, capsys):
    refuse = [sys.executable, "-c", "import sys; sys.exit('unshare failed: not permitted')"]
    monkeypatch.setattr(raptor, "contained", lambda argv, network=False: refuse)
    for command in (["run", f"bundle:demo@{guest.first}"], ["selftest"]):
        assert guest(*command) == 2
        err = capsys.readouterr().err
        assert "cannot be cut off from the network here: unshare failed: not permitted" in err
    assert guest.records() == [] and not (guest.src / "note.json").exists()


# ----------------------------------------------------------------------------- a stopped run


def processes_of(guest: Guest) -> list[str]:
    """The command lines of the processes that carry the stand-in framework's path."""
    found = []
    for p in Path("/proc").iterdir():
        if p.name.isdigit() and int(p.name) != os.getpid():
            with contextlib.suppress(OSError):
                line = (p / "cmdline").read_bytes().replace(b"\0", b" ").decode()
                if str(guest.src / "framework.py") in line:
                    found.append(line)
    return found


def wait_for(check, seconds: float = 20) -> bool:
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)
    return True


@pytest.mark.parametrize("how", [signal.SIGTERM, signal.SIGHUP, signal.SIGKILL])
def test_a_killed_run_leaves_no_process_and_a_record_that_says_so(contained_guest, how):
    guest = contained_guest
    (guest.src / "hang").touch()
    p = guest.start("run", f"bundle:demo@{guest.first}")
    try:
        assert wait_for((guest.src / "started").exists), p.communicate(timeout=5)
        (record,) = guest.records()  # written before the scan: a run is on record from its start
        assert record["outcome"] == "unfinished" and record["ended_utc"] is None
        assert processes_of(guest)
        # a second run is refused while this one is going
        q = guest.start("run", f"bundle:demo@{guest.first}")
        assert q.wait(timeout=20) == 2 and "another run" in q.communicate()[1]
        p.send_signal(how)
        p.wait(timeout=20)
        assert wait_for(lambda: not processes_of(guest)), processes_of(guest)
    finally:
        p.kill()
        p.communicate()
    (record,) = guest.records()
    if how == signal.SIGKILL:  # nobody was left to write the end; the next run does
        assert record["outcome"] == "unfinished"
        (guest.src / "hang").unlink()
        assert guest("run", f"bundle:demo@{guest.first}") == 0
        record = next(r for r in guest.records() if r["run_id"] == record["run_id"])
    assert record["outcome"] == "interrupted" and record["detail"]
    assert guest.left_in_workspace() == []
    index = (guest.root / "results" / "index.jsonl").read_text().splitlines()
    assert json.loads(index[0]) == record


def test_a_run_that_never_ended_is_listed(guest, capsys):
    run = guest.root / "results" / "20260101T000000Z-0a1b2c3d"
    run.mkdir()
    record = {"run_id": run.name, "outcome": "unfinished", "target": "host:app.example.org"}
    (run / "summary.json").write_text(json.dumps(record))
    for number, text in enumerate(("[]", '"text"', "null", "{", "\xff")):  # not one of ours
        other = guest.root / "results" / f"20260101T00000{number}Z-ffffffff"
        other.mkdir()
        (other / "summary.json").write_text(text, encoding="latin-1")
    capsys.readouterr()
    assert guest("runs") == 0
    assert json.loads(capsys.readouterr().out) == record
    assert guest("run", f"bundle:demo@{guest.first}") == 0  # and none of them stops a run


def test_a_time_limit_ends_the_whole_scan(contained_guest):
    guest = contained_guest
    (guest.src / "hang").touch()
    guest.write(timeout_s=2)
    assert guest("run", f"bundle:demo@{guest.first}") == 1
    assert guest.records()[0]["outcome"] == "timed-out"
    assert wait_for(lambda: not processes_of(guest))

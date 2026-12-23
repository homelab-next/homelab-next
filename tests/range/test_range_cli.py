# SPDX-License-Identifier: Apache-2.0
"""``hnx range plan``: the four exit codes, the printed rows, and that it only reads."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from homelabnext import cli

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
CLASSIFIER = ROOT / "modules" / "artex-cc" / "roles" / "artex_cc" / "files" / "hnx_artex_cc.py"


@pytest.fixture
def lab(tmp_path):
    shutil.copytree(FIXTURES, tmp_path / "lab")
    shutil.copy(CLASSIFIER, tmp_path / "lab" / "classifier.py")
    return tmp_path / "lab"


def _argv(lab: Path, name: str = "linux-emulation", **paths) -> list[str]:
    given = {
        "templates": lab / "ranges" / "_templates.yml",
        "scope": lab / "scope.yml",
        "guests": lab / "guests",
        "classifier": lab / "classifier.py",
        **paths,
    }
    argv = ["range", "plan", str(lab / "ranges" / f"{name}.yml")]
    for key, value in given.items():
        if value is not None:
            argv += [f"--{key}", str(value)]
    return argv


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new))


def test_a_clean_plan_prints_three_rows_and_exits_0(lab, capsys):
    assert cli.main(_argv(lab)) == 0
    out = capsys.readouterr()
    rows = [line.split() for line in out.out.splitlines() if line.startswith("linux-emulation-")]
    assert rows == [
        [f"linux-emulation-{n}", "server-linux", "node-a", "7100", str(n), f"192.0.2.{n}"]
        for n in (231, 232, 233)
    ]
    assert "checked against 2 guest records and 1 other manifest" in out.out
    assert out.out.rstrip().endswith("clean: 3 rows")
    assert out.err == ""


def test_a_refused_manifest_exits_2_and_prints_no_row(lab, capsys):
    _edit(lab / "ranges" / "linux-emulation.yml", "count: 3", "count: 2")
    assert cli.main(_argv(lab)) == 2
    out = capsys.readouterr()
    assert "linux-emulation-231" not in out.out and "clean" not in out.out
    assert "refused: member 1 (server-linux): count is 2" in out.err


def test_a_blocked_plan_exits_3_and_names_the_template(lab, capsys):
    assert cli.main(_argv(lab, "ad-small")) == 3
    out = capsys.readouterr()
    assert "blocked: member 1 (dc): template 'windows-server-golden'" in out.err
    assert "BLOCKED" in out.out and "clean" not in out.out


@pytest.mark.parametrize(
    "file,old,new",
    [
        ("guests/alpha.yml", "ip: 192.0.2.201", "ip: 192.0.2.231"),
        ("guests/alpha.yml", "address: 192.0.2.202", "address: 192.0.2.232"),
        ("guests/beta.yml", "vmid: 203", "vmid: 233"),
        ("ranges/ad-small.yml", "192.0.2.244", "192.0.2.231"),
        ("ranges/ad-small.yml", "192.0.2.244", "198.51.100.232"),
    ],
)
def test_a_collision_with_a_guest_record_or_another_manifest_exits_2(lab, capsys, file, old, new):
    _edit(lab / file, old, new)
    assert cli.main(_argv(lab)) == 2
    assert f"already used by {'guest record' if 'guests' in file else 'manifest'}" in (
        capsys.readouterr().err
    )


def _not_measured(lab, capsys, argv=None, needle="could not measure"):
    assert cli.main(argv or _argv(lab)) == 100
    out = capsys.readouterr()
    assert "could not measure" in out.err and needle in out.err
    assert "clean" not in out.out and "linux-emulation-231" not in out.out


@pytest.mark.parametrize("flag", ["templates", "scope", "guests", "classifier"])
def test_an_input_not_given_or_not_there_exits_100(lab, capsys, flag):
    _not_measured(lab, capsys, _argv(lab, **{flag: None}), f"--{flag}")
    _not_measured(lab, capsys, _argv(lab, **{flag: lab / "nothing-here"}), "nothing-here")


def test_a_manifest_that_cannot_be_read_exits_100(lab, capsys):
    _not_measured(lab, capsys, _argv(lab, "no-such-range"), "no-such-range.yml")


def test_a_manifest_that_is_not_yaml_is_invalid(lab, capsys):
    (lab / "ranges" / "linux-emulation.yml").write_text("a: [\n")
    assert cli.main(_argv(lab)) == 2
    assert "not valid YAML" in capsys.readouterr().err


@pytest.mark.parametrize(
    "file,content",
    [
        ("classifier.py", "raise RuntimeError('broken')\n"),
        ("classifier.py", "raise SystemExit(0)\n"),
        ("classifier.py", "x = 1\n"),
        ("scope.yml", "classes: {}\n"),
        ("guests/beta.yml", "a: [\n"),
        ("guests/beta.yml", "just text\n"),
        ("guests/beta.yml", "id: guest:beta\nplacement: {node: a}\n"),
        ("ranges/ad-small.yml", "a: [\n"),
        ("ranges/ad-small.yml", "schema: hnx-range/v1\nmembers: [{network: {address: [192.0.2.231]}}]\n"),
        ("ranges/ad-small.yml", "schema: other\nmembers: []\n"),
    ],
)  # fmt: skip
def test_an_input_that_cannot_be_judged_exits_100(lab, capsys, file, content):
    (lab / file).write_text(content)
    _not_measured(lab, capsys, needle=Path(file).name)


def test_a_guest_directory_without_a_guest_exits_100(lab, capsys):
    for p in (lab / "guests").glob("[!_]*.yml"):
        p.unlink()
    _not_measured(lab, capsys, needle="no guest record")


def test_an_unreadable_guest_link_is_not_skipped(lab, capsys):
    (lab / "guests" / "gone.yml").symlink_to(lab / "nowhere")
    _not_measured(lab, capsys, needle="gone.yml")


@pytest.mark.parametrize("file", ["ranges/_templates.yml", "ranges/linux-emulation.yml"])
def test_an_empty_registry_or_manifest_exits_2_with_a_reason(lab, capsys, file):
    (lab / file).write_text("")
    assert cli.main(_argv(lab)) == 2
    assert "is not of type 'object'" in capsys.readouterr().err


def test_a_registry_that_breaks_its_schema_exits_2(lab, capsys):
    file = "ranges/_templates.yml"
    _edit(lab / file, "present: false", "present: maybe")
    assert cli.main(_argv(lab)) == 2
    assert "_templates.yml" in capsys.readouterr().err


def test_a_classifier_that_fails_while_answering_exits_100(lab, capsys):
    (lab / "classifier.py").write_text(
        "class ScopeClassifier:\n"
        "    @classmethod\n"
        "    def from_path(cls, p): return cls()\n"
        "    def classify(self, a): raise ValueError('no answer')\n"
    )
    _not_measured(lab, capsys, needle="no answer")


def test_the_help_names_plan_and_nothing_that_changes_state(capsys):
    assert cli.main(["range", "--help"]) == 0
    out = capsys.readouterr().out
    assert "{plan}" in out
    for word in ("apply", "destroy", "status", "emit-guests"):
        assert cli.main(["range", word]) == 2
    capsys.readouterr()


_MAPPED = "::ffff:c000:2e7"  # scrub-allow: a documentation address in its mapped form


def _guest(lab: Path, *, name="gamma", kind="vm", placement="", network="", top="") -> None:
    """One more valid guest record, with what a case adds or leaves out."""
    (lab / "guests" / f"{name}.yml").write_text(
        f"id: guest:{name}\nkind: {kind}\nprovisioning: manual\n"
        "resources: {cpu: {cores: 1}, memory: {size_mb: 512}, "
        "disks: [{name: rootfs, size_gb: 4, pool: fast}]}\n"
        "image: {logical: debian-13-cloudinit, kind: template-clone, os_type: linux-6}\n"
        f"placement: {{node: node-a{placement or ', vmid: 205'}}}\n"
        f"network: {{zone: lab, ip: 192.0.2.205{network}}}\n"
        "capability: cap:siem\nowners: {primary: example-team}\n"
        f"lifecycle: {{requires_root_steps: [by hand in this example]}}\n{top}"
    )


def test_the_added_guest_record_itself_plans_clean(lab):
    _guest(lab)
    assert cli.main(_argv(lab)) == 0


@pytest.mark.parametrize(
    "change",
    [
        {"placement": ", cpu: 1"},
        {"placement": ", vm_id: 231"},
        {"placement": " "},  # a vm with no vmid at all
        {"kind": "lxc", "placement": ", vmid_scheme: octet"},
        {"network": ", extra_address: [{address: 192.0.2.231, why: a second interface}]"},
        {"top": "extra_addresses: [{address: 192.0.2.231, why: a second interface}]\n"},
    ],
)
def test_a_guest_record_read_loosely_is_not_measured(lab, capsys, change):
    _guest(lab, **change)
    _not_measured(lab, capsys, needle="gamma.yml")


def test_a_template_vmid_a_guest_holds_on_that_node_is_refused(lab, capsys):
    _guest(lab, placement=", vmid: 7100")
    assert cli.main(_argv(lab)) == 2
    assert "template VMID 7100 on node 'node-a' is already used by guest record gamma.yml" in (
        capsys.readouterr().err
    )


@pytest.mark.parametrize(
    "old,new",
    [
        ("  excluded:\n", '  excluded:\n    cidrs: ["192.0.2.231/32"]\n  excluded:\n'),
        ('cidrs: ["192.0.2.0/24",', 'cidrs: ["192.0.2.231/32"]\n    cidrs: ["192.0.2.0/24",'),
        ("  trusted:\n", '  trusted:\n    cidr: ["192.0.2.231/32"]\n'),
        ("classes:\n", 'excluded:\n  cidrs: ["192.0.2.231/32"]\nclasses:\n'),
    ],
)
def test_a_scope_file_that_would_drop_an_exclusion_is_not_measured(lab, capsys, old, new):
    _edit(lab / "scope.yml", old, new)
    _not_measured(lab, capsys, needle="scope.yml")


def test_a_single_host_listed_by_itself_under_target_is_accepted(lab):
    _edit(lab / "scope.yml", "  target:\n", "  target:\n    one_host: 192.0.2.201/32\n")
    assert cli.main(_argv(lab)) == 0


@pytest.mark.parametrize("value", ["192.0.2.231/32", "192.0.2.231"])
def test_that_host_is_taken_whatever_the_key_means(lab, capsys, value):
    _edit(lab / "scope.yml", "  target:\n", f"  target:\n    exclude: {value}\n")
    assert cli.main(_argv(lab)) == 2
    assert (
        "192.0.2.231 is already used by scope key target.exclude, which the classifier ignores"
        in (capsys.readouterr().err)
    )


@pytest.mark.parametrize(
    "key",
    [
        "exclude",
        "exclusions",
        "Excluded",
        "exceptions",
        "trust",
        "Target",
        "class",
        "Classes",
        "cidrs",
        "range_slise",
    ],
)
@pytest.mark.parametrize("where", ["top", "classes"])
def test_a_misspelled_class_is_not_measured(lab, capsys, key, where):
    block = f'{key}: {{cidrs: ["192.0.2.231/32"]}}'
    new = f"{block}\nclasses:\n" if where == "top" else f"classes:\n  {block}\n"
    _edit(lab / "scope.yml", "classes:\n", new)
    _not_measured(lab, capsys, needle="scope.yml")


@pytest.mark.parametrize("folder", ["guests", "ranges"])
@pytest.mark.parametrize("what", ["link without a suffix", "dangling link", "folder"])
def test_nothing_in_either_folder_is_passed_over(lab, capsys, folder, what):
    entry = lab / folder / "odd"
    if what == "folder":
        entry.mkdir()
    elif what == "dangling link":
        entry.symlink_to(lab / "nowhere")
    else:
        entry.symlink_to(lab / "scope.yml")
    _not_measured(lab, capsys, needle="odd")


def test_a_record_whose_file_name_is_not_its_id_is_not_measured(lab, capsys):
    (lab / "guests" / "alpha.yml").rename(lab / "guests" / "other.yml")
    _not_measured(lab, capsys, needle="other.yml")


def test_a_control_character_in_a_record_is_not_measured(lab, capsys):
    _edit(lab / "guests" / "alpha.yml", "second interface", "second\\tinterface")
    _not_measured(lab, capsys, needle="control character")


def test_a_control_character_in_the_registry_is_refused(lab, capsys):
    _edit(lab / "ranges" / "_templates.yml", "  windows11-golden:", '  "windows11-golden\\n":')
    assert cli.main(_argv(lab)) == 2
    assert "control character" in capsys.readouterr().err


def test_a_neighbour_that_is_no_manifest_is_told_how_to_be_skipped(lab, capsys):
    (lab / "ranges" / "notes.yml").write_text("a: 1\n")
    _not_measured(lab, capsys, needle="names starting with _ are skipped")


@pytest.mark.parametrize(
    "file",
    [
        "ranges/linux-emulation.yml",
        "ranges/ad-small.yml",
        "guests/beta.yml",
        "scope.yml",
        "ranges/_templates.yml",
    ],
)
def test_a_number_too_long_to_read_names_its_file(lab, capsys, file):
    with (lab / file).open("a") as f:
        f.write(f"\nlong: {'9' * 5000}\n")
    assert cli.main(_argv(lab)) in (2, 100)
    assert Path(file).name in capsys.readouterr().err


@pytest.mark.parametrize(
    "cls,line",
    [
        ("excluded", "one_host: 192.0.2.231/32"),
        ("trusted", "one_host: 192.0.2.231/32"),
        ("target", "cidr: [192.0.2.231/32]"),
        ("target", "range_slise: 192.0.2.224/27"),
        ("target", "one_host: [192.0.2.231/32]"),
        ("target", "one_host: some words"),
    ],
)
def test_any_other_unknown_key_in_a_class_is_not_measured(lab, capsys, cls, line):
    _edit(lab / "scope.yml", f"  {cls}:\n", f"  {cls}:\n    {line}\n")
    _not_measured(lab, capsys, needle="scope.yml")


def test_a_manifest_that_is_not_yml_is_refused(lab, capsys):
    other = lab / "ranges" / "linux-emulation.txt"
    (lab / "ranges" / "linux-emulation.yml").rename(other)
    argv = _argv(lab)
    argv[2] = str(other)
    assert cli.main(argv) == 2
    assert "does not end in .yml or .yaml" in capsys.readouterr().err


def test_a_neighbour_with_an_upper_case_suffix_is_read(lab, capsys):
    text = (lab / "ranges" / "linux-emulation.yml").read_text()
    (lab / "ranges" / "other.YML").write_text(text.replace("name: linux-emulation", "name: other"))
    assert cli.main(_argv(lab)) == 2
    assert "already used by manifest other.YML" in capsys.readouterr().err


def test_the_neighbours_of_a_linked_manifest_are_those_of_its_target(lab, capsys):
    _edit(lab / "ranges" / "ad-small.yml", "192.0.2.244", "192.0.2.231")
    (lab / "elsewhere").mkdir()
    link = lab / "elsewhere" / "linux-emulation.yml"
    link.symlink_to(lab / "ranges" / "linux-emulation.yml")
    argv = _argv(lab)
    argv[2] = str(link)
    assert cli.main(argv) == 2
    assert "already used by manifest ad-small.yml" in capsys.readouterr().err


@pytest.mark.parametrize("linked", [False, True])
def test_a_guest_directory_with_a_folder_is_not_measured(lab, capsys, linked):
    if linked:
        (lab / "elsewhere").mkdir()
        (lab / "guests" / "sub").symlink_to(lab / "elsewhere")
    else:
        (lab / "guests" / "sub").mkdir()
    _not_measured(lab, capsys, needle="sub")


def test_a_neighbour_that_breaks_the_manifest_schema_is_not_measured(lab, capsys):
    _edit(lab / "ranges" / "ad-small.yml", "ttl: persistent", "ttl: soon")
    _not_measured(lab, capsys, needle="ad-small.yml")


def test_two_manifests_with_one_name_are_refused(lab, capsys):
    _edit(lab / "ranges" / "ad-small.yml", "name: ad-small", "name: linux-emulation")
    assert cli.main(_argv(lab)) == 2
    assert "name 'linux-emulation' is used by both" in capsys.readouterr().err


@pytest.mark.parametrize(
    "change,needle",
    [
        ({"network": ", gateway: 192.0.2.231"}, "gateway of guest record gamma.yml"),
        (
            {"network": ", extra_addresses: [{address: '" + _MAPPED + "', why: a mapped form}]"},
            "address 192.0.2.231 is already used by guest record gamma.yml",
        ),
    ],
)
def test_an_address_a_guest_record_names_in_another_way(lab, capsys, change, needle):
    _guest(lab, **change)
    assert cli.main(_argv(lab)) == 2
    assert needle in capsys.readouterr().err


def test_the_ends_of_a_slice_inside_a_wide_target_are_ordinary_addresses(lab):
    """The plan knows no subnet mask: only a last octet of 255 (and, by the VMID rule, 0) is out."""
    _edit(
        lab / "scope.yml",
        '["192.0.2.128/25"]',
        '["192.0.2.128/25"]\n    range_slice: 192.0.2.192/27',
    )
    _edit(lab / "ranges" / "linux-emulation.yml", "192.0.2.233", "192.0.2.223")
    assert cli.main(_argv(lab)) == 0


def test_a_hostname_a_guest_record_has_is_refused(lab, capsys):
    _guest(lab, name="linux-emulation-231")
    assert cli.main(_argv(lab)) == 2
    assert "hostname linux-emulation-231 is already used by guest record" in capsys.readouterr().err


# Run in its own interpreter: an audit hook cannot be removed once added.
_GUARD = """
import os, sys
sys.dont_write_bytecode = False
from homelabnext import cli

classifier, wanted, argv = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
assert cli.main(argv) == wanted     # warm-up: the interpreter's own imports are done
os.rename(classifier, classifier + ".moved.py")
argv[argv.index(classifier)] = classifier + ".moved.py"
armed, seen = [True], []
STARTS = ("subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork", "socket.")
CHANGES = ("os.mkdir", "os.remove", "os.rename", "os.rmdir", "os.truncate",
           "os.link", "os.symlink", "os.chmod", "os.chown", "os.utime")

def hook(event, args):
    writes = event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT)
    if armed[0] and (writes or event.startswith(STARTS) or event in CHANGES):
        seen.append(event)
        raise RuntimeError("forbidden: " + event)

sys.addaudithook(hook)
code = cli.main(argv)
assert (code, seen) == (wanted, []), (code, seen)
import socket, subprocess
for attempt in (
    lambda: subprocess.run(["true"]), lambda: socket.socket(), lambda: open("x", "w"),
    lambda: os.link(sys.argv[1], "x"), lambda: os.symlink("y", "x"), lambda: os.chmod("x", 0o600),
):
    try:
        attempt()
    except RuntimeError:
        continue
    raise AssertionError("the guard did not fire")
armed[0] = False
"""


@pytest.mark.parametrize(
    "name,old,new,wanted",
    [
        ("linux-emulation", "count: 3", "count: 3", 0),
        ("linux-emulation", "count: 3", "count: 2", 2),
        ("ad-small", "ttl: persistent", "ttl: persistent", 3),
        ("linux-emulation", "debian-13-cloudinit", "debian-13-cloudinit", 100),
    ],
    ids=["clean", "refused", "blocked", "unmeasured"],
)
def test_plan_starts_no_process_opens_no_socket_and_writes_no_file(lab, name, old, new, wanted):
    _edit(lab / "ranges" / f"{name}.yml", old, new)
    if wanted == 100:
        _guest(lab, placement=", cpu: 1")
    classifier = str(lab / "classifier.py")
    done = subprocess.run(
        [sys.executable, "-c", _GUARD, classifier, str(wanted), *_argv(lab, name)],
        cwd=ROOT, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr
    assert not list(lab.rglob("__pycache__"))

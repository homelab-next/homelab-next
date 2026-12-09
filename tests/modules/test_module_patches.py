# SPDX-License-Identifier: Apache-2.0
"""A provider module's ``patches`` (ADR-0051 decision 12, implementation step 5;
docs/modules/supply-chain.md, "Patches"): ``hnx modules check`` refuses a listed patch whose file
has another digest and a patch file no entry lists, the build refuses an artifact, a patch or a
patched result that is not what the manifest lists, and a listed patch that matches passes both.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import tarfile
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from homelabnext.modules import patches as pt
from tests.modules.example_root import examples_with_publishing

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = examples_with_publishing()
MID = "example-agent-runtime"
PATCH = "patches/0001-report-each-call.patch"
SLOTS = ld.load_yaml(EXAMPLES / "slots.yml")["slots"]
ROLES = json.loads((ROOT / "examples" / "model_roles.json").read_text())["roles"]
CORE, _ = ld.core_names(ld.load_yaml(ROOT / "examples" / "services.yml"))

USAGE = (
    b"def report(run):\n"
    b"    total = sum(call.tokens for call in run.calls)\n"
    b'    return {"total": total}\n'
    b"\n"
    b"# the end\n"
)
PATCHED = (
    b"def report(run):\n"
    b"    total = sum(call.tokens for call in run.calls)\n"
    b'    calls = [{"input": c.input, "output": c.output} for c in run.calls]\n'
    b'    return {"total": total, "calls": calls}\n'
    b"\n"
    b"# the end\n"
)


def problems_of(fixtures: Path) -> list[str]:
    tree, found = ld.discover(fixtures=fixtures)
    report = ld.check(tree, slots=SLOTS, roles=ROLES, in_tree_roots=(fixtures,), core=CORE)
    return [str(p) for p in [*found, *report.problems] if MID in str(p)]


@pytest.fixture
def fixtures(tmp_path):
    root = tmp_path / "fixtures"
    shutil.copytree(EXAMPLES, root)
    return root


def archive(path: Path, files: dict[str, bytes], top: str = "runtime-0.9.3") -> Path:
    """A source archive: ``files`` under one top-level directory, as a release tarball has."""
    with tarfile.open(path, "w:gz") as tar:
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    return path


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def module(tmp_path):
    """The example provider with a real artifact: ``(module dir, artifact, manifest patches)``,
    the entry's ``applies_to`` and ``patched_sha256`` set to what they truly are."""
    mod = tmp_path / MID
    shutil.copytree(EXAMPLES / MID, mod)
    art = archive(tmp_path / "runtime-0.9.3.tar.gz", {"adatum/usage.py": USAGE})
    want = tmp_path / "want"
    (want / "adatum").mkdir(parents=True)
    (want / "adatum" / "usage.py").write_bytes(PATCHED)
    doc = ld.load_yaml(mod / "module.yml")
    doc["patches"][0]["applies_to"] = sha(art)
    doc["patches"][0]["patched_sha256"] = pt.tree_sha256(want)
    (mod / "module.yml").write_text(yaml.safe_dump(doc))
    return mod, art, doc["patches"]


# ------------------------------------------------------------------------ hnx modules check
def test_a_listed_patch_that_matches_passes_the_check(fixtures):
    assert problems_of(fixtures) == []
    doc = ld.load_yaml(EXAMPLES / MID / "module.yml")
    assert [p["path"] for p in doc["patches"]] == [PATCH]
    assert doc["patches"][0]["sha256"] == sha(EXAMPLES / MID / PATCH)


def test_a_listed_patch_with_another_digest_is_refused(fixtures):
    with open(fixtures / MID / PATCH, "a", encoding="utf-8") as f:
        f.write("# one more line\n")
    (problem,) = problems_of(fixtures)
    assert f"patches[0] {PATCH}: the file's sha256 is" in problem
    assert "the manifest lists e95f46c3" in problem


@pytest.mark.parametrize(
    "rel",
    [
        "patches/0002-not-listed.patch",
        "patches/notes.txt",
        "docs/quiet.diff",
        "conformance/y.patch",
    ],
)
def test_an_unlisted_patch_file_is_refused(fixtures, rel):
    extra = fixtures / MID / rel
    extra.parent.mkdir(parents=True, exist_ok=True)
    extra.write_text("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n")
    assert f"{MID}: {rel}: a patch file the manifest's patches does not list" in problems_of(
        fixtures
    )


def test_a_module_with_no_patches_entry_may_ship_no_patch_file(fixtures):
    doc = ld.load_yaml(fixtures / MID / "module.yml")
    del doc["patches"]
    (fixtures / MID / "module.yml").write_text(yaml.safe_dump(doc))
    assert problems_of(fixtures) == [
        f"{MID}: {PATCH}: a patch file the manifest's patches does not list"
    ]


def test_a_listed_patch_that_is_missing_a_link_or_listed_twice_is_refused(fixtures):
    mod = fixtures / MID
    doc = ld.load_yaml(mod / "module.yml")
    doc["patches"].append(dict(doc["patches"][0]))
    doc["patches"].append(dict(doc["patches"][0], path="patches/0003-gone.patch"))
    doc["patches"].append(dict(doc["patches"][0], path="patches/0004-link.patch"))
    (mod / "module.yml").write_text(yaml.safe_dump(doc))
    os.symlink("0001-report-each-call.patch", mod / "patches" / "0004-link.patch")
    found = problems_of(fixtures)
    assert f"{MID}: patches[1] {PATCH}: listed twice" in found
    assert f"{MID}: patches[2] patches/0003-gone.patch: not a file in the module" in found
    assert f"{MID}: patches[3] patches/0004-link.patch: reached through a symbolic link" in found


def test_a_patches_directory_that_is_a_link_is_a_patch_file(tmp_path):
    mod = tmp_path / "m"
    mod.mkdir()
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", mod / "patches")
    assert pt.patch_files(mod) == ["patches"]
    assert pt.patch_problems({}, mod) == [
        "patches: a patch file the manifest's patches does not list"
    ]


# --------------------------------------------------------------------------------- the build
def test_a_listed_patch_that_matches_builds(module, tmp_path):
    mod, art, patches = module
    assert pt.patch_problems({"patches": patches}, mod) == []
    tree, digest = pt.build(patches, mod, art, tmp_path / "out")
    assert (tree / "adatum" / "usage.py").read_bytes() == PATCHED
    assert digest == patches[0]["patched_sha256"] == pt.tree_sha256(tree)


def test_a_patched_result_that_is_not_patched_sha256_fails_the_build(module, tmp_path):
    mod, art, patches = module
    real = patches[0]["patched_sha256"]
    wrong = [dict(patches[0], patched_sha256="0" * 64)]
    with pytest.raises(pt.PatchError) as exc:
        pt.build(wrong, mod, art, tmp_path / "out")
    assert f"the patched result's digest is {real}" in str(exc.value)
    assert "patched_sha256 is " + "0" * 64 in str(exc.value)


def test_an_artifact_with_another_digest_is_never_unpacked(module, tmp_path):
    mod, _, patches = module
    other = archive(tmp_path / "other.tar.gz", {"adatum/usage.py": USAGE + b"# changed upstream\n"})
    with pytest.raises(pt.PatchError, match="not unpacked"):
        pt.build(patches, mod, other, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_a_patch_file_changed_after_the_check_fails_the_build(module, tmp_path):
    mod, art, patches = module
    with open(mod / PATCH, "a", encoding="utf-8") as f:
        f.write("# one more line\n")
    with pytest.raises(pt.PatchError, match="the file's sha256 is"):
        pt.build(patches, mod, art, tmp_path / "out")


def test_patches_apply_in_the_manifests_order_each_held_to_its_own_result(module, tmp_path):
    mod, art, patches = module
    second = mod / "patches" / "0002-name-the-end.patch"
    second.write_text(
        "--- a/adatum/usage.py\n+++ b/adatum/usage.py\n@@ -5,2 +5,2 @@\n \n-# the end\n+# the very end\n"
    )
    want = tmp_path / "want2"
    (want / "adatum").mkdir(parents=True)
    (want / "adatum" / "usage.py").write_bytes(PATCHED.replace(b"the end", b"the very end"))
    both = [
        patches[0],
        dict(
            patches[0],
            path="patches/0002-name-the-end.patch",
            sha256=sha(second),
            patched_sha256=pt.tree_sha256(want),
        ),
    ]
    _, digest = pt.build(both, mod, art, tmp_path / "out")
    assert digest == both[1]["patched_sha256"]
    with pytest.raises(pt.PatchError, match=r"0002-name-the-end\.patch: adatum/usage\.py: line 5"):
        pt.build(both[::-1], mod, art, tmp_path / "out2")


def test_the_digest_does_not_move_with_the_archives_top_directory(tmp_path):
    a = archive(tmp_path / "a.tar.gz", {"x/y.py": b"1\n", "z": b"2\n"}, top="product-1.0")
    b = archive(tmp_path / "b.tar.gz", {"x/y.py": b"1\n", "z": b"2\n"}, top="product-abcdef0")
    ta, tb = pt.unpack(a, tmp_path / "a"), pt.unpack(b, tmp_path / "b")
    assert ta.name == "product-1.0" and pt.tree_sha256(ta) == pt.tree_sha256(tb)
    (tb / "z").chmod(0o755)
    assert pt.tree_sha256(ta) != pt.tree_sha256(tb)  # the owner's executable bit is covered
    (tb / "z").chmod(0o644)
    os.symlink("z", tb / "link")
    with_link = pt.tree_sha256(tb)
    assert with_link != pt.tree_sha256(ta)  # a link is an entry, by its target
    os.unlink(tb / "link")
    os.symlink("x/y.py", tb / "link")
    assert pt.tree_sha256(tb) != with_link


def test_an_archive_that_leaves_its_directory_is_refused(tmp_path):
    bad = tmp_path / "bad.tar"
    with tarfile.open(bad, "w") as tar:
        info = tarfile.TarInfo("../outside")
        info.size = 1
        tar.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(pt.PatchError, match="cannot be unpacked"):
        pt.unpack(bad, tmp_path / "out")
    assert not (tmp_path / "outside").exists()


# ------------------------------------------------------------------------------- the applier
def tree_of(tmp_path, files: dict[str, bytes]) -> Path:
    root = tmp_path / "tree"
    for name, data in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(data)
    return root


def test_the_applier_changes_adds_and_deletes_files(tmp_path):
    root = tree_of(tmp_path, {"a.txt": b"one\ntwo\nthree\n", "gone.txt": b"bye\n"})
    patch = (
        b"diff --git a/a.txt b/a.txt\nindex 111..222 100644\n--- a/a.txt\n+++ b/a.txt\n"
        b"@@ -1,3 +1,3 @@\n one\n-two\n+2\n three\n"
        b"diff --git a/new/tool.sh b/new/tool.sh\nnew file mode 100755\n--- /dev/null\n"
        b"+++ b/new/tool.sh\n@@ -0,0 +1,2 @@\n+#!/bin/sh\n+exit 0\n"
        b"diff --git a/gone.txt b/gone.txt\ndeleted file mode 100644\n--- a/gone.txt\n"
        b"+++ /dev/null\n@@ -1 +0,0 @@\n-bye\n"
    )
    assert pt.apply_patch(root, patch) == ["a.txt", "new/tool.sh", "gone.txt"]
    assert (root / "a.txt").read_bytes() == b"one\n2\nthree\n"
    assert (root / "new" / "tool.sh").read_bytes() == b"#!/bin/sh\nexit 0\n"
    assert (root / "new" / "tool.sh").stat().st_mode & 0o100
    assert not (root / "gone.txt").exists()


def test_the_applier_keeps_a_missing_final_newline_as_the_patch_says(tmp_path):
    root = tree_of(tmp_path, {"a.txt": b"one\ntwo"})
    patch = (
        b"--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,2 @@\n one\n-two\n\\ No newline at end of file\n"
        b"+three\n\\ No newline at end of file\n"
    )
    pt.apply_patch(root, patch)
    assert (root / "a.txt").read_bytes() == b"one\nthree"


@pytest.mark.parametrize(
    ("patch", "why"),
    [
        (b"--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,2 @@\n one\n-TWO\n+2\n", "line 2 is not what"),
        # the right lines one line lower: an offset a lenient tool would accept
        (b"--- a/a.txt\n+++ b/a.txt\n@@ -2,2 +2,2 @@\n one\n-two\n+2\n", "line 2 is not what"),
        (b"--- a/a.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-one\n+1\n", "a rename is refused"),
        (b"diff --git a/a.txt b/b.txt\nrename from a.txt\nrename to b.txt\n", "is refused"),
        (b"diff --git a/a.txt b/a.txt\nold mode 100644\nnew mode 100755\n", "is refused"),
        (b"diff --git a/i.png b/i.png\nGIT binary patch\nliteral 1\n", "is refused"),
        (b"--- a/../a.txt\n+++ b/../a.txt\n@@ -1 +1 @@\n-one\n+1\n", "not inside the tree"),
        (b"--- /etc/x\n+++ /etc/x\n@@ -1 +1 @@\n-one\n+1\n", "not inside the tree"),
        (b"--- a/none.txt\n+++ b/none.txt\n@@ -1 +1 @@\n-one\n+1\n", "not a file of the tree"),
        (b"--- /dev/null\n+++ b/a.txt\n@@ -0,0 +1 @@\n+1\n", "and it exists"),
        (b"--- a/a.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-one\n", "lines are left"),
        (b"--- a/a.txt\n+++ b/a.txt\n@@ -1,3 +1,3 @@\n one\n-two\n", "ends inside a hunk"),
        (b"--- a/link/a.txt\n+++ b/link/a.txt\n@@ -1 +1 @@\n-one\n+1\n", "symbolic link"),
        (b"just some text\n", "changes no file"),
    ],
)
def test_the_applier_refuses(tmp_path, patch, why):
    root = tree_of(tmp_path, {"a.txt": b"one\ntwo\nthree\n", "real/a.txt": b"one\n"})
    os.symlink("real", root / "link")
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    with pytest.raises(pt.PatchError, match=why):
        pt.apply_patch(root, patch)
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == before


def test_a_patch_that_fails_on_its_second_file_changes_nothing(tmp_path):
    root = tree_of(tmp_path, {"a.txt": b"one\n", "b.txt": b"one\n"})
    patch = (
        b"--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-one\n+1\n"
        b"--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-ONE\n+1\n"
    )
    with pytest.raises(pt.PatchError, match=r"b\.txt: line 1"):
        pt.apply_patch(root, patch)
    assert (root / "a.txt").read_bytes() == b"one\n"


# ----------------------------------------------------------------------------------- the CLI
def test_hnx_modules_patch_build(module, tmp_path, capsys):
    mod, art, patches = module
    out = tmp_path / "out"
    assert (
        mcli.main(["patch-build", "--module", str(mod), "--artifact", str(art), "--out", str(out)])
        == 0
    )
    shown = capsys.readouterr().out
    assert f"patched_sha256 {patches[0]['patched_sha256']}" in shown
    doc = ld.load_yaml(mod / "module.yml")
    doc["patches"][0]["patched_sha256"] = "0" * 64
    (mod / "module.yml").write_text(yaml.safe_dump(doc))
    args = ["patch-build", "--module", str(mod), "--artifact", str(art), "--json"]
    assert mcli.main([*args, "--out", str(tmp_path / "out2")]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False and "the patched result's digest is" in report["problems"][0]
    (mod / "patches" / "0002-extra.patch").write_text("x\n")
    assert mcli.main([*args, "--out", str(tmp_path / "out3")]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["problems"] == [
        "patches/0002-extra.patch: a patch file the manifest's patches does not list"
    ]
    assert not (tmp_path / "out3").exists()


def test_patch_build_needs_a_manifest_that_lists_patches(tmp_path, capsys):
    mod = tmp_path / "example-inference"
    shutil.copytree(EXAMPLES / "example-inference", mod)
    art = archive(tmp_path / "a.tar.gz", {"x": b"1\n"})
    args = [
        "patch-build",
        "--module",
        str(mod),
        "--artifact",
        str(art),
        "--out",
        str(tmp_path / "o"),
    ]
    assert mcli.main(args) == 2
    assert "lists no patches" in capsys.readouterr().err


def test_the_schema_names_the_four_upstream_states():
    schema = ld._schema("platform", "module.schema.json")
    base = ld.load_yaml(EXAMPLES / MID / "module.yml")
    for state in ("not-offered", "offered", "refused", "accepted 1.0.1"):
        base["patches"][0]["upstream"] = state
        assert ld._errors(schema, base) == []
    for state in ("accepted", "merged", "will offer it soon", "offered\n"):
        base["patches"][0]["upstream"] = state
        assert ld._errors(schema, base), state


@pytest.mark.parametrize(
    "edit",
    [
        lambda p: p.pop("patched_sha256"),
        lambda p: p.pop("applies_to"),
        lambda p: p.pop("reason"),
        lambda p: p.update(path="../other-module/patches/0001.patch"),
        lambda p: p.update(path="/etc/passwd"),
        lambda p: p.update(sha256="E95F" + "0" * 60),
        lambda p: p.update(note="an unknown key"),
    ],
)
def test_the_schema_refuses_a_malformed_patch_entry(edit):
    """The provider-side negatives (the schema directory's one, ``core-with-patches``, shows
    that only a provider carries patches)."""
    schema = ld._schema("platform", "module.schema.json")
    doc = ld.load_yaml(EXAMPLES / MID / "module.yml")
    assert ld._errors(schema, doc) == []
    edit(doc["patches"][0])
    assert any("patches" in e for e in ld._errors(schema, doc))

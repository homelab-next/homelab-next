# SPDX-License-Identifier: Apache-2.0
"""The model-serving roles (ADR-0023, docs/model-serving.md): model_store, vllm_server and
open_webui, run on localhost against fakes (CI is unprivileged).

* model_store fetches from a fake ``hf`` that serves a local "remote" tree in the hub-cache layout
  (blobs plus snapshot symlinks) or a ``--local-dir``; every file is checked by sha256.
* vllm_server writes its units into a temporary directory, drives a fake ``systemctl`` and asks a
  fake ``vllm`` its version; its health hook calls the fake OpenAI server, and the verdict is held
  equal to the K-14 probe's (``homelabnext.registry.models.probe``) on the same answers.
* open_webui renders through compose_app (no docker), and its health hook reads a fake ``docker``.

Every refusal is shown failing on a bad input and passing on a good one."""

import getpass
import grp
import hashlib
import json
import os
import pwd
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from rolerun import calls, fake, first_run, logging_fake, run_cases, run_role

from conformance.fakes.openai_server import FakeOpenAIServer
from homelabnext.models import store as store_mod
from homelabnext.models.serving import load_plan
from homelabnext.registry.models import ResolvedModel, probe
from homelabnext.registry.resolver import Endpoint

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples" / "model-serving"
pytestmark = pytest.mark.requires_tool("ansible-playbook")
# the units refuse root: as root (a container), run them as nobody; otherwise as the test's user
_ME = pwd.getpwnam("nobody") if getpass.getuser() == "root" else pwd.getpwuid(os.getuid())
USER = _ME.pw_name
GROUP = grp.getgrgid(_ME.pw_gid).gr_name


def manifest() -> dict:
    return json.loads((EXAMPLE / "model_store.json").read_text())


def content(entry_id: str, path: str) -> bytes:
    """The example store's synthetic file bodies (examples/model-serving/serving.yml)."""
    return f"fake {path} of {entry_id}\n".encode()


# ---------------------------------------------------------------- model_store
HF = r"""
import hashlib, os, shutil, sys
from pathlib import Path
open(LOG, "a").write("hf " + " ".join(sys.argv[1:]) + "\n")
a = sys.argv[1:]
if a[:1] == ["version"]:
    print("huggingface_hub version: 2.2.0"); sys.exit(0)
assert a[0] == "download", a
repo, i = a[1], a.index("--revision")
files, rev = a[2:i], a[i + 1]
src = Path(REMOTE) / repo / rev
if not src.is_dir():
    sys.exit("fake hf: no revision " + rev)
if "--cache-dir" in a:
    top = Path(a[a.index("--cache-dir") + 1]) / ("models--" + repo.replace("/", "--"))
    for f in files:
        data = (src / f).read_bytes()
        blob = top / "blobs" / hashlib.sha256(data).hexdigest()
        blob.parent.mkdir(parents=True, exist_ok=True)
        blob.write_bytes(data)
        link = top / "snapshots" / rev / f
        link.parent.mkdir(parents=True, exist_ok=True)
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(os.path.relpath(blob, link.parent))
else:
    d = Path(a[a.index("--local-dir") + 1])
    for f in files:
        (d / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(src / f, d / f)
    (d / ".cache" / "huggingface").mkdir(parents=True, exist_ok=True)
"""


def remote_tree(tmp_path: Path, store: dict, tamper: str | None = None) -> Path:
    """What the hub would serve for every hub entry of ``store`` (``tamper``: one file changed)."""
    remote = tmp_path / "remote"
    for eid, e in store["models"].items():
        if e["format"] == "export":
            continue
        for f in e["files"]:
            p = remote / e["source"]["repo"] / e["source"]["revision"] / f["path"]
            p.parent.mkdir(parents=True, exist_ok=True)
            body = content(eid, f["path"])
            p.write_bytes(body.upper() if f["path"] == tamper else body)
    return remote


def store_vars(tmp_path: Path, store: dict, **kw) -> dict:
    body = HF.replace("LOG", repr(str(tmp_path / "calls.log")))
    body = body.replace("REMOTE", repr(str(tmp_path / "remote")))
    v = {
        "model_store_manifest": store,
        "model_store_root": str(tmp_path / "srv"),
        "model_store_hf_cli": fake(tmp_path / "hf", body),
        "model_store_owner": USER,
        "model_store_group": GROUP,
        "model_store_exports_group": GROUP,
        # the test runs unprivileged as an account that exists; account creation has its own tests
        "model_store_manage_accounts": False,
        # the fake CLI below stands in for the managed install
        "model_store_hf_install": False,
        "model_store_export_dir": str(tmp_path / "export"),
    }
    v.update(kw)
    return v


def write_export(root: Path, store: dict) -> None:
    """An export is written by Unsloth Studio, not fetched: put the promoted one in place."""
    for eid, e in store["models"].items():
        if e["format"] == "export":
            for f in e["files"]:
                p = root / "exports" / e["source"]["run"] / f["path"]
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(content(eid, f["path"]))


@pytest.fixture(scope="module")
def fetched_store(tmp_path_factory) -> Path:
    """A store ``main`` fetched from the example manifest, built once for the tests that only need
    one to start from (each takes a copy: ``fetched``).  The fetch itself is
    test_model_store_fetches_at_the_pinned_revision_and_the_store_check_passes."""
    base = tmp_path_factory.mktemp("fetched")
    store = manifest()
    remote_tree(base, store)
    r = run_role(base, "model_store", "main", store_vars(base, store))
    assert r.returncode == 0, r.stdout + r.stderr
    return base / "srv"


def fetched(tmp_path: Path, fetched_store: Path) -> dict:
    """``tmp_path/srv``: a copy of the fetched store (snapshot links copied as links); its vars."""
    shutil.copytree(fetched_store, tmp_path / "srv", symlinks=True)
    return store_vars(tmp_path, manifest())


def _first(tmp_path):
    store = manifest()
    remote_tree(tmp_path, store)
    v = store_vars(tmp_path, store)
    return {
        "role": "model_store",
        "tasks_from": "main",
        "extra_vars": v,
        "setup": {"store": store, "v": v},
    }


@first_run(_first)
def test_model_store_fetches_at_the_pinned_revision_and_the_store_check_passes(first):
    r, tmp_path = first
    store = first.setup["store"]
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    log = calls(tmp_path)
    assert len(log) == 4 and all(line.startswith("hf download ") for line in log)
    for line in log:
        argv = line.split()
        rev = argv[argv.index("--revision") + 1]
        assert len(rev) == 40 and rev != "main"  # never the CLI's default branch
    hf_line = next(x for x in log if "example-27b-fp8" in x)
    # into staging under the store root (one filesystem: the promotion is a rename), never live
    assert "--cache-dir " + str(tmp_path / "srv" / ".staging" / "example-27b-fp8") in hf_line
    gguf_line = next(x for x in log if "Q4_K_M" in x)
    assert "--local-dir " + str(tmp_path / "srv" / ".staging" / "example-4b-q4km") in gguf_line
    snap = tmp_path / "srv" / store_mod.Store.from_dict(store).entries["example-27b-fp8"].directory
    assert (snap / "config.json").is_symlink()  # the hub cache layout: blob + snapshot link
    assert (tmp_path / "srv" / "manifests" / "model_store.json").is_file()
    # sticky: a trainer may add a run to exports/, never rename or remove a promoted one
    assert oct((tmp_path / "srv" / "exports").stat().st_mode & 0o7777) == "0o3770"
    assert not (tmp_path / "srv" / ".staging").exists() or not any(
        (tmp_path / "srv" / ".staging").iterdir()
    )  # fetched into staging, verified, renamed into place
    write_export(tmp_path / "srv", store)
    st = store_mod.Store.from_dict(store)
    assert store_mod.check_disk(st, tmp_path / "srv") == []
    # idempotent: everything verified, nothing downloaded again
    (tmp_path / "calls.log").unlink()
    again = run_role(tmp_path, "model_store", "main", v)
    assert again.returncode == 0, again.stdout
    assert calls(tmp_path) == []
    # the promoted export left the trainers' write: store-owned, group read-only
    export = tmp_path / "srv" / st.entries["example-4b-triage"].directory
    for f in [export, *export.rglob("*")]:
        assert f.stat().st_mode & 0o027 == 0, (f, oct(f.stat().st_mode))
    # every entry's listing, for the engines' pre-start check, hashes to its digest
    for eid, e in st.entries.items():
        listing = (tmp_path / "srv" / "manifests" / "listings" / f"{eid}.sha256").read_bytes()
        assert "sha256:" + hashlib.sha256(listing).hexdigest() == e.digest
    assert run_role(tmp_path, "model_store", "health", v).returncode == 0
    assert run_role(tmp_path, "model_store", "verify", v).returncode == 0


def _first(tmp_path):
    store = manifest()
    remote_tree(tmp_path, store, tamper="model-00002-of-00002.safetensors")
    return {
        "role": "model_store",
        "tasks_from": "main",
        "extra_vars": store_vars(tmp_path, store),
        "setup": {"store": store},
    }


@first_run(_first)
def test_model_store_refuses_a_download_whose_sha256_is_not_the_manifests(first):
    r, tmp_path = first
    store = first.setup["store"]
    assert r.returncode != 0
    assert "model-00002-of-00002.safetensors: sha256 differs from the manifest" in r.stdout
    # verified in staging: no byte of the bad download, nor of its good siblings, reached the store
    snap = tmp_path / "srv" / store_mod.Store.from_dict(store).entries["example-27b-fp8"].directory
    assert not snap.exists() or not any(snap.iterdir())


def _floating(tmp, revision):
    store = manifest()
    store["models"]["example-4b-bf16"]["source"]["revision"] = revision
    return {"role": "model_store", "tasks_from": "main", "extra_vars": store_vars(tmp, store)}


@pytest.mark.parametrize("revision", ["main", "refs/pr/1", "174d4518", "v1.0"])
@first_run(_floating)
def test_model_store_refuses_a_floating_revision_before_running_anything(first, revision):
    r, tmp_path = first
    assert r.returncode != 0 and "must be pinned" in r.stdout, revision
    assert calls(tmp_path) == []


def _first(tmp_path):
    return {
        "role": "model_store",
        "tasks_from": "main",
        "extra_vars": store_vars(tmp_path, manifest(), model_store_fetch=False),
    }


@first_run(_first)
def test_model_store_accepts_the_pinned_example_manifest(first):
    """The good input for the refusals above and below (the same run for every parameter, so once)."""
    good, _ = first
    assert good.returncode == 0, good.stdout


@pytest.mark.parametrize(
    "over",
    [
        {"model_store_root": "relative/models"},
        {"model_store_root": "/srv/../etc"},
        {"model_store_owner": "Bad Name"},
        {"model_store_gid": "0"},
        {"model_store_uid": "abc"},
        {"model_store_exports_gid": "-5"},
        {"model_store_hf_endpoint": "http://mirror.example.internal"},
        {"model_store_hf_token_ref": "hf_plain-token-fake"},
        {"model_store_fetch_ids": ["not-an-entry"]},
    ],
)
@first_run(lambda tmp, over: {"role": "model_store", "tasks_from": "main",
                               "extra_vars": store_vars(tmp, manifest(), **over)})  # fmt: skip
def test_model_store_refuses_bad_settings(first, over):
    r, _ = first
    assert r.returncode != 0 and "model_store: a manifest with models" in r.stdout, over


def _first(tmp_path):
    deny = {"policy_out": "DROP", "inbound_allow": [], "outbound_allow": []}
    return {
        "runner": run_cases,
        "role": "model_store",
        "tasks_from": "validate",
        "base_vars": store_vars(tmp_path, manifest(), hnx_firewall=deny),
        "overrides": [
            {},
            {"model_store_hf_endpoint": "https://hub-mirror.example.internal"},
            {"model_store_fetch": False},
            {"hnx_firewall": {**deny, "policy_out": "ACCEPT"}},
            # the public hub's own hosts are never the mirror
            {
                "model_store_hf_endpoint": "https://huggingface.co"
            },  # scrub-allow: the public hub, refused
            {
                "model_store_hf_endpoint": "https://CDN.HuggingFace.co./models"
            },  # scrub-allow: refused
            {
                "model_store_hf_endpoint": "https://hf.co/api"
            },  # scrub-allow: the public hub, refused
            {"model_store_hf_endpoint": "https://nothf.co.example.internal"},
        ],
    }


@first_run(_first)
def test_model_store_fetches_only_through_a_mirror_on_a_default_deny_host(first):
    """A model runtime's egress is default-deny (hnx_firewall.policy_out DROP): the role never
    reaches for the public hub there, and opens no egress; the lab's mirror is the way in."""
    results, _ = first
    assert results[0][0] and "the public hub is unreachable" in results[0][1]
    assert [failed for failed, _ in results[1:4]] == [False, False, False]
    assert all(f and "never the public hub" in m for f, m in results[4:7]), results[4:7]
    assert results[7][0] is False


def _first(tmp_path):
    store = manifest()
    store["models"]["example-4b-bf16"]["files"][0]["path"] = "../../escape.json"
    return {"role": "model_store", "tasks_from": "main", "extra_vars": store_vars(tmp_path, store)}


@first_run(_first)
def test_model_store_refuses_a_file_path_that_leaves_its_entry(first):
    r, _ = first
    assert r.returncode != 0 and "must be pinned" in r.stdout


def _first(tmp_path):
    store = manifest()
    remote_tree(tmp_path, store)
    hf = logging_fake(tmp_path, "hf-env")
    body = (
        "import os, sys\nopen({!r}, 'a').write(os.environ.get('HF_TOKEN', '') + '|' + "
        "os.environ.get('HF_ENDPOINT', '') + '\\n')\nos.execv({!r}, [{!r}] + sys.argv[1:])\n"
    ).format(str(tmp_path / "env.log"), str(tmp_path / "hf"), str(tmp_path / "hf"))
    v = store_vars(tmp_path, store, model_store_hf_token_ref="secret:models/hub-token",
                   model_store_hf_endpoint="https://hub-mirror.example.internal",
                   model_store_fetch_ids=["example-4b-q4km"])  # fmt: skip
    v["model_store_hf_cli"] = fake(Path(hf).with_name("hf-wrap"), body)
    env = {"HNX_SECRET_MODELS_HUB_TOKEN": "hub-token-fake"}
    return {"role": "model_store", "tasks_from": "main", "extra_vars": v, "env": env}


@first_run(_first)
def test_model_store_passes_the_hub_token_by_reference_only(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "env.log").read_text() == (
        "hub-token-fake|https://hub-mirror.example.internal\n"
    )
    assert "hub-token-fake" not in r.stdout  # the download task is no_log when a token is used


def test_model_store_health_is_by_size_and_verify_by_sha256(tmp_path, fetched_store):
    store = manifest()
    v = fetched(tmp_path, fetched_store)
    write_export(tmp_path / "srv", store)
    target = tmp_path / "srv" / "exports" / "2026-10-01-triage" / "model.safetensors"
    target.write_bytes(target.read_bytes().upper())  # same size, other bytes
    assert run_role(tmp_path, "model_store", "health", v).returncode == 0
    bad = run_role(tmp_path, "model_store", "verify", v)
    assert bad.returncode != 0 and "model.safetensors (sha256 differs)" in bad.stdout
    target.unlink()
    gone = run_role(tmp_path, "model_store", "health", v)
    assert gone.returncode != 0 and "model.safetensors (missing)" in gone.stdout


def test_model_store_refuses_a_snapshot_link_out_of_its_blobs(tmp_path, fetched_store):
    """The right bytes behind a link out of the store still fail: nothing manages them."""
    store = manifest()
    v = fetched(tmp_path, fetched_store)
    write_export(tmp_path / "srv", store)
    assert run_role(tmp_path, "model_store", "verify", v).returncode == 0
    snap = tmp_path / "srv" / store_mod.Store.from_dict(store).entries["example-27b-fp8"].directory
    outside = tmp_path / "outside.json"
    outside.write_bytes((snap / "config.json").read_bytes())
    (snap / "config.json").unlink()
    (snap / "config.json").symlink_to(outside)
    bad = run_role(tmp_path, "model_store", "verify", v)
    assert bad.returncode != 0 and f"config.json (links to {outside})" in bad.stdout
    assert run_role(tmp_path, "model_store", "health", v).returncode != 0


# the example's one-file q8_0 GGUF entry, by its shape (not its id), made a split series below
SPLIT_ID = next(
    k for k, e in manifest()["models"].items() if e["format"] == "gguf" and e["quant"] == "q8_0"
)


def split_manifest(shards=(1, 2, 3), total: int = 3, stem: str = "model-Q8_0") -> dict:
    """The example store with its q8_0 GGUF entry as a split series in a quant subdirectory."""
    store = manifest()
    eid = SPLIT_ID
    files = []
    for n in shards:
        path = f"Q8_0/{stem}-{n:05d}-of-{total:05d}.gguf"
        body = content(eid, path)
        files.append({"path": path, "sha256": hashlib.sha256(body).hexdigest(), "size": len(body)})
    store["models"][eid]["files"] = files
    return store


def _first_model_store_fetches_a_split_series_and_checks_only_the_entries_this_host_keeps(tmp_path):
    store = split_manifest()
    remote_tree(tmp_path, store)
    v = store_vars(tmp_path, store, model_store_fetch_ids=[SPLIT_ID])
    return {
        "role": "model_store",
        "tasks_from": "main",
        "extra_vars": v,
        "setup": {"store": store, "v": v},
    }


@first_run(_first_model_store_fetches_a_split_series_and_checks_only_the_entries_this_host_keeps)
def test_model_store_fetches_a_split_series_and_checks_only_the_entries_this_host_keeps(first):
    r, tmp_path = first
    store = first.setup["store"]
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    (line,) = calls(tmp_path)  # one entry, its three shards in one download
    assert all(f"Q8_0/model-Q8_0-0000{n}-of-00003.gguf" in line for n in (1, 2, 3))
    listing = (tmp_path / "srv" / "manifests" / "listings" / f"{SPLIT_ID}.sha256").read_text()
    assert len(listing.splitlines()) == 3
    digest = store_mod.Store.from_dict(store).entries[SPLIT_ID].digest
    assert "sha256:" + hashlib.sha256(listing.encode()).hexdigest() == digest
    # health and verify check this host's entry only: the others are another guest's
    for hook in ("health", "verify"):
        ok = run_role(tmp_path, "model_store", hook, v)
        assert ok.returncode == 0, (hook, ok.stdout)
        every = run_role(tmp_path, "model_store", hook, {**v, "model_store_fetch_ids": []})
        assert every.returncode != 0 and "(missing)" in every.stdout, hook
        stale = run_role(tmp_path, "model_store", hook, {**v, "model_store_fetch_ids": ["gone"]})
        assert stale.returncode != 0 and '["gone"]' in stale.stdout, hook
    # a shard gone is caught by size, a changed byte by sha256
    shard = tmp_path / "srv" / "gguf" / manifest()["models"][SPLIT_ID]["source"]["repo"] / "Q8_0"
    two = shard / "model-Q8_0-00002-of-00003.gguf"
    two.write_bytes(two.read_bytes().upper())
    assert run_role(tmp_path, "model_store", "health", v).returncode == 0
    bad = run_role(tmp_path, "model_store", "verify", v)
    assert bad.returncode != 0 and "00002-of-00003.gguf (sha256 differs)" in bad.stdout
    # the quant subdirectory may not be a link, even to the right bytes
    two.write_bytes(content(SPLIT_ID, "Q8_0/model-Q8_0-00002-of-00003.gguf"))
    assert run_role(tmp_path, "model_store", "verify", v).returncode == 0
    shard.rename(tmp_path / "elsewhere")
    shard.symlink_to(tmp_path / "elsewhere")
    linked = run_role(tmp_path, "model_store", "health", v)
    assert linked.returncode != 0 and "(under Q8_0, a link)" in linked.stdout


def _first_model_store_refuses_a_partial_or_mislabelled_split_series_before_fetching(
    tmp_path, store, needle
):
    remote_tree(tmp_path, store)
    return {"role": "model_store", "tasks_from": "main", "extra_vars": store_vars(tmp_path, store)}


@pytest.mark.parametrize(
    ("store", "needle"),
    [
        (split_manifest(shards=(1, 3)), "an incomplete series"),
        (split_manifest(shards=(2, 3)), "an incomplete series"),
        (split_manifest(stem="model-Q4_K_M"), "does not carry the quant q8_0"),
    ],
)
@first_run(_first_model_store_refuses_a_partial_or_mislabelled_split_series_before_fetching)
def test_model_store_refuses_a_partial_or_mislabelled_split_series_before_fetching(
    first, store, needle
):
    r, tmp_path = first
    assert r.returncode != 0 and needle in r.stdout, r.stdout
    assert calls(tmp_path) == []


def test_model_store_refuses_mixed_series_and_a_single_file_beside_one(tmp_path):
    mixed = split_manifest()
    other = split_manifest(stem="model-Q8_0-alt")["models"][SPLIT_ID]["files"]
    mixed["models"][SPLIT_ID]["files"] += other
    beside = split_manifest()
    beside["models"][SPLIT_ID]["files"].append(manifest()["models"][SPLIT_ID]["files"][0])
    for store, needle in (
        (mixed, "mixed quants or series"),
        (beside, "a single-file .gguf beside"),
    ):
        r = run_role(tmp_path, "model_store", "validate", store_vars(tmp_path, store))
        assert r.returncode != 0 and needle in r.stdout, r.stdout
    assert (
        run_role(
            tmp_path, "model_store", "validate", store_vars(tmp_path, split_manifest())
        ).returncode
        == 0
    )


EXPORT_RUN = "2026-10-01-triage"  # example-4b-triage's run (examples/model-serving)


def trainer_export(tmp_path: Path) -> tuple[dict, Path]:
    """The example's promoted export as a trainer left it: group- and world-writable, so a run of
    the role's chown/chmod (``u=rwX,g=rX,o=``) shows on every file it touched; vars without a
    fetch (the export is promoted on its own)."""
    store = manifest()
    v = store_vars(tmp_path, store, model_store_fetch=False)
    write_export(tmp_path / "srv", store)
    run = tmp_path / "srv" / "exports" / EXPORT_RUN
    for f in [run, *run.rglob("*")]:
        f.chmod(0o777 if f.is_dir() else 0o666)
    return v, run


def untouched(*paths: Path) -> bool:
    """Nothing took ownership: every path still has the trainer's world-writable mode."""
    return all(p.lstat().st_mode & 0o002 for p in paths)


def closed(*dirs: Path) -> bool:
    """A refused export's directories: the store's, 0700, so nothing can be planted in them while
    an operator cleans up (their files untouched)."""
    return all(d.lstat().st_mode & 0o7777 == 0o700 for d in dirs)


def _first(tmp_path):
    v, run = trainer_export(tmp_path)
    target = tmp_path / "host-passwd"
    target.write_text("root:x:0:0::/root:/bin/sh\n")
    target.chmod(0o666)
    (run / "x").symlink_to(target)
    return {"role": "model_store", "tasks_from": "main", "extra_vars": v,
            "setup": {"run": run, "target": target}}  # fmt: skip


@first_run(_first)
def test_model_store_refuses_a_link_in_an_export_before_taking_ownership(first):
    """exports/<run>/x -> a host file: the root-run chown/chmod would follow it and make that file
    store-owned (/etc/passwd in the attack; a stand-in here, never a real host file).  The walk
    refuses the link before anything is chowned."""
    r, _ = first
    run, target = first.setup["run"], first.setup["target"]
    assert r.returncode != 0 and "x (a link)" in r.stdout, r.stdout
    assert untouched(target, *run.iterdir()), oct(target.stat().st_mode)
    assert closed(run)


def _first(tmp_path):
    v, run = trainer_export(tmp_path)
    (run / "sub").mkdir()
    (run / "sub" / "extra.bin").write_bytes(b"not in the manifest\n")
    (run / "sub").chmod(0o777)
    (run / "sub" / "extra.bin").chmod(0o666)
    return {"role": "model_store", "tasks_from": "main", "extra_vars": v,
            "setup": {"v": v, "run": run}}  # fmt: skip


@first_run(_first)
def test_model_store_refuses_an_unlisted_file_in_an_export(first):
    r, tmp_path = first
    v, run = first.setup["v"], first.setup["run"]
    assert r.returncode != 0 and "sub/extra.bin (not in the manifest)" in r.stdout, r.stdout
    assert untouched(*(p for p in run.rglob("*") if p.is_file())) and closed(run, run / "sub")
    (run / "sub" / "extra.bin").unlink()
    (run / "sub").rmdir()
    ok = run_role(tmp_path, "model_store", "main", v)
    assert ok.returncode == 0, ok.stdout
    assert not untouched(run) and run.stat().st_mode & 0o027 == 0  # now taken out of their hands


def _first(tmp_path):
    v, run = trainer_export(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    run.rename(elsewhere)
    run.symlink_to(elsewhere)
    return {"role": "model_store", "tasks_from": "main", "extra_vars": v,
            "setup": {"elsewhere": elsewhere}}  # fmt: skip


@first_run(_first)
def test_model_store_refuses_an_export_directory_that_is_a_link(first):
    """exports/<run> itself a link (to a tree with the right bytes): a followed chown would take
    ownership of wherever it points."""
    r, _ = first
    elsewhere = first.setup["elsewhere"]
    assert r.returncode != 0 and ". (the entry directory is a link)" in r.stdout, r.stdout
    assert untouched(elsewhere, *elsewhere.iterdir())


def _first(tmp_path):
    v, run = trainer_export(tmp_path)
    weights = run / "model.safetensors"
    weights.write_bytes(weights.read_bytes().upper())  # same size, other bytes
    weights.chmod(0o666)
    return {"role": "model_store", "tasks_from": "main", "extra_vars": v,
            "setup": {"weights": weights}}  # fmt: skip


@first_run(_first)
def test_model_store_takes_an_export_before_hashing_it(first):
    """Hashing first left a window in which a trainer could swap the bytes after the check and
    before the chown; the role now takes ownership first, so the bytes it hashes are the ones it
    serves (a mismatch then stays store-owned, out of the trainers' reach, and fails)."""
    r, _ = first
    weights = first.setup["weights"]
    assert r.returncode != 0 and "model.safetensors (sha256 differs)" in r.stdout, r.stdout
    assert weights.stat().st_mode & 0o027 == 0, oct(weights.stat().st_mode)


@pytest.mark.static
def test_every_recursive_file_task_in_model_store_never_follows_links():
    """ansible.builtin.file follows links by default, and recurse applies owner and mode to each
    link's target (and recurses into a linked directory)."""
    found = 0
    for path in sorted((ROOT / "ansible/roles/model_store/tasks").glob("*.yml")):
        stack = list(yaml.safe_load(path.read_text()) or [])
        while stack:
            task = stack.pop()
            for key in ("block", "rescue", "always"):
                stack.extend(task.get(key) or [])
            args = task.get("ansible.builtin.file") or task.get("file")
            if isinstance(args, dict) and args.get("recurse"):
                found += 1
                assert args.get("follow") is False, (path.name, task.get("name"))
    assert found >= 1  # fetch_entry.yml: the store's own staging, never a trainer's directory


@pytest.mark.static
def test_an_export_is_never_taken_by_path():
    """Any path-based chown of exports/<run> races a trainer's rename (the entry directory swapped
    for a link to / between the check and the lchown): promotion takes it by descriptor alone."""
    tasks = yaml.safe_load(
        (ROOT / "ansible/roles/model_store/tasks/promote_export.yml").read_text()
    )
    stack, used = list(tasks), []
    while stack:
        task = stack.pop()
        stack.extend(task.get("block") or [])
        used.extend(k for k in task if k.startswith(("ansible.builtin.", "model_store_files")))
    assert "ansible.builtin.file" not in used and "model_store_files" in used, used


def _two_quants(tmp_path):
    store = manifest()
    first = next(k for k, e in store["models"].items() if e["format"] == "export")
    e = store["models"][first]
    body = content(first + "-q4", "model-q4.gguf")
    second = json.loads(json.dumps(e))
    second.update(quant="q4_k_m", files=[])
    second["files"].append(
        {"path": "model-q4.gguf", "size": len(body), "sha256": hashlib.sha256(body).hexdigest()}
    )
    second["served_model_name"] = first + "-q4"
    store["models"][first + "-q4"] = second
    st = store_mod.Store.from_dict(store)  # a valid manifest: the run is shared, the key is not
    remote_tree(tmp_path, store)  # health reads every entry, so fetch the hub ones too
    v = store_vars(tmp_path, store)
    write_export(tmp_path / "srv", store)
    return {"role": "model_store", "tasks_from": "main", "extra_vars": v,
            "setup": {"v": v, "st": st, "eid": first}}  # fmt: skip


@first_run(_two_quants)
def test_model_store_promotes_two_quants_of_one_run(first):
    """The manifest key is (source, run, quant), so two export entries may share exports/<run>:
    each one's walk allows the other's files (check_disk unions them by directory)."""
    r, tmp_path = first
    v, st, eid = first.setup["v"], first.setup["st"], first.setup["eid"]
    assert r.returncode == 0, r.stdout
    h = run_role(tmp_path, "model_store", "health", v)
    assert h.returncode == 0, h.stdout
    assert store_mod.check_disk(st, tmp_path / "srv", only=[eid, eid + "-q4"]) == []


def _first(tmp_path):
    store = manifest()
    # codepoint order (sha256sum's, and Entry.listing's): LICENSE, README.md, config.json; a
    # case-insensitive sort would put config.json first and the listing would not hash to the digest
    store["models"]["example-4b-bf16"]["files"] += [
        {"path": "README.md", "sha256": "a" * 64, "size": 1},
        {"path": "LICENSE", "sha256": "b" * 64, "size": 1},
    ]
    v = store_vars(tmp_path, store, model_store_fetch=False)
    return {"role": "model_store", "tasks_from": "main", "extra_vars": v,
            "setup": {"v": v, "store": store}}  # fmt: skip


@first_run(_first)
def test_model_store_backup_and_export_hooks(first):
    r, tmp_path = first
    v, store = first.setup["v"], first.setup["store"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert run_role(tmp_path, "model_store", "backup", v).returncode == 0
    b = json.loads((tmp_path / "srv" / "manifests" / "backup-manifest.json").read_text())
    assert b["paths"] == [str(tmp_path / "srv" / "exports"), str(tmp_path / "srv" / "manifests")]
    assert "example-4b-triage" not in b["refetch"] and "example-27b-fp8" in b["refetch"]
    assert run_role(tmp_path, "model_store", "export", v).returncode == 0
    st = store_mod.Store.from_dict(store)
    for eid, e in st.entries.items():
        listing = (tmp_path / "export" / f"{eid}.sha256").read_text()
        assert listing == e.listing  # sha256sum format: the digest is sha256 of this file
        assert e.digest == "sha256:" + hashlib.sha256(listing.encode()).hexdigest()
    assert run_role(tmp_path, "model_store", "readiness", v).returncode == 0


# ---------------------------------------------------------------- vllm_server
ENGINE_ROLE = "vllm_server"


def instances(tmp_path: Path) -> list[dict]:
    """The example plan's instances, with the store root moved under ``tmp_path``."""
    doc = yaml.safe_load((EXAMPLE / ENGINE_ROLE / "instances.yml").read_text())
    out = doc["vllm_server_instances"]
    for i in out:
        i["model_path"] = i["model_path"].replace("/srv/models", str(tmp_path / "srv"))
        Path(i["model_path"]).mkdir(parents=True, exist_ok=True)
        (Path(i["model_path"]) / "config.json").write_text("{}")
    return out


ZONE_ADDRESS = "192.0.2.10"  # no-raw-endpoint: allow a documentation address for the zone


def vllm_vars(tmp_path: Path, **kw) -> dict:
    v = {
        "vllm_server_instances": instances(tmp_path),
        "vllm_server_exposure": yaml.safe_load(
            (EXAMPLE / ENGINE_ROLE / "instances.yml").read_text()
        )["vllm_server_exposure"],
        "vllm_server_listen_address": ZONE_ADDRESS,
        "vllm_server_store_root": str(tmp_path / "srv"),
        "vllm_server_bin": logging_fake(tmp_path, "vllm", "0.32.0\n"),
        "vllm_server_systemctl_cli": logging_fake(tmp_path, "systemctl"),
        "vllm_server_unit_dir": str(tmp_path / "units"),
        "vllm_server_verify_bin": str(tmp_path / "hnx-model-verify"),
        "vllm_server_env_dir": str(tmp_path / "env"),
        "vllm_server_cache_dir": str(tmp_path / "cache"),
        "vllm_server_state_dir": str(tmp_path / "state"),
        "vllm_server_user": USER,
        "vllm_server_group": GROUP,
    }
    (tmp_path / "units").mkdir(exist_ok=True)
    v.update(kw)
    return v


@pytest.mark.static
def test_the_rendered_instances_are_the_plans():
    """The checked-in instances file is what the plan renders (the role's input is generated)."""
    from homelabnext.models.serving import render

    files = render(load_plan(EXAMPLE / "serving.yml"))
    assert files["vllm_server/instances.yml"] == (EXAMPLE / "vllm_server/instances.yml").read_text()


def _first(tmp_path):
    v = vllm_vars(tmp_path)
    return {"role": ENGINE_ROLE, "tasks_from": "main", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_vllm_server_writes_one_unit_per_served_model_from_the_plan(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    units = sorted(p.name for p in (tmp_path / "units").iterdir())
    assert units == ["hnx-vllm-inference-large.service", "hnx-vllm-inference-triage.service"]
    unit = (tmp_path / "units" / "hnx-vllm-inference-large.service").read_text()
    (execstart,) = [x for x in unit.splitlines() if x.startswith("ExecStart=")]
    snap = str(tmp_path / "srv") + "/hf/hub/models--example-org--example-27b-fp8/snapshots/"
    assert execstart.split()[1:3] == ["serve", snap + "174d4518adc353b21f63bbd7186645da35935aeb"]
    for flag in ("--served-model-name example-27b", "--max-model-len 131072",
                 "--scheduling-policy priority", "--tensor-parallel-size 2",
                 "--port 8000", f"--host {ZONE_ADDRESS}", "--tool-call-parser qwen3_xml",
                 "--enable-auto-tool-choice"):  # fmt: skip
        assert f" {flag}" in execstart, flag
    assert "Environment=CUDA_VISIBLE_DEVICES=0,1\n" in unit
    assert "Environment=CUDA_DEVICE_ORDER=PCI_BUS_ID\n" in unit
    assert "Environment=HF_HUB_OFFLINE=1\n" in unit
    assert f"ReadOnlyPaths={tmp_path / 'srv'}\n" in unit
    assert "NCCL_P2P_DISABLE" not in unit and "EnvironmentFile" not in unit
    assert "User=root" not in unit and "CapabilityBoundingSet=\n" in unit
    # this instance's GPUs and nothing else: a char-nvidia-frontend rule would open every card
    allowed = [x for x in unit.splitlines() if x.startswith("DeviceAllow=")]
    assert allowed == [
        "DeviceAllow=/dev/nvidia0 rw", "DeviceAllow=/dev/nvidia1 rw",
        "DeviceAllow=/dev/nvidiactl rw", "DeviceAllow=/dev/nvidia-uvm rw",
        "DeviceAllow=/dev/nvidia-uvm-tools rw",
    ]  # fmt: skip
    assert "DevicePolicy=closed\n" in unit
    triage = (tmp_path / "units" / "hnx-vllm-inference-triage.service").read_text()
    assert "DeviceAllow=/dev/nvidia2 rw\n" in triage and "/dev/nvidia0 " not in triage
    log = calls(tmp_path)
    assert log[0] == "vllm --version"
    assert "systemctl daemon-reload" in log
    assert "systemctl restart hnx-vllm-inference-large.service" in log
    # unchanged on a second run: nothing restarted, both kept enabled and running
    (tmp_path / "calls.log").unlink()
    assert run_role(tmp_path, ENGINE_ROLE, "main", v).returncode == 0
    assert sorted(calls(tmp_path)[1:]) == [
        "systemctl enable --now hnx-vllm-inference-large.service",
        "systemctl enable --now hnx-vllm-inference-triage.service",
    ]


def _first(tmp_path):
    v = vllm_vars(tmp_path, vllm_server_verify_bin=str(tmp_path / "bin" / "hnx-model-verify"))
    (tmp_path / "bin").mkdir()
    return {"role": ENGINE_ROLE, "tasks_from": "main", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_vllm_server_units_verify_the_bytes_before_every_start(first):
    """ExecStartPre runs the installed check: the store's listing must hash to the pinned digest
    and the model directory must match it, so Restart=on-failure never serves unverified bytes."""
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    unit = (tmp_path / "units" / "hnx-vllm-inference-triage.service").read_text()
    inst = v["vllm_server_instances"][1]
    (pre,) = [x for x in unit.splitlines() if x.startswith("ExecStartPre=")]
    argv = pre.removeprefix("ExecStartPre=").split()
    listing = tmp_path / "srv" / "manifests" / "listings" / "example-4b-triage.sha256"
    assert argv == [v["vllm_server_verify_bin"], str(listing), inst["digest"], inst["model_path"]]
    assert unit.index("ExecStartPre=") < unit.index("ExecStart=")
    # run it as systemd would, against a store built from the manifest
    e = store_mod.Store.from_dict(manifest()).entries["example-4b-triage"]
    for f in e.files:
        (Path(inst["model_path"]) / f.path).write_bytes(content(e.id, f.path))
    listing.parent.mkdir(parents=True, exist_ok=True)
    listing.write_text(e.listing)

    def check(digest=inst["digest"]):
        return subprocess.run([*argv[:2], digest, argv[3]], capture_output=True, text=True)

    assert check().returncode == 0, check().stderr
    assert check("sha256:" + "0" * 64).returncode == 1  # the listing is not the pinned one
    target = Path(inst["model_path"]) / e.files[0].path
    target.write_bytes(target.read_bytes().upper())  # same size, other bytes
    bad = check()
    assert bad.returncode == 1 and "refusing to serve" in bad.stderr


def _first(tmp_path):
    v = vllm_vars(tmp_path)
    stale = tmp_path / "units" / "hnx-vllm-gpu0.service"
    stale.write_text("[Service]\n")
    (tmp_path / "env").mkdir()
    (tmp_path / "env" / "gpu0.env").write_text("VLLM_API_KEY=old\n")
    (tmp_path / "cache" / "gpu0").mkdir(parents=True)
    # a stray, unnamed unit must not point the cleanup at the whole cache root
    stale.with_name(stale.name.replace("gpu0", "")).write_text("[Service]\n")
    (tmp_path / "cache" / "keep.txt").write_text("kept\n")
    return {"role": ENGINE_ROLE, "tasks_from": "main", "extra_vars": v, "setup": {"stale": stale}}


@first_run(_first)
def test_vllm_server_retires_a_unit_the_plan_no_longer_has(first):
    r, tmp_path = first
    stale = first.setup["stale"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert not stale.exists()
    assert "systemctl disable --now hnx-vllm-gpu0.service" in calls(tmp_path)
    # the instance's key file and cache go with it
    assert not (tmp_path / "env" / "gpu0.env").exists()
    assert (tmp_path / "cache" / "keep.txt").exists()
    assert not (tmp_path / "cache" / "gpu0").exists()
    assert (tmp_path / "cache" / "inference-large").is_dir()


def _first(tmp_path):
    v = vllm_vars(tmp_path)
    logging_fake(tmp_path, "vllm", "0.31.0\n")  # the installed one is not the pin
    return {"role": ENGINE_ROLE, "tasks_from": "main", "extra_vars": v}


@first_run(_first)
def test_vllm_server_refuses_a_vllm_that_is_not_the_pinned_one(first):
    r, tmp_path = first
    assert r.returncode != 0 and "the pin is 0.32.0" in r.stdout
    assert not any(c.startswith("systemctl") for c in calls(tmp_path))


def _first(tmp_path):
    v = vllm_vars(tmp_path)
    (Path(v["vllm_server_instances"][1]["model_path"]) / "config.json").unlink()
    return {"role": ENGINE_ROLE, "tasks_from": "main", "extra_vars": v, "setup": {"v": v}}


@first_run(_first)
def test_vllm_server_refuses_a_model_missing_from_the_store(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode != 0 and "model_store fetches and verifies it" in r.stdout
    ready = run_role(tmp_path, ENGINE_ROLE, "readiness", v)
    assert ready.returncode != 0 and "example-4b-triage" in ready.stdout


def _bad(tmp_path, field, value):
    v = vllm_vars(tmp_path)
    v["vllm_server_instances"][0][field] = value
    return v


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("served_model_name", "example 27b"),
        ("served_model_name", "example-%n"),
        ("model_path", "/etc/passwd-dir"),
        ("max_model_len", 0),
        ("port", 80),
        ("gpus", [0]),  # tp 2 x pp 1 is two GPUs
        ("args", ["--served-model-name", "other"]),
        ("args", ["--x", "a\nExecStartPre=/bin/evil"]),
        ("args", ["-tp=4"]),  # a single-dash option
        ("args", ["--tensor-parallel-size=4"]),  # an owned flag, = form
        ("args", ["--hos", "0.0.0.0"]),  # an argparse abbreviation of --host
        ("args", ["--trust-remote"]),  # an abbreviation of --trust-remote-code
        ("args", ["--trust-remote-code"]),
        ("args", ["--load-format", "dummy"]),
        ("args", ["--config", "/tmp/x.yaml"]),
        ("args", ["--allowed-local-media-path", "/"]),
        ("args", ["--middleware", "evil.mod"]),
        ("args", ["--enforce-eager", "--trust-remote-code"]),  # a value smuggled as a flag
        ("args", ["--tool-call-parser", "--trust-remote-code"]),
        ("args", ["--max-num-seqs"]),  # a value the rule needs is missing
        ("args", ["--max-num-seqs", "24\n"]),
        ("args", ["--enforce-eager", "1"]),  # a bare flag given a value
        ("digest", "sha256:abc"),
    ],
)
@first_run(lambda tmp, field, value: {"role": ENGINE_ROLE, "tasks_from": "main",
                                      "extra_vars": _bad(tmp, field, value)})  # fmt: skip
def test_vllm_server_refuses_an_edited_instance(first, field, value):
    r, _ = first
    assert r.returncode != 0 and "must be what `hnx models serving render`" in r.stdout, field


@pytest.mark.parametrize(
    ("exposure", "address", "ok"),
    [
        ("zone", ZONE_ADDRESS, True),
        ("zone", "127.0.0.1", False),  # no-raw-endpoint: allow the gateway could never reach it
        ("zone", "0.0.0.0", False),  # no-raw-endpoint: allow a wildcard is refused
        ("loopback", "127.0.0.1", True),  # no-raw-endpoint: allow loopback for bring-up
        ("loopback", ZONE_ADDRESS, False),
    ],
)
@first_run(
    lambda tmp, exposure, address, ok: {
        "role": ENGINE_ROLE,
        "tasks_from": "main",
        "extra_vars": vllm_vars(
            tmp, vllm_server_exposure=exposure, vllm_server_listen_address=address
        ),
    }
)
def test_vllm_server_holds_the_listen_address_to_the_plans_exposure(first, exposure, address, ok):
    r, _ = first
    assert (r.returncode == 0) is ok, r.stdout
    if not ok:
        assert "the plan's exposure is" in r.stdout


def _first(tmp_path):
    v = vllm_vars(tmp_path)
    v["vllm_server_instances"][1]["gpus"] = [1]
    return {"role": ENGINE_ROLE, "tasks_from": "main", "extra_vars": v}


@first_run(_first)
def test_vllm_server_refuses_two_instances_on_one_gpu_or_port(first):
    r, tmp_path = first
    assert r.returncode != 0 and "distinct names, ports and GPUs" in r.stdout
    v = vllm_vars(tmp_path)
    v["vllm_server_instances"][1]["port"] = 8000
    assert run_role(tmp_path, ENGINE_ROLE, "main", v).returncode != 0


def _first(tmp_path):
    v = vllm_vars(tmp_path, vllm_server_api_key_ref="secret:llm-gateway/backend-key",
                  vllm_server_nccl_p2p_disable=True)  # fmt: skip
    env = {"HNX_SECRET_LLM_GATEWAY_BACKEND_KEY": "backend-key-fake"}
    return {"role": ENGINE_ROLE, "tasks_from": "main", "extra_vars": v, "env": env}


@first_run(_first)
def test_vllm_server_api_key_and_p2p_settings(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert "backend-key-fake" not in r.stdout
    unit = (tmp_path / "units" / "hnx-vllm-inference-triage.service").read_text()
    assert f"EnvironmentFile={tmp_path / 'env'}/inference-triage.env\n" in unit
    assert "Environment=NCCL_P2P_DISABLE=1\n" in unit
    envfile = tmp_path / "env" / "inference-triage.env"
    assert envfile.read_text() == "VLLM_API_KEY=backend-key-fake\n"
    assert oct(envfile.stat().st_mode & 0o777) == "0o600"


def _first(tmp_path):
    v = vllm_vars(tmp_path, vllm_server_api_key_ref="secret:llm-gateway/backend-key")
    env = {"HNX_SECRET_LLM_GATEWAY_BACKEND_KEY": "key-one-fake"}
    return {"role": ENGINE_ROLE, "tasks_from": "main", "extra_vars": v, "env": env,
            "setup": {"v": v}}  # fmt: skip


@first_run(_first)
def test_vllm_server_restarts_an_instance_whose_api_key_changed(first):
    """EnvironmentFile is read at start only: a rotated key restarts the engines (the gateway is
    given the new one), and an unchanged key leaves them running."""
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    large, triage = "hnx-vllm-inference-large.service", "hnx-vllm-inference-triage.service"
    log = tmp_path / "calls.log"

    def rerun(env_key, **kw):
        log.unlink()
        env = {"HNX_SECRET_LLM_GATEWAY_BACKEND_KEY": env_key}
        p = run_role(tmp_path, ENGINE_ROLE, "main", {**v, **kw}, env=env)
        assert p.returncode == 0, p.stdout + p.stderr
        return sorted(c for c in calls(tmp_path) if c.startswith("systemctl") and "daemon" not in c)

    assert rerun("key-one-fake") == [
        f"systemctl enable --now {large}",
        f"systemctl enable --now {triage}",
    ]
    assert rerun("key-two-fake") == [f"systemctl restart {large}", f"systemctl restart {triage}"]
    assert (tmp_path / "env" / "inference-large.env").read_text() == "VLLM_API_KEY=key-two-fake\n"


# K-14 on the host: the health hook's verdict and the probe's are the same on the same answers
MODELS_CASES = [
    # (what the fake serves, its loaded context, healthy)
    (["example-27b"], 131072, True),
    (["example-27b"], 65536, False),  # loaded with another context length
    (["example-27b"], None, False),  # context not reported: cannot be verified
    (["other-model"], 131072, False),  # another model
    (["example-27b", "extra"], 131072, True),
]


@pytest.mark.parametrize(("served", "ctx", "healthy"), MODELS_CASES)
def test_vllm_server_health_agrees_with_the_k14_probe(tmp_path, served, ctx, healthy):
    inst = instances(tmp_path)[0]
    with FakeOpenAIServer(models=served, context_length=ctx) as srv:
        host, port = srv.address
        inst["port"] = port
        v = vllm_vars(tmp_path, vllm_server_instances=[inst], vllm_server_health_host=host)
        r = run_role(tmp_path, ENGINE_ROLE, "health", v)
        rm = ResolvedModel(
            role="main-reasoner", asked="main-reasoner", kind="chat",
            model_id=inst["served_model_name"], backend="inference-large",
            endpoint=Endpoint("inference-large", "http", host, port, "env"), params={},
            max_context_tokens=inst["max_model_len"],
        )  # fmt: skip
        verdict = probe(rm)
    assert verdict.ok is healthy, verdict
    assert (r.returncode == 0) is healthy, r.stdout
    if not healthy:
        assert (
            "vllm_server: inference-large should serve example-27b with context 131072" in r.stdout
        )


def test_vllm_server_health_fails_when_health_is_down(tmp_path):
    inst = instances(tmp_path)[0]
    with FakeOpenAIServer(models=["example-27b"], context_length=131072) as srv:
        inst["port"] = srv.address[1]
        v = vllm_vars(
            tmp_path, vllm_server_instances=[inst], vllm_server_health_host=srv.address[0]
        )
        assert run_role(tmp_path, ENGINE_ROLE, "health", v).returncode == 0
    r = run_role(tmp_path, ENGINE_ROLE, "health", v)  # the server is gone
    assert r.returncode != 0


def test_vllm_server_health_presents_the_api_key(tmp_path):
    inst = instances(tmp_path)[0]
    with FakeOpenAIServer(models=["example-27b"], context_length=131072,
                          api_keys=["backend-key-fake"]) as srv:  # fmt: skip
        inst["port"] = srv.address[1]
        v = vllm_vars(tmp_path, vllm_server_instances=[inst], vllm_server_health_host=srv.address[0],
                      vllm_server_api_key_ref="secret:llm-gateway/backend-key")  # fmt: skip
        ok = run_role(tmp_path, ENGINE_ROLE, "health", v,
                      env={"HNX_SECRET_LLM_GATEWAY_BACKEND_KEY": "backend-key-fake"})  # fmt: skip
        wrong = run_role(tmp_path, ENGINE_ROLE, "health", v,
                         env={"HNX_SECRET_LLM_GATEWAY_BACKEND_KEY": "other-key-fake"})  # fmt: skip
    assert ok.returncode == 0, ok.stdout
    assert wrong.returncode != 0 and "other-key-fake" not in wrong.stdout


def _first(tmp_path):
    v = vllm_vars(tmp_path)
    return {
        "role": ENGINE_ROLE,
        "tasks_from": "upgrade",
        "extra_vars": {**v, "vllm_server_target_version": "0.33.0"},
        "setup": {"v": v},
    }


@first_run(_first)
def test_vllm_server_upgrade_hook(first):
    ok, tmp_path = first
    v = first.setup["v"]
    assert ok.returncode == 0, ok.stdout
    assert (tmp_path / "state" / "pending-version").read_text() == "0.33.0\n"
    for target in ("0.31.0", "0.32.0", "latest"):
        bad = run_role(
            tmp_path, ENGINE_ROLE, "upgrade", {**v, "vllm_server_target_version": target}
        )
        assert bad.returncode != 0, target
    for hook in ("backup", "restore", "export"):
        assert run_role(tmp_path, ENGINE_ROLE, hook, v).returncode == 0


# ---------------------------------------------------------------- open_webui
SECRETS = {
    "HNX_SECRET_LLM_GATEWAY_KEY_CHAT_UI": "chat-ui-key-fake",
    "HNX_SECRET_OPEN_WEBUI_SESSION_KEY": "session-key-fake",
}


def webui_vars(tmp_path: Path, **kw) -> dict:
    v = {
        "open_webui_gateway_id": "llm-gateway",
        "open_webui_dir": str(tmp_path / "app"),
        "open_webui_export_dir": str(tmp_path / "export"),
        "open_webui_owner": USER,
        "open_webui_group": GROUP,
        "open_webui_start": False,
        "open_webui_validate_with_docker": False,
    }
    v.update(kw)
    return v


def _first(tmp_path):
    return {
        "role": "open_webui",
        "tasks_from": "main",
        "extra_vars": webui_vars(tmp_path),
        "env": SECRETS,
    }


@first_run(_first)
def test_open_webui_points_at_the_gateway_with_its_own_key(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    doc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    svc = doc["services"]["open-webui"]
    assert svc["image"] == (
        "ghcr.io/open-webui/open-webui:v0.14.3@sha256:"
        "49abb55aed2a250949a39c37078a997b8ab3df6a4dee1affc3e52f706349d076"
    )
    env = svc["environment"]
    gateway = "https://gateway-01.example.internal:4000"  # no-raw-endpoint: allow the stub registry
    assert env["OPENAI_API_BASE_URLS"] == gateway + "/v1"
    assert env["ENABLE_OLLAMA_API"] == "false"
    assert env["ENABLE_SIGNUP"] == "false" and env["OFFLINE_MODE"] == "true"
    assert env["ENABLE_PERSISTENT_CONFIG"] == "false"  # the environment wins on every start
    assert env["ENABLE_APPS"] == "false"  # 0.12.1's external apps keep a live connection out
    # tool servers, Tools and Functions (admin-supplied Python) are off; nothing is pip-installed
    off = ("PLUGINS", "TOOLS", "FUNCTIONS", "TOOL_SERVERS", "PIP_INSTALL_FRONTMATTER_REQUIREMENTS")
    assert {n: env["ENABLE_" + n] for n in off} == dict.fromkeys(off, "false")
    # 0.13 and 0.14 features that reach outside, or join other computers to the app: off
    new = ("TETHER", "RUNTIMES", "AUTOMATION_WEBHOOKS", "VIDEO_GENERATION")
    new += tuple("CALENDAR_" + n for n in ("SUBSCRIPTIONS", "PUBLISHING", "CALDAV"))
    assert {n: env["ENABLE_" + n] for n in new} == dict.fromkeys(new, "false")
    assert "WEBUI_URL" not in env and "CORS_ALLOW_ORIGIN" not in env  # no public URL given
    assert not any("KEY" in k for k in env)  # the keys are only in the env_file
    published = "127.0.0.1:3000:8080"  # no-raw-endpoint: allow the published loopback port
    assert svc["ports"] == [published]
    secrets = (tmp_path / "app" / "secrets" / "open-webui.env").read_text()
    assert secrets == "OPENAI_API_KEYS='chat-ui-key-fake'\nWEBUI_SECRET_KEY='session-key-fake'\n"
    assert "chat-ui-key-fake" not in r.stdout and "session-key-fake" not in r.stdout


@pytest.mark.parametrize(
    "over",
    [
        {"open_webui_gateway_id": "inference-large"},  # a model backend, not the gateway
        {"open_webui_gateway_id": "vllm-a"},
        {"open_webui_gateway_key_ref": "sk-plain-key-fake"},
        {"open_webui_session_key_ref": "secret:llm-gateway/key-chat-ui"},  # one secret, two uses
        {"open_webui_image": "ghcr.io/open-webui/open-webui:main"},
        {
            "open_webui_extra_env": {
                "OLLAMA_BASE_URL": "http://inference-small.svc.example.internal:11434"  # no-raw-endpoint: allow a refused input
            }
        },
        {
            "open_webui_extra_env": {
                "OPENAI_API_BASE_URL": "http://vllm.svc.example.internal:8000/v1"  # no-raw-endpoint: allow a refused input
            }
        },
        {"open_webui_extra_env": {"ENABLE_DIRECT_CONNECTIONS": "true"}},
        # tool servers, web search, RAG, images and audio each call out to an endpoint of their own
        {"open_webui_extra_env": {"TOOL_SERVER_CONNECTIONS": "[]"}},
        {"open_webui_extra_env": {"RAG_OPENAI_API_BASE_URL": "http://gpu-01.example.internal"}},
        {"open_webui_extra_env": {"RAG_EMBEDDING_ENGINE": "openai"}},
        {"open_webui_extra_env": {"ENABLE_WEB_SEARCH": "true"}},
        {"open_webui_extra_env": {"WEB_SEARCH_ENGINE": "searxng"}},
        {"open_webui_extra_env": {"IMAGES_OPENAI_API_KEY": "key-fake"}},
        {"open_webui_extra_env": {"AUDIO_STT_ENGINE": "openai"}},
        {"open_webui_extra_env": {"ENABLE_PERSISTENT_CONFIG": "true"}},
        # 0.12: external apps and Realtime voice calls each connect to an address of their own
        {"open_webui_extra_env": {"ENABLE_APPS": "true"}},
        {"open_webui_extra_env": {"APP_ALLOWED_PRIVATE_ORIGINS": "https://apps.example.internal"}},
        {"open_webui_extra_env": {"AUDIO_REALTIME_ENABLED": "true"}},
        {"open_webui_extra_env": {"openai_api_base_url": "http://gpu-01.example.internal"}},
        # tool servers, plugins, Tools, Functions and their pip installs (fixed off)
        {"open_webui_extra_env": {"ENABLE_CODE_EXECUTION": "true"}},
        {"open_webui_extra_env": {"ENABLE_CODE_INTERPRETER": "true"}},
        {"open_webui_extra_env": {"ENABLE_IMAGE_GENERATION": "true"}},
        {"open_webui_extra_env": {"ENABLE_IMAGE_EDIT": "true"}},
        {"open_webui_extra_env": {"ENABLE_AUTOMATIONS": "true"}},
        {"open_webui_extra_env": {"ENABLE_LOCAL_WEB_FETCH": "true"}},
        {"open_webui_extra_env": {"ENABLE_RAG_LOCAL_WEB_FETCH": "true"}},
        {"open_webui_extra_env": {"ENABLE_WEB_LOADER_SSL_VERIFICATION": "false"}},
        {"open_webui_extra_env": {"ENABLE_PLUGINS": "true"}},
        {"open_webui_extra_env": {"ENABLE_TOOL_SERVERS": "true"}},
        {"open_webui_extra_env": {"ENABLE_TOOLS": "true"}},
        {"open_webui_extra_env": {"ENABLE_FUNCTIONS": "true"}},
        {"open_webui_extra_env": {"ENABLE_PIP_INSTALL_FRONTMATTER_REQUIREMENTS": "true"}},
        # settings that call out but passed the old denylist
        {"open_webui_extra_env": {"TERMINAL_SERVER_CONNECTIONS": "[]"}},
        {"open_webui_extra_env": {"STORAGE_PROVIDER": "s3"}},
        {"open_webui_extra_env": {"S3_BUCKET_NAME": "chats"}},
        {"open_webui_extra_env": {"GCS_BUCKET_NAME": "chats"}},
        {"open_webui_extra_env": {"AZURE_STORAGE_CONTAINER_NAME": "chats"}},
        {"open_webui_extra_env": {"GOOGLE_APPLICATION_CREDENTIALS_JSON": "{}"}},
        {"open_webui_extra_env": {"CONTENT_EXTRACTION_ENGINE": "tika"}},
        {"open_webui_extra_env": {"TIKA_SERVER_URL": "http://tika.example.internal"}},
        {"open_webui_extra_env": {"DOCLING_SERVER_URL": "http://docling.example.internal"}},
        {"open_webui_extra_env": {"MINERU_API_URL": "http://mineru.example.internal"}},
        {"open_webui_extra_env": {"WEBHOOK_URL": "https://hooks.example.internal"}},
        {"open_webui_extra_env": {"ENABLE_USER_WEBHOOKS": "true"}},
        {"open_webui_extra_env": {"PIP_OPTIONS": "--index-url=https://pypi.example.internal"}},
        {"open_webui_extra_env": {"PIP_PACKAGE_INDEX_OPTIONS": "--extra-index-url=x"}},
        {"open_webui_extra_env": {"CUSTOM_NAME": "lab"}},
        {"open_webui_extra_env": {"VECTOR_DB": "qdrant"}},
        {"open_webui_extra_env": {"QDRANT_URI": "http://qdrant.example.internal"}},
        {"open_webui_extra_env": {"MILVUS_URI": "http://milvus.example.internal"}},
        {"open_webui_extra_env": {"CHROMA_HTTP_HOST": "chroma.example.internal"}},
        {"open_webui_extra_env": {"ELASTICSEARCH_URL": "http://es.example.internal"}},
        {"open_webui_extra_env": {"OPENSEARCH_URI": "http://os.example.internal"}},
        {"open_webui_extra_env": {"PGVECTOR_DB_URL": "postgresql://pg.example.internal/v"}},
        {"open_webui_extra_env": {"PINECONE_ENVIRONMENT": "lab"}},
        {"open_webui_extra_env": {"YACY_QUERY_URL": "http://yacy.example.internal"}},
        {"open_webui_extra_env": {"YANDEX_WEB_SEARCH_URL": "http://yandex.example.internal"}},
        {"open_webui_extra_env": {"OPENID_PROVIDER_URL": "https://idp.example.internal"}},
        {"open_webui_extra_env": {"OAUTH_CLIENT_ID": "chat"}},
        {"open_webui_extra_env": {"MICROSOFT_CLIENT_SECRET": "secret-fake"}},
        {"open_webui_extra_env": {"DATABASE_PASSWORD": "pw-fake"}},
        {"open_webui_extra_env": {"SCIM_TOKEN": "token-fake"}},
        {"open_webui_extra_env": {"MFA_ENCRYPTION_KEY": "key-fake"}},
        # CORS, the public URL, sign-in and its cookies are the role's, not extra env
        {"open_webui_extra_env": {"CORS_ALLOW_ORIGIN": "*"}},
        {"open_webui_extra_env": {"WEBUI_URL": "https://chat.example.internal"}},
        {"open_webui_extra_env": {"WEBUI_SESSION_COOKIE_SAME_SITE": "none"}},
        {"open_webui_extra_env": {"WEBUI_AUTH_COOKIE_SAME_SITE": "none"}},
        {"open_webui_extra_env": {"WEBUI_AUTH": "false"}},
        # a fixed setting, and names outside the allowlist that no reserved rule names
        {"open_webui_extra_env": {"ENABLE_SIGNUP": "true"}},
        {"open_webui_extra_env": {"ENABLE_API_KEYS": "true"}},
        {"open_webui_extra_env": {"DEFAULT_USER_ROLE": "admin"}},
        # a public URL is an https origin: no path, no other scheme, no wildcard
        {"open_webui_public_url": "http://chat.example.internal"},
        {"open_webui_public_url": "https://chat.example.internal/"},
        {"open_webui_public_url": "https://chat.example.internal/ui"},
        {"open_webui_public_url": "*"},
        {"open_webui_public_url": "https://a.example.internal;https://b.example.internal"},
        # the default port breaks the websocket's exact origin check; a port must be 1 to 65535
        {
            "open_webui_public_url": "https://chat.example.internal:443"  # no-raw-endpoint: allow a refused input
        },
        {
            "open_webui_public_url": "https://chat.example.internal:65536"  # no-raw-endpoint: allow a refused input
        },
        {
            "open_webui_public_url": "https://chat.example.internal:0"  # no-raw-endpoint: allow a refused input
        },
        {"open_webui_public_url": "https://Chat.example.internal"},
        {"open_webui_public_url": "https://[fd00::1]"},  # scrub-allow: an IPv6 literal, refused
        # below INFO, Open WebUI logs whole chat requests and replies
        {"open_webui_extra_env": {"GLOBAL_LOG_LEVEL": "DEBUG"}},
        {"open_webui_extra_env": {"GLOBAL_LOG_LEVEL": "debug"}},
    ],
)
@first_run(lambda tmp, over: {"role": "open_webui", "tasks_from": "main",
                               "extra_vars": webui_vars(tmp, **over), "env": SECRETS})  # fmt: skip
def test_open_webui_refuses_anything_but_the_gateway(first, over):
    r, tmp_path = first
    assert r.returncode != 0 and "Open WebUI talks to the LLM" in r.stdout, over
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


def _registry_row(tmp, row, ok):
    reg = yaml.safe_load((ROOT / "ansible/inventory/example/registry.yml").read_text())
    reg["services"]["gpu-01"] = row
    (tmp / "registry.yml").write_text(yaml.safe_dump(reg))
    v = webui_vars(tmp, open_webui_gateway_id="gpu-01",
                   hnx_registry_file=str(tmp / "registry.yml"))  # fmt: skip
    return {"role": "open_webui", "tasks_from": "main", "extra_vars": v, "env": SECRETS}


@pytest.mark.parametrize(
    ("row", "ok"),
    [
        ({"host": "gpu-01.example.internal", "port": 8000, "scheme": "http"}, False),
        (
            {"host": "gpu-01.example.internal", "port": 8000, "scheme": "http",
             "capability": "inference-large"},
            False,
        ),
        (
            {"host": "gw-02.example.internal", "port": 4000, "scheme": "https",
             "capability": "llm-gateway"},
            True,
        ),
    ],
)  # fmt: skip
@first_run(_registry_row)
def test_open_webui_resolves_its_target_through_the_registry(first, row, ok):
    """A name is not a check: gpu-01 passes the backend-name pattern, so the id is resolved and
    its registry service must be the gateway."""
    r, tmp_path = first
    assert (r.returncode == 0) is ok, r.stdout
    if not ok:
        assert "Open WebUI talks to the LLM gateway only" in r.stdout
        assert not (tmp_path / "app" / "docker-compose.yml").exists()


ALLOWED_EXTRA = {
    "DEFAULT_MODELS": "main-reasoner",
    "WEBUI_NAME": "Lab chat",
    "TASK_MODEL_EXTERNAL": "main-reasoner",
    "ENABLE_ADMIN_CHAT_ACCESS": "false",
}


def _first(tmp_path):
    v = webui_vars(
        tmp_path,
        open_webui_extra_env=ALLOWED_EXTRA,
        open_webui_public_url="https://chat.example.internal",
    )
    return {"role": "open_webui", "tasks_from": "main", "extra_vars": v, "env": SECRETS}


@first_run(_first)
def test_open_webui_keeps_extra_settings_that_do_not_re_point_it(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    doc = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    env = doc["services"]["open-webui"]["environment"]
    assert {k: env[k] for k in ALLOWED_EXTRA} == ALLOWED_EXTRA
    # the public URL is the address and the only CORS origin (upstream's default is '*')
    assert env["WEBUI_URL"] == env["CORS_ALLOW_ORIGIN"] == "https://chat.example.internal"


def _widened(tmp, name):
    """The allowlist widened (as a site's -e would) by a name a backstop rule must still refuse."""
    allowed = yaml.safe_load((ROOT / "ansible/roles/open_webui/vars/main.yml").read_text())
    v = webui_vars(
        tmp,
        open_webui_allowed_env=[
            *allowed["open_webui_allowed_env"],
            "ENABLE_SIGNUP",
            "OPENAI_API_BASE_URL",
        ],
        open_webui_extra_env={name: "x"},
    )
    return {"role": "open_webui", "tasks_from": "main", "extra_vars": v, "env": SECRETS}


@pytest.mark.parametrize("name", ["ENABLE_SIGNUP", "OPENAI_API_BASE_URL"])
@first_run(_widened)
def test_open_webui_backstops_refuse_what_the_allowlist_lets_through(first, name):
    """A fixed setting is refused by name, and a reserved name by the pattern, even when the
    allowlist names them: each rule holds on its own."""
    r, tmp_path = first
    assert r.returncode != 0 and "refused names: " + name in r.stdout, r.stdout
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


@pytest.mark.static
def test_open_webui_allowlist_and_reserved_names_stay_apart():
    """The allowlist is reviewed by hand; the reserved pattern and the fixed settings guard it:
    no allowed name may match the pattern or be fixed, and every name the role sets from its own
    inputs must match the pattern."""
    import re

    v = yaml.safe_load((ROOT / "ansible/roles/open_webui/vars/main.yml").read_text())
    reserved = re.compile(v["open_webui_reserved_env_pattern"])
    allowed = v["open_webui_allowed_env"]
    assert len(allowed) == len(set(allowed))
    assert [n for n in allowed if reserved.search(n)] == []
    assert set(allowed).isdisjoint(v["open_webui_fixed_env"])
    own = ["WEBUI_URL", "CORS_ALLOW_ORIGIN", "OPENAI_API_BASE_URLS", "OPENAI_API_KEYS"]
    own.append("WEBUI_SESSION_COOKIE_SECURE")  # every cookie setting, not only SameSite
    assert [n for n in own if not reserved.search(n)] == []


SIGNIN = {
    "open_webui_public_url": "https://chat.example.internal",
    "open_webui_oidc_issuer_url": "https://sso.example.internal/realms/lab",
    "open_webui_oidc_client_id": "chat",
    "open_webui_oidc_client_secret_ref": "secret:idp/clients/chat",
    "open_webui_admin_email": "admin@example.internal",
    "open_webui_admin_password_ref": "secret:open-webui/admin-password",
}
SIGNIN_ENV = {
    **SECRETS,
    "HNX_SECRET_IDP_CLIENTS_CHAT": "client-fake",
    "HNX_SECRET_OPEN_WEBUI_ADMIN_PASSWORD": "admin-fake",
}


def _headers_and_signin(tmp_path):
    v = webui_vars(
        tmp_path,
        open_webui_gateway_tlp="amber",
        open_webui_gateway_tag_prefix="chat",
        open_webui_gateway_tag_per_user=True,
        **SIGNIN,
    )
    return {"role": "open_webui", "tasks_from": "main", "extra_vars": v, "env": SIGNIN_ENV}


@first_run(_headers_and_signin)
def test_open_webui_sends_the_gateways_headers_and_signs_in_through_the_issuer(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    env = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"][
        "open-webui"
    ]["environment"]
    # the connection's static headers; {{USER_ID}} is substituted by Open WebUI per request
    cfg = json.loads(env["OPENAI_API_CONFIGS"])
    assert cfg == {"0": {"headers": {"X-HNX-TLP": "amber", "X-HNX-Tag": "chat:{{USER_ID}}"}}}
    assert env["ENABLE_WEB_SEARCH"] == "false"
    # server-side execution and fetching, fixed (code execution and the interpreter default on)
    off = ("CODE_EXECUTION", "CODE_INTERPRETER", "IMAGE_GENERATION", "IMAGE_EDIT", "AUTOMATIONS",
           "LOCAL_WEB_FETCH", "RAG_LOCAL_WEB_FETCH")  # fmt: skip
    assert {n: env["ENABLE_" + n] for n in off} == dict.fromkeys(off, "false")
    assert env["ENABLE_WEB_LOADER_SSL_VERIFICATION"] == "true"
    assert env["OPENID_PROVIDER_URL"] == (
        "https://sso.example.internal/realms/lab/.well-known/openid-configuration"
    )
    assert env["OPENID_REDIRECT_URI"] == "https://chat.example.internal/oauth/oidc/callback"
    assert env["OAUTH_CODE_CHALLENGE_METHOD"] == "S256"
    assert env["ENABLE_OAUTH_ROLE_MANAGEMENT"] == "true" and env["OAUTH_ADMIN_ROLES"] == "admin"
    assert env["ENABLE_SIGNUP"] == "false" and env["WEBUI_ADMIN_EMAIL"] == "admin@example.internal"
    assert not any("SECRET" in k or "PASSWORD" in k for k in env)  # only in the env_file
    secrets = (tmp_path / "app" / "secrets" / "open-webui.env").read_text()
    assert "OAUTH_CLIENT_SECRET='client-fake'" in secrets
    assert "WEBUI_ADMIN_PASSWORD='admin-fake'" in secrets
    assert "client-fake" not in r.stdout and "admin-fake" not in r.stdout


def test_the_tag_the_role_renders_is_a_tag_the_gateway_accepts():
    """The usage tag is ``<prefix>:<user id>``, valid even when Open WebUI substitutes nothing."""
    import re

    pattern = re.compile(r"^[A-Za-z0-9._:/-]{0,64}[A-Za-z0-9._:-]{1,128}\Z")
    for user_id in ("", "0b7c9a52-3f0e-4c53-9b1a-77a0d5b1c001"):
        assert pattern.match("chat:" + user_id)


@pytest.mark.parametrize(
    "over",
    [
        {"open_webui_gateway_tlp": "purple"},
        {"open_webui_gateway_tag_prefix": "has space"},
        {"open_webui_gateway_tag_prefix": "x" * 65},
        {"open_webui_oidc_issuer_url": "http://sso.example.internal/realms/lab"},
        {"open_webui_public_url": ""},  # the redirect needs a public address
        {"open_webui_oidc_client_secret_ref": "client-plain-fake"},
        {
            "open_webui_oidc_client_secret_ref": "secret:open-webui/session-key"
        },  # one secret, two uses
        {"open_webui_admin_email": ""},  # an email without its password's reference, or the reverse
        {"open_webui_admin_password_ref": ""},
        {"open_webui_admin_email": "not an email"},
        {"open_webui_gateway_capabilities": []},
        # a sign-in issuer without the break-glass administrator: the first OIDC user would be admin
        {"open_webui_admin_email": "", "open_webui_admin_password_ref": ""},
    ],
)
@first_run(lambda tmp, over: {"role": "open_webui", "tasks_from": "main",
                               "extra_vars": {**webui_vars(tmp, **SIGNIN), **over},
                               "env": SIGNIN_ENV})  # fmt: skip
def test_open_webui_refuses_a_bad_header_signin_or_administrator_setting(first, over):
    r, tmp_path = first
    assert r.returncode != 0 and "Open WebUI talks to the LLM" in r.stdout, over
    assert not (tmp_path / "app" / "docker-compose.yml").exists()


def _impl_row(tmp, impl, ok):
    reg = yaml.safe_load((ROOT / "ansible/inventory/example/registry.yml").read_text())
    reg["services"]["front-01"] = {"host": "front-01.example.internal", "port": 4100,
                                   "scheme": "http", "capability": "inference", "impl": impl}  # fmt: skip
    (tmp / "registry.yml").write_text(yaml.safe_dump(reg))
    v = webui_vars(tmp, open_webui_gateway_id="front-01", hnx_registry_file=str(tmp / "registry.yml"),
                   open_webui_gateway_capabilities=["inference"],
                   open_webui_gateway_impls=["own-gate"])  # fmt: skip
    return {"role": "open_webui", "tasks_from": "main", "extra_vars": v, "env": SECRETS}


@pytest.mark.parametrize(("impl", "ok"), [("own-gate", True), ("an-engine", False)])
@first_run(_impl_row)
def test_open_webui_requires_the_gateways_product_when_one_is_named(first, impl, ok):
    """The gateway and an engine behind it both answer ``inference``: the product tells them apart,
    and a gateway id the backend-name pattern would refuse (here ``front`` is fine, ``inference``
    would not be) is judged by it instead."""
    r, _ = first
    assert (r.returncode == 0) is ok, r.stdout
    if not ok:
        assert "Open WebUI talks to the LLM gateway only" in r.stdout


def test_open_webui_health_reads_the_container_and_the_port(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    state = tmp_path / "state.json"
    fake(bindir / "docker", f"import sys\nsys.stdout.write(open({str(state)!r}).read())\n")
    path = {"PATH": f"{bindir}:{os.environ['PATH']}"}
    with FakeOpenAIServer(models=["x"]) as srv:
        host, port = srv.address
        v = webui_vars(tmp_path, open_webui_bind=host, open_webui_port=port)
        state.write_text(
            json.dumps({"Service": "open-webui", "State": "running", "Health": "healthy"}) + "\n"
        )
        ok = run_role(tmp_path, "open_webui", "health", v, env=path)
        state.write_text(
            json.dumps({"Service": "open-webui", "State": "running", "Health": "unhealthy"}) + "\n"
        )
        sick = run_role(tmp_path, "open_webui", "health", v, env=path)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert sick.returncode != 0 and "open-webui is running / unhealthy" in sick.stdout


def _first(tmp_path):
    v = webui_vars(tmp_path)
    return {
        "role": "open_webui",
        "tasks_from": "main",
        "extra_vars": v,
        "env": SECRETS,
        "setup": {"v": v},
    }


@first_run(_first)
def test_open_webui_upgrade_backup_export_hooks(first):
    r, tmp_path = first
    v = first.setup["v"]
    assert r.returncode == 0, r.stdout + r.stderr
    target = "ghcr.io/open-webui/open-webui:v0.11.5@sha256:" + "a" * 64
    up = run_role(tmp_path, "open_webui", "upgrade", {**v, "open_webui_target_image": target})
    assert up.returncode == 0, up.stdout + up.stderr
    bad = run_role(tmp_path, "open_webui", "upgrade",
                   {**v, "open_webui_target_image": "ghcr.io/open-webui/open-webui:latest"})  # fmt: skip
    assert bad.returncode != 0
    assert run_role(tmp_path, "open_webui", "backup", v).returncode == 0
    (tmp_path / "app" / "data" / "webui.db").write_text("fake")
    assert run_role(tmp_path, "open_webui", "export", v).returncode == 0


def _accounts_tasks() -> list[dict]:
    import yaml

    p = Path(__file__).resolve().parents[2] / "ansible/roles/model_store/tasks/accounts.yml"
    return yaml.safe_load(p.read_text())


def test_model_store_creates_its_groups_then_its_owner_when_absent():
    """A fresh guest has none of the accounts the tree is chowned to: groups first (system), then
    the owner (system, primary group model_store_group, nologin, no home)."""
    group_task, user_task = [
        t
        for t in _accounts_tasks()
        if not {"ansible.builtin.getent", "ansible.builtin.assert", "ansible.builtin.set_fact"}
        & set(t)
    ]
    assert list(group_task).count("ansible.builtin.group") == 1
    g = group_task["ansible.builtin.group"]
    assert g["system"] is True and g["state"] == "present"
    names = [i["name"] for i in group_task["loop"]]
    assert names == ["{{ model_store_group }}", "{{ model_store_exports_group }}"]
    u = user_task["ansible.builtin.user"]
    assert u["system"] is True and u["create_home"] is False
    assert u["shell"] == "/usr/sbin/nologin"
    assert u["group"] == "{{ model_store_group }}"
    # ids are optional: omitted unless the site fixed one
    assert "omit" in g["gid"] and "omit" in u["uid"]


@pytest.mark.static
def test_model_store_main_creates_accounts_before_the_directories_and_can_opt_out():
    import yaml

    root = Path(__file__).resolve().parents[2] / "ansible/roles/model_store"
    tasks = yaml.safe_load((root / "tasks/main.yml").read_text())
    names = [t["name"] for t in tasks]
    acc = next(t for t in tasks if t.get("ansible.builtin.include_tasks") == "accounts.yml")
    assert acc["when"] == "model_store_manage_accounts | bool"
    assert names.index(acc["name"]) < names.index(
        "Create the store directories (engines read through the group, never write)"
    )
    defaults = yaml.safe_load((root / "defaults/main.yml").read_text())
    assert defaults["model_store_manage_accounts"] is True
    assert [
        defaults[k] for k in ("model_store_uid", "model_store_gid", "model_store_exports_gid")
    ] == ["", "", ""]


def test_model_store_account_tasks_run_in_check_mode_with_and_without_fixed_ids(tmp_path):
    """Fixed ids equal to the existing account's pass; accounts absent from the host take any id
    (names here are free: the check-mode run only has to accept them)."""
    gid, uid = grp.getgrnam(GROUP).gr_gid, _ME.pw_uid
    fixed = {
        "model_store_uid": str(uid),
        "model_store_gid": str(gid),
        "model_store_exports_gid": str(gid),
    }
    new = {
        "model_store_owner": "ms-new-owner",
        "model_store_group": "ms-new-group",
        "model_store_exports_group": "ms-new-trainers",
        "model_store_uid": "1500",
        "model_store_gid": "1501",
        "model_store_exports_gid": "1502",
    }
    for kw in ({}, fixed, new):
        v = store_vars(
            tmp_path, manifest(), model_store_manage_accounts=True, model_store_fetch=False, **kw
        )
        r = run_role(tmp_path, "model_store", "accounts", v, check=True)
        assert r.returncode == 0, r.stdout + r.stderr


def _role_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "ansible/roles/model_store"


def _requirement_problems(text: str) -> list[str]:
    """What pip --require-hashes would refuse: a requirement not pinned with == or carrying no
    --hash=sha256:<64 hex>, and any absolute home path (a generator's `# via -r <path>` comment
    leaked a workstation path once; the repository is public)."""
    import re

    problems = [f"home path: {m}" for m in re.findall(r"/(?:home|Users|root)/\S*", text)]
    for e in re.split(r"\n(?=[A-Za-z0-9])", text.strip()):
        m = re.match(r"([A-Za-z0-9_.-]+)==([^\s;]+)", e)
        if not m:
            problems.append(f"not pinned: {e[:40]}")
        elif not re.search(r"--hash=sha256:[0-9a-f]{64}\b", e):
            problems.append(f"no hash: {m.group(1)}")
    return problems


@pytest.mark.static
def test_model_store_hf_requirements_are_pinned_hashed_and_carry_no_home_path():
    import re

    text = (_role_dir() / "files/hf_requirements.txt").read_text()
    assert _requirement_problems(text) == []
    version = __import__("yaml").safe_load((_role_dir() / "vars/main.yml").read_text())[
        "model_store_hf_version"
    ]
    assert f"huggingface-hub=={version}" in text
    # the check itself bites: stripping every hash, or adding a path comment, is caught
    stripped = re.sub(r" *\\?\n? *--hash=sha256:[0-9a-f]{64}", "", text)
    assert any(p.startswith("no hash") for p in _requirement_problems(stripped))
    leaked = text + "    # via -r /home/someone/scratch/in.txt\n"
    assert any(p.startswith("home path") for p in _requirement_problems(leaked))


@pytest.mark.static
def test_model_store_installs_the_cli_by_hash_into_a_venv_and_defaults_to_it():
    import yaml

    root = _role_dir()
    tasks = yaml.safe_load((root / "tasks/install_cli.yml").read_text())
    pip = next(t for t in tasks if "ansible.builtin.pip" in t)["ansible.builtin.pip"]
    assert "--require-hashes" in pip["extra_args"]
    assert pip["virtualenv"] == "{{ model_store_hf_venv }}"
    assert any(
        "python3-venv" in ([n] if isinstance(n, str) else n)
        for t in tasks
        if (n := t.get("ansible.builtin.package", {}).get("name"))
    )
    main = yaml.safe_load((root / "tasks/main.yml").read_text())
    inst = next(t for t in main if t.get("ansible.builtin.include_tasks") == "install_cli.yml")
    assert "model_store_hf_install" in inst["when"]
    d = yaml.safe_load((root / "defaults/main.yml").read_text())
    assert d["model_store_hf_install"] is True
    assert "/bin/hf" in d["model_store_hf_cli"] and "model_store_hf_venv" in d["model_store_hf_cli"]


@pytest.mark.parametrize(
    "reported,ok",
    [
        ("2.4.0", True),
        ("huggingface_hub version: 2.4.0", True),
        ("2.3.9", False),
        ("12.4.0", False),
        ("2.4.0.dev0", False),
    ],
)
@first_run(lambda tmp, reported, ok: {"role": "model_store", "tasks_from": "readiness",
    "extra_vars": {"model_store_hf_install": True, "model_store_fetch": True,
                   "model_store_hf_venv": str(tmp / "venv"),
                   "model_store_hf_cli": fake(tmp / "hf", f"print({reported!r})\n")}})  # fmt: skip
def test_model_store_readiness_reports_the_cli_version_and_refuses_another_than_pinned(
    first, reported, ok
):
    r, _ = first
    assert (r.returncode == 0) is ok, r.stdout
    assert ("hf CLI " in r.stdout) if ok else ("not the pinned 2.4.0" in r.stdout)


def _numbers() -> tuple[int, int]:
    return grp.getgrnam(GROUP).gr_gid, _ME.pw_uid


def _first_model_store_never_renumbers_an_existing_account(tmp_path, which):
    gid, uid = _numbers()
    right = {"gid": gid, "exports_gid": gid, "uid": uid}[which]
    var = {
        "gid": "model_store_gid",
        "exports_gid": "model_store_exports_gid",
        "uid": "model_store_uid",
    }[which]
    base = store_vars(
        tmp_path, manifest(), model_store_manage_accounts=True, model_store_fetch=False
    )
    return {
        "role": "model_store",
        "tasks_from": "accounts",
        "extra_vars": {**base, var: str(right + 1)},
        "check": True,
        "setup": {"base": base, "right": right, "var": var},
    }


@pytest.mark.parametrize("which", ["gid", "exports_gid", "uid"])
@first_run(_first_model_store_never_renumbers_an_existing_account)
def test_model_store_never_renumbers_an_existing_account(first, which):
    """An existing account whose number differs from the fixed one is reported, never changed."""
    bad, tmp_path = first
    base = first.setup["base"]
    right = first.setup["right"]
    var = first.setup["var"]
    assert bad.returncode != 0 and "never renumbers an account" in bad.stdout, bad.stdout
    ok = run_role(tmp_path, "model_store", "accounts", {**base, var: str(right)}, check=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr


def _check_first(tmp_path):
    """``--check`` on a guest where the store's owner and groups do not exist yet."""
    store = manifest()
    v = store_vars(
        tmp_path,
        store,
        model_store_manage_accounts=True,
        model_store_owner="hnxnosuchowner",
        model_store_group="hnxnosuchgroup",
        model_store_exports_group="hnxnosuchtrainers",
        model_store_fetch=False,
    )
    return {"role": "model_store", "tasks_from": "main", "extra_vars": v, "check": True,
            "setup": {"v": v}}  # fmt: skip


@first_run(_check_first)
def test_check_mode_on_a_guest_without_the_accounts_does_not_chown_to_them(first):
    """Check mode does not create the owner, so every task that names it as owner would fail "failed
    to look up user"; those tasks wait until the accounts exist, and nothing is written."""
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert "failed to look up" not in r.stdout + r.stderr
    assert not (tmp_path / "srv").exists()  # check mode wrote nothing


def _real_first(tmp_path):
    """A real (not --check) run (account creation needs root, so the accounts are not managed)."""
    store = manifest()
    v = store_vars(tmp_path, store, model_store_fetch=False)
    return {"role": "model_store", "tasks_from": "main", "extra_vars": v, "setup": {"v": v}}


@first_run(_real_first)
def test_a_real_run_is_never_deferred_by_the_pending_accounts_note(first):
    """model_store_accounts_pending is true only under --check: a real run, writes the store (a forced-true flag would skip all of it and still exit 0)."""
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "srv" / "manifests" / "model_store.json").is_file()
    assert (tmp_path / "srv" / "exports").is_dir()
    accounts = _accounts_tasks()
    (note,) = [t for t in accounts if "ansible.builtin.set_fact" in t]
    expr = note["ansible.builtin.set_fact"]["model_store_accounts_pending"]
    assert expr.lstrip().startswith("{{ ansible_check_mode | bool and")

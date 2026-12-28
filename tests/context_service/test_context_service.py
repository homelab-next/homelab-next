# SPDX-License-Identifier: Apache-2.0
"""The ``context`` service (homelabnext/context_service): configuration, git sources, the TLP
ceiling at query time, reindex, the judge gate, the HTTP routes and the commands.

Hermetic: sources are local git repositories made here, the embedder and BM25 are the semantic
adapter's test seams, and the gateway is the fake model server (a decision role)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import urllib.error
import urllib.request
from functools import partial
from pathlib import Path

import pytest

from conformance.fakes.openai_server import FakeOpenAIServer
from homelabnext import tlp
from homelabnext.context import Query
from homelabnext.context.judge import Verdict
from homelabnext.context_semantic import SemanticContextStore
from homelabnext.context_service import cli, config, sources
from homelabnext.context_service.server import ApiError, Routes, make_server
from homelabnext.context_service.service import ContextService, ReindexBusy, make_judge
from tests.context.test_semantic import _FakeBm25, _FakeEmbedder
from tests.suite_policy import require_tool

needs_git = pytest.mark.requires_tool("git")
ADMIN = "a" * 40  # the admin token, built short so nothing looks like a key
READER = "r" * 40
GREEN_READER = "g" * 40
LOOP = ".".join(["127", "0", "0", "1"])  # the loopback a stand-in listens on


def _sha(token: str) -> str:
    import hashlib

    return hashlib.sha256(token.encode()).hexdigest()


def git(repo: Path, *args: str) -> str:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.internal",
         *args], check=True, capture_output=True, text=True, env=env,
    ).stdout.strip()  # fmt: skip


LESSONS = """\
lessons:
  - id: LL-001
    title: The dashboard build needs the same-origin flag
    status: controlled
    symptom: the dashboard is blank after a plain build
    root_cause: the build defaulted to a cross-origin API
  - id: LL-002
    title: Disk filled overnight by the archive
    status: open
    symptom: the indexer disk filled up overnight
    tlp: red
  - id: LL-003
    title: Retired note
    status: retired
    symptom: nothing
"""


def make_repo(tmp: Path) -> Path:
    repo = tmp / "origin"
    (repo / "docs" / "adr").mkdir(parents=True)
    (repo / "dev").mkdir()
    (repo / "docs" / "adr" / "0001-search.md").write_text(
        "# Use semantic search\n\nWe search lessons by meaning. TLP:CLEAR\n"
    )
    (repo / "docs" / "adr" / "0002-secret.md").write_text(
        "# Proxy restart\n\nRestart the proxy when the certificate rotates. TLP:AMBER\n"
    )
    (repo / "docs" / "adr" / "has space.md").write_text("# skipped\n")
    (repo / "dev" / "lessons.yml").write_text(LESSONS)
    git(repo, "init", "--quiet", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "--quiet", "-m", "one")
    return repo


def cfg_raw(tmp: Path, repo: Path, **kw) -> dict:
    raw = {
        "port": 18094,
        "model_dir": "/opt/hnx/model",
        "data_dir": str(tmp / "data"),
        "allow_file_sources": True,
        "sources": [
            {"name": "adr", "url": str(repo), "ref": "main", "kind": "doc", "tlp": "green",
             "paths": ["docs/adr/*.md"]},
            {"name": "lessons", "url": str(repo), "ref": "main", "kind": "lesson", "tlp": "green",
             "format": "yaml-records", "records_key": "lessons", "paths": ["dev/lessons.yml"]},
        ],
        "callers": [
            {"name": "agents", "sha256": _sha(READER), "ceiling": "amber", "scopes": ["query"]},
            {"name": "outside", "sha256": _sha(GREEN_READER), "ceiling": "green",
             "scopes": ["query", "reindex"]},
        ],
        "health": {"text": "dashboard blank after build", "expect": "lesson:lessons/LL-001",
                   "ceiling": "green"},
    }  # fmt: skip
    raw.update(kw)
    return raw


def store_factory(fail: list[bool] | None = None):
    def build(tlp_of):
        emb = _FakeEmbedder()
        if fail is not None:
            orig = emb.batchtransform

            def maybe(texts):
                if fail[0]:
                    raise RuntimeError("embedder down")
                return orig(texts)

            emb.batchtransform = maybe
        return SemanticContextStore(
            ceiling="red", tlp_of=tlp_of, embedder=emb, sparse_factory=_FakeBm25
        )

    return build


#: the judge's threshold is used only with the identity it was fitted on equal to the served one
ID = {"model": "test-decider", "quantisation": "q4_k_m"}
FITTED = {"fitted_on": ID, "served": ID}


def service(tmp, repo, judge=None, fail=None, **kw) -> ContextService:
    cfg = config.parse(cfg_raw(tmp, repo, **kw))
    return ContextService(cfg, env={}, store_factory=store_factory(fail), judge=judge)


ALL = ["doc:", "lesson:"]


def q(text, allowed=ALL, **kw):
    return Query(allowed=frozenset(allowed), text=text, **kw)


# ----------------------------------------------------------------------------- configuration


def test_a_valid_configuration_parses(tmp_path):
    c = config.parse(cfg_raw(tmp_path, tmp_path / "r"))
    assert [s.name for s in c.sources] == ["adr", "lessons"]
    assert c.sources[1].format == "yaml-records" and c.sources[1].label == tlp.Label.GREEN
    assert c.callers[0].ceiling == tlp.Label.AMBER and c.judge is None
    assert c.health.expect == "lesson:lessons/LL-001"


@pytest.mark.parametrize(
    "patch,needle",
    [
        ({"extra": 1}, "unknown key"),
        ({"allow_file_sources": False}, "allow_file_sources"),
        ({"sources": []}, "at least one source"),
        (
            {
                "callers": [
                    {"name": "admin", "sha256": "0" * 64, "ceiling": "red", "scopes": ["query"]}
                ]
            },
            "none is admin",
        ),
        (
            {
                "callers": [
                    {"name": "x", "sha256": "0" * 64, "ceiling": "red", "scopes": ["health"]}
                ]
            },
            "scopes",
        ),
        (
            {
                "callers": [
                    {"name": "x", "sha256": "0" * 64, "ceiling": "TLP:BLUE", "scopes": ["query"]}
                ]
            },
            "not a TLP label",
        ),
        ({"health": {"text": "t", "expect": "doc:other/x", "ceiling": "red"}}, "no configured"),
        ({"model_dir": "relative"}, "absolute"),
        ({"judge": {"url": "http://gw.example.internal", "key_env": "K"}}, "plain http"),
        (
            {"judge": {"url": "https://gw.example.internal", "key_env": "K", "on_error": "x"}},
            "on_error",
        ),
    ],
)
def test_malformed_configuration_is_refused_by_name(tmp_path, patch, needle):
    with pytest.raises(config.ConfigError, match=needle):
        config.parse(cfg_raw(tmp_path, tmp_path / "r", **patch))


@pytest.mark.parametrize(
    "src,needle",
    [
        ({"url": "http://git.example.internal/r.git"}, "plain http"),
        ({"url": "https://user:pw@git.example.internal/r.git"}, "no credential"),
        ({"ref": "../main"}, "ref"),
        ({"ref": "main.lock"}, "ref"),
        ({"paths": ["/etc/*"]}, "relative glob"),
        ({"paths": ["../x/*"]}, "relative glob"),
        ({"tlp": "blue"}, "tlp"),
        ({"format": "json"}, "format"),
        ({"name": "Bad Name"}, "name"),
        ({"credential_env": "lower"}, "credential_env"),
    ],
)
def test_a_malformed_source_is_refused(tmp_path, src, needle):
    raw = cfg_raw(tmp_path, tmp_path / "r", allow_file_sources=False)
    raw["sources"] = [{**raw["sources"][0], "url": "https://git.example.internal/r.git", **src}]
    raw["health"]["expect"] = "doc:adr/x"
    with pytest.raises(config.ConfigError, match=needle):
        config.parse(raw)


def test_config_load_refuses_an_unreadable_file(tmp_path):
    with pytest.raises(config.ConfigError, match="cannot read"):
        config.load(tmp_path / "missing.json")


# ----------------------------------------------------------------------------- sources


@needs_git
def test_sync_fetches_a_branch_and_a_pinned_commit(tmp_path):
    repo = make_repo(tmp_path)
    c = config.parse(cfg_raw(tmp_path, repo))
    root = tmp_path / "data" / "sources"
    out, commit = sources.sync(c.sources[0], root, env=os.environ)
    assert out == root / "adr" and (out / "docs" / "adr" / "0001-search.md").is_file()
    assert commit == git(repo, "rev-parse", "HEAD")
    first = commit
    (repo / "docs" / "adr" / "0003.md").write_text("# Third\n")
    git(repo, "add", "-A")
    git(repo, "commit", "--quiet", "-m", "two")
    pinned = config.Source(**{**c.sources[0].__dict__, "ref": first})
    out, commit = sources.sync(pinned, root, env=os.environ)
    assert commit == first and not (out / "docs" / "adr" / "0003.md").exists()
    out, commit = sources.sync(c.sources[0], root, env=os.environ)
    assert (out / "docs" / "adr" / "0003.md").exists()
    left = sorted(p.name for p in root.iterdir() if p.name != ".gitconfig-local")
    assert left == ["adr"]  # no staging or old copy left


@needs_git
def test_a_failed_fetch_leaves_the_last_good_checkout(tmp_path):
    repo = make_repo(tmp_path)
    c = config.parse(cfg_raw(tmp_path, repo))
    root = tmp_path / "data" / "sources"
    sources.sync(c.sources[0], root, env=os.environ)
    bad = config.Source(**{**c.sources[0].__dict__, "ref": "no-such-branch"})
    with pytest.raises(sources.SourceError, match="git fetch exited"):
        sources.sync(bad, root, env=os.environ)
    assert (root / "adr" / "docs" / "adr" / "0001-search.md").is_file()
    assert sorted(p.name for p in root.iterdir() if p.name != ".gitconfig-local") == ["adr"]


def test_the_credential_travels_in_gits_environment_never_its_arguments(tmp_path):
    seen = []

    def runner(argv, env, **kw):
        seen.append((argv, env))
        out = "f" * 40 + "\n" if argv[-2:] == ["rev-parse", "HEAD"] else ""
        return subprocess.CompletedProcess(argv, 0, out, "")

    src = config.Source("lessons", "https://git.example.internal/r.git", "main", "lesson",
                        tlp.Label.AMBER, ("x",), credential_env="SRC_TOKEN")  # fmt: skip
    token = "t" * 30
    sources.sync(src, tmp_path / "a" / "b" / "src", env={"SRC_TOKEN": token}, runner=runner)
    assert all(token not in " ".join(a) for a, _ in seen)
    env = seen[0][1]
    pairs = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"]
             for i in range(int(env["GIT_CONFIG_COUNT"]))}  # fmt: skip
    assert pairs["http.extraHeader"] == f"Authorization: Bearer {token}"
    assert pairs["core.symlinks"] == "false" and env["GIT_TERMINAL_PROMPT"] == "0"
    assert pairs["http.followRedirects"] == "false"  # the header never follows a redirect
    with pytest.raises(sources.SourceError, match="credential is not set"):
        sources.sync(src, tmp_path / "a" / "b" / "src", env={}, runner=runner)


def test_a_pinned_commit_that_is_not_what_was_fetched_is_refused(tmp_path):
    def runner(argv, env, **kw):
        out = "e" * 40 + "\n" if argv[-2:] == ["rev-parse", "HEAD"] else ""
        return subprocess.CompletedProcess(argv, 0, out, "")

    src = config.Source("s", "https://git.example.internal/r.git", "f" * 40, "doc",
                        tlp.Label.AMBER, ("x",))  # fmt: skip
    root = tmp_path / "a" / "b" / "src"
    with pytest.raises(sources.SourceError, match="pinned commit"):
        sources.sync(src, root, env={}, runner=runner)
    assert list(root.iterdir()) == []


def test_safe_remove_refuses_every_unsafe_target(tmp_path):
    root = tmp_path / "data" / "sources"
    (root / "ok").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "link").symlink_to(outside)
    for target, needle in [
        (root / "link", "symlink"),
        (root, "outside"),
        (outside, "outside"),
        (root / ".." / "outside", "with \\.\\."),
        (Path("/"), "shallow"),
        (Path("/tmp"), "shallow"),
    ]:
        with pytest.raises(sources.SourceError, match=needle):
            sources.safe_remove(target, root)
    assert outside.is_dir()
    with pytest.raises(sources.SourceError, match="shallow"):
        sources.safe_remove(Path("/a/b/c"), Path("/a"))
    sources.safe_remove(root / "ok", root)
    assert not (root / "ok").exists()


@needs_git
def test_collect_labels_every_item_and_raises_to_its_strictest_marker(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "docs" / "adr" / "0004-link.md").symlink_to("/etc/hostname")
    c = config.parse(cfg_raw(tmp_path, repo))
    adr = sources.collect(repo, c.sources[0])
    got = {d.id: (d.title, str(label)) for d, label in adr.documents}
    assert got == {
        # a looser marker is not honoured: the source declares green
        "doc:adr/docs/adr/0001-search.md": ("Use semantic search", "green"),
        "doc:adr/docs/adr/0002-secret.md": ("Proxy restart", "amber"),
    }
    assert adr.skipped == 1  # the file whose name has a space; the symlink is never read
    honour = config.Source(**{**c.sources[0].__dict__, "honour_item_labels": True})
    labels = {d.id: str(lb) for d, lb in sources.collect(repo, honour).documents}
    assert labels["doc:adr/docs/adr/0001-search.md"] == "green"  # a marker never lowers
    lessons = {d.id: (d, str(lb)) for d, lb in sources.collect(repo, c.sources[1]).documents}
    assert sorted(lessons) == ["lesson:lessons/LL-001", "lesson:lessons/LL-002",
                               "lesson:lessons/LL-003"]  # fmt: skip
    d, label = lessons["lesson:lessons/LL-001"]
    assert d.title.startswith("The dashboard build") and d.status == "controlled"
    assert "symptom: the dashboard is blank" in d.content and label == "green"
    assert lessons["lesson:lessons/LL-002"][1] == "red"  # the record's own tlp field
    assert lessons["lesson:lessons/LL-003"][0].status == "retired"


@pytest.mark.parametrize("honour", [False, True])
def test_a_records_own_field_never_hides_a_stricter_marker_in_its_content(tmp_path, honour):
    """ADR-0033 decision 4: the strictest input wins.  A looser ``tlp`` field may lower a record
    below its source (with honour_item_labels), never below a marker its text carries."""
    repo = tmp_path / "r"
    (repo / "dev").mkdir(parents=True)
    (repo / "dev" / "l.yml").write_text(
        "lessons:\n"
        "- {id: LL-1, title: harmless, tlp: green, body: 'TLP:RED do not share'}\n"
        "- {id: LL-2, title: plain, body: 'TLP:RED secret'}\n"
        "- {id: LL-3, title: lowered, tlp: clear, body: nothing marked}\n"
        "- {id: LL-4, title: lowered but marked, tlp: clear, body: 'TLP:AMBER only'}\n"
    )
    src = config.Source("s", "https://git.example.internal/r.git", "main", "lesson",
                        tlp.Label.GREEN, ("dev/*.yml",), format="yaml-records",
                        records_key="lessons", honour_item_labels=honour)  # fmt: skip
    got = {d.id: str(lb) for d, lb in sources.collect(repo, src).documents}
    assert got["lesson:s/LL-1"] == "red" and got["lesson:s/LL-2"] == "red"
    assert got["lesson:s/LL-3"] == ("clear" if honour else "green")
    assert got["lesson:s/LL-4"] == "amber"


def test_a_file_too_large_to_be_a_document_is_never_read(tmp_path, monkeypatch):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "small.md").write_text("# small\n")
    (repo / "big.md").write_text("# big\n" + "x" * 100)
    monkeypatch.setattr(sources, "MAX_CONTENT_CHARS", 20)
    read = []
    orig = Path.read_text
    monkeypatch.setattr(
        Path, "read_text", lambda self, *a, **k: read.append(self.name) or orig(self, *a, **k)
    )
    src = config.Source("s", "https://git.example.internal/r.git", "main", "doc",
                        tlp.Label.GREEN, ("*.md",))  # fmt: skip
    got = sources.collect(repo, src)
    assert [d.id for d, _ in got.documents] == ["doc:s/small.md"] and got.skipped == 1
    assert "big.md" not in read


def test_collect_refuses_vacuous_or_ambiguous_sources(tmp_path):
    repo = tmp_path / "r"
    (repo / "dev").mkdir(parents=True)
    (repo / "dev" / "l.yml").write_text("lessons: {}\n")
    src = config.Source("s", "https://git.example.internal/r.git", "main", "lesson",
                        tlp.Label.AMBER, ("dev/*.yml",), format="yaml-records",
                        records_key="lessons")  # fmt: skip
    with pytest.raises(sources.SourceError, match="holds no list"):
        sources.collect(repo, src)
    (repo / "dev" / "l.yml").write_text("lessons:\n  - {id: A}\n  - {id: A}\n")
    with pytest.raises(sources.SourceError, match="share an id"):
        sources.collect(repo, src)
    files = config.Source("s", "https://git.example.internal/r.git", "main", "doc",
                          tlp.Label.AMBER, ("nothing/*",))  # fmt: skip
    with pytest.raises(sources.SourceError, match="matched no document"):
        sources.collect(repo, files)
    (repo / "dev" / "l.yml").write_text("lessons: [\n")
    with pytest.raises(sources.SourceError, match="not YAML"):
        sources.collect(repo, src)


# ----------------------------------------------------------------------------- the service


@needs_git
def test_reindex_indexes_every_source_and_reads_at_the_callers_ceiling(tmp_path):
    repo = make_repo(tmp_path)
    s = service(tmp_path, repo)
    rep = s.reindex()
    assert rep["ok"] and rep["documents"] == 5 and rep["added"] == 5
    assert rep["sources"]["adr"]["commit"] == git(repo, "rev-parse", "HEAD")
    record = json.loads((tmp_path / "data" / "state" / "last-reindex.json").read_text())
    assert record["ok"] and record["documents"] == 5
    hits, labels = s.query(q("proxy certificate restart"), tlp.Label.AMBER)
    assert hits[0].id == "doc:adr/docs/adr/0002-secret.md" and labels[0] == tlp.Label.AMBER
    hits, _ = s.query(q("proxy certificate restart"), tlp.Label.GREEN)
    assert "doc:adr/docs/adr/0002-secret.md" not in {h.id for h in hits}  # above the ceiling
    hits, _ = s.query(q("disk filled overnight"), tlp.Label.AMBER)
    assert "lesson:lessons/LL-002" not in {h.id for h in hits}  # red: no reader sees it
    hits, _ = s.query(q("Retired note"), tlp.Label.AMBER)
    assert "lesson:lessons/LL-003" not in {h.id for h in hits}  # inactive
    from homelabnext.context import NotFound

    with pytest.raises(NotFound):
        s.get("doc:adr/docs/adr/0002-secret.md", frozenset(ALL), tlp.Label.GREEN)
    hit, label = s.get("doc:adr/docs/adr/0002-secret.md", frozenset(ALL), tlp.Label.AMBER)
    assert label == tlp.Label.AMBER and "Restart the proxy" in hit.content
    assert s.check() == {"ok": True, "judge": {"on": False}, "rank": 1, "documents": 5,
                         "last_reindex_ok": True}  # fmt: skip
    assert s.ready()["ready"] and s.ready()["documents"] == 5


@needs_git
def test_a_raised_source_label_takes_effect_on_unchanged_documents(tmp_path):
    repo = make_repo(tmp_path)
    s = service(tmp_path, repo)
    assert s.reindex()["ok"]
    hits, _ = s.query(q("dashboard blank build"), tlp.Label.GREEN)
    assert "lesson:lessons/LL-001" in {h.id for h in hits}
    raw = cfg_raw(tmp_path, repo)
    raw["sources"][1]["tlp"] = "amber"
    s.cfg = config.parse(raw)
    rep = s.reindex(fetch=False)
    assert rep["ok"] and rep["relabelled"] == 2  # LL-001 and LL-003; LL-002 stays red
    hits, _ = s.query(q("dashboard blank build"), tlp.Label.GREEN)
    assert "lesson:lessons/LL-001" not in {h.id for h in hits}


@needs_git
def test_a_failure_leaves_the_index_exactly_as_it_was(tmp_path):
    repo = make_repo(tmp_path)
    fail = [False]
    s = service(tmp_path, repo, fail=fail)
    assert s.reindex()["ok"]
    before = [h.id for h in s.query(q("semantic search lessons"), tlp.Label.AMBER)[0]]
    (repo / "docs" / "adr" / "0001-search.md").write_text("# Changed\n\nbread\n")
    git(repo, "commit", "--quiet", "-am", "change")
    fail[0] = True
    rep = s.reindex()
    assert not rep["ok"] and rep["error"] == "indexing failed (RuntimeError)"
    fail[0] = False
    assert [h.id for h in s.query(q("semantic search lessons"), tlp.Label.AMBER)[0]] == before
    shutil.rmtree(repo)
    rep = s.reindex()
    assert not rep["ok"] and "git fetch exited" in rep["error"]
    assert s.documents == 5
    assert not json.loads((tmp_path / "data" / "state" / "last-reindex.json").read_text())["ok"]


@needs_git
def test_a_removed_document_is_gone_after_the_next_reindex(tmp_path):
    repo = make_repo(tmp_path)
    s = service(tmp_path, repo)
    assert s.reindex()["ok"]
    (repo / "docs" / "adr" / "0002-secret.md").unlink()
    git(repo, "commit", "--quiet", "-am", "rm")
    rep = s.reindex()
    assert rep["ok"] and rep["removed"] == 1 and s.documents == 4


@needs_git
def test_a_failed_index_keeps_a_relabelled_document_dropped_fail_closed(tmp_path):
    repo = make_repo(tmp_path)
    fail = [False]
    s = service(tmp_path, repo, fail=fail)
    assert s.reindex()["ok"]
    raw = cfg_raw(tmp_path, repo)
    raw["sources"][1]["tlp"] = "amber"
    s.cfg = config.parse(raw)
    fail[0] = True
    (repo / "docs" / "adr" / "0001-search.md").write_text("# Changed\n\nbread\n")
    git(repo, "commit", "--quiet", "-am", "change")
    rep = s.reindex()
    assert not rep["ok"] and rep["relabel_dropped"] == 2
    fail[0] = False
    ids = {h.id for h in s.query(q("dashboard blank build"), tlp.Label.RED)[0]}
    assert "lesson:lessons/LL-001" not in ids  # absent, never readable at its old label
    assert "doc:adr/docs/adr/0002-secret.md" in {
        h.id for h in s.query(q("proxy certificate restart"), tlp.Label.AMBER)[0]
    }  # the rest as it was
    assert s.reindex()["ok"]
    hits = s.query(q("dashboard blank build"), tlp.Label.AMBER)[0]
    assert "lesson:lessons/LL-001" in {h.id for h in hits}


#: a document holding this word is embedded only when the test lets it: a slow reindex, on events
SLOW = "slowword"


def _held_service(tmp, repo):
    """A service whose embedder stops on a document holding :data:`SLOW` until ``release``."""
    entered, release = threading.Event(), threading.Event()

    def build(tlp_of):
        emb = _FakeEmbedder()
        orig = emb.batchtransform

        def held(texts):
            if any(SLOW in t for t in texts):
                entered.set()
                assert release.wait(60), "the test never let the embedder go"
            return orig(texts)

        emb.batchtransform = held
        return SemanticContextStore(
            ceiling="red", tlp_of=tlp_of, embedder=emb, sparse_factory=_FakeBm25
        )

    cfg = config.parse(cfg_raw(tmp, repo))
    return ContextService(cfg, env={}, store_factory=build), entered, release


def _within_a_second(fn):
    """What ``fn`` returns, or a failure: it did not answer within 1 s."""
    out: list = []
    t = threading.Thread(target=lambda: out.append(fn()), daemon=True)
    t.start()
    t.join(1)
    assert out, "no answer within 1 s while a reindex was embedding"
    return out[0]


@needs_git
def test_the_service_answers_while_a_reindex_embeds_and_with_the_old_or_new_state(tmp_path):
    """The probe (``/ready``) and a search are answered while the reindex embeds a large document,
    with the whole old state; afterwards with the whole new one."""
    repo = make_repo(tmp_path)
    s, entered, release = _held_service(tmp_path, repo)
    assert s.reindex()["ok"]
    r = Routes(s, {config.ADMIN_ENV: ADMIN})
    changed, removed = "doc:adr/docs/adr/0001-search.md", "doc:adr/docs/adr/0002-secret.md"
    added = "doc:adr/docs/adr/0003-new.md"

    def state():
        status, doc = _call(
            r, "/v1/query", READER, {"text": "semantic search proxy", "allowed": ALL}
        )
        assert status == 200
        return {h["id"]: h["content"] for h in doc["hits"]}

    old = state()
    assert changed in old and removed in old and added not in old
    text = "# Use semantic search\n\n" + f"semantic search {SLOW} TLP:CLEAR\n" * 15_000
    assert len(text) > 500_000
    (repo / "docs" / "adr" / "0001-search.md").write_text(text)
    (repo / "docs" / "adr" / "0002-secret.md").unlink()
    (repo / "docs" / "adr" / "0003-new.md").write_text("# Proxy search\n\nproxy TLP:CLEAR\n")
    (repo / "docs" / "adr" / "0004-new.md").write_text("# Search again\n\nsearch TLP:CLEAR\n")
    git(repo, "add", "-A")
    git(repo, "commit", "--quiet", "-m", "large change")
    reports: list = []
    run = threading.Thread(target=lambda: reports.append(s.reindex()), daemon=True)
    run.start()
    try:
        assert entered.wait(30), "the reindex never reached the embedder"
        assert _within_a_second(lambda: _call(r, "/health", method="GET"))[0] == 200
        status, ready = _within_a_second(lambda: _call(r, "/ready", READER, method="GET"))
        assert status == 200 and ready["documents"] == 5
        assert _within_a_second(state) == old
    finally:
        release.set()
        run.join(30)
    assert reports and reports[0]["ok"], reports
    new = state()
    assert new[changed] == text and added in new and removed not in new
    assert s.documents == 6


@needs_git
def test_no_reader_sees_the_middle_of_a_swap(tmp_path):
    """Held between dropping the relabelled documents and storing the new ones: a search waits and
    then has the whole new state, and ``/ready`` answers with the old count."""
    repo = make_repo(tmp_path)
    s = service(tmp_path, repo)
    assert s.reindex()["ok"]
    raw = cfg_raw(tmp_path, repo)
    raw["sources"][1]["tlp"] = "amber"  # LL-001 and LL-003 are dropped first, then stored again
    s.cfg = config.parse(raw)
    (repo / "docs" / "adr" / "0003-new.md").write_text("# Dashboard\n\ndashboard TLP:CLEAR\n")
    git(repo, "add", "-A")
    git(repo, "commit", "--quiet", "-m", "one more")
    entered, release = threading.Event(), threading.Event()
    commit = s._store.commit

    def held(prepared):
        entered.set()
        assert release.wait(60), "the test never let the commit go"
        return commit(prepared)

    s._store.commit = held
    reports: list = []
    hits: list = []
    run = threading.Thread(target=lambda: reports.append(s.reindex()), daemon=True)
    search = threading.Thread(
        target=lambda: hits.extend(s.query(q("dashboard blank build"), tlp.Label.AMBER)[0]),
        daemon=True,
    )
    run.start()
    try:
        assert entered.wait(30), "the reindex never reached the commit"
        ready = _within_a_second(s.ready)
        assert ready["ready"] and ready["documents"] == 5
        search.start()
        search.join(0.2)
        assert search.is_alive(), "a search read the store in the middle of the swap"
    finally:
        release.set()
        run.join(30)
    search.join(30)
    assert reports and reports[0]["ok"] and reports[0]["relabelled"] == 2, reports
    assert {"lesson:lessons/LL-001", "doc:adr/docs/adr/0003-new.md"} <= {h.id for h in hits}
    assert s.documents == 6


class _Panic(BaseException):
    """What a tokenizer's Rust panic is to Python: not an ``Exception``."""


@needs_git
def test_a_panic_while_embedding_still_drops_a_relabelled_document(tmp_path):
    repo = make_repo(tmp_path)
    s = service(tmp_path, repo)
    assert s.reindex()["ok"]
    raw = cfg_raw(tmp_path, repo)
    raw["sources"][1]["tlp"] = "amber"
    s.cfg = config.parse(raw)

    def panic(texts):
        raise _Panic

    real, s._store._emb.batchtransform = s._store._emb.batchtransform, panic
    with pytest.raises(_Panic):
        s.reindex()
    s._store._emb.batchtransform = real
    ids = {h.id for h in s.query(q("dashboard blank build"), tlp.Label.RED)[0]}
    assert "lesson:lessons/LL-001" not in ids  # absent, never readable at its old label
    assert s.documents == 3


@needs_git
@pytest.mark.parametrize("change", ["deleted", "raised"])
def test_a_reindex_between_the_query_and_its_labels_never_leaks_or_fails(tmp_path, change):
    """The store answers, then a concurrent reindex removes a hit or raises its label above the
    reader's ceiling before the labels are read: the hit is dropped, never a 500 and never
    content above the ceiling."""
    repo = make_repo(tmp_path)
    s = service(tmp_path, repo)
    assert s.reindex()["ok"]
    inner = s._store.query

    def racing(query, **kw):
        out = inner(query, **kw)
        if out:
            if change == "deleted":
                s._store.delete(out[0].id)
            else:
                s._store._tlp[out[0].id] = tlp.Label.RED
        return out

    s._store.query = racing
    first = "lesson:lessons/LL-001"
    hits, labels = s.query(q("dashboard blank build"), tlp.Label.AMBER)
    assert first not in {h.id for h in hits}
    assert all(tlp.allows(tlp.Label.AMBER, lb) for lb in labels)


def test_one_reindex_at_a_time_and_none_from_disk_before_a_fetch(tmp_path):
    s = service(tmp_path, tmp_path / "r")
    rep = s.reindex(fetch=False)
    assert not rep["ok"] and "no checkout on disk" in rep["error"]
    assert not s.ready()["ready"] and s.check()["reason"] == "not indexed yet"
    s._reindexing.acquire()
    with pytest.raises(ReindexBusy):
        s.reindex()


class _Judge:
    def __init__(self, p):
        self.p, self.calls = p, []

    def judge(self, question, hit, label):
        self.calls.append((hit.id, label))
        return Verdict(self.p >= 0.10, self.p)


@needs_git
def test_the_judge_gates_without_reordering_at_the_requests_label(tmp_path):
    repo = make_repo(tmp_path)
    judge_cfg = {
        "url": "https://gw.example.internal",
        "key_env": "GW_KEY",
        "ceiling": "green",
        **FITTED,
    }
    yes = _Judge(0.9)
    s = ContextService(config.parse(cfg_raw(tmp_path, repo, judge=judge_cfg)), env={},
                       store_factory=store_factory(), judge=yes)  # fmt: skip
    assert s.reindex()["ok"] and s.judge_on
    plain = service(tmp_path / "p", repo)
    assert plain.reindex()["ok"]
    want = [h.id for h in plain.query(q("dashboard blank build"), tlp.Label.GREEN)[0]]
    got = [h.id for h in s.query(q("dashboard blank build"), tlp.Label.GREEN)[0]]
    assert got == want and yes.calls and s.judged_at(tlp.Label.GREEN)
    # the label the judge is given is the request's ceiling, not the (lower) passage's
    assert {lb for _, lb in yes.calls} == {tlp.Label.GREEN}
    no = _Judge(0.01)
    s._judge = no
    assert s.query(q("dashboard blank build"), tlp.Label.GREEN)[0] == []  # abstains
    assert s.check()["ok"] is False  # the judge does not clear the canned item
    s._judge = yes
    assert s.check()["judge"] == {"on": True, "answers": True, "confidence": 0.9}


@needs_git
@pytest.mark.parametrize("on_error,abstains", [("fallback", False), ("abstain", True)])
def test_a_request_above_the_judges_ceiling_is_never_sent(tmp_path, on_error, abstains):
    """An amber read carries an amber question: above the judge's green ceiling, even for a
    green passage.  The judge is not asked; on_error decides."""
    repo = make_repo(tmp_path)
    judge_cfg = {"url": "https://gw.example.internal", "key_env": "GW_KEY", "ceiling": "green", **FITTED,
                 "on_error": on_error}  # fmt: skip
    j = _Judge(0.9)
    s = ContextService(config.parse(cfg_raw(tmp_path, repo, judge=judge_cfg)), env={},
                       store_factory=store_factory(), judge=j)  # fmt: skip
    assert s.reindex()["ok"]
    hits, _ = s.query(q("dashboard blank build"), tlp.Label.AMBER)
    assert j.calls == [] and not s.judged_at(tlp.Label.AMBER)
    assert (hits == []) is abstains
    raw = cfg_raw(tmp_path, repo, judge=judge_cfg)
    raw["health"]["ceiling"] = "amber"
    s.cfg = config.parse(raw)
    assert "above the judge" in s.check()["reason"] and j.calls == []


@needs_git
def test_the_gateway_judge_asks_the_decision_role_with_its_key(tmp_path):
    repo = make_repo(tmp_path)
    key = "k" * 24
    with FakeOpenAIServer(
        decision_models=["fast-classifier"],
        api_keys=[key],
        decision_rules={"Does this passage": 0.9},
    ) as gw:
        judge_cfg = {"url": gw.url, "key_env": "GW_KEY", "allow_plaintext": True, **FITTED}
        cfg = config.parse(cfg_raw(tmp_path, repo, judge=judge_cfg, allow_plain_http=True))
        with pytest.raises(ValueError, match="key is not set"):
            make_judge(cfg, {})
        s = ContextService(cfg, env={"GW_KEY": key}, store_factory=store_factory())
        assert s.reindex()["ok"]
        assert s.check()["ok"] and s.check()["judge"]["answers"]
        assert s.query(q("dashboard blank build"), tlp.Label.GREEN)[0]
        gw.decision_rules["Does this passage"] = 0.01
        assert s.query(q("dashboard blank build"), tlp.Label.GREEN)[0] == []


class _RecordingGateway(FakeOpenAIServer):
    """The fake gateway, recording the TLP label each decision call arrives with."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.labels: list[list[str]] = []

    def gate(self, headers, path, model):
        if path == "/v1/systemone":
            self.labels.append(headers.get_all("X-HNX-TLP") or [])
        return None


@needs_git
def test_the_gateway_receives_the_requests_ceiling_as_the_label(tmp_path):
    """A green passage asked about by an amber reader: the gateway sees amber (the question is
    the reader's), never green."""
    repo = make_repo(tmp_path)
    key = "k" * 24
    with _RecordingGateway(decision_models=["fast-classifier"], api_keys=[key],
                           decision_rules={"Does this passage": 0.9}) as gw:  # fmt: skip
        judge_cfg = {"url": gw.url, "key_env": "GW_KEY", "allow_plaintext": True, **FITTED,
                     "ceiling": "amber"}  # fmt: skip
        cfg = config.parse(cfg_raw(tmp_path, repo, judge=judge_cfg, allow_plain_http=True))
        s = ContextService(cfg, env={"GW_KEY": key}, store_factory=store_factory())
        assert s.reindex()["ok"]
        hits, labels = s.query(q("dashboard blank build"), tlp.Label.AMBER)
        assert hits and labels[0] == tlp.Label.GREEN  # the passage itself is green
        assert gw.labels and all(lb == ["amber"] for lb in gw.labels)
        gw.labels.clear()
        assert s.query(q("dashboard blank build"), tlp.Label.GREEN)[0]
        assert gw.labels and all(lb == ["green"] for lb in gw.labels)
        gw.labels.clear()
        assert s.query(q("dashboard blank build"), tlp.Label.RED)[0]  # fallback, unjudged
        assert gw.labels == []


# ----------------------------------------------------------------------------- the routes


@pytest.fixture
def routes(tmp_path):
    require_tool("git")
    repo = make_repo(tmp_path)
    s = service(tmp_path, repo)
    return Routes(s, {"CONTEXT_ADMIN_TOKEN": ADMIN})


def _call(routes, path, token=None, body=None, method="POST"):
    auth = None if token is None else f"Bearer {token}"
    try:
        return routes.handle(method, path, auth, body)
    except ApiError as exc:
        return exc.status, {"error": exc.message}


def test_routes_authenticate_and_hold_each_caller_to_its_scope(routes):
    assert _call(routes, "/health", method="GET") == (200, {"status": "ok"})
    assert _call(routes, "/ready", method="GET")[0] == 503
    assert _call(routes, "/v1/query", body={"allowed": ALL})[0] == 401
    assert _call(routes, "/v1/query", "x" * 40, {"allowed": ALL})[0] == 401
    assert _call(routes, "/v1/reindex", READER)[0] == 403  # query only
    assert _call(routes, "/v1/query", ADMIN, {"allowed": ALL})[0] == 403  # admin reads nothing
    assert _call(routes, "/v1/check", READER)[0] == 403
    assert _call(routes, "/v1/nope", READER)[0] == 404
    assert _call(routes, "/v1/query", READER, method="GET")[0] == 405
    status, rep = _call(routes, "/v1/reindex", GREEN_READER)
    assert status == 200 and rep["ok"]
    assert _call(routes, "/ready", method="GET") == (200, {"ready": True})  # no counts
    status, doc = _call(routes, "/ready", READER, method="GET")
    assert status == 200 and doc["documents"] == 5 and doc["last_reindex"]["ok"]
    # a caller may not reindex again straight away; the admin (the timer) may
    assert _call(routes, "/v1/reindex", GREEN_READER)[0] == 429
    assert _call(routes, "/v1/reindex", ADMIN)[0] == 200
    routes.service.last_finished -= 61
    assert _call(routes, "/v1/reindex", GREEN_READER)[0] == 200
    assert _call(routes, "/v1/check", ADMIN)[0] == 200


def test_a_query_reads_at_the_callers_ceiling_and_may_only_lower_it(routes):
    assert _call(routes, "/v1/reindex", ADMIN)[0] == 200
    body = {"text": "proxy certificate restart", "allowed": ALL}
    status, doc = _call(routes, "/v1/query", READER, body)
    assert status == 200 and doc["ceiling"] == "amber" and doc["judged"] is False
    top = doc["hits"][0]
    assert top["id"] == "doc:adr/docs/adr/0002-secret.md" and top["tlp"] == "amber"
    assert set(top) == {"id", "kind", "title", "path", "score", "snippet", "content", "digest",
                        "tlp"}  # fmt: skip
    _, doc = _call(routes, "/v1/query", READER, {**body, "ceiling": "green"})
    assert doc["ceiling"] == "green" and top["id"] not in {h["id"] for h in doc["hits"]}
    _, doc = _call(routes, "/v1/query", GREEN_READER, {**body, "ceiling": "red"})
    assert doc["ceiling"] == "green" and top["id"] not in {h["id"] for h in doc["hits"]}
    assert _call(routes, "/v1/get", GREEN_READER, {"id": top["id"], "allowed": ALL})[0] == 404
    status, doc = _call(routes, "/v1/get", READER, {"id": top["id"], "allowed": ALL})
    assert status == 200 and doc["hit"]["tlp"] == "amber"
    assert _call(routes, "/v1/get", READER, {"id": "doc:none", "allowed": ALL})[0] == 404


@pytest.mark.parametrize(
    "body",
    [
        {"text": "x"},
        {"text": "x", "allowed": ["*"]},
        {"text": "x", "allowed": ALL, "budget": "ten"},
        {"text": "x" * 20000, "allowed": ALL},
        {"text": "x", "allowed": ALL, "ceiling": "blue"},
        {"text": "x", "allowed": ALL, "ceiling": 3},
        {"text": "x", "allowed": [["nested"]]},
    ],
)
def test_a_malformed_query_is_400_and_never_echoes_the_text(routes, body):
    status, doc = _call(routes, "/v1/query", READER, body)
    assert status == 400 and "x" * 5 not in doc["error"]


def test_reindex_reports_failure_and_busy(routes, tmp_path):
    shutil.rmtree(tmp_path / "origin")
    status, rep = _call(routes, "/v1/reindex", ADMIN)
    assert status == 500 and not rep["ok"]
    routes.service._reindexing.acquire()
    assert _call(routes, "/v1/reindex", ADMIN)[0] == 409


def test_the_admin_token_must_be_long_and_its_own(tmp_path):
    s = service(tmp_path, tmp_path / "r")
    with pytest.raises(ValueError, match="32 characters"):
        Routes(s, {"CONTEXT_ADMIN_TOKEN": "short"})
    with pytest.raises(ValueError, match="also a caller"):
        Routes(s, {"CONTEXT_ADMIN_TOKEN": READER})


def _http(url, token=None, body=None, raw=None):
    data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method="GET" if data is None else "POST")  # fmt: skip
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_the_http_server_and_the_commands(routes, tmp_path):
    srv = make_server(routes, LOOP, 0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://{LOOP}:{port}"
    try:
        assert _http(base + "/health") == (200, {"status": "ok"})
        assert _http(base + "/v1/query", READER, raw=b"not json")[0] == 400
        assert _http(base + "/v1/query", READER, raw=b"[1]")[0] == 400
        big = json.dumps({"allowed": ALL, "text": "y" * 70000}).encode()
        assert _http(base + "/v1/query", READER, raw=big)[0] == 413
        status, _ = _http(base + "/v1/query", raw=b"{}")
        assert status == 401
        cfgfile = tmp_path / "config.json"
        raw = cfg_raw(tmp_path, tmp_path / "origin", port=port)
        cfgfile.write_text(json.dumps(raw))
        env = {"CONTEXT_CONFIG": str(cfgfile), "CONTEXT_ADMIN_TOKEN": ADMIN}
        assert cli.main(["check"], env) == 1  # not indexed yet: 503
        assert cli.main(["reindex"], env) == 0
        assert cli.main(["check"], env) == 0
        assert cli.main(["reindex"], {**env, "CONTEXT_ADMIN_TOKEN": "z" * 40}) == 2  # 401
        status, doc = _http(base + "/v1/query", READER,
                            {"text": "dashboard blank build", "allowed": ["lesson:"]})  # fmt: skip
        assert status == 200 and doc["hits"][0]["id"] == "lesson:lessons/LL-001"
    finally:
        srv.shutdown()
        srv.server_close()
    assert cli.main(["reindex", "1"], env) == 2  # unreachable


def test_the_reindex_command_waits_for_the_run_at_work_and_then_takes_its_turn(
    tmp_path, monkeypatch, capsys
):
    """The timer meets the run a server does at its own start: no failure, and no success before
    a run of its own.  A run that hangs is one, when the time is up."""
    cfgfile = tmp_path / "config.json"
    cfgfile.write_text(json.dumps(cfg_raw(tmp_path, tmp_path / "origin")))
    env = {"CONTEXT_CONFIG": str(cfgfile), "CONTEXT_ADMIN_TOKEN": ADMIN}
    busy = (409, {"error": "a reindex is already running"})
    now, answers, asked = [1000.0], [], []
    clocked = partial(
        cli._reindex, clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s)
    )
    monkeypatch.setattr(cli, "_reindex", clocked)

    def post(cfg, path, env, timeout):
        asked.append((path, timeout))
        got = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(got, Exception):
            raise got
        return got

    monkeypatch.setattr(cli, "_post", post)
    answers[:] = [busy, busy, (200, {"ok": True})]
    assert cli.main(["reindex", "60"], env) == 0
    assert asked == [("/v1/reindex", 60.0), ("/v1/reindex", 55.0), ("/v1/reindex", 50.0)]
    asked.clear()
    answers[:] = [busy, (500, {"ok": False})]
    assert cli.main(["reindex", "60"], env) == 1  # its own run failed
    asked.clear()
    answers[:] = [busy]
    started = now[0]
    assert cli.main(["reindex", "60"], env) == 2  # one that never ends
    assert 50 <= now[0] - started <= 60 and len(asked) == 12
    assert "already running" in capsys.readouterr().out
    asked.clear()
    answers[:] = [(401, {})]
    assert cli.main(["reindex", "60"], env) == 2 and len(asked) == 1  # a refusal is no wait
    # a server that starts does not listen yet; one that never does fails long before the time
    refused = urllib.error.URLError(ConnectionRefusedError(111, "refused"))
    answers[:] = [refused, busy, (200, {"ok": True})]
    assert cli.main(["reindex", "1800"], env) == 0
    answers[:] = [refused]
    started = now[0]
    assert cli.main(["reindex", "1800"], env) == 2 and 290 <= now[0] - started <= 300
    asked.clear()
    answers[:] = [urllib.error.URLError(TimeoutError())]
    assert cli.main(["reindex", "1800"], env) == 2 and len(asked) == 1


def test_the_commands_refuse_usage_and_configuration_errors(tmp_path, capsys):
    assert cli.main([], {}) == 2
    assert cli.main(["nope"], {}) == 2
    assert cli.main(["check"], {"CONTEXT_CONFIG": str(tmp_path / "none.json")}) == 2
    assert "cannot read" in capsys.readouterr().err


def test_the_initial_index_falls_back_to_the_checkouts_on_disk(tmp_path):
    calls = []

    class S:
        def reindex(self, fetch=True):
            calls.append(fetch)
            return {"ok": not fetch}

    cli.initial_index(S())
    assert calls == [True, False]


def test_a_heading_line_followed_by_a_long_whitespace_run_is_linear():
    """F75: ``^#\\s+(.+?)\\s*$`` took ~N^2/2 steps on ``# a`` + N spaces + ``b`` (hours at the 4 MB
    file limit) while holding the GIL, stalling every query thread during a reindex."""
    import time

    from homelabnext.context_service.sources import _heading

    hostile = "# a" + " " * 3_000_000 + "b\n"
    start = time.monotonic()
    got = _heading(hostile)
    assert time.monotonic() - start < 2.0
    assert got == "a"  # the line is cut at 1,000 characters first
    assert _heading("intro\n\n#   The Title  \nbody\n") == "The Title"
    assert _heading("#nospace\nbody") is None and _heading("# \n#\t\n") is None


@pytest.mark.parametrize(
    ("identity", "says"),
    [
        ({"fitted_on": ID, "served": ID}, None),
        (
            {"fitted_on": ID, "served": {"model": "TEST-Decider", "quantisation": "Q4_K_M"}},
            None,
        ),
        ({"fitted_on": ID, "served": {**ID, "model": "next-decider"}}, "fitted on model"),
        ({"fitted_on": ID, "served": {**ID, "quantisation": "q8_0"}}, "fitted on quantisation"),
        ({}, "does not record the model and quantisation"),
        ({"fitted_on": {"model": "test-decider"}, "served": ID}, "does not record"),
        ({"fitted_on": ID}, "served model and quantisation are not declared"),
        ({"fitted_on": ID, "served": {}}, "not declared"),
    ],
)
def test_a_fitted_threshold_holds_only_for_the_model_it_was_fitted_on(
    tmp_path, capsys, identity, says
):
    repo = make_repo(tmp_path)
    judge_cfg = {"url": "https://gw.example.internal", "key_env": "GW_KEY", "ceiling": "green"}
    cfg = config.parse(cfg_raw(tmp_path, repo, judge={**judge_cfg, **identity}))
    no = _Judge(0.0)
    s = ContextService(cfg, env={}, store_factory=store_factory(), judge=no)
    assert s.reindex()["ok"]
    out = s.query(q("dashboard blank build"), tlp.Label.GREEN)[0]
    if says is None:
        assert s.judge_on and no.calls and out == [] and "judge_refused" not in s.ready()
        return
    # off: the index's own ranking, the judge never asked, and every answer says why
    assert out and not no.calls and not s.judge_on and not s.judged_at(tlp.Label.GREEN)
    for got in (s.ready()["judge_refused"], s.check()["judge"]["refused"]):
        assert says in got and "Re-fit:" in got
    assert s.check()["ok"] and says in capsys.readouterr().err
    assert make_judge(cfg, {}) is None  # no key is needed for a judge that stays off
    status, doc = _call(
        Routes(s, {"CONTEXT_ADMIN_TOKEN": ADMIN}),
        "/v1/query",
        READER,
        {"text": "dashboard", "allowed": ALL},
    )
    assert status == 200 and doc["judged"] is False and says in doc["judge_refused"]


def test_a_malformed_fit_identity_is_a_config_error(tmp_path):
    repo = make_repo(tmp_path)
    base = {"url": "https://gw.example.internal", "key_env": "GW_KEY"}
    for bad in ("q4_k_m", {"quant": "q4_k_m"}, {"model": 2}):
        with pytest.raises(config.ConfigError, match=r"judge\.served"):
            config.parse(cfg_raw(tmp_path, repo, judge={**base, "served": bad}))

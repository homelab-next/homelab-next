# SPDX-License-Identifier: Apache-2.0
"""The OpenBao adapter's export and import (feature ``portable``) against the loopback fake.  The
fake's ``ToySealer`` stands in for ``age``.

The KV version 2 API: https://openbao.org/docs/api/secret/kv/kv-v2/
"""

from __future__ import annotations

import itertools
import json
import subprocess

import pytest

from conformance.fakes.openbao_api import FakeOpenBao
from conformance.fakes.secret_store import PortableSecretStore
from conformance.fakes.toy_sealer import ToySealer
from conformance.protocols.secrets import SecretNotFound, SecretsError
from homelabnext.conform.adapters import openbao as bao
from homelabnext.conform.adapters._env import AdapterConfigError
from homelabnext.conform.core import run_checks
from homelabnext.conform.registry import load_suite
from homelabnext.modules.importcheck import ImportRefused, build_manifest
from tests.suite_policy import require_tool

VALUE = "held-value-" + "q" * 12


@pytest.fixture
def server():
    with FakeOpenBao() as s:
        yield s


def _store(server, namespace="a", **kw):
    kw.setdefault("portable", True)
    kw.setdefault("export_ceiling", "red")  # a contract shows no labels: exports are red
    kw.setdefault("allow_removal", False)
    kw.setdefault("sealer", ToySealer())
    return bao.OpenBaoStore(server.url, lambda: server.root, namespace=namespace, **kw)


def _seed(store):
    store.put("app/db", {"password": VALUE})
    store.put("app/db", {"password": VALUE + "2", "user": "svc"})
    store.put("app", {"k": "v"})


def _exported(store, to, tmp_path, name="out"):
    d = tmp_path / name
    d.mkdir()
    return d, store.export(d, "json", recipient=to.export_recipient())


def _raw(server, namespace):
    head = f"{namespace}/"
    return {
        path[len(head) :]: (
            versions,
            sorted(server.destroyed.get((mount, path), ())),
        )
        for (mount, path), versions in server.kv.items()
        if path.startswith(head)
    }


def test_the_secrets_suite_passes_with_the_portable_checks(server):
    n = itertools.count()
    made = lambda: _store(server, f"c/{next(n)}", disposable=True, scratch=True)  # noqa: E731
    suite = load_suite("secrets")
    res = run_checks(suite, made)
    bad = [(r.check, r.evidence) for r in res if r.status != "pass"]
    assert bad == [], bad
    assert len(res) == len(suite.specs)


def test_the_portable_checks_write_nothing_into_a_store_not_marked_disposable(server):
    res = run_checks(load_suite("secrets"), lambda: _store(server))
    failed = [r for r in res if r.status == "fail"]
    assert failed and all("not proved" in r.evidence for r in failed if "import" in r.check)


def test_versions_and_gaps_arrive_under_their_own_numbers(server, tmp_path):
    a, b = _store(server, "a"), _store(server, "b")
    for i in range(5):
        a.put("p", {"k": f"v{i + 1}"})
    a.put("dead", {"k": "x"})
    server.destroyed[("secret", "a/p")] = {2}
    server.deleted[("secret", "a/p")] = {5}
    server.destroyed[("secret", "a/dead")] = {1}
    d, manifest = _exported(a, b, tmp_path)
    assert b.import_(d, manifest) == 1
    assert b.list("") == ["p"]
    assert [b.get("p", v).data["k"] for v in (1, 3, 4)] == ["v1", "v3", "v4"]
    for gone in (2, 5, None):
        with pytest.raises(SecretNotFound):
            b.get("p", gone)
    assert _raw(server, "b")["p"][1] == [2, 5]


def test_an_equal_path_is_left_alone_and_a_differing_one_is_rewritten(server, tmp_path):
    a, b = _store(server, "a"), _store(server, "b")
    _seed(a)
    d, manifest = _exported(a, b, tmp_path)
    b.import_(d, manifest)
    b.put("app", {"k": "newer"})
    with pytest.raises(ImportRefused, match=r"remove 1 thing.*'app'.*allow_removal"):
        b.import_(d, manifest)
    b.allow_removal = True
    sent = len(server.requests)
    b.import_(d, manifest)
    wrote = {
        p for m, p in server.requests[sent:] if m in ("POST", "DELETE") and not p.startswith("sys/")
    }
    assert wrote == {"secret/data/b/app", "secret/metadata/b/app"}
    assert b.get("app").data == {"k": "v"} and b.get("app").version == 1


def test_an_export_moves_to_the_fake_and_back(server, tmp_path):
    a, fake = _store(server, "a"), PortableSecretStore(sealer=ToySealer())
    _seed(a)
    d, manifest = _exported(a, fake, tmp_path)
    fake.import_(d, manifest)
    assert fake.get("app/db", 1).data == {"password": VALUE}
    c = _store(server, "c")
    back, again = _exported(fake, c, tmp_path, "back")
    c.import_(back, again)
    assert _raw(server, "c") == _raw(server, "a")


def test_no_value_and_no_path_is_written_in_clear(server, tmp_path):
    a = _store(server)
    _seed(a)
    d, manifest = _exported(a, a, tmp_path)
    blob = (d / "secrets.sealed").read_bytes() + json.dumps(manifest).encode()
    assert VALUE.encode() not in blob and b"app/db" not in blob


def test_the_recipient_is_checked_before_a_value_is_read(server, tmp_path):
    a = _store(server)
    _seed(a)
    sent = len(server.requests)
    for given in ("", "nobody"):
        with pytest.raises(ValueError):
            a.export(tmp_path, "json", recipient=given)
    assert len(server.requests) == sent and not list(tmp_path.iterdir())


def test_a_value_that_is_not_text_stops_the_export_without_showing_it(server, tmp_path):
    a = _store(server)
    server.kv[("secret", "a/odd")] = [{"n": 90210421}]
    with pytest.raises(SecretsError, match="text to text") as e:
        _exported(a, a, tmp_path)
    assert "90210421" not in str(e.value) and not list((tmp_path / "out").iterdir())


def test_a_version_that_cannot_be_read_stops_the_export(server, tmp_path):
    a = _store(server)
    _seed(a)
    real = server.handle

    def refuse(method, path, query, token, body):
        if query.get("version") == "1":
            return 403, {"errors": ["permission denied"]}
        return real(method, path, query, token, body)

    server.handle = refuse
    with pytest.raises(bao.OpenBaoError, match="HTTP 403"):
        _exported(a, a, tmp_path)


def test_a_mount_that_keeps_fewer_versions_refuses_and_changes_nothing(server, tmp_path):
    a, b = _store(server, "a"), _store(server, "b")
    _seed(a)
    b.put("kept", {"k": "v"})
    d, manifest = _exported(a, b, tmp_path)
    server.max_versions = 1
    with pytest.raises(ImportRefused, match="more versions than are kept"):
        b.import_(d, manifest)
    assert b.list("") == ["kept"]


@pytest.mark.parametrize(
    "secrets",
    [{"a//b": [{"k": "v"}]}, {"p": [None]}, {"p": [{"k": 1}]}, {"p": [{}]}, {"p": []}],
)
def test_an_export_that_opens_to_something_else_is_refused(server, tmp_path, secrets):
    sealer = ToySealer()
    b = _store(server, "b", sealer=sealer)
    b.put("kept", {"k": "v"})
    doc = {"schema": "homelabnext.secrets-export/1", "secrets": secrets}
    (tmp_path / "secrets.sealed").write_bytes(
        sealer.seal(json.dumps(doc).encode(), sealer.recipient())
    )
    manifest = build_manifest(tmp_path, "secrets", "json")
    with pytest.raises(ImportRefused):
        b.import_(tmp_path, manifest)
    assert b.list("") == ["kept"]


def test_an_export_of_another_file_is_refused(server, tmp_path):
    b = _store(server, "b")
    (tmp_path / "other").write_bytes(b"x")
    manifest = build_manifest(tmp_path, "secrets", "json")
    with pytest.raises(ImportRefused, match="one file"):
        b.import_(tmp_path, manifest)


def test_an_adapter_not_configured_portable_neither_exports_nor_imports(server, tmp_path):
    plain = _store(server, portable=False)
    assert "portable" not in plain.features
    for call in (
        lambda: plain.export(tmp_path, "json", recipient="x"),
        lambda: plain.import_(tmp_path, {}),
        plain.export_recipient,
    ):
        with pytest.raises(SecretsError, match="not configured"):
            call()
    assert server.requests == []


def test_a_portable_target_on_a_scratch_namespace_is_refused(server, monkeypatch):
    monkeypatch.setenv("HNX_ENDPOINT_SECRETS", server.url)
    monkeypatch.setenv("LAB_SECRETS_DEV_TOKEN", server.root)
    with pytest.raises(AdapterConfigError, match="scratch"):
        bao.make(portable=True)
    real = bao.make(portable=True, scratch=False, namespace="site")
    assert "portable" in real.features and real.disposable is False
    assert bao.make(portable=True, disposable=True).disposable is True
    assert bao.make().features == frozenset()


def _garble(server, matches, status, doc):
    real = server.handle

    def handle(method, path, query, token, body):
        if matches(method, path, query):
            return status, doc
        return real(method, path, query, token, body)

    server.handle = handle


def _is_list(method, path, query):
    return query.get("list") == "true"


def _is_metadata(method, path, query):
    return method == "GET" and "/metadata/" in path and not query


def _is_version(method, path, query):
    return "version" in query


def _is_config(method, path, query):
    return path.endswith("/config")


@pytest.mark.parametrize(
    ("which", "doc"),
    [
        (_is_list, None),
        (_is_list, []),
        (_is_list, {"data": {}}),
        (_is_metadata, None),
        (_is_metadata, {"data": None}),
        (_is_metadata, {"data": {"current_version": 2}}),
        (_is_metadata, {"data": {"current_version": 2, "versions": {}}}),
        (_is_version, None),
        (_is_version, {"data": {}}),
        (_is_version, {"data": {"data": None}}),
    ],
)
def test_a_reply_that_lacks_what_it_must_have_stops_the_export(server, tmp_path, which, doc):
    a = _store(server)
    _seed(a)
    _garble(server, which, 200, doc)
    with pytest.raises(bao.OpenBaoError):
        _exported(a, a, tmp_path)
    assert not list((tmp_path / "out").iterdir())


@pytest.mark.parametrize("status", [403, 404])
def test_a_folder_that_cannot_be_listed_is_not_an_empty_one(server, tmp_path, status):
    a = _store(server)
    _seed(a)
    _garble(server, lambda m, p, q: _is_list(m, p, q) and p.endswith("a/app/"), status, {})
    with pytest.raises(bao.OpenBaoError, match="'app/'"):
        _exported(a, a, tmp_path)


def test_a_config_without_its_keys_stops_the_import(server, tmp_path):
    a, b = _store(server, "a"), _store(server, "b")
    _seed(a)
    d, manifest = _exported(a, b, tmp_path)
    _garble(server, _is_config, 200, {"data": {}})
    with pytest.raises(bao.OpenBaoError, match="max_versions"):
        b.import_(d, manifest)
    assert b.list("") == []


def test_a_reply_over_the_cap_is_refused(server, tmp_path):
    a = _store(server)
    a.put("big", {"k": "x" * (1 << 20)})
    with pytest.raises(bao.OpenBaoError, match="ResponseTooLarge"):
        _exported(a, a, tmp_path)


@pytest.mark.parametrize("kind", ["data", "metadata", "destroy"])
def test_a_missing_right_is_found_before_the_first_change(server, tmp_path, kind):
    a, b = _store(server, "a"), _store(server, "b", allow_removal=True)
    a.put("p", {"k": "1"})
    a.put("p", {"k": "2"})
    server.destroyed[("secret", "a/p")] = {2}
    b.put("p", {"k": "old"})
    d, manifest = _exported(a, b, tmp_path)
    server.rights = lambda path: ["read"] if f"/{kind}/" in path else ["root"]
    with pytest.raises(ImportRefused, match=rf"may not .*/{kind}/b/p"):
        b.import_(d, manifest)
    assert b.get("p").data == {"k": "old"}


@pytest.mark.parametrize("at", ["destroy", "second write"])
def test_a_rewrite_that_stops_leaves_no_placeholder_and_is_finished_by_a_rerun(
    server, tmp_path, at
):
    a, b = _store(server, "a"), _store(server, "b")
    for i in range(3):
        a.put("p", {"k": f"v{i + 1}"})
    server.destroyed[("secret", "a/p")] = {3}
    d, manifest = _exported(a, b, tmp_path)
    real = server.handle

    def stop(method, path, query, token, body):
        if at == "destroy" and "/destroy/" in path:
            return 403, {}
        if at != "destroy" and method == "POST" and body.get("options") == {"cas": 1}:
            return 500, {}
        return real(method, path, query, token, body)

    server.handle = stop
    with pytest.raises(bao.OpenBaoError):
        b.import_(d, manifest)
    with pytest.raises(SecretNotFound):
        b.get("p")
    with pytest.raises(SecretNotFound):
        b.get("p", 1)
    server.handle = real
    b.import_(d, manifest)
    assert b.get("p", 2).data == {"k": "v2"}
    with pytest.raises(SecretNotFound):
        b.get("p")


def test_a_rewritten_path_keeps_its_own_settings(server, tmp_path):
    a, b = _store(server, "a"), _store(server, "b", allow_removal=True)
    _seed(a)
    b.put("app", {"k": "old"})
    own = {"custom_metadata": {"owner": "x"}, "max_versions": 7, "delete_version_after": "9h0m0s"}
    server.settings[("secret", "b/app")] = dict(own)
    b.import_(*_exported(a, b, tmp_path))
    assert server.settings[("secret", "b/app")] == own and b.get("app").data == {"k": "v"}


def test_a_path_that_keeps_fewer_versions_of_its_own_refuses(server, tmp_path):
    a, b = _store(server, "a"), _store(server, "b", allow_removal=True)
    _seed(a)
    b.put("app/db", {"k": "old"})
    server.settings[("secret", "b/app/db")] = {"max_versions": 1}
    with pytest.raises(ImportRefused, match="more versions than are kept"):
        b.import_(*_exported(a, b, tmp_path))
    assert b.get("app/db").data == {"k": "old"}


def test_an_import_into_a_store_in_use_removes_no_path_unless_allowed(server, tmp_path):
    a, b = _store(server, "a"), _store(server, "b")
    _seed(a)
    d, manifest = _exported(a, b, tmp_path)
    b.put("other", {"k": "stays"})
    with pytest.raises(ImportRefused, match=r"remove 1 thing.*'other'"):
        b.import_(d, manifest)
    assert b.list("") == ["other"]


def test_an_export_that_finds_no_secret_is_refused_unless_asked_for(server, tmp_path):
    a = _store(server, "mistyped")
    with pytest.raises(SecretsError, match=r"found no secret.*allow_empty_export"):
        _exported(a, a, tmp_path)
    assert not list((tmp_path / "out").iterdir())
    assert _exported(_store(server, "c", allow_empty_export=True), a, tmp_path, "ok")[1]


def test_a_history_over_the_bound_is_refused_both_ways(server, tmp_path):
    sealer = ToySealer()
    a = _store(server, "a", sealer=sealer)
    server.kv[("secret", "a/old")] = [{"k": "v"}] * 1001
    with pytest.raises(bao.OpenBaoError, match="keeps more than 1000 versions: set max_versions"):
        _exported(a, a, tmp_path)
    doc = {"schema": "homelabnext.secrets-export/1", "secrets": {"p": [None] * 1000 + [{"k": "v"}]}}
    hand = tmp_path / "hand"
    hand.mkdir()
    (hand / "secrets.sealed").write_bytes(sealer.seal(json.dumps(doc).encode(), sealer.recipient()))
    with pytest.raises(ImportRefused, match="over 1000 versions"):
        a.import_(hand, build_manifest(hand, "secrets", "json"))


def test_an_export_opens_with_the_real_age(server, tmp_path):
    require_tool("age")
    require_tool("age-keygen")
    key = tmp_path / "key.txt"
    subprocess.run(["age-keygen", "-o", str(key)], check=True, capture_output=True)
    a = bao.OpenBaoStore(server.url, lambda: server.root, namespace="a", portable=True)
    b = bao.OpenBaoStore(
        server.url, lambda: server.root, namespace="b", portable=True, identity_file=str(key)
    )
    _seed(a)
    d, manifest = _exported(a, b, tmp_path)
    assert VALUE.encode() not in (d / "secrets.sealed").read_bytes()
    b.import_(d, manifest)
    assert b.get("app/db", 1).data == {"password": VALUE}


def test_a_write_answered_by_a_page_is_not_a_write_that_happened(server, tmp_path):
    a, b = _store(server, "a"), _store(server, "b", allow_removal=True)
    _seed(a)
    b.put("gone", {"k": "v"})
    d, manifest = _exported(a, b, tmp_path)
    _garble(server, lambda m, p, q: m == "DELETE", 200, None)
    with pytest.raises(bao.OpenBaoError, match="without a JSON object"):
        b.import_(d, manifest)


def _outage(server, refused):
    """503 on every change from the second version's write on, for the requests ``refused`` names."""
    real = server.handle
    down = []

    def handle(method, path, query, token, body):
        if method == "POST" and body.get("options") == {"cas": 1}:
            down.append(True)
            return 503, {}
        if down and refused(method, path):
            return 503, {}
        return real(method, path, query, token, body)

    server.handle = handle
    return real


def _two_versions(server, tmp_path, **settings):
    a, b = _store(server, "a"), _store(server, "b", allow_removal=True)
    a.put("g", {"k": "new1"})
    a.put("g", {"k": "new2"})
    b.put("g", {"k": "old"})
    if settings:
        server.settings[("secret", "b/g")] = dict(settings)
    return b, _exported(a, b, tmp_path)


def test_a_cleanup_that_fails_too_says_the_path_is_not_to_be_used(server, tmp_path):
    b, export = _two_versions(server, tmp_path, max_versions=7)
    changes = []

    def refused(method, path):
        changes.append(path)
        return method in ("POST", "DELETE")

    _outage(server, refused)
    with pytest.raises(bao.OpenBaoError) as caught:
        b.import_(*export)
    text = str(caught.value)
    assert "'g'" in text and "partly written, do not use it" in text
    assert "run the import again" in text and '"max_versions": 7' in text


def test_a_failed_write_keeps_the_settings_for_the_rerun(server, tmp_path):
    own = {"max_versions": 7, "custom_metadata": {"owner": "x"}}
    b, export = _two_versions(server, tmp_path, **own)
    real = _outage(server, lambda m, p: False)
    with pytest.raises(bao.OpenBaoError, match=r"'g' stopped.*the path is absent; run"):
        b.import_(*export)
    with pytest.raises(SecretNotFound):
        b.get("g")
    assert server.settings[("secret", "b/g")] == own
    server.handle = real
    b.import_(*export)
    assert server.settings[("secret", "b/g")] == own and b.get("g").data == {"k": "new2"}


def test_settings_that_cannot_be_kept_are_printed(server, tmp_path):
    b, export = _two_versions(server, tmp_path, max_versions=7)
    _outage(server, lambda m, p: "/destroy/" in p)
    with pytest.raises(bao.OpenBaoError, match=r'absent and lacks its settings.*"max_versions": 7'):
        b.import_(*export)
    assert b.list("") == []


def test_a_soft_deleted_version_is_a_loss(server, tmp_path):
    a, b = _store(server, "a"), _store(server, "b")
    a.put("p", {"k": "1"})
    b.put("p", {"k": "1"})
    b.put("p", {"k": "still recoverable"})
    server.deleted[("secret", "b/p")] = {2}
    export = _exported(a, b, tmp_path)
    with pytest.raises(ImportRefused, match=r"would remove 1 thing.*'p'"):
        b.import_(*export)
    assert len(server.kv[("secret", "b/p")]) == 2


def test_a_long_history_with_few_versions_kept_moves(server, tmp_path):
    a, b = _store(server, "a"), _store(server, "b")
    server.kv[("secret", "a/p")] = [{"k": str(n)} for n in range(1, 1006)]
    server.settings[("secret", "a/p")] = {"oldest_version": 996}
    b.import_(*_exported(a, b, tmp_path))
    assert b.get("p", 1).data == {"k": "996"} and b.get("p").version == 10


def test_a_version_number_never_names_another_value_after_a_move(server, tmp_path):
    """Renumbered from 301 to 1, version 500 would be the old 800 without a word."""
    a, b = _store(server, "a"), _store(server, "b")
    server.kv[("secret", "a/p")] = [{"k": str(n)} for n in range(1, 1201)]
    server.settings[("secret", "a/p")] = {"oldest_version": 301}
    with pytest.raises(SecretsError, match=r"'p' keeps versions 301 to 1200.*max_versions"):
        _exported(a, b, tmp_path)
    server.settings[("secret", "a/p")] = {"oldest_version": 601}  # 600 kept: no number in both
    assert _exported(a, b, tmp_path, "again")


def test_nothing_is_removed_before_everything_is_written(server, tmp_path):
    a, b = _store(server, "a"), _store(server, "b", allow_removal=True)
    a.put("p", {"k": "1"})
    b.put("gone", {"k": "stays for now"})
    export = _exported(a, b, tmp_path)
    real = server.handle

    def handle(method, path, query, token, body):
        if method == "POST" and "/data/" in path:
            return 503, {}
        return real(method, path, query, token, body)

    server.handle = handle
    with pytest.raises(bao.OpenBaoError):
        b.import_(*export)
    assert b.get("gone").data == {"k": "stays for now"}


def test_a_sealed_export_is_still_held_to_the_destinations_ceiling(server, tmp_path):
    store = _store(server, export_ceiling="amber")
    _seed(store)
    store.list = lambda *a: pytest.fail("the store was read")
    with pytest.raises(
        ValueError, match="the export is red and the destination's ceiling is amber"
    ):
        _exported(store, store, tmp_path)

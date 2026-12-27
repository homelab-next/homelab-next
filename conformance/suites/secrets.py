# SPDX-License-Identifier: Apache-2.0
"""``secrets``: versioned secrets with leases - and no value ever in an error or a repr."""

from __future__ import annotations

import base64
import contextlib

from conformance.fakes.secret_store import (
    AliasingSecretStore,
    CachedLeaseSecretStore,
    ChainedLeakSecretStore,
    ClearExportSecretStore,
    ClearPathsSecretStore,
    CoercingVersionSecretStore,
    DeletesLatestOnlySecretStore,
    DoublingSecretStore,
    HalfSecretStore,
    KeepingSecretStore,
    LeakyErrorSecretStore,
    LeaseAliasingSecretStore,
    ListsDeletedSecretStore,
    LostSecretVersionStore,
    MemorySecretStore,
    NegativeTtlSecretStore,
    NegativeVersionSecretStore,
    NeverExpiringSecretStore,
    NonFiniteLeaseSecretStore,
    OlderVersionsClearSecretStore,
    PortableSecretStore,
    SelfSealingSecretStore,
    SlotlessSecretStore,
    TombstoneSecretStore,
    UnknownLeaseValidSecretStore,
    UnnamedRecipientSecretStore,
    VersionedGetAliasingSecretStore,
    VersionErrorLeaksSecretStore,
    VersionZeroIsLatestSecretStore,
)
from conformance.protocols.secrets import (
    InvalidPath,
    LeaseError,
    SecretNotFound,
)
from homelabnext.conform.core import Mutant, Suite
from homelabnext.modules.importcheck import ImportRefused

from . import _portable
from ._util import exc_text, expires, raises, uniq

SUITE = Suite(
    "secrets",
    "versioned key-value secrets with leases and redacted errors",
    "conformance.protocols.secrets:SecretStore",
    version="1.1.0",
)

VALUE = "s3cr3t-value-DO-NOT-LEAK"


def _path(s):
    return f"conf/{uniq('p')}"


@SUITE.check("put-get-roundtrip", "the stored mapping is read back unchanged")
def _(s):
    p = _path(s)
    s.put(p, {"user": "svc", "password": VALUE})
    assert dict(s.get(p).data) == {"user": "svc", "password": VALUE}


@SUITE.check("versions-increase-and-stay-readable", "every put is a new version; old ones remain")
def _(s):
    p = _path(s)
    v1 = s.put(p, {"k": "one"})
    v2 = s.put(p, {"k": "two"})
    assert (v1, v2) == (1, 2), f"versions {v1}, {v2}"
    assert dict(s.get(p).data) == {"k": "two"}, "latest is not the newest version"
    assert dict(s.get(p, version=1).data) == {"k": "one"}, "old version unreadable"


@SUITE.check(
    "missing-secret-raises",
    "an absent path or version raises SecretNotFound; versions are ints from 1 (0, -1, True, 1.0 "
    "and '2' name none)",
)
def _(s):
    p = _path(s)
    raises(lambda: s.get(p), "absent path", SecretNotFound)
    s.put(p, {"k": "one"})
    s.put(p, {"k": "two"})
    for v in (3, 9, 0, -1, -2):
        raises(lambda v=v: s.get(p, version=v), f"absent version {v}", SecretNotFound)
    # not an int: never coerced into one (True is 1, 1.9 truncates to 1, "2" parses to 2)
    for v in (True, False, 1.0, 1.9, "2", float("nan"), float("inf")):
        raises(lambda v=v: s.get(p, version=v), f"version {v!r}", SecretNotFound)


@SUITE.check(
    "delete-removes-all-versions",
    "after delete no version is readable and the path is not listed; deleting again raises",
)
def _(s):
    p = _path(s)
    s.put(p, {"k": "one"})
    s.put(p, {"k": "two"})
    s.delete(p)
    raises(lambda: s.get(p), "get after delete", SecretNotFound)
    for v in (1, 2):
        raises(lambda v=v: s.get(p, version=v), f"version {v} after delete", SecretNotFound)
    assert p not in list(s.list(p)), "a deleted path is still listed"
    raises(lambda: s.delete(p), "second delete", SecretNotFound)


@SUITE.check(
    "put-after-delete-starts-fresh",
    "writing a deleted path again starts a new history at version 1; no deleted version returns",
)
def _(s):
    p = _path(s)
    s.put(p, {"k": "one"})
    s.put(p, {"k": "two"})
    s.delete(p)
    assert s.put(p, {"k": "three"}) == 1, "a put after delete continued the deleted numbering"
    assert dict(s.get(p, version=1).data) == {"k": "three"}, "version 1 is the deleted secret"
    raises(lambda: s.get(p, version=2), "version 2 of the new history", SecretNotFound)


@SUITE.check(
    "list-omits-deleted-paths",
    "a deleted path is listed under no prefix: not its own, its parent's or the empty one",
)
def _(s):
    p = _path(s)
    s.put(p, {"k": "one"})
    s.delete(p)
    parent = p.rsplit("/", 1)[0] + "/"
    for prefix in (p, parent, ""):
        assert p not in list(s.list(prefix)), f"a deleted path is still listed under {prefix!r}"


@SUITE.check(
    "stored-data-is-a-copy",
    "changing the mapping given to put, or one get or lease returned, changes neither the secret "
    "nor what anyone else reads",
)
def _(s):
    p = _path(s)
    given = {"password": VALUE}
    s.put(p, given)
    given["password"] = "rewritten-by-caller"
    given["extra"] = "added-by-caller"
    got = s.get(p)
    assert dict(got.data) == {"password": VALUE}, "the caller's later change reached the store"
    with contextlib.suppress(TypeError):  # a read-only mapping is fine too
        got.data["password"] = "rewritten-through-get"  # type: ignore[index]
    assert dict(s.get(p).data) == {"password": VALUE}, "a returned mapping is the stored one"
    old = s.get(p, version=1)
    with contextlib.suppress(TypeError):
        old.data["password"] = "rewritten-through-a-version"  # type: ignore[index]
    assert dict(s.get(p).data) == {"password": VALUE}, "get(version=1) returned the stored one"
    # each lease holder has its own copy: one holder's change reaches neither the store nor the
    # next holder (a store caching one lease per path hands every holder the same object)
    first = s.lease(p, 300)
    with contextlib.suppress(TypeError):
        first.data["password"] = "rewritten-through-lease"  # type: ignore[index]
    second = s.lease(p, 300)
    assert dict(second.data) == {"password": VALUE}, "the next lease holder read another's change"
    assert dict(s.get(p).data) == {"password": VALUE}, "a lease's mapping is the stored one"


@SUITE.check("invalid-paths-rejected", "empty segments and '..' are refused")
def _(s):
    for bad in ("", "a//b", "../x", "a/../b", "/lead"):
        raises(lambda b=bad: s.put(b, {"k": "v"}), f"path {bad!r}", InvalidPath, ValueError)


@SUITE.check(
    "errors-never-contain-values",
    "no error - message, repr, attributes, cause chain or traceback - includes a secret value",
)
def _(s):
    text = []
    held = _path(s)  # a path that holds the value: its "no such version" errors must not echo it
    s.put(held, {"password": VALUE})
    for fn in (
        lambda: s.get(held, version=99),
        lambda: s.get(held, version=0),
        lambda: s.get(held, version=-1),
        lambda: s.put("../bad", {"password": VALUE}),
        lambda: s.put("", {"password": VALUE}),
        lambda: s.put("a//b", {"password": VALUE}),
        lambda: s.get(_path(s)),
        lambda: s.get("../" + _path(s)),
        lambda: s.lease(_path(s), 30),
    ):
        try:
            fn()
        except Exception as exc:
            text.append(exc_text(exc))
    assert text, "no error was raised at all"
    leaked = [t for t in text if VALUE in t]
    assert not leaked, "secret value appeared in an error (message, chain, attributes or traceback)"


@SUITE.check("repr-is-redacted", "repr/str of a returned secret hides the value")
def _(s):
    p = _path(s)
    s.put(p, {"password": VALUE})
    sec = s.get(p)
    assert VALUE not in repr(sec) and VALUE not in str(sec), f"value shown in {sec!r}"


@SUITE.check("list-returns-paths-only", "listing shows sorted paths and never values")
def _(s):
    base = f"conf/{uniq('l')}"
    for leaf in ("b", "a"):
        s.put(f"{base}/{leaf}", {"k": VALUE})
    got = list(s.list(base))
    assert got == [f"{base}/a", f"{base}/b"], f"got {got}"
    assert all(VALUE not in str(x) for x in got)


@SUITE.check(
    "lease-ttl-must-be-positive", "a zero, negative or non-finite (nan, inf) ttl is refused"
)
def _(s):
    p = _path(s)
    s.put(p, {"k": "v"})
    for ttl in (0, -5, -0.5, float("nan"), float("inf"), float("-inf")):
        raises(lambda t=ttl: s.lease(p, t), f"ttl {ttl}", LeaseError, ValueError)


@SUITE.check(
    "lease-expires",
    "a lease is invalid after its ttl (clock hook if offered, else real time; never skipped)",
)
def _(s):
    p = _path(s)
    s.put(p, {"k": "v"})
    lease = s.lease(p, 1)
    assert s.lease_valid(lease.id), "fresh lease not valid"
    assert expires(s, lambda: s.lease_valid(lease.id), 1), "lease still valid after its ttl"


@SUITE.check("unknown-lease-invalid", "a lease id the store never issued is not valid")
def _(s):
    p = _path(s)
    s.put(p, {"k": "v"})
    real = s.lease(p, 300)
    for ghost in (uniq("lease-ghost"), "", real.id + "x", "lease-0"):
        assert not s.lease_valid(ghost), f"never-issued lease id {ghost!r} reported valid"


@SUITE.check("revoke-ends-lease", "a revoked lease is invalid; revoking twice is harmless")
def _(s):
    p = _path(s)
    s.put(p, {"k": "v"})
    lease = s.lease(p, 300)
    s.revoke(lease.id)
    s.revoke(lease.id)
    assert not s.lease_valid(lease.id), "lease valid after revoke"


#: every value the portable checks write, but the ones ``_change`` adds after an export
_SEEDED = ("0ld-value-DO-NOT-LEAK", VALUE, "0ther-value-DO-NOT-LEAK")


def _seed(s):
    p, q = _path(s), _path(s)
    s.put(p, {"password": _SEEDED[0]})
    s.put(p, {"password": _SEEDED[1]})
    s.put(q, {"password": _SEEDED[2]})
    return p, q


def _held(s):
    """Every version of every secret; never shown in a message."""
    out = {}
    for path in s.list(""):
        latest = s.get(path).version
        for v in range(1, latest + 1):
            out[path, v] = dict(s.get(path, v).data)
    return out


def _change(s, made):
    p, q = made
    s.put(p, {"password": uniq("newer")})
    s.delete(q)  # a path the check wrote itself
    s.put(_path(s), {"k": "added"})


def _empty(s):
    return not s.list("")


_fill = _portable.register(SUITE, _seed, _held, _change, _empty)


@SUITE.check(
    "export-needs-a-named-recipient",
    "with no recipient, or something that is not one, the export is refused, nothing is written "
    "and the error does not quote what was given",
    requires=_portable.FEATURE,
    since=_portable.SINCE,
)
def _(s):
    _fill(s)
    fmt = s.export_formats[0]
    private = "AGE-SECRET-KEY-1" + "Q" * 58  # the shape of a private key, belonging to nobody
    for given in ({}, {"recipient": ""}, {"recipient": private}, {"recipient": "nobody"}):
        with _portable.tmp() as d:
            text = ""
            try:
                s.export(d, fmt, **given)
            except Exception as exc:
                text = exc_text(exc)
            assert text, "an export without a proper recipient was not refused"
            assert not list(d.iterdir()), "a refused export wrote something"
            quoted = private in text or any(v in text for v in _SEEDED)
            assert not quoted, "the error quotes a key or a value"


@SUITE.check(
    "export-opens-only-for-its-recipient",
    "an export for another store cannot be imported by the one that wrote it",
    requires=_portable.FEATURE,
    since=_portable.SINCE,
)
def _(s):
    made = _fill(s)
    with _portable.second(s, _empty) as other, _portable.tmp() as d:
        same = other.export_recipient() == s.export_recipient()
        assert not same, "not proved: both stores have one recipient"
        manifest = _portable.export(s, d, to=other)
        _change(s, made)
        before = _held(s)
        raises(lambda: s.import_(d, manifest), "an export sealed for another", ImportRefused)
        assert _held(s) == before, "a refused import changed the data"


@SUITE.check(
    "export-holds-no-clear-value",
    "no byte of an export or its manifest shows a path or a value of any version of any secret, "
    "as it is, in base64 or in hex",
    requires=_portable.FEATURE,
    since=_portable.SINCE,
)
def _(s):
    paths = _fill(s)
    with _portable.tmp() as d:
        manifest = _portable.export(s, d)
        written = [p.read_bytes() for p in d.rglob("*") if p.is_file()]
    written.append(repr(manifest).encode())
    forms = [
        form
        for raw in (v.encode() for v in (*_SEEDED, *paths))
        for form in (raw, base64.b64encode(raw).rstrip(b"="), raw.hex().encode())
    ]
    found = any(form in blob for form in forms for blob in written)
    assert not found, "a secret's value or path stands in clear in an export"


def make_fake():
    return PortableSecretStore()


MUTANTS = {
    "error-leaks-value": Mutant(
        LeakyErrorSecretStore,
        "errors-never-contain-values",
        "the invalid-path error echoes the submitted values",
    ),
    "error-cause-leaks-value": Mutant(
        ChainedLeakSecretStore,
        "errors-never-contain-values",
        "the invalid-path error is raised from an exception that carries the values",
    ),
    "version-error-leaks-value": Mutant(
        VersionErrorLeaksSecretStore,
        "errors-never-contain-values",
        "the no-such-version error of a path that holds a secret echoes the latest value",
    ),
    "version-zero-is-latest": Mutant(
        VersionZeroIsLatestSecretStore,
        "missing-secret-raises",
        "version 0 is read as no version, so it returns the latest",
    ),
    "negative-version-indexes-from-end": Mutant(
        NegativeVersionSecretStore,
        "missing-secret-raises",
        "a negative version reads an older version through Python negative indexing",
    ),
    "delete-drops-latest-only": Mutant(
        DeletesLatestOnlySecretStore,
        "delete-removes-all-versions",
        "delete removes the latest version and leaves the older ones readable",
    ),
    "stores-caller-mapping": Mutant(
        AliasingSecretStore,
        "stored-data-is-a-copy",
        "the caller's mapping is stored and returned by reference",
    ),
    "version-coerced": Mutant(
        CoercingVersionSecretStore,
        "missing-secret-raises",
        "the version is coerced with int(): True reads 1, 1.9 reads 1, '2' reads 2",
    ),
    "put-after-delete-revives-history": Mutant(
        TombstoneSecretStore,
        "put-after-delete-starts-fresh",
        "delete tombstones the path and a later put revives the deleted versions",
    ),
    "deleted-path-listed-under-parent": Mutant(
        ListsDeletedSecretStore,
        "list-omits-deleted-paths",
        "a deleted path is still listed under its parent prefix",
    ),
    "lease-shares-stored-mapping": Mutant(
        LeaseAliasingSecretStore,
        "stored-data-is-a-copy",
        "lease hands back the stored mapping, so changing lease.data rewrites the secret",
    ),
    "versioned-get-shares-stored-mapping": Mutant(
        VersionedGetAliasingSecretStore,
        "stored-data-is-a-copy",
        "get of an explicit version returns the stored mapping itself",
    ),
    "lease-cached-per-path": Mutant(
        CachedLeaseSecretStore,
        "stored-data-is-a-copy",
        "one cached lease per path is handed to every holder",
    ),
    "non-finite-lease-ttl-accepted": Mutant(
        NonFiniteLeaseSecretStore,
        "lease-ttl-must-be-positive",
        "a nan or inf lease ttl is accepted (the reference fake did this)",
    ),
    "lease-never-expires": Mutant(
        NeverExpiringSecretStore, "lease-expires", "lease_valid ignores the expiry time"
    ),
    "unknown-lease-valid": Mutant(
        UnknownLeaseValidSecretStore, "unknown-lease-invalid", "any unknown lease id is valid"
    ),
    "negative-ttl-accepted": Mutant(
        NegativeTtlSecretStore, "lease-ttl-must-be-positive", "only ttl == 0 is refused"
    ),
    "export-loses-versions": Mutant(
        LostSecretVersionStore,
        "import-restores-every-record",
        "only the latest version of each secret is exported",
        features=_portable.FEATURE,
    ),
    "import-doubles-versions": Mutant(
        DoublingSecretStore,
        "import-twice-adds-nothing",
        "an import appends the versions it already holds again",
        features=_portable.FEATURE,
    ),
    "export-in-clear": Mutant(
        ClearExportSecretStore,
        "export-holds-no-clear-value",
        "a readable copy is written beside the sealed file",
        features=_portable.FEATURE,
    ),
    "export-without-recipient": Mutant(
        UnnamedRecipientSecretStore,
        "export-needs-a-named-recipient",
        "with no recipient named the store seals for itself",
        features=_portable.FEATURE,
    ),
    "import-from-memory": Mutant(
        MemorySecretStore,
        "import-restores-into-a-second-store",
        "the export is never read back",
        features=_portable.FEATURE,
    ),
    "import-keeps-held-records": Mutant(
        KeepingSecretStore,
        "import-restores-every-record",
        "records already held win over the export's",
        features=_portable.FEATURE,
    ),
    "import-before-refusing": Mutant(
        HalfSecretStore,
        "import-refuses-a-changed-export",
        "data is written before the refusal",
        features=_portable.FEATURE,
    ),
    "import-ignores-the-slot": Mutant(
        SlotlessSecretStore,
        "import-refuses-another-slots-manifest",
        "another slot's export is taken",
        features=_portable.FEATURE,
    ),
    "export-seals-for-itself": Mutant(
        SelfSealingSecretStore,
        "export-opens-only-for-its-recipient",
        "whoever is named, only this store can open it",
        features=_portable.FEATURE,
    ),
    "export-shows-paths": Mutant(
        ClearPathsSecretStore,
        "export-holds-no-clear-value",
        "a readable list of the paths is written beside the sealed file",
        features=_portable.FEATURE,
    ),
    "export-shows-older-versions": Mutant(
        OlderVersionsClearSecretStore,
        "export-holds-no-clear-value",
        "older versions are written readable",
        features=_portable.FEATURE,
    ),
}

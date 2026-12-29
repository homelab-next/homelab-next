# SPDX-License-Identifier: Apache-2.0
"""The ``dns`` contract on a Technitium DNS Server (pinned: 15.4), stdlib HTTP.

``make(**config)`` returns a :class:`ApiZone` on the server's admin API, which is the
endpoint ``HNX_ENDPOINT_DNS`` names for this adapter (``http://<host>:5380``, not the port-53
service row: the zone contract is about records, and the API is how records are written).

* The admin signs in with ``/api/user/login`` once per target (the password is read from the
  variable ``password_env`` names when the target is built and again at the sign-in, never
  held), and every call after it carries the session token in a POST form, never in a URL.
* ``add``, ``lookup`` and ``remove`` are the zone API's own ``records/add``, ``records/get`` and
  ``records/delete``.  A CNAME is followed here (the API lists what is stored at a name); the
  hop limit and the loop check are the contract's.
* The suite's names live under one scratch zone (``zone``, default ``svc.example.internal``).
  The target creates it when the server has none and removes it again at ``close`` only when it
  created it; a zone that was already there, and every record in it, are left as found apart
  from what the suite itself added.

Findings (what the product does differently from the contract, handled here):

* An identical add is an error in the API (``record already exists``); the target answers it as
  an idempotent add, and a different ttl replaces the record (delete, then add).
* The API says "no records" for a name that does not exist and for a type that is missing at an
  existing name alike, so NXDOMAIN is "no record of any type at the name".
* The API keeps the case a record was first added with; names are compared case-insensitively
  here, as DNS does.
* A name that is not ASCII is held and listed in its ``xn--`` form, and an address in its short
  form; values are compared, looked up and exported that way.
* A second CNAME at a name is refused (``Record already exists``); the target replaces the record,
  as the contract's in-memory zone does.
* A ttl of 0 is taken by the server and not by the contract: an export of such a zone is refused,
  naming the record.

**Export and import** (ADR-0040 decision 6; feature ``portable``, off unless the target sets
``portable``) is the ``zone-file`` format: every enabled A, AAAA, CNAME and TXT record of
``zone``.

**An import removes every enabled A, AAAA, CNAME and TXT record of the zone that the export does
not hold.**  On a zone that is not ``disposable`` it is refused before the first change, naming
how many and the first of them, unless ``allow_removal`` is set.  An export that finds no record
is refused unless ``allow_empty_export`` is set.

To import, the user needs the zone's view, modify and delete rights (modify to add, delete to
take out or to change a ttl); a missing one is refused before the first change.  An export needs
view alone, on a zone that is there: the adapter creates a missing zone when it is built.

An export also needs ``export_ceiling``, the TLP ceiling of the place it is written to; this
adapter shows no labels, so only ``red`` lets one through.

Not carried, and left as they are by an import: records of other types (SOA, NS, MX,
SRV, DNSSEC and the rest) and disabled records; ``index.json`` counts them.  Not carried either:
comments, record expiry, zone options and access rules.  An import changes only the records that
differ.  It refuses, before changing anything, an export this server could not hold as it is: a
zone that holds a TXT record of several strings (``splitText``: the server's ``text`` joins them,
so neither a comparison nor a delete by text would be true), a name outside the zone, different ttls within one record set (the server keeps one ttl per set,
as RFC 2181 asks), a ttl above the zone's SOA expire, a clash with a record it must leave, or a
zone that is not a primary one.  The server's own source for TXT records and one ttl per set:
https://github.com/TechnitiumSoftware/DnsServer (``DnsServerCore/WebServiceZonesApi.cs``,
``Dns/Zones/AuthZone.cs``).  Checked against Technitium 15.4.0.  The dns suite's two-store
checks need two servers: two stores made for one zone of one server see each other.  It is not atomic: one a server error stops is finished by
running it again.  A zone the adapter created is kept after an import unless the store is
``disposable``.
"""

from __future__ import annotations

import ipaddress
import json
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from conformance.protocols.dns import (
    TYPES,
    ConflictingRecord,
    DnsError,
    Record,
    check_record,
    follow,
    norm,
)
from homelabnext._http import DEFAULT_MAX_BYTES, check_plaintext, read_bounded, safe_urlopen
from homelabnext._zone_file import parse_line, record_line
from homelabnext.modules.importcheck import ImportRefused, Limits, build_manifest

from ._env import env_secret, resolve
from ._portable import (
    canonical_json,
    empty_dest,
    guards,
    parsed,
    read_export,
    refuse_empty,
    refuse_removal,
)

__all__ = ["ApiZone", "make"]

_ONE_STRING = "enter it again as one string (a resolver joins them anyway)"

_RDATA = {"A": "ipAddress", "AAAA": "ipAddress", "CNAME": "cname", "TXT": "text"}
_ARG = {"A": "ipAddress", "AAAA": "ipAddress", "CNAME": "cname", "TXT": "text"}


_EXPORT_LIMITS = Limits(max_files=2, max_bytes=1 << 26, max_file_bytes=1 << 26)


def _ascii(name: str) -> str:
    """A name as the server holds and lists it: lower case, no dot, each label that is not ASCII
    in its ``xn--`` form."""
    labels = unicodedata.normalize("NFC", norm(name)).split(".")
    return ".".join(
        x if x.isascii() else "xn--" + x.encode("punycode").decode("ascii") for x in labels
    )


def _value(rtype: str, value: str) -> str:
    """The server's spelling of a value: an address in its short form, a name as :func:`_ascii`."""
    if rtype == "TXT":
        return value
    return _ascii(value) if rtype == "CNAME" else str(ipaddress.ip_address(value))


class ApiError(DnsError):
    """The server answered ``status: error`` (its own message, never a credential)."""


class ApiZone:
    """:class:`conformance.protocols.dns.DnsZone` on one Technitium primary zone."""

    features: frozenset[str] = frozenset()
    slot = "dns"
    export_formats: tuple[str, ...] = ("zone-file",)

    def __init__(
        self,
        base_url: str,
        *,
        user: str,
        password: Callable[[], str],
        zone: str = "svc.example.internal",
        timeout: float = 10.0,
        allow_plaintext: bool = False,
        max_bytes: int = 4 * DEFAULT_MAX_BYTES,
        portable: bool = False,
        disposable: bool = False,
        allow_removal: bool = False,
        allow_empty_export: bool = False,
        export_ceiling: str | None = None,
    ):
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must be an http(s) URL supplied by the caller")
        check_plaintext(base_url, credentials=True, allow_plaintext=allow_plaintext)
        self._base = base_url.rstrip("/")
        self._user = user
        self._password = password
        self.zone = norm(zone)
        self.timeout = timeout
        self.max_bytes = max_bytes
        self._token: str | None = None
        self._created = False
        guards(self, disposable, allow_removal, allow_empty_export, export_ceiling)
        self._portable = portable is True
        if self._portable:
            self.features = frozenset({"portable"})
        self._login()
        self._ensure_zone()

    def __repr__(self) -> str:
        return f"ApiZone(zone={self.zone!r})"

    # ------------------------------------------------------------------------------ the API
    def _call(self, path: str, **params: str) -> dict[str, Any]:
        form = {k: v for k, v in params.items() if v is not None}
        if self._token is not None:
            form["token"] = self._token
        req = urllib.request.Request(
            f"{self._base}/api/{path}",
            data=urllib.parse.urlencode(form).encode("ascii"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with safe_urlopen(req, timeout=self.timeout) as resp:
                raw = read_bounded(resp, self.max_bytes)
        except urllib.error.HTTPError as exc:
            raise ApiError(f"{path}: HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ApiError(f"{path}: {type(exc).__name__}") from None
        try:
            doc = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise ApiError(f"{path}: the answer is not JSON") from None
        if not isinstance(doc, dict):
            raise ApiError(f"{path}: the answer is not an object")
        if doc.get("status") != "ok":
            raise ApiError(str(doc.get("errorMessage") or f"{path}: status {doc.get('status')}"))
        return doc

    def _login(self) -> None:
        try:
            doc = self._call("user/login", user=self._user, **{"pass": self._password()})
        except ApiError:
            raise ApiError(
                "sign-in refused (the user or its password is not the server's)"
            ) from None
        if not doc.get("token"):
            raise ApiError("sign-in answered no session token")
        self._token = str(doc["token"])

    def _ensure_zone(self) -> None:
        zones = self._call("zones/list")["response"]["zones"]
        if any(norm(z["name"]) == self.zone for z in zones):
            return
        self._call("zones/create", zone=self.zone, type="Primary")
        self._created = True

    def close(self) -> None:
        try:
            if self._created:
                self._call("zones/delete", zone=self.zone)
                self._created = False
            if self._token is not None:
                self._call("user/logout")
        except DnsError:
            pass
        finally:
            self._token = None

    # ------------------------------------------------------------------------- the contract
    def _stored(self, name: str) -> list[Record]:
        doc = self._call("zones/records/get", domain=name, zone=self.zone)
        out = []
        for r in doc["response"].get("records", []):
            rtype = r.get("type")
            if rtype not in TYPES or norm(r.get("name", "")) != _ascii(name):
                continue
            value = _value(rtype, str(r["rData"][_RDATA[rtype]]))
            out.append(Record(norm(name), rtype, value, int(r["ttl"])))
        return out

    def add(self, name: str, rtype: str, value: str, ttl: int = 300) -> Record:
        rtype = check_record(rtype, value, ttl)
        key = norm(name)
        want = Record(key, rtype, value if rtype == "TXT" else norm(value), ttl)
        args = {
            "domain": name,
            "zone": self.zone,
            "type": rtype,
            "ttl": str(ttl),
            _ARG[rtype]: value,
        }
        try:
            self._call("zones/records/add", **args)
        except ApiError as exc:
            text = str(exc).lower()
            if "cname record cannot exist" in text or "cname record cannot exists" in text:
                raise ConflictingRecord(
                    f"{key}: a CNAME cannot coexist with other records"
                ) from None
            if "already exists" not in text:
                raise
            stored = _value(rtype, value)
            same = [r for r in self._stored(name) if (r.rtype, r.value) == (rtype, stored)]
            if same and same[0].ttl == ttl:
                return want
            # a name has one CNAME: the new target takes the old one's place
            self.remove(name, rtype, None if rtype == "CNAME" else value)
            self._call("zones/records/add", **args)
        return want

    def lookup(self, name: str, rtype: str) -> list[Record]:
        return follow(self._stored, name, rtype)

    def remove(self, name: str, rtype: str, value: str | None = None) -> int:
        rtype = rtype.upper()
        if rtype not in TYPES:
            return 0
        if value is not None and rtype != "TXT":
            try:
                value = _value(rtype, value)
            except ValueError:
                return 0  # not an address: no record has it
        doomed = [r for r in self._stored(name) if r.rtype == rtype and value in (None, r.value)]
        for r in doomed:
            self._call(
                "zones/records/delete",
                domain=name,
                zone=self.zone,
                type=rtype,
                **{_ARG[rtype]: r.value},
            )
        return len(doomed)

    # ------------------------------------------------------------------------ export and import
    def _need_portable(self) -> None:
        if not self._portable:
            raise DnsError("this adapter is not configured `portable`")

    def _all(self) -> list[dict[str, Any]]:
        """Every record of the zone as the server holds it (the API does not page this list)."""
        doc = self._call("zones/records/get", domain=self.zone, zone=self.zone, listZone="true")
        try:
            records = list(doc["response"]["records"])
            if not all({"name", "type", "ttl", "rData"} <= set(r) for r in records):
                records = []
        except (KeyError, TypeError):
            records = []
        if not any(r["type"] == "SOA" for r in records):  # every zone has one
            raise DnsError(
                f"zones/records/get: the listing of {self.zone!r} is not complete (no SOA)"
            )
        return records

    @staticmethod
    def _seen(raw: Mapping[str, Any]) -> bool:
        """Whether the contract shows this record: an enabled one of its four types."""
        return raw.get("type") in TYPES and not raw.get("disabled")

    @staticmethod
    def _split(raw: Mapping[str, Any]) -> bool:
        """A TXT record of several strings that are not the server's own cut at 255 bytes."""
        return raw.get("type") == "TXT" and bool(raw["rData"].get("splitText"))

    @staticmethod
    def _record(raw: Mapping[str, Any]) -> Record:
        rtype = raw["type"]
        value = _value(rtype, str(raw["rData"][_RDATA[rtype]]))
        return Record(norm(raw["name"]), rtype, value, int(raw["ttl"]))

    @staticmethod
    def _sorted(records: set[Record]) -> list[Record]:
        return sorted(records, key=lambda r: (r.name, r.rtype, r.value))

    def records(self) -> Sequence[Record]:
        self._need_portable()
        return tuple(self._sorted({self._record(r) for r in self._all() if self._seen(r)}))

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        self._need_portable()
        dest = empty_dest(self, dest, fmt)
        held: set[Record] = set()
        left: dict[str, int] = {}
        for raw in self._all():
            if not self._seen(raw):
                what = "disabled" if raw.get("disabled") else str(raw.get("type"))
                left[what] = left.get(what, 0) + 1
                continue
            record = self._record(raw)
            if self._split(raw):
                raise DnsError(
                    f"export: {record.name} is a TXT record of several strings, which this "
                    f"adapter cannot write back; {_ONE_STRING}"
                )
            try:
                check_record(record.rtype, record.value, record.ttl)
            except ValueError as exc:  # the server takes a ttl of 0; the contract does not
                raise DnsError(
                    f"export: {record.name} has a {record.rtype} record the contract cannot "
                    f"hold ({exc}); change it on the server"
                ) from None
            held.add(record)
        refuse_empty(self, bool(held), f"record in the zone {self.zone!r}", DnsError)
        lines = [record_line(r.name, r.rtype, r.value, r.ttl) for r in self._sorted(held)]
        (dest / "zone.db").write_bytes("".join(lines).encode("utf-8"))
        index = {"records": len(lines), "left_behind": left}
        (dest / "index.json").write_bytes(canonical_json(index))
        return build_manifest(dest, self.slot, fmt, _EXPORT_LIMITS)

    def _load(self, staged: Mapping[str, bytes]) -> set[Record]:
        body = staged["zone.db"].decode("utf-8")
        if body and not body.endswith("\n"):
            raise ValueError("zone.db ends in the middle of a line")
        lines = [line for line in body.split("\n") if line]
        held: dict[tuple[str, str, str], Record] = {}
        ttls: dict[tuple[str, str], int] = {}
        for line in lines:
            name, rtype, value, ttl = parse_line(line)
            check_record(rtype, value, ttl)
            record = Record(_ascii(name), rtype, _value(rtype, value), ttl)
            if record.name != self.zone and not record.name.endswith("." + self.zone):
                raise ImportRefused([f"{record.name!r} is not in the zone {self.zone!r}"])
            if ttls.setdefault((record.name, rtype), ttl) != ttl:
                raise ImportRefused(
                    [f"{record.name!r} has {rtype} records of different ttls: one set, one ttl"]
                )
            held[record.name, rtype, record.value] = record
        if len(held) != len(lines) or len(lines) != json.loads(staged["index.json"])["records"]:
            raise ValueError("a record is twice in the file, or the index counts others")
        cnames = [name for name, rtype, _ in held if rtype == "CNAME"]
        if any(sum(1 for key in held if key[0] == name) > 1 for name in cnames):
            raise ValueError("a CNAME beside other records")
        return set(held.values())

    def _refuse_what_would_not_fit(self, wanted: set[Record], present: list[dict]) -> None:
        zones = self._call("zones/list")["response"]["zones"]
        if any(norm(z["name"]) == self.zone and z.get("type") != "Primary" for z in zones):
            raise ImportRefused([f"{self.zone!r} is not a primary zone"])
        expire = [r["rData"].get("expire") for r in present if r.get("type") == "SOA"]
        if expire and expire[0] and any(r.ttl > int(expire[0]) for r in wanted):
            raise ImportRefused(["a ttl is above the zone's SOA expire"])
        for raw in present:
            if self._seen(raw) and self._split(raw):
                raise ImportRefused(
                    [f"{norm(raw['name'])!r} holds a TXT record of several strings; {_ONE_STRING}"]
                )
        kept: dict[str, list[dict[str, Any]]] = {}
        for raw in present:
            if not self._seen(raw):
                kept.setdefault(norm(raw["name"]), []).append(raw)
        for r in wanted:
            for raw in kept.get(r.name, []):
                if "CNAME" in (r.rtype, raw["type"]) or (
                    (raw.get("disabled") and raw["type"] == r.rtype)
                    and self._record(raw).value == r.value
                ):
                    raise ImportRefused(
                        [f"{r.name!r} holds a record that stays and clashes with the export"]
                    )

    def _refuse_missing_rights(self, delete: bool, add: bool) -> None:
        """Ask before the first change: the server checks the right before it looks at what was
        sent, so a delete of a record that is not there and an add with no value change nothing."""
        name = f"_hnx-rights-probe.{self.zone}"
        probes = (
            (delete, "delete", "records/delete", {"text": "hnx-rights-probe"}, "no such record"),
            (add, "modify", "records/add", {}, "'text' missing"),
        )
        for needed, right, path, args, allowed in probes:
            if not needed:
                continue
            try:
                self._call(f"zones/{path}", domain=name, zone=self.zone, type="TXT", **args)
            except ApiError as exc:
                if "access was denied" in str(exc).lower():
                    raise ImportRefused(
                        [f"the user may not {right} in {self.zone!r}; nothing was changed"]
                    ) from None
                if allowed not in str(exc).lower():
                    raise

    def import_(self, src: Path, manifest: Mapping[str, Any], limits: Limits | None = None) -> int:
        self._need_portable()
        staged = read_export(self, src, manifest, _EXPORT_LIMITS.tighten(limits))
        if set(staged) != {"index.json", "zone.db"}:
            raise ImportRefused(["a zone export is zone.db and index.json"])
        wanted = parsed("a zone's records", lambda: self._load(staged))
        present = self._all()
        self._refuse_what_would_not_fit(wanted, present)
        held = {self._record(r) for r in present if self._seen(r)}
        keep = {(r.name, r.rtype, r.value) for r in wanted}  # a new ttl removes nothing
        refuse_removal(
            self,
            [
                f"{r.name} {r.rtype} {r.value if r.rtype != 'TXT' else '(text)'}"
                for r in held
                if (r.name, r.rtype, r.value) not in keep
            ],
        )
        self._refuse_missing_rights(bool(held - wanted), bool(wanted - held))
        for r in self._sorted(held - wanted):  # first: a CNAME takes the place of another record
            self._call(
                "zones/records/delete",
                domain=r.name,
                zone=self.zone,
                type=r.rtype,
                **{_ARG[r.rtype]: r.value},
            )
        for r in self._sorted(wanted - held):
            self.add(r.name, r.rtype, r.value, r.ttl)
        if not self.disposable:
            self._created = False  # what was imported is not scratch: close() keeps the zone
        return len(manifest["files"])


def make(
    *,
    portable: bool = False,
    disposable: bool = False,
    allow_removal: bool = False,
    allow_empty_export: bool = False,
    export_ceiling: str | None = None,
    user: str = "admin",
    password_env: str,
    zone: str = "svc.example.internal",
    timeout: float = 10.0,
    allow_plaintext: bool = False,
    capability: str = "dns",
) -> ApiZone:
    """A target on the ``dns`` endpoint (the server's admin API), signing in as ``user`` with the
    password the variable ``password_env`` holds (read when the target is built, so a missing one
    fails at once, naming the variable, and again at the sign-in).  ``portable`` adds export and
    import; ``disposable`` says an import may wipe the zone (the conformance checks need it)."""
    password = env_secret(password_env)
    return ApiZone(
        resolve(capability, env_only=True, schemes=("http", "https")).url,
        user=user,
        password=password,
        zone=zone,
        timeout=timeout,
        allow_plaintext=allow_plaintext,
        portable=portable,
        disposable=disposable,
        allow_removal=allow_removal,
        allow_empty_export=allow_empty_export,
        export_ceiling=export_ceiling,
    )

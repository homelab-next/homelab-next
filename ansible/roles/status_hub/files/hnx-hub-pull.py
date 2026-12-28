#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: hub-pull
#   kind: tool
#   purpose: Pull each producer host's status file (for example the invariants runner's results document) over SSH to a restricted account whose forced command streams that one file read-only, and file it under the status root at the path the hub's own configuration names, so a poll-file source has something to read.
#   owner: platform
#   trigger: [role:status_hub, timer:status_hub/hnx-hub-pull]
#   inputs: "--config FILE: JSON {key_file, known_hosts, root, group, ssh?: PATH, ssh_keygen?: PATH, certificates?: {address, ca_file, approle_mount, role_id, secret_id_file, ssh_mount, sign_role}, entries: [{name, address, user, principal?: NAME, dest, ask?: NAME} or {name, address, user, principal?: NAME, bundle: {dir, modules}}]}; key_file is needed by the entries without a principal, certificates by those with one"
#   outputs: <root>/.pulls.json, per entry whether this run and any run before it succeeded (the role and the hub read it); one line per entry on stdout (name, ok and the size, or the error class); each document is written to <root>/<dest> (0640, group the collector's) by rename; nothing is written for a document that is not a JSON object; a bundle entry files each member <module>.<cadence>.json of a listed module under <root>/<dir>/ and no other name
#   installs_to: /usr/local/libexec/hnx-hub/hnx-hub-pull
#   exit:
#     "0": every entry pulled
#     "1": at least one entry failed (its previous file is left as it was)
#     "2": usage or configuration error
"""Pull per-host status files to the status hub (ADR-0049 decision 7, "The results transport").

The hub dials out; the producer never reaches the hub.  The producer's account accepts only a key
restricted to a forced command that prints one file, so the stream can name nothing: the hub files
what it receives at the ``dest`` ITS configuration gives for the host it connected to.  The client
sends no command, or with ``ask`` one word: which of the records that the forced command itself
lists (hnx-status-reader --record).  The host key is pinned (a known_hosts file the role writes, strict
checking), the key file is root's, and the stream is size-capped and must parse as a JSON object
before it replaces the previous file by rename.

An entry with a ``principal`` uses no standing key: the helper makes a key pair for this one pull, has
the secret store sign its public half for that principal (AppRole sign-in, one signing role), checks
what came back, and dials with that certificate alone.  The private half stays in a private temporary
folder and is deleted with it.  Every failure is one sentence in the report, and none of them falls
back to the standing key.
"""

from __future__ import annotations

import base64
import grp
import json
import os
import re
import secrets
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,62}\Z")
USER_RE = re.compile(r"\A[a-z_][a-z0-9_-]{0,31}\Z")
ADDRESS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9.:-]{0,252}\Z")
DEST_RE = re.compile(r"\A[a-z0-9][a-z0-9_.-]{0,62}(/[a-z0-9][a-z0-9_.-]{0,62}){0,3}\.json\Z")
MAX_BYTES = 4 * 1024 * 1024
#: the run's report, under the status root; no dest can name it (DEST_RE starts alphanumeric)
REPORT = ".pulls.json"
DIR_RE = re.compile(r"\A[a-z0-9][a-z0-9_.-]{0,62}(/[a-z0-9][a-z0-9_.-]{0,62}){0,2}\Z")
MODULE_RE = re.compile(r"\A[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
#: a verdict file of one module and cadence: <module>.<cadence>.json
MEMBER_RE = re.compile(
    r"\A([a-z][a-z0-9]*(?:-[a-z0-9]+)*)\.([a-z][a-z0-9]*(?:-[a-z0-9]+)*)\.json\Z"
)


def dest_path(root: str, dest: str) -> str:
    """``dest`` under ``root``, refusing anything that is not a plain relative path inside it."""
    if not DEST_RE.match(dest) or any(p in (".", "..") for p in dest.split("/")):
        raise ValueError("dest is not a plain relative .json path")
    root_real = os.path.realpath(root)
    path = os.path.realpath(os.path.join(root_real, dest))
    if os.path.commonpath([root_real, path]) != root_real or path == root_real:
        raise ValueError("dest escapes the status root")
    return path


PRINCIPAL_RE = re.compile(r"\Ahnx-pull-[a-z0-9_.-]{1,23}\Z")
MOUNT_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?\Z")
STORE_TIMEOUT = 10.0
#: the whole of one request: a socket timeout alone never ends an answer that drips
STORE_DEADLINE = 20.0
#: the most the run's report holds; the hub's reading takes no more (status collectors)
MAX_REPORT = 1024 * 1024
#: OpenSSH's name of the certificate type (it reads like an address, so it is built)
CERT_TYPE = "ssh-ed25519-cert-v01" + "@" + "openssh.com"
STORE_MAX = 64 * 1024


class CertError(Exception):
    """Why a pull with a certificate could not be made: one sentence of this file's own words."""


class StoreDown(CertError):
    """The store does not answer: the run's other pulls need not wait for it again."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: urllib would replay the store token to any Location."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def store_post(store: dict, path: str, body: dict, token: str | None, refused: str) -> dict:
    """One write to the store. ``refused`` is the sentence for a 403, and for any 4xx at sign-in."""
    req = urllib.request.Request(
        store["address"].rstrip("/") + path, data=json.dumps(body).encode(), method="POST"
    )
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("X-Vault-Token", token)
    answer: list = []

    def ask() -> None:
        try:
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(
                    context=ssl.create_default_context(cafile=store["ca_file"])
                ),
                _NoRedirect(),
            )
            with opener.open(req, timeout=STORE_TIMEOUT) as resp:
                answer.append((resp.read(STORE_MAX), None))
        except Exception as exc:  # raised again below, in the run's own thread
            answer.append((b"", exc))

    worker = threading.Thread(target=ask, daemon=True)  # left behind when it runs out of time
    worker.start()
    worker.join(STORE_DEADLINE)
    if not answer:
        raise StoreDown(
            f"the secret store did not answer in full within {STORE_DEADLINE:g} s, "
            "so no certificate was signed"
        )
    try:
        data, failure = answer[0]
        if failure:
            raise failure
        got = json.loads(data.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code >= 500:
            raise StoreDown(
                f"the secret store is sealed or down (HTTP {exc.code}), so no certificate was signed"
            ) from None
        if token and exc.code != 403:
            refused = "the secret store refused the signing request"
        raise CertError(f"{refused} (HTTP {exc.code})") from None
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise StoreDown(
            f"the secret store is down or cannot be reached ({type(reason).__name__}), "
            "so no certificate was signed"
        ) from None
    except ValueError:
        raise CertError("the secret store's answer is not JSON") from None
    if not isinstance(got, dict):
        raise CertError("the secret store's answer is not an object")
    return got


def _string(blob: bytes, at: int) -> tuple[bytes, int]:
    (n,) = struct.unpack_from(">I", blob, at)
    if at + 4 + n > len(blob):
        raise ValueError("cut short")
    return blob[at + 4 : at + 4 + n], at + 4 + n


def read_certificate(line: str) -> dict:
    """The fields of an ssh-ed25519 certificate this helper judges (OpenSSH PROTOCOL.certkeys)."""
    kind, data = line.split()[:2]
    blob = base64.b64decode(data, validate=True)
    name, at = _string(blob, 0)
    if kind != CERT_TYPE or name != kind.encode():
        raise ValueError("not an ed25519 certificate")
    _nonce, at = _string(blob, at)
    public, at = _string(blob, at)
    _serial, cert_type = struct.unpack_from(">QI", blob, at)
    _key_id, at = _string(blob, at + 12)
    packed, at = _string(blob, at)
    _after, before = struct.unpack_from(">QQ", blob, at)
    principals, i = [], 0
    while i < len(packed):
        one, i = _string(packed, i)
        principals.append(one.decode("utf-8", "replace"))
    return {"public": public, "type": cert_type, "principals": principals, "before": before}


def when(seconds: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(min(seconds, 2**38)))


def certificate(cfg: dict, principal: str, folder: str, now) -> tuple[str, dict]:
    """A new key pair in ``folder`` and the store's certificate for it beside it, checked:
    ``(key path, certificate fields)``."""
    store = cfg["certificates"]
    key = os.path.join(folder, "key")
    keygen = cfg.get("ssh_keygen") or "/usr/bin/ssh-keygen"
    made = subprocess.run(
        [keygen, "-q", "-t", "ed25519", "-N", "", "-C", "hnx-hub-pull", "-f", key],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if made.returncode != 0:
        raise CertError("the hub could not make a key pair for the pull")
    with open(key + ".pub", encoding="ascii") as fh:
        public = fh.read().strip()
    try:
        with open(store["secret_id_file"], encoding="utf-8") as fh:
            secret_id = fh.read().strip()
    except OSError:
        raise CertError("the hub cannot read its sign-in file for the secret store") from None
    got = store_post(
        store,
        f"/v1/auth/{store['approle_mount']}/login",
        {"role_id": store["role_id"], "secret_id": secret_id},
        None,
        "the secret store refused the hub's sign-in",
    )
    token = (got.get("auth") or {}).get("client_token")
    if not isinstance(token, str) or not token:
        raise CertError("the secret store's sign-in returned no token")
    got = store_post(
        store,
        f"/v1/{store['ssh_mount']}/sign/{store['sign_role']}",
        {"public_key": public, "valid_principals": principal, "cert_type": "user"},
        token,
        f"the hub has no right to sign with the role {store['sign_role']} in the secret store",
    )
    line = str((got.get("data") or {}).get("signed_key") or "").strip()
    try:
        cert = read_certificate(line)
        blob = base64.b64decode(public.split()[1])
        ours = _string(blob, _string(blob, 0)[1])[0]
    except (ValueError, IndexError, struct.error):
        raise CertError("the secret store's answer holds no certificate") from None
    if cert["type"] != 1 or cert["public"] != ours:
        raise CertError("the secret store's answer is not a user certificate for this pull's key")
    if cert["principals"] != [principal]:
        raise CertError(
            f"the secret store signed a certificate for another principal than {principal}; "
            "it was not used"
        )
    if cert["before"] <= now():
        raise CertError(
            f"the certificate expired at {when(cert['before'])} by this hub's clock: the store's "
            "clock and the hub's differ"
        )
    with open(key + "-cert.pub", "w", encoding="ascii") as fh:
        fh.write(line + "\n")
    return key, cert


def ssh_argv(cfg: dict, entry: dict, key: str | None = None) -> list[str]:
    return [
        cfg.get("ssh") or "/usr/bin/ssh",
        "-F", "none",
        "-i", key or cfg["key_file"],
        *(["-o", f"CertificateFile={key}-cert.pub", "-o", "IdentityAgent=none"] if key else []),
        "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={cfg['known_hosts']}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "UpdateHostKeys=no",
        "-o", "ConnectTimeout=10",
        "-o", "ServerAliveInterval=10",
        "-o", "ServerAliveCountMax=2",
        "-o", "ForwardAgent=no",
        "-o", "ClearAllForwardings=yes",
        "-T",
        "-l", entry["user"],
        "--",
        entry["address"],
        *([entry["ask"]] if "ask" in entry else []),
    ]  # fmt: skip


def dial(argv: list[str], timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False
    )


def fetch_with_certificate(cfg: dict, entry: dict, timeout: float, now) -> bytes:
    principal = entry["principal"]
    with tempfile.TemporaryDirectory(prefix="hnx-pull-") as folder:
        key, cert = certificate(cfg, principal, folder, now)
        try:
            proc = dial(ssh_argv(cfg, entry, key), timeout)
        except subprocess.TimeoutExpired:
            raise CertError("the producer did not answer in time") from None
    if proc.returncode == 0:
        return proc.stdout
    if proc.returncode == 255 and b"Permission denied" in proc.stderr:
        # sshd tells a client no reason, so the causes it has are named together
        raise CertError(
            f"the producer refused the certificate for {principal} (valid until "
            f"{when(cert['before'])} by this hub's clock): it has expired by that host's clock, the "
            "account there lists another principal, or the host does not trust the authority; its "
            "sshd log says which"
        )
    if proc.returncode == 255:
        raise CertError("the producer could not be reached (ssh exited 255)")
    raise CertError(f"the producer's forced command exited {proc.returncode}")


def fetch(cfg: dict, entry: dict, timeout: float = 60.0, now=time.time) -> bytes:
    """The stream the forced command prints, capped and checked."""
    if "principal" in entry:
        data = fetch_with_certificate(cfg, entry, timeout, now)
    else:
        proc = dial(ssh_argv(cfg, entry), timeout)
        if proc.returncode != 0:
            raise ConnectionError(f"ssh exited {proc.returncode}")
        data = proc.stdout
    if len(data) > MAX_BYTES:
        raise ValueError("the stream is larger than the cap")
    doc = json.loads(data.decode("utf-8", "strict"))
    if not isinstance(doc, dict) or not doc:
        raise ValueError("the stream is not a JSON object")
    return data


def bundle_members(entry: dict, data: bytes) -> dict[str, bytes]:
    """The members of a bundle stream ``{"files": {"<module>.<cadence>.json": {...}}}`` this entry's
    configuration admits: a name the stream supplies is filed only when it is one of the listed
    modules' verdict files, and its document is a JSON object; every other member is dropped."""
    doc = json.loads(data.decode("utf-8", "strict"))
    files = doc.get("files") if isinstance(doc, dict) else None
    if not isinstance(files, dict):
        raise ValueError("the stream is not a bundle ({files: {...}})")
    allowed = set(entry["bundle"]["modules"])
    out: dict[str, bytes] = {}
    for name, member in files.items():
        m = MEMBER_RE.match(name) if isinstance(name, str) else None
        if m and m.group(1) in allowed and isinstance(member, dict) and member:
            out[name] = (json.dumps(member, indent=2, sort_keys=True) + "\n").encode()
    return out


def write_atomic(path: str, data: bytes, group: str | None) -> None:
    """The document by rename at mode 0640, group the collector's: a reader never sees half a file."""
    directory = os.path.dirname(path)
    gid = grp.getgrnam(group).gr_gid if group else -1
    if not os.path.isdir(
        directory
    ):  # a new dest's directory: the collector's group may traverse it
        os.makedirs(directory, mode=0o750)
        os.chown(directory, -1, gid)
    tmp = os.path.join(directory, f".pull-{secrets.token_hex(8)}")
    # created owner-only; widened to the collector's group only once it is that group's (as role last_run does)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            if gid != -1:
                os.fchown(fh.fileno(), -1, gid)
            os.fchmod(fh.fileno(), 0o640)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def filed(root: str, entry: dict) -> bool:
    """Whether a document of this entry is on disk: nothing is written for a failed pull, so it
    is the proof that the producer answered before there was a report to say so."""
    if "dest" in entry:
        return os.path.isfile(dest_path(root, entry["dest"]))
    try:
        names = os.listdir(os.path.join(root, entry["bundle"]["dir"]))
    except OSError:
        return False
    found = (MEMBER_RE.match(n) for n in names)
    return any(m and m.group(1) in entry["bundle"]["modules"] for m in found)


def previous_report(root: str) -> dict:
    try:
        with open(os.path.join(root, REPORT), encoding="utf-8") as fh:
            entries = json.load(fh)["entries"]
        return entries if isinstance(entries, dict) else {}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def report_entry(root: str, entry: dict, error: str | None, before: object) -> dict:
    """One entry of the report: ``ok_once`` stays true from the first success on."""
    once = isinstance(before, dict) and before.get("ok_once") is True
    out = {"ok": error is None, "ok_once": error is None or once or filed(root, entry)}
    if error:
        out["error"] = error
    if "principal" in entry:
        # the hub's reading says "could not measure" while such a pull fails (status collectors)
        out["certificate"] = entry["principal"]
    out.update({k: entry[k] for k in ("dest", "bundle") if k in entry})
    return out


def report_body(report: dict) -> bytes:
    """The report within MAX_REPORT: sentences are cut first; one still too large says only that
    it overflowed, which the hub reads as not measured."""
    run = secrets.token_hex(8)  # tells this run's report from the last one's
    body = json.dumps({"run": run, "entries": report}, sort_keys=True).encode()
    if len(body) > MAX_REPORT:
        short = {
            k: {**v, "error": v["error"][:80]} if "error" in v else v for k, v in report.items()
        }
        body = json.dumps({"run": run, "entries": short}, sort_keys=True).encode()
    if len(body) > MAX_REPORT:
        body = json.dumps({"run": run, "overflow": True, "entries": {}}).encode()
    return body


def load_config(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    entries = cfg["entries"]
    assert isinstance(entries, list) and entries
    assert all(isinstance(e, dict) for e in entries)
    standing = any("principal" not in e for e in entries)
    for key in ("known_hosts", "root", *(["key_file"] if standing else [])):
        assert isinstance(cfg[key], str) and cfg[key].startswith("/")
    if any("principal" in e for e in entries):
        store = cfg["certificates"]
        assert str(store["address"]).startswith("https://")
        assert store["ca_file"] is None or str(store["ca_file"]).startswith("/")
        assert str(store["secret_id_file"]).startswith("/")
        assert isinstance(store["role_id"], str) and store["role_id"]
        for key in ("approle_mount", "ssh_mount", "sign_role"):
            assert MOUNT_RE.match(store[key])
    assert cfg.get("ssh_keygen") is None or str(cfg["ssh_keygen"]).startswith("/")
    assert cfg.get("group") is None or NAME_RE.match(cfg["group"])
    assert cfg.get("ssh") is None or str(cfg["ssh"]).startswith("/")
    names = set()
    for e in entries:
        assert NAME_RE.match(e["name"]) and e["name"] not in names
        names.add(e["name"])
        assert USER_RE.match(e["user"]) and ADDRESS_RE.match(e["address"])
        assert ("dest" in e) != ("bundle" in e)
        assert "ask" not in e or ("dest" in e and NAME_RE.match(e["ask"]))
        if "principal" in e:
            assert PRINCIPAL_RE.match(e["principal"])
        if "bundle" in e:
            b = e["bundle"]
            assert isinstance(b, dict) and set(b) == {"dir", "modules"} and DIR_RE.match(b["dir"])
            assert isinstance(b["modules"], list) and b["modules"]
            assert all(isinstance(m, str) and MODULE_RE.match(m) for m in b["modules"])
            dest_path(cfg["root"], b["dir"] + "/x.y.json")
        else:
            dest_path(cfg["root"], e["dest"])
    return cfg


def main(argv: list[str], now=time.time) -> int:
    if len(argv) != 3 or argv[1] != "--config":
        print("usage: hnx-hub-pull --config FILE", file=sys.stderr)
        return 2
    try:
        cfg = load_config(argv[2])
    except (OSError, ValueError, KeyError, AssertionError, TypeError):
        print("hnx-hub-pull: unreadable configuration", file=sys.stderr)
        return 2
    failed = 0
    before = previous_report(cfg["root"])
    report = {}
    down = None  # the store's sentence once it has not answered in this run
    for e in cfg["entries"]:
        error = None
        try:
            if down and "principal" in e:
                raise StoreDown(down)
            data = fetch(cfg, e, now=now)
            if "bundle" in e:
                members = bundle_members(e, data)
                for fname, body in members.items():
                    path = dest_path(cfg["root"], f"{e['bundle']['dir']}/{fname}")
                    write_atomic(path, body, cfg.get("group"))
                print(f"{e['name']}: ok ({len(members)} file(s), {len(data)} bytes)")
            else:
                write_atomic(dest_path(cfg["root"], e["dest"]), data, cfg.get("group"))
                print(f"{e['name']}: ok ({len(data)} bytes)")
        except Exception as exc:  # one entry never blocks the others; the class, never the content
            failed += 1
            error = f"{type(exc).__name__}: {str(exc)[:80]}"
            if isinstance(exc, CertError):
                error = str(exc)
                down = error if isinstance(exc, StoreDown) else down
            print(f"{e['name']}: failed ({error})")
        report[e["name"]] = report_entry(cfg["root"], e, error, before.get(e["name"]))
    try:
        write_atomic(os.path.join(cfg["root"], REPORT), report_body(report), cfg.get("group"))
    except (OSError, KeyError) as exc:
        print(f"hnx-hub-pull: report not written ({type(exc).__name__})", file=sys.stderr)
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

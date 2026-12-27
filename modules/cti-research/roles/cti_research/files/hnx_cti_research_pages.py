#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: cti-research-pages
#   kind: job
#   purpose: Fetch the pages a research report cites, with no credentials and no reach to private addresses, and keep each page's text with its sha256.
#   owner: operator
#   trigger: [role:cti_research]
#   inputs: the lists the research driver writes (<pages root>/<lane>/in/<run_id>.json), the public pages they name
#   outputs: <pages root>/<lane>/got/<run_id>/<n>.txt and <pages root>/<lane>/got/<run_id>.json, log lines (counts and ids only)
#   installs_to: /usr/local/libexec/homelabnext/hnx-cti-research-pages
#   exit:
#     "0": every waiting list was read (a page that could not be read is a status in its manifest)
#     "1": a list could not be read or its pages could not be written
#     "2": bad arguments
"""The page reader of module cti-research (modules/cti-research/README.md).

It opens hostile web pages, so it holds nothing: no credentials, its own user, and it connects only
to addresses it has resolved and found to be global. It runs no script and keeps no cookie.

Stdlib only (Python 3.11+): it runs by the guest's system interpreter.
"""

from __future__ import annotations

import argparse
import codecs
import contextlib
import hashlib
import http.client
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse
import zlib
from datetime import UTC, datetime
from html.parser import HTMLParser

LIST_SCHEMA = "hnx-cti-research-pages-list/1"
MANIFEST_SCHEMA = "hnx-cti-research-pages/1"
OK, HTTP_ERROR, BLOCKED, TOO_LARGE = "ok", "http-error", "blocked", "too-large"
NOT_TEXT, EMPTY, REFUSED = "not-text", "empty", "refused-address"
USER_AGENT = "page-reader/1.0 (automated fetch of cited pages)"
MAX_BYTES = 5 << 20
# the matcher holds every page of a report in memory
MAX_TEXT = 200_000
# less text than this is a consent wall or a page a script would have to build
MIN_TEXT = 200
# a short page that says this is a door, not the page: answered with 200 by some sites
WALL_TEXT = 3000
WALL_RE = re.compile(
    r"(?i)automated (?:scraping|access|requests)|verify (?:that )?you are (?:a )?human|are you a robot"
    r"|unusual traffic|enable javascript (?:and cookies )?to (?:continue|view)|access denied"
    r"|checking your browser|complete the captcha|please enable (?:js|javascript|cookies)"
)
MAX_REDIRECTS = 5
PAGE_TIMEOUT_S = 30
RUN_TIMEOUT_S = 1800
HOST_PAUSE_S = 2.0
MAX_PAGES = 1000
MAX_LIST = 8 << 20
LIST_TRIES = 3
CHARSET_RE = re.compile(r"[A-Za-z0-9._:-]{1,40}")
CODEC_RE = re.compile(
    r"utf-8|utf-16(?:-[bl]e)?|ascii|iso8859-\d+|cp\d+|koi8-[rtu]|gb2312|gbk|gb18030|big5|big5hkscs"
    r"|shift_jis|euc_jp|euc_kr|iso2022_jp|mac-roman|tis-620"
)
PORTS = (80, 443)
TEXT_TYPES = ("text/html", "application/xhtml+xml", "text/plain")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
# IPv6 prefixes that carry an IPv4 address: the address inside could be a private one
NAT64 = ("64:ff9b::/96", "64:ff9b:1::/48")  # scrub-allow: the public translation prefixes
EMBEDDING = tuple(map(ipaddress.ip_network, (*NAT64, "::/96")))
# a form is no furniture: some sites put the whole page in one
SKIP = frozenset(
    ("script", "style", "nav", "footer", "header", "aside", "noscript", "template", "svg",
     "iframe", "button", "select", "textarea")
)  # fmt: skip
# the publisher's own summary of the page; reports quote it, and it often stands nowhere else on it
SUMMARY = frozenset(("description", "og:title", "og:description"))
HEADINGS = frozenset(("h1", "h2", "h3"))  # an article's own heading often stands in a header
BLOCK = frozenset(
    ("p", "div", "br", "li", "ul", "ol", "tr", "table", "h1", "h2", "h3", "h4", "h5", "h6",
     "section", "article", "main", "blockquote", "pre", "dt", "dd", "figcaption", "hr", "body",
     "title", "form")
)  # fmt: skip


class Refused(Exception):
    """A page that is not fetched or not kept: its status and a short reason."""

    def __init__(self, status: str, why: str):
        super().__init__(why)
        self.status, self.why = status, why


def global_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if ip.version == 6:
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if inner is not None:
            return global_address(str(inner))
        if any(ip in n for n in EMBEDDING):
            return False
    return ip.is_global and not ip.is_multicast


def _resolve(host: str, port: int) -> list[str]:
    return [a[4][0] for a in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


class _Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skipped: dict[str, int] = {}
        self.heading = ""
        self.summary: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in HEADINGS:
            self.heading = tag
        if tag == "meta":
            self.keep_summary(dict(attrs))
        if tag in SKIP:
            self.skipped[tag] = self.skipped.get(tag, 0) + 1
        elif tag in BLOCK:
            self.parts.append("\0")

    def keep_summary(self, named: dict) -> None:
        said = " ".join((named.get("content") or "").split())
        what = {str(named.get(k) or "").lower() for k in ("name", "property")}
        if said and what & SUMMARY and len(self.summary) < 9 and said not in self.summary:
            self.summary.append(said)

    def handle_startendtag(self, tag, attrs):
        if tag == "meta":
            self.keep_summary(dict(attrs))
        if tag in BLOCK:
            self.parts.append("\0")

    def handle_endtag(self, tag):
        if tag == self.heading:
            self.heading = ""
        if self.skipped.get(tag):
            self.skipped[tag] -= 1
        elif tag in BLOCK:
            self.parts.append("\0")

    def handle_data(self, data):
        inside = {tag for tag, n in self.skipped.items() if n}
        if not inside or (self.heading and inside == {"header"}):
            self.parts.append(data)


def tidy(blocks) -> str:
    """One line per block, its white space made single spaces."""
    lines = (" ".join(b.split()) for b in blocks)
    return "\n".join(x for x in lines if x)


def html_text(html: str) -> tuple[str, str]:
    """(the publisher's summary, the page's text)."""
    parser = _Text()
    parser.feed(html)
    parser.close()
    return tidy(parser.summary), tidy("".join(parser.parts).split("\0"))


def decode(body: bytes, charset: str) -> str:
    """The page's text. A page names its own codec: only those of ordinary pages are used, since
    some others need a time that grows with the square of the text."""
    if not charset:
        found = re.search(rb"""<meta[^>]+charset=["']?([\w-]+)""", body[:4096], re.IGNORECASE)
        charset = found.group(1).decode("ascii") if found else "utf-8"
    try:
        name = codecs.lookup(charset).name if CHARSET_RE.fullmatch(charset) else ""
    except LookupError:
        name = ""
    return body.decode(name if CODEC_RE.fullmatch(name) else "utf-8", "replace")


@contextlib.contextmanager
def limited(seconds: float):
    """Ends the work inside after this time, also a slow parse of a page made to be slow."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(_signal, _frame):
        raise Refused(HTTP_ERROR, "page time limit")

    before = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, max(seconds, 0.001))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)


class Reader:
    """Fetches one address at a time. ``resolve``, ``allowed`` and ``ports`` exist for the tests."""

    def __init__(
        self,
        refuse_domains=(),
        refuse_networks=(),
        resolve=_resolve,
        allowed=global_address,
        ports=PORTS,
        page_timeout=PAGE_TIMEOUT_S,
        pause=HOST_PAUSE_S,
        max_bytes=MAX_BYTES,
    ):
        self.refuse_domains = [str(d).strip(".").lower() for d in refuse_domains]
        self.refuse_networks = [ipaddress.ip_network(n, strict=False) for n in refuse_networks]
        self.resolve, self.allowed, self.ports = resolve, allowed, ports
        self.page_timeout, self.pause, self.max_bytes = page_timeout, pause, max_bytes
        self.seen: dict[str, float] = {}

    def check(self, url: str) -> tuple[str, str, int, str, str]:
        """(scheme, host, port, request path, address to connect to), or Refused."""
        try:
            parts = urllib.parse.urlsplit(url)
            host = (parts.hostname or "").rstrip(".")
            port = parts.port or (443 if parts.scheme == "https" else 80)
            host.encode("idna")
        except (ValueError, UnicodeError) as e:
            raise Refused(REFUSED, "not an address") from e
        if parts.scheme not in ("http", "https") or not host or parts.username is not None:
            raise Refused(REFUSED, "not a plain http(s) address")
        if port not in self.ports:
            raise Refused(REFUSED, "port not allowed")
        if any(d and (host == d or host.endswith("." + d)) for d in self.refuse_domains):
            raise Refused(REFUSED, "a refused domain")
        try:
            addresses = self.resolve(host, port)
        except (OSError, UnicodeError) as e:
            raise Refused(HTTP_ERROR, "the name does not resolve") from e
        # one private answer among public ones is refused too
        if not addresses or not all(self.allowed(a) for a in addresses):
            raise Refused(REFUSED, "resolves to an address that is not global")
        held = [ipaddress.ip_address(a.split("%", 1)[0]) for a in addresses]
        held += [ip.ipv4_mapped for ip in held if ip.version == 6 and ip.ipv4_mapped]
        if any(ip in n for ip in held for n in self.refuse_networks):
            raise Refused(REFUSED, "a refused network")
        path = urllib.parse.quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
        if parts.query:
            path += "?" + urllib.parse.quote(parts.query, safe="/?%:@!$&'()*+,;=-._~[]")
        return parts.scheme, host, port, path, addresses[0]

    def _wait(self, host: str) -> None:
        since = time.monotonic() - self.seen.get(host, float("-inf"))
        if since < self.pause:
            time.sleep(self.pause - since)

    def _hop(self, url: str, deadline: float) -> tuple[str, str, bytes]:
        """One request: ("redirect", address, b"") or (content type, charset, body)."""
        scheme, host, port, path, address = self.check(url)
        self._wait(host)
        left = deadline - time.monotonic()
        if left <= 0:
            raise Refused(HTTP_ERROR, "page time limit")
        sock = None
        cut = None
        timer = None
        try:
            # the checked address itself: a second lookup cannot change where this goes
            sock = socket.create_connection((address, port), timeout=left)
            # a timeout bounds each read, not their sum: the timer ends a slow trickle. It holds its
            # own handle on the connection, because wrap_socket takes the socket away from ``sock``
            cut = sock.dup()
            timer = threading.Timer(left, _shut, (cut,))
            timer.start()
            if scheme == "https":
                context = ssl.create_default_context()
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                sock = context.wrap_socket(sock, server_hostname=host)
            conn = http.client.HTTPConnection(host, port, timeout=left)
            conn.default_port = 443 if scheme == "https" else 80
            conn.sock = sock
            conn.request(
                "GET",
                path,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": ", ".join(TEXT_TYPES),
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            r = conn.getresponse()
            if r.status in (301, 302, 303, 307, 308):
                target = r.headers.get("Location", "")
                if not target:
                    raise Refused(HTTP_ERROR, "a redirect with no address")
                return "redirect", urllib.parse.urljoin(url, target), b""
            if r.status in (401, 403, 429, 451):
                raise Refused(BLOCKED, f"HTTP {r.status}")
            if r.status != 200:
                raise Refused(HTTP_ERROR, f"HTTP {r.status}")
            kind = r.headers.get_content_type()
            if kind not in TEXT_TYPES:
                raise Refused(NOT_TEXT, kind[:80])
            body = bytearray()
            while chunk := r.read(65536):
                body += chunk
                if len(body) > self.max_bytes:
                    raise Refused(TOO_LARGE, f"over {self.max_bytes} bytes")
                if time.monotonic() > deadline:
                    raise Refused(HTTP_ERROR, "page time limit")
            if time.monotonic() > deadline:  # the timer's cut reads as an ordinary end
                raise Refused(HTTP_ERROR, "page time limit")
            encoding = (r.headers.get("Content-Encoding") or "identity").strip().lower()
            data = bytes(body)
            if encoding in ("gzip", "deflate"):
                unzip = zlib.decompressobj(47)
                data = unzip.decompress(data, self.max_bytes + 1)
                if len(data) > self.max_bytes:
                    raise Refused(TOO_LARGE, f"over {self.max_bytes} bytes")
            elif encoding != "identity":
                raise Refused(NOT_TEXT, "an encoding that was not asked for")
            return kind, r.headers.get_content_charset() or "", data
        except (OSError, http.client.HTTPException, ValueError, zlib.error) as e:
            late = time.monotonic() >= deadline  # the timer's cut reads as any broken connection
            raise Refused(HTTP_ERROR, "page time limit" if late else type(e).__name__) from e
        finally:
            if timer:
                timer.cancel()
            for held in (sock, cut):
                if held:
                    held.close()
            self.seen[host] = time.monotonic()

    def fetch(self, url: str) -> dict:
        """{status, why, final, text, made, cut}: never raises."""
        out = {"status": OK, "why": "", "final": url, "text": "", "made": "", "cut": False}
        deadline = time.monotonic() + self.page_timeout
        try:
            for _ in range(MAX_REDIRECTS + 1):
                kind, extra, body = self._hop(out["final"], deadline)
                if kind != "redirect":
                    break
                out["final"] = extra
            else:
                raise Refused(HTTP_ERROR, f"more than {MAX_REDIRECTS} redirects")
            with limited(self.page_timeout):
                text, summary = decode(body, extra), ""
                if kind == "text/plain":
                    text, out["made"] = tidy(text.splitlines()), "plain text"
                else:
                    (summary, text), out["made"] = html_text(text), "html.parser"
                if len(text) < MIN_TEXT:
                    raise Refused(EMPTY, f"under {MIN_TEXT} characters of text")
                if len(text) < WALL_TEXT and WALL_RE.search(text):
                    raise Refused(BLOCKED, "an access wall in place of the page")
                text = f"{summary}\n{text}".strip()  # a summary alone is not a page that was read
                out["text"] = text[:MAX_TEXT].encode("utf-8", "replace").decode()
                out["cut"] = len(text) > MAX_TEXT  # what lies past the cut was not read
        except Refused as e:
            out["status"], out["why"] = e.status, e.why
        except Exception as e:  # a hostile page must not stop the others
            out["status"], out["why"] = HTTP_ERROR, type(e).__name__
        return out


def _shut(sock) -> None:
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


# ----------------------------------------------------------------------------- lists and manifests


def read_list(path: str) -> dict:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        doc = json.loads(f.read(MAX_LIST))
    if not (
        isinstance(doc, dict)
        and doc.get("schema") == LIST_SCHEMA
        and RUN_ID_RE.match(str(doc.get("run_id", "")))
        and isinstance(doc.get("pages"), list)
        and all(isinstance(p, dict) and isinstance(p.get("url"), str) for p in doc["pages"])
    ):
        raise ValueError("not a page list")
    return doc


def write(path: str, data: bytes) -> None:
    """Atomic, and readable by the directory's group (the matcher's user)."""
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def read_pages(doc: dict, got: str, until: float, reader: Reader | None = None) -> dict[str, int]:
    """Fetch one list's pages into ``got``; the manifest is written last. {status: count}."""
    run_id = doc["run_id"]
    reader = reader or Reader(doc.get("refuse_domains", ()), doc.get("refuse_networks", ()))
    folder = os.path.join(got, run_id)
    os.makedirs(folder, mode=0o750, exist_ok=True)
    rows, counts = [], {}
    for i, page in enumerate(doc["pages"][:MAX_PAGES]):
        if time.monotonic() >= until:
            found = {"status": HTTP_ERROR, "why": "run time limit", "text": "", "made": ""}
        else:
            found = reader.fetch(page["url"])
        row = {
            "n": i,
            "url": page["url"],
            "final": found.get("final", page["url"]),
            "status": found["status"],
            "why": found["why"],
            "made": found["made"],
            "cut": found.get("cut", False),
            "fetched": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sha256": "",
        }
        if found["status"] == OK:
            data = found["text"].encode()
            write(os.path.join(folder, f"{i}.txt"), data)
            row["sha256"] = hashlib.sha256(data).hexdigest()
        rows.append(row)
        counts[found["status"]] = counts.get(found["status"], 0) + 1
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "run_id": run_id,
        "tlp": doc.get("tlp", "amber"),
        "pages": rows,
    }
    write(
        os.path.join(got, f"{run_id}.json"),
        (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(),
    )
    return counts


def waiting(root: str) -> list[str]:
    """The lists of a lane that have no manifest yet."""
    try:
        names = sorted(os.listdir(os.path.join(root, "in")))
    except FileNotFoundError:
        return []
    return [
        n
        for n in names
        if n.endswith(".json")
        and RUN_ID_RE.match(n[:-5])
        and not os.path.exists(os.path.join(root, "got", n))
    ]


def tries(root: str, name: str) -> int:
    """How many readings of this list began and never ended."""
    try:
        with open(os.path.join(root, "got", f"{name[:-5]}.tries"), "rb") as f:
            return int(f.read(16))
    except (OSError, ValueError):
        return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="hnx-cti-research-pages")
    p.add_argument("--pages-root", required=True)
    p.add_argument("--lane", action="append", required=True, choices=("real", "shadow"))
    p.add_argument("--max-run-s", type=int, default=RUN_TIMEOUT_S)
    args = p.parse_args(argv)
    done: set[str] = set()
    failed = 0
    # a list that arrives while this runs does not start the unit again: look once more
    while True:
        todo = [
            (lane, name)
            for lane in args.lane
            for name in waiting(os.path.join(args.pages_root, lane))
            if os.path.join(lane, name) not in done
        ]
        if not todo:
            break
        # a list whose reading was killed goes last, and after some tries its pages count as unread
        begun = {t: tries(os.path.join(args.pages_root, t[0]), t[1]) for t in todo}
        for lane, name in sorted(todo, key=begun.get):
            done.add(os.path.join(lane, name))
            root = os.path.join(args.pages_root, lane)
            tried = os.path.join(root, "got", f"{name[:-5]}.tries")
            try:
                doc = read_list(os.path.join(root, "in", name))
                if doc["run_id"] != name[:-5]:
                    raise ValueError("the list's run id is not its name")
                # one list is one research run's pages: the time limit is its own
                given_up = begun[lane, name] >= LIST_TRIES
                until = time.monotonic() + (0 if given_up else args.max_run_s)
                write(tried, str(begun[lane, name] + 1).encode())
                counts = read_pages(doc, os.path.join(root, "got"), until)
                os.unlink(tried)
                if given_up:
                    print(f"pages {lane}/{name[:-5]}: given up, no page read", file=sys.stderr)
                    failed += 1
                print(f"pages {lane}/{name[:-5]}: {json.dumps(counts, sort_keys=True)}", flush=True)
            except (OSError, ValueError) as e:
                print(f"pages {lane}/{name[:-5]}: {type(e).__name__}", file=sys.stderr)
                failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

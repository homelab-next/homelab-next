#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: cti-research
#   kind: job
#   purpose: Run one bounded research on the research service for a named subject and source list, judge the report and what it cites against the floors, tag it by form and write one record and a last-run summary under the lane's root.
#   owner: operator
#   trigger: [role:cti_research]
#   inputs: the job table, the source lists and the prompt templates (the config directory), the research service's HTTP API (account from systemd credentials), the dispatcher's run file (through its reader)
#   outputs: <lane root>/out/<job>/<run_id>.json (hnx-cti-research/1), <lane root>/state/<job>.last.json, one short alert to the notify service when configured, and log lines; with page reading on, <data root>/pages/<lane>/in/<run_id>.json (the cited pages), <run_id>.match.json beside the record and <lane root>/state/<job>.match.json
#   installs_to: /usr/local/libexec/homelabnext/hnx-cti-research
#   exit:
#     "0": the research was judged ok and no alert post failed
#     "1": the run ended not ok (empty, engine_error, no-result, private-source, timeout, engine_unavailable) or an alert post failed; its record and last-run summary are written
#     "2": refused before any work (bad arguments, a job table or list that does not validate, a run file the dispatcher's reader refused)
#     "143": stopped by SIGTERM (the research is asked to terminate; a record only if the report was in hand, status pending, and no last-run summary)
"""The driver of module cti-research (modules/cti-research/README.md).

Commands::

    run      --job J --lane L | --instance J-L   one bounded research, one record
    validate                                     parse the job table, the lists and the prompts
    status   [--lane L ...] [--check]            each job's last-run summary as JSON
    match    --lane L ...                        match each report's cited sentences to its pages
    match-show RECORD                            each cited sentence, its outcome and passage
    match-replay RECORD... [--sample N --seed S]  the same over kept records; no research service

The job table, the source lists and the prompt templates are the only input of a query: nothing
here reads an inventory, a services file or a host list, and the query holds template text, the
job's subject, one date and list entries, nothing else. The research service does the searching,
reading and the model calls; this script signs in once per run, starts one bounded research,
polls it with a fixed interval under a wall-clock ceiling, judges the report, tags it by form (no
model), writes the record atomically and, when configured, posts one short alert.

Stdlib only (Python 3.11+): it runs by the guest's system interpreter.
"""

from __future__ import annotations

import argparse
import bisect
import contextlib
import hashlib
import http.client
import http.cookiejar
import ipaddress
import json
import math
import os
import random
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser

SCHEMA = "hnx-cti-research/1"
JOBS_SCHEMA = "hnx-cti-research-jobs/1"
LANES = ("real", "shadow")
REPORT_TYPES = ("brief",)
TLPS = ("clear", "green", "amber", "amber+strict", "red")
DIMEFIL = (
    "diplomatic",
    "information",
    "military",
    "economic",
    "financial",
    "intelligence",
    "law-enforcement",
)
ALERT_ON = ("failure", "always")

# the run's judged outcome; "failed" exists only as the final status of a run whose research was ok
# but whose alert post was refused (LL-676)
OK, EMPTY, ENGINE_ERROR, TIMEOUT, UNAVAILABLE, FAILED = (
    "ok", "empty", "engine_error", "timeout", "engine_unavailable", "failed",
)  # fmt: skip
# judged from what the report cites, never from the model's opinion of its own work
NO_RESULT, PRIVATE_SOURCE = "no-result", "private-source"

# the floors' defaults; a job may override them (LL-655)
MIN_REPORT_CHARS = 1500
MIN_SOURCES = 3
MIN_PUBLIC_HOSTS = 3
# how many citation numbers the notice about named publishers lists
NOTICE_NUMBERS = 20
# general encyclopaedias (with their subdomains): a report that cites nothing else found nothing
ENCYCLOPAEDIAS = (
    "britannica.com",
    "wikidata.org",
    "wikimedia.org",
    "wikipedia.org",
    "wiktionary.org",
)  # fmt: skip
# host name endings that never name a public host; a site adds its own (settings private_domains)
PRIVATE_SUFFIXES = (
    "arpa",
    "corp",
    "home",
    "internal",
    "intranet",
    "invalid",
    "lan",
    "local",
    "localdomain",
    "localhost",
    "onion",
    "test",
)  # fmt: skip
MAX_RUNTIME_S = 2700
POLL_INTERVAL_S = 15.0
POLL_TRANSIENT_GIVEUP = 5
HTTP_TIMEOUT_S = 60
MAX_BODY = 8 << 20

# the bound on one research (quick mode, two rounds, two questions a round), as the old client had it
RESEARCH_MODE = "quick"
MAX_ITERATIONS = 2
QUESTIONS_PER_ITERATION = 2

# asked of the service with every query: its account's library holds digests of pages, not pages
LIBRARY_REQUEST = (
    "Library documents are leads only: open the original page named in them and cite that page."
)

# text the research service puts into a "completed" report when its model backend failed under it
ENGINE_ERROR_MARKERS = (
    "LangGraph agent error",
    "No models loaded",
    "model_not_found",
    "Error during research",
    # the heading of the page the service completes with when a research's model call failed; its help
    # links and the collected sources would pass the floors
    "\u26a0\ufe0f Research Failed",
    "LLM Request - Failed",
    "Error during synthesis",
    "fallback synthesis",
    "invalid_api_key",
    "authentication_error",
    "sources but synthesis failed:",
    "Final answer synthesis failed",
    "Failed to synthesize final answer",
)  # fmt: skip

JOB_RE = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*\Z")
LIST_RE = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*\Z")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
ATTACK_RE = re.compile(r"(?<![A-Za-z0-9.])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9])")
URL_RE = re.compile(r"https?://[^\s<>\")\]]+")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
# The research service appends its own source list to a report, under this heading: entries
# "[1, 3] Title (source nr: 1, 3)" with "URL: <address>" on the next line, and "Collection: <name>"
# for one out of the account's document library
APPENDED_RE = re.compile(r"^## Sources\b", re.MULTILINE)
SOURCE_ENTRY_RE = re.compile(r"^\[([\d, ]+)\][^\n]*\n[ \t]*URL:[ \t]*(\S+)", re.MULTILINE)
COLLECTION_RE = re.compile(r"^[ \t]+Collection:[ \t]*\S.*$", re.MULTILINE)
# an address into the document library: a relative path, or the service's other spelling of one (a
# public site may hold the same words in a path of its own)
_LIBRARY = (
    r"(?:https?://(?:[^\s/@\"'()\[\]]*@)?library\.document(?::\d+)?/"
    r"|(?<![\w.\-/])/(?:library|lib)/document/)"
)
LIBRARY_RE = re.compile(_LIBRARY + r"[\w-]*", re.IGNORECASE)
# the address in full (fragment and view included), its document, and the one shape that names a chunk
LIBRARY_PATH_RE = re.compile(_LIBRARY + r"[^\s<>\"'()\[\]]*[\w/]", re.IGNORECASE)
LIBRARY_DOC_RE = re.compile(_LIBRARY + r"([0-9A-Fa-f-]{32,64})(?![0-9A-Fa-f-])", re.IGNORECASE)
LIBRARY_CHUNK_RE = re.compile(
    _LIBRARY + r"([0-9A-Fa-f-]{32,64})(?:/chunks)?/?#chunk-(\d{1,6})\Z", re.IGNORECASE
)
ENTRY_SPLIT_RE = re.compile(r"^(?=\[[\d, ]+\])", re.MULTILINE)  # where a source list's entry starts
COLLECTION_PAGE_RE = re.compile(r"""href=["']/library/collections/([0-9A-Za-z-]+)["']""")
# The service keeps an uploaded markdown file as plain text: no "#", no "- ", every heading, list
# item and paragraph apart by a blank line. An entry is found by the line under its title, which
# names its source and date; its address is the "URL:" line after that one.
DIGEST_PARAGRAPH_RE = re.compile(r"[^\n]+(?:\n[^\n]+)*")
DIGEST_ENTRY_RE = re.compile(
    r"Source: [^\n]*\| Published:[^\n]*\| Marking:[^\n]*\| Confidence:[^\n]*"
    r"|Feed: [^\n]*\| Published: \d{4}-\d\d-\d\d \d\d:\d\dZ"
)
DIGEST_URL_RE = re.compile(r"URL:[ \t]*(\S+)")
DIGEST_DATED = "| Published:"  # once in every entry, also in one the other patterns do not find
DIGEST_COUNT_RE = re.compile(r"(?:Reports|Items): (\d{1,6})")
# what may stand before the first entry, after the digest's title: the digest's own facts
PREAMBLE_RE = re.compile(r"(?:Source|TLP|Reports|Items|CVEs):[^\n]*")
DIGEST_WORDS = "one of these pages, through a digest"
DIGEST_SHOWN = 10
DIGEST_LINE_RE = re.compile(rf"\n[ \t]*{DIGEST_WORDS}: ([^\n]*)")
LIBRARY_BUDGET_S = 300  # for all of a report's library reads: the unit's time limit still runs
MAX_RESOURCES = 64 << 20  # the research's own rows carry each result's text
ORIGINS = ("one", "several", "none", "restricted")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
# a heading or label under which a report lists sources instead of saying something
SOURCES_HEAD_RE = re.compile(
    r"^\s*(#{1,6}\s*)?[*_]*\s*(?:\d+\.\s*)?(?:sources|references|bibliography|citations|works cited)"
    r"(?:\s+(?:cited|consulted|used))?(?:\s*\([^)]*\))?\s*:?\s*[*_]*\s*:?\s*#*\s*$",
    re.IGNORECASE,
)
# a numbered citation: [1], [1, 3], [1-3], and the same in lenticular brackets
CITATION_RE = re.compile(r"[\[\u3010](\d+(?:\s*[,\u2013-]\s*\d+)*)[\]\u3011]")
NOT_FOUND = ("not found", "none found", "no information found")
# citations written after a full stop belong to the sentence before it; they are moved in front of it
TRAILING_CITATION_RE = re.compile(
    r"((?<![.!?])[.!?]{1,3}[\"\u201d*)]{0,3})"  # the stop, with a closing quote, star or bracket
    r"((?:\s*\[?[\[\u3010]\d[\d\s,\u2013-]*[\]\u3011]\]?(?:\([^()\s]*\))?)+)(?=\s|$|[.!?])"
)
# where a line's sentences part; not after a single capital ("U.S. Treasury")
# a new line is put after moved citations: there the sentence ends, whatever starts the next one
SENTENCE_END_RE = re.compile(r"\n\s*|(?<=[.!?])(?<!\b[A-Z]\.)\s+(?=[A-Z\"*(\[])")


class Refused(Exception):
    """Refused before any work: exit 2."""


class Stopped(BaseException):
    """SIGTERM."""


def _on_term(signum, _frame):
    raise Stopped(signum)


def log(msg: str) -> None:
    print(msg, flush=True)


def utc_now() -> datetime:
    return datetime.now(UTC)


def stamp(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_stamp(s: str) -> float:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp()


# ----------------------------------------------------------------------------- the inputs


def _read_json(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise Refused(f"cannot read {os.path.basename(path)}: {type(e).__name__}") from e


def load_lists(config_dir: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    d = os.path.join(config_dir, "sources")
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return out
    for n in names:
        if n.endswith(".json"):
            out[n[:-5]] = _read_json(os.path.join(d, n))
    return out


def load_prompts(config_dir: str) -> dict[str, str]:
    out: dict[str, str] = {}
    d = os.path.join(config_dir, "prompts")
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return out
    for n in names:
        if n.endswith(".md"):
            with open(os.path.join(d, n), encoding="utf-8") as f:
                out[n[:-3]] = f.read()
    return out


def check_list(name: str, doc) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return [f"list {name}: not an object"]
    if doc.get("id") != name:
        errs.append(f"list {name}: id must equal the file name")
    if not isinstance(doc.get("title"), str) or not doc["title"]:
        errs.append(f"list {name}: title missing")
    scheme = doc.get("scheme", "")
    if scheme not in ("", "dimefil"):
        errs.append(f"list {name}: scheme must be dimefil or absent")
    entries = doc.get("entries")
    if not isinstance(entries, list) or not entries:
        return [*errs, f"list {name}: entries must be a non-empty list"]
    for i, e in enumerate(entries):
        where = f"list {name} entry {i}"
        if not isinstance(e, dict):
            errs.append(f"{where}: not an object")
            continue
        if not isinstance(e.get("name"), str) or not e["name"].strip():
            errs.append(f"{where}: name missing")
        if not (isinstance(e.get("url"), str) and e["url"].startswith("https://")) and not (
            isinstance(e.get("domain"), str) and e["domain"] and "/" not in e["domain"]
        ):
            errs.append(f"{where}: needs an https url or a bare domain")
        if not isinstance(e.get("kind"), str) or not e["kind"]:
            errs.append(f"{where}: kind missing")
        ins = e.get("instruments", [])
        if not isinstance(ins, list) or any(x not in DIMEFIL for x in ins):
            errs.append(f"{where}: instruments must be a list of {', '.join(DIMEFIL)}")
        if scheme == "dimefil" and not ins:
            errs.append(f"{where}: a dimefil list entry names the instruments it serves from")
    return errs


def check_jobs(jobs_doc, lists: dict[str, dict], prompts: dict[str, str]) -> list[str]:
    errs: list[str] = []
    if not isinstance(jobs_doc, dict) or jobs_doc.get("schema") != JOBS_SCHEMA:
        return [f"the job table must be an object with schema {JOBS_SCHEMA}"]
    jobs = jobs_doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return ["the job table has no jobs"]
    for name, j in sorted(jobs.items()):
        where = f"job {name}"
        if not JOB_RE.match(name) or len(name) > 40:
            errs.append(f"{where}: the name must be a lower-case slug of at most 40 characters")
        if not isinstance(j, dict):
            errs.append(f"{where}: not an object")
            continue
        if j.get("report_type") not in REPORT_TYPES:
            errs.append(
                f"{where}: unknown report type {j.get('report_type')!r} (known: {', '.join(REPORT_TYPES)})"
            )
        if (
            not isinstance(j.get("subject"), str)
            or not j["subject"].strip()
            or len(j["subject"]) > 200
        ):
            errs.append(f"{where}: subject must be 1 to 200 characters")
        elif re.search(r"[\x00-\x1f{}]", j["subject"]):
            errs.append(f"{where}: subject holds a control character or a brace")
        if j.get("list") not in lists:
            errs.append(f"{where}: names the source list {j.get('list')!r}, which does not exist")
        tpl = j.get("template")
        if tpl not in prompts:
            errs.append(f"{where}: names the prompt template {tpl!r}, which does not exist")
        elif "{subject}" not in prompts[tpl]:
            errs.append(f"{where}: the template {tpl} has no {{subject}} placeholder")
        if j.get("tlp", "amber") not in TLPS:
            errs.append(f"{where}: tlp must be one of {', '.join(TLPS)}")
        if j.get("alert_on", "failure") not in ALERT_ON:
            errs.append(f"{where}: alert_on must be one of {', '.join(ALERT_ON)}")
        for key, lo, hi in (
            ("since_days", 1, 3650), ("max_runtime_s", 1, 86400), ("max_age_s", 60, 31536000),
            ("min_report_chars", 1, 1000000), ("min_sources", 0, 1000), ("min_public_hosts", 0, 1000),
        ):  # fmt: skip
            v = j.get(key)
            if v is not None and (
                not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi
            ):
                errs.append(f"{where}: {key} must be an integer from {lo} to {hi}")
        if not isinstance(j.get("max_age_s"), int):
            errs.append(f"{where}: max_age_s is required (health judges freshness by it)")
    return errs


def load_all(config_dir: str):
    jobs_doc = _read_json(os.path.join(config_dir, "jobs.json"))
    lists, prompts = load_lists(config_dir), load_prompts(config_dir)
    errs = check_jobs(jobs_doc, lists, prompts)
    for n, doc in sorted(lists.items()):
        errs += check_list(n, doc)
    if errs:
        raise Refused("; ".join(errs))
    return jobs_doc["jobs"], lists, prompts


def load_settings(config_dir: str) -> dict:
    path = os.path.join(config_dir, "settings.json")
    if not os.path.exists(path):
        return {}
    doc = _read_json(path)
    if not isinstance(doc, dict):
        raise Refused("settings.json is not an object")
    publishers = doc.get("publishers") or {}
    if not isinstance(publishers, dict) or not all(
        name.strip() and isinstance(v, list) and v and all(isinstance(x, str) for x in v)
        for name, v in publishers.items()
    ):
        raise Refused("settings.json: publishers is not a table of name to domain list")
    return doc


# ----------------------------------------------------------------------------- the query


def render_sources(doc: dict) -> str:
    """The list's entries as text: by instrument for a dimefil list, else one line each."""

    def line(e: dict) -> str:
        where = e.get("url") or e.get("domain")
        return f"- {e['name']} ({where}; {e['kind']})"

    entries = doc["entries"]
    if doc.get("scheme") != "dimefil":
        return "\n".join(line(e) for e in entries)
    out = []
    for inst in DIMEFIL:
        rows = [line(e) for e in entries if inst in e.get("instruments", [])]
        if rows:
            out.append(f"{inst}:\n" + "\n".join(rows))
    return "\n".join(out)


def build_query(template: str, job: dict, list_doc: dict, today: datetime) -> str:
    """Template text, the job's subject, one date and the list's entries: nothing else."""
    since = (today - timedelta(days=int(job.get("since_days", 7)))).strftime("%Y-%m-%d")
    # placeholders are replaced in one pass over the template, so a subject or a source name that
    # holds a placeholder is never expanded again
    values = {"subject": job["subject"], "since": since, "sources": render_sources(list_doc)}
    filled = re.sub(r"\{(subject|since|sources)\}", lambda m: values[m.group(1)], template)
    return f"{filled.rstrip()}\n\n{LIBRARY_REQUEST}\n"


# ----------------------------------------------------------------------------- the research service


class EngineUnavailable(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Engine:
    """The research service's API as the driver needs it. One session, one sign-in."""

    def __init__(self, base: str, timeout: float = HTTP_TIMEOUT_S):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),  # the service is internal: never through a proxy
            urllib.request.HTTPCookieProcessor(self.jar),
            _NoRedirect,
        )
        self.sign_ins = 0

    def _call(
        self, method: str, path: str, data=None, headers=None, ok=(200,), limit=MAX_BODY
    ) -> tuple[int, bytes]:
        req = urllib.request.Request(
            self.base + path, data=data, method=method, headers=headers or {}
        )
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                status, body = r.status, r.read(limit)
        except urllib.error.HTTPError as e:
            status, body = e.code, b""
            e.close()
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as e:
            raise EngineUnavailable(f"{path}: {type(e).__name__}") from e
        if status not in ok:
            raise EngineUnavailable(f"{path}: HTTP {status}")
        return status, body

    def _csrf(self) -> str:
        _, body = self._call("GET", "/auth/csrf-token")
        try:
            tok = json.loads(body)["csrf_token"]
        except (ValueError, KeyError, TypeError) as e:
            raise EngineUnavailable("/auth/csrf-token: no token") from e
        if not isinstance(tok, str) or not tok:
            raise EngineUnavailable("/auth/csrf-token: no token")
        return tok

    def sign_in(self, username: str, password: str) -> None:
        """The CSRF token, then the form: once per run. Any refusal ends the run (never retried)."""
        self.sign_ins += 1
        form = urllib.parse.urlencode(
            {"csrf_token": self._csrf(), "username": username, "password": password}
        ).encode()
        self._call(
            "POST", "/auth/login", form,
            {"Content-Type": "application/x-www-form-urlencoded"}, ok=(302, 303),
        )  # fmt: skip

    def _json_headers(self) -> dict:
        return {"X-CSRF-Token": self._csrf(), "Content-Type": "application/json"}

    def start(self, query: str) -> str:
        body = json.dumps(
            {
                "query": query,
                "mode": RESEARCH_MODE,
                "iterations": MAX_ITERATIONS,
                "questions_per_iteration": QUESTIONS_PER_ITERATION,
            }
        ).encode()
        _, out = self._call("POST", "/api/start_research", body, self._json_headers())
        try:
            rid = str(json.loads(out)["research_id"])
        except (ValueError, KeyError, TypeError) as e:
            raise EngineUnavailable("start_research: no research id") from e
        if not re.match(r"^[A-Za-z0-9._-]{1,128}\Z", rid):
            raise EngineUnavailable("start_research: unusable research id")
        return rid

    def status(self, rid: str) -> str:
        _, out = self._call("GET", f"/api/research/{rid}/status")
        try:
            return str(json.loads(out).get("status", ""))
        except (ValueError, AttributeError) as e:
            raise EngineUnavailable("status: unreadable answer") from e

    def report(self, rid: str):
        _, out = self._call("GET", f"/api/report/{rid}")
        try:
            return json.loads(out)
        except ValueError as e:
            raise EngineUnavailable("report: unreadable answer") from e

    def _read_json_answer(self, path: str, key: str):
        _, out = self._call("GET", path)
        try:
            return json.loads(out)[key]
        except (ValueError, KeyError, TypeError) as e:
            raise EngineUnavailable(f"{path}: unreadable answer") from e

    def collections(self) -> list[dict]:
        found = self._read_json_answer("/library/api/collections", "collections")
        if not isinstance(found, list) or not all(isinstance(c, dict) for c in found):
            raise EngineUnavailable("collections: unreadable answer")
        return found

    def document_text(self, document: str) -> str:
        return str(self._read_json_answer(f"/library/api/document/{document}/text", "text_content"))

    def chunks(self, document: str) -> dict[str, dict[int, list[str]]]:
        _, out = self._call("GET", f"/library/document/{document}/chunks")
        # a page cut off on the way could hide a collection
        if len(out) >= MAX_BODY or b"</html>" not in out[-4096:]:
            raise EngineUnavailable("chunks: the page is not whole")
        page = _ChunkPage()
        page.feed(out.decode("utf-8", "replace"))
        return page.sections

    def _rows(self, rid: str) -> list:
        _, out = self._call("GET", f"/research/api/resources/{rid}", limit=MAX_RESOURCES)
        try:
            return list(json.loads(out)["resources"])
        except (ValueError, KeyError, TypeError) as e:
            raise EngineUnavailable("resources: unreadable answer") from e

    def snippets(self, rid: str) -> dict[str, str]:
        """{address: the search snippet of its result row}."""
        found: dict[str, str] = {}
        for row in self._rows(rid):
            if not isinstance(row, dict):
                continue
            meta = row.get("metadata")
            data = meta.get("original_data") if isinstance(meta, dict) else None
            data = data if isinstance(data, dict) else {}
            text = row.get("snippet") or data.get("snippet") or row.get("content_preview")
            if isinstance(text, str) and text and row.get("url"):
                found.setdefault(str(row["url"]), text[:SNIPPET_CHARS])
        return found

    def resources(self, rid: str) -> dict[int, set[str]]:
        """{citation number: the address of its own result}. The appended source list has one
        entry per document, with one chunk's address for all of its numbers."""
        found: dict[int, set[str]] = {}
        for row in self._rows(rid):
            try:  # a row that names no number leaves only its own number without a row
                index = str(row["metadata"]["original_data"]["index"])
            except (KeyError, TypeError):
                continue
            if index.isascii() and index.isdigit() and len(index) <= 9:
                url = row.get("url")
                found.setdefault(int(index), set()).add(url if isinstance(url, str) else "")
        return found

    def document_collections(self, document: str) -> list[str]:
        """The ids of every collection a document is in, indexed there or not."""
        _, out = self._call("GET", f"/library/document/{document}")
        if len(out) >= MAX_BODY or b"</html>" not in out[-4096:]:
            raise EngineUnavailable("document: the page is not whole")
        return COLLECTION_PAGE_RE.findall(out.decode("utf-8", "replace"))

    def terminate(self, rid: str) -> bool:
        """Best effort, never raises: the engine keeps a research it was not told to drop."""
        try:
            self._call("POST", f"/api/terminate/{rid}", b"{}", self._json_headers())
            return True
        except Exception:
            return False


# ----------------------------------------------------------------------------- the account's library
#
# A report may cite a chunk of a document in the research account's own library. Such a document is
# a digest of public pages, each entry with its "URL:" line, so the chunk is read back and the
# citation given the address (or addresses) of the entries the chunk lies in.


class _ChunkPage(HTMLParser):
    """The service's page of a document's chunks: {collection name: {chunk number: text}}."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.sections: dict[str, dict[int, list[str]]] = {}
        self._divs: list[str] = []
        self._name: list[str] | None = None
        self._section = ""
        self._chunk: int | None = None
        self._text: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        classes = (a.get("class") or "").split()
        if tag == "div":
            kind = next(
                (c for c in ("ldr-collection-header", "ldr-chunk-text") if c in classes), ""
            )
            self._divs.append(kind)
            if "ldr-chunk" in classes:
                found = re.match(r"chunk-(\d+)\Z", a.get("id") or "")
                self._chunk = int(found.group(1)) if found else None
            if kind == "ldr-chunk-text":
                self._text = []
        elif tag == "h2" and "ldr-collection-header" in self._divs:
            self._name = []

    def handle_endtag(self, tag):
        if tag == "h2" and self._name is not None:
            self._section = "".join(self._name).strip()
            self.sections.setdefault(self._section, {})
            self._name = None
        elif tag == "div" and self._divs and self._divs.pop() == "ldr-chunk-text":
            if self._chunk is not None and self._section:
                texts = self.sections[self._section].setdefault(self._chunk, [])
                texts.append("".join(self._text or []))
            self._text = None

    def handle_data(self, data):
        if self._text is not None:
            self._text.append(data)
        elif self._name is not None:
            self._name.append(data)


def _digest(document: str) -> tuple[list[tuple[int, int, int, str | None]], list[tuple[int, int]]]:
    """A digest's entries as (start, own end, end, address), and the parts before them that are not
    its preamble. An entry starts with the paragraph before its source line, its title. A title
    that was all markup leaves nothing there, and that paragraph is then the last of the entry
    before: so an entry's end reaches over the next one's title, to the next source line. The
    address is the one "URL:" paragraph after the source line; with none or two there is none."""
    paras = [(m.start(), m.group(0).strip()) for m in DIGEST_PARAGRAPH_RE.finditer(document)]
    lines = [i for i, (_at, p) in enumerate(paras) if DIGEST_ENTRY_RE.fullmatch(p)]
    if not lines:
        return [], [(0, len(document))]

    def address(i):
        found = DIGEST_URL_RE.fullmatch(paras[i][1]) if i < len(paras) else None
        return found.group(1) if found else None

    starts = [
        paras[i - 1 if i and not PREAMBLE_RE.fullmatch(paras[i - 1][1]) else i][0] for i in lines
    ]
    own_ends = [*starts[1:], len(document)]
    ends = [*(paras[i][0] for i in lines[1:]), len(document)]
    entries = [
        (start, own, end, address(i + 1) if address(i + 2) is None else None)
        for i, start, own, end in zip(lines, starts, own_ends, ends, strict=True)
    ]
    strays = [
        (at, at + len(p))
        for n, (at, p) in enumerate(paras)
        if n and at < starts[0] and not PREAMBLE_RE.fullmatch(p)
    ]
    return entries, strays


def _counted(document: str) -> bool:
    """Whether the digest holds exactly as many entries as it says: text quoted into one can
    look like an entry of its own, and an entry the service's reading ran together is not found."""
    entries, _strays = _digest(document)
    head = document[: entries[0][0]] if entries else document
    said = [m.group(1) for p in head.split("\n\n") if (m := DIGEST_COUNT_RE.fullmatch(p.strip()))]
    return len(said) == 1 and int(said[0]) == len(entries) == document.count(DIGEST_DATED)


def _chunk_origin(
    document: str, chunk: str, private_domains, until: float | None
) -> tuple[list[str] | None, str]:
    """(the addresses, "") or (None, the fixed word for why not): see chunk_origins."""
    needle = chunk.strip()
    at = document.find(needle) if needle else -1
    if at < 0:
        return None, "chunk-not-in-text"
    entries, strays = _digest(document)
    if not entries:
        return None, "no-page-list"
    if not _counted(document):
        return None, "count-differs"
    found: list[str] = []
    while at >= 0:  # every place the chunk's words stand
        if until is not None and time.monotonic() >= until:
            return None, "time-up"
        end = at + len(needle)

        def touched(a, b, at=at, end=end):
            return document[max(at, a) : min(end, b)].strip()

        inside = [(a, own, url) for a, own, b, url in entries if touched(a, b)]
        if not inside or any(touched(a, b) for a, b in strays):
            return None, "outside-entries"
        # the entries whose own words these are come first: the first page is the one that counts
        inside.sort(key=lambda e: not touched(e[0], e[1]))
        for _a, _own, url in inside:
            # the address is written into a markdown link: nothing that could end it or start another
            if (
                url is None
                or not public_host(url, private_domains)
                or not _encodes(url)
                or set(url) & set("[]<>\"'`\\")
            ):
                return None, "entry-without-address"
            found.append(url.replace("(", "%28").replace(")", "%29"))
        at = document.find(needle, at + 1)
    return list(dict.fromkeys(found)), ""


def chunk_origins(
    document: str, chunk: str, private_domains=(), until: float | None = None
) -> list[str] | None:
    """The addresses of the digest entries a chunk lies in, or None when its origin is not wholly
    known: the digest's entries are not the number it gives, the chunk is not in its text, lies in
    no entry, holds words outside every entry, or one of its entries gives no public address; None
    too when the time (until, on the monotonic clock) is up. The whole entry is read, so a chunk that
    starts inside one entry and runs into the next is not given the second one's address alone."""
    return _chunk_origin(document, chunk, private_domains, until)[0]


def _encodes(value: str) -> bool:
    try:
        value.encode()
    except UnicodeError:
        return False
    return True


def library_paths(text: str, listed: list[str]) -> list[str]:
    """The distinct library addresses of the text and the service's list, fragments kept."""
    return list(dict.fromkeys(LIBRARY_PATH_RE.findall("\n".join([text, *listed]))))


def _split_tail(text: str) -> tuple[str, str]:
    starts = [m.start() for m in APPENDED_RE.finditer(text)]
    return (text[: starts[-1]], text[starts[-1] :]) if starts else (text, "")


def _entry(block: str) -> dict | None:
    """A source list's entry that names a library document, else None. "size" is how much of the
    block is the entry; whatever follows it is the report's."""
    m = SOURCE_ENTRY_RE.match(block)
    if not m or not (doc := LIBRARY_DOC_RE.match(m.group(2))):
        return None
    size, collections = m.end(), set()
    size = block.find("\n", size) + 1 or len(block)
    while named := re.compile(r"[ \t]+Collection:[ \t]*([^\n]*\S)[ \t]*(?:\n|\Z)").match(
        block, size
    ):
        collections.add(named.group(1).strip())
        size = named.end()
    head = block.split("\n", 1)[0]
    title = re.sub(r"^\[[\d, ]+\][ \t]*|[ \t]*\(source nr:[\d, ]*\)[ \t]*$", "", head)
    return {
        "numbers": sorted(_numbers(m.group(1))),
        "title": title,
        "document": doc.group(1).lower(),
        "collections": collections,
        "size": size,
    }


def library_entries(text: str) -> list[dict]:
    return [e for block in ENTRY_SPLIT_RE.split(_split_tail(text)[1]) if (e := _entry(block))]


def library_origins(
    engine: Engine,
    entries: list[dict],
    research_id: str,
    private_domains=(),
    budget_s: float = LIBRARY_BUDGET_S,
    reasons: dict | None = None,
) -> dict:
    """{citation number: (kind, addresses, document)}, kind one of ORIGINS. Only reads. A number
    is judged by its own result's address, never by the one its document's entry shows.
    "restricted": the service's list, the document's page or its chunk page puts it in a
    collection not marked public. Whatever cannot be read, for any reason or within budget_s, is
    "none": a report in hand is never lost to these reads. reasons is given {number: the fixed
    word for why it is "none"}."""
    reasons = {} if reasons is None else reasons
    until = time.monotonic() + budget_s
    numbers = [n for e in entries for n in e["numbers"]]
    out = {n: ("none", [], "") for n in numbers}
    try:
        public: dict[str, bool] = {}
        for c in engine.collections():
            for key in (str(c.get("name", "")).strip(), str(c.get("id", ""))):
                public[key] = public.get(key, True) and c.get("is_public") is True
    except Exception:
        reasons.update(dict.fromkeys(numbers, "collections-unreadable"))
        return out
    try:
        rows, no_rows = engine.resources(research_id), "no-row"
    except Exception:
        rows, no_rows = {}, "sources-unreadable"
    documents: dict[str, tuple] = {}
    for entry in entries:
        rid = entry["document"]
        if rid not in documents and time.monotonic() < until:
            try:
                documents[rid] = (
                    "",
                    engine.document_collections(rid),
                    engine.chunks(rid),
                    engine.document_text(rid),
                )
            except Exception:  # a failed read is not asked for again
                documents[rid] = ("document-unreadable", [], {}, "")
        failed, member, sections, text = documents.get(rid, ("time-up", [], {}, ""))
        closed = any(
            not public.get(key, False) for key in (*entry["collections"], *member, *sections)
        )
        for n in entry["numbers"]:
            if closed:
                out[n] = ("restricted", [], rid)
                continue
            own = rows.get(n, set())
            m = LIBRARY_CHUNK_RE.match(next(iter(own))) if len(own) == 1 else None
            if failed:
                reasons[n] = failed
            elif not member:
                reasons[n] = "no-collection"
            elif numbers.count(n) != 1:
                reasons[n] = "number-listed-twice"
            elif not own:
                reasons[n] = no_rows
            elif len(own) > 1:
                reasons[n] = "several-rows"
            elif not m:
                reasons[n] = "no-chunk-in-address"
            elif m.group(1).lower() != rid:
                reasons[n] = "other-document"
            else:
                try:
                    found = [
                        _chunk_origin(text, chunk, private_domains, until)
                        for chunks in sections.values()
                        for chunk in chunks.get(int(m.group(2)), ())
                    ]
                except Exception:
                    found = [(None, "check-failed")]
                bad = next((why for urls, why in found if urls is None), None)
                if not found:
                    reasons[n] = "no-such-chunk"
                elif bad:
                    reasons[n] = bad
                else:
                    urls = list(dict.fromkeys(u for one, _why in found for u in one))
                    out[n] = ("one" if len(urls) == 1 else "several", urls, rid)
    return out


def _digest_line(urls: list[str]) -> str:
    more = f" and {len(urls) - DIGEST_SHOWN} more" if len(urls) > DIGEST_SHOWN else ""
    return f"{DIGEST_WORDS}: {' '.join(urls[:DIGEST_SHOWN])}{more}"


def resolve_text(text: str, origins: dict) -> str:
    """The report with each library citation given its pages' addresses, for origins that are all
    "one" or "several": the source list gets an entry per number, and no number changes. An
    address that no number accounts for is left where it stands."""
    body, tail = _split_tail(text)
    blocks = []
    for block in ENTRY_SPLIT_RE.split(tail):
        if entry := _entry(block):
            rows = []
            for n in entry["numbers"]:
                urls = origins[n][1]
                more = f"   {_digest_line(urls)}\n" if len(urls) > 1 else ""
                rows.append(f"[{n}] {entry['title']} (source nr: {n})\n   URL: {urls[0]}\n{more}")
            block = "\n".join(rows) + block[entry["size"] :]
        blocks.append(block)

    def inline(m):
        n, path = int(m.group(1)), m.group(2)
        doc = LIBRARY_DOC_RE.match(path)
        if not doc or n not in origins or doc.group(1).lower() != origins[n][2]:
            return m.group(0)
        urls = origins[n][1]
        return f"[[{n}]]({urls[0]})" if len(urls) == 1 else f"[{n}]"

    return re.sub(r"\[\[(\d{1,6})\]\]\(([^()\s]+)\)", inline, body) + "".join(blocks)


def library_outcome(
    engine: Engine, text: str, listed: list[str], research_id: str, private_domains=()
) -> tuple[dict, dict | None]:
    """(counts per ORIGINS, what to make of the report or None). All or nothing: None unless every
    library citation has its page and no library address would be left. Where any is "none" the
    counts carry "reasons": {a fixed word: how many}, numbers and those words only."""
    entries = library_entries(text)
    reasons: dict[int, str] = {}
    origins = library_origins(engine, entries, research_id, private_domains, reasons=reasons)
    counts = {kind: sum(o[0] == kind for o in origins.values()) for kind in ORIGINS}
    if reasons:
        words = list(reasons.values())
        counts["reasons"] = {word: words.count(word) for word in sorted(set(words))}
    if counts["none"] or counts["restricted"]:
        return counts, None
    new = resolve_text(text, origins)
    documents = {o[2] for o in origins.values()}
    stray = [
        u
        for u in listed
        if LIBRARY_PATH_RE.search(u)
        and not ((d := LIBRARY_DOC_RE.match(u)) and d.group(1).lower() in documents)
    ]
    left = library_paths(new, stray)
    if left or not origins:
        counts["none"] = len(left) or len(library_paths(text, listed))
        counts["reasons"] = {"address-left" if origins else "no-source-entry": counts["none"]}
        return counts, None
    pages: dict[str, str] = {}
    for entry in entries:
        for n in entry["numbers"]:
            for url in origins[n][1]:
                pages.setdefault(url, entry["title"])
    return counts, {"text": new, "pages": pages}


def resolve_library(engine: Engine, out: dict, private_domains=()) -> None:
    """Give a completed report's library citations their pages' addresses. With one that cannot
    be given, the report stays as the service wrote it and is refused as before."""
    if not library_paths(out["text"], out["listed"]):
        return
    out["library"], resolved = library_outcome(
        engine, out["text"], out["listed"], out["research_id"], private_domains
    )
    if resolved is None:
        return
    pages = resolved["pages"]
    kept = [s for s in out["sources"] if not LIBRARY_PATH_RE.search(s["url"])]
    have = {s["url"] for s in kept}
    out["text"] = resolved["text"]
    out["sources"] = kept + [{"url": u, "title": t} for u, t in pages.items() if u not in have]
    listed = [u for u in out["listed"] if not LIBRARY_PATH_RE.search(u)]
    out["listed"] = list(dict.fromkeys([*listed, *pages]))


def service_sources(report) -> list[dict]:
    """The service's own source list, one row per address."""
    raw = report.get("sources") if isinstance(report, dict) else None
    seen: dict[str, dict] = {}
    for s in raw if isinstance(raw, list) else []:
        if isinstance(s, str):
            s = {"url": s}
        if isinstance(s, dict):
            url = str(s.get("url") or s.get("link") or "").strip()
            # a source with no address is kept: it cannot be shown to be public
            if url not in seen:
                seen[url] = {"url": url, "title": str(s.get("title") or s.get("name") or "")[:300]}
    return list(seen.values())


def report_parts(report) -> tuple[str, list[dict]]:
    """The report's text and its sources: the service's own list plus the URLs in the text."""
    if isinstance(report, dict):
        text = str(report.get("content") or report.get("report") or "")
    else:
        text = report if isinstance(report, str) else ""
    seen = {s["url"]: s for s in service_sources(report)}
    for url in URL_RE.findall(text):
        url = url.rstrip(".,;:")
        seen.setdefault(url, {"url": url, "title": ""})
    return text, list(seen.values())


def judge(text: str, sources: list[dict], min_chars: int, min_sources: int) -> tuple[str, str]:
    """The floors (LL-655): a model-failure marker is engine_error; a thin report is empty."""
    for marker in ENGINE_ERROR_MARKERS:
        if marker in text:
            return ENGINE_ERROR, marker
    if len(text.strip()) < min_chars:
        return EMPTY, f"report shorter than {min_chars} characters"
    if len(sources) < min_sources:
        return EMPTY, f"fewer than {min_sources} cited sources"
    return OK, ""


def _is_site_host(host: str, private_domains) -> bool:
    names = (str(d).strip(".").lower() for d in private_domains)
    return any(d and (host == d or host.endswith("." + d)) for d in names)


def public_host(url: str, private_domains=()) -> str:
    """The host of an http(s) address on a public host name (lower case, without "www."), else "".
    By form only, nothing is resolved: a site names its own domains in private_domains."""
    try:
        parts = urllib.parse.urlsplit(url.rstrip(".,;:*_`'\""))
        host = (parts.hostname or "").rstrip(".")
        _ = parts.port  # raises on a port that is not a number
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or parts.username is not None:
        return ""
    if host == "library.document":  # the service's other spelling of a library address
        return ""
    try:
        return host if ipaddress.ip_address(host).is_global else ""
    except ValueError:
        pass
    labels = host.split(".")
    if len(labels) < 2 or not all(re.match(r"^[\w-]+\Z", x) for x in labels):
        return ""
    if not re.search(r"[^\W\d_]", labels[-1]) or labels[-1] in PRIVATE_SUFFIXES:
        return ""
    if _is_site_host(host, private_domains):
        return ""
    return host.removeprefix("www.")


def source_entries(text: str) -> tuple[str, list[tuple[str, str]]]:
    """The source list the service appended: its text and its (numbers, address) entries."""
    starts = [m.start() for m in APPENDED_RE.finditer(text)]
    tail = text[starts[-1] :] if starts else ""
    return tail, SOURCE_ENTRY_RE.findall(tail)


def private_addresses(text: str, listed: list[str], private_domains=(), private_networks=()) -> int:
    """How many things show something that is not public. Every entry of the source list (the
    service's, and the one it appended to the report) must be a public http(s) address and none may
    be out of the document library. In the rest of the text only what is surely the site's own
    counts: its domains, its address ranges, a relative library path. Any other address there is
    something the report writes about (an indicator, a router, a path), not a source."""
    tail, entries = source_entries(text)
    bad = [u for u in [*listed, *(u for _n, u in entries)] if not public_host(u, private_domains)]
    bad = list(dict.fromkeys(bad))
    everything = "\n".join([text, *listed])
    own = list(COLLECTION_RE.findall(tail))
    own += LIBRARY_RE.findall(text)
    for d in private_domains:
        name = re.escape(str(d).strip(".").lower())
        own += re.findall(rf"(?<![\w-])(?:[\w-]+\.)*{name}(?![\w-]|\.\w)", everything.lower())
    networks = [ipaddress.ip_network(n, strict=False) for n in private_networks]
    for found in IPV4_RE.findall(everything):
        with contextlib.suppress(ValueError):
            if any(ipaddress.ip_address(found) in n for n in networks):
                own.append(found)
    return len(bad) + len({x for x in own if not any(x in u.lower() for u in bad)})


def library_references(text: str, listed: list[str]) -> int:
    """How many distinct addresses in the text and the service's list are relative document library
    paths."""
    return len(set(LIBRARY_RE.findall("\n".join([text, *listed]))))


def _numbers(citation: str) -> set[int]:
    out: set[int] = set()
    for part in citation.split(","):
        found = [int(n) for n in re.findall(r"\d+", part)]
        if len(found) == 2 and 0 < found[1] - found[0] <= 100:
            found = list(range(found[0], found[1] + 1))
        out.update(found)
    return out


def prose(text: str) -> str:
    """The report without its source lists: from a sources heading or label up to the next heading
    of the same or a higher level (any heading, after a label that is not a heading)."""
    kept, skipped = [], 0
    for line in text.splitlines():
        if m := SOURCES_HEAD_RE.match(line):
            skipped = len((m.group(1) or "").strip()) or 6
        elif skipped and (h := HEADING_RE.match(line)) and len(h.group(1)) <= skipped:
            skipped = 0
        if not skipped:
            kept.append(line)
    return "\n".join(kept)


def pages_by_number(text: str) -> dict[int, list[str]]:
    """{citation number: its addresses} from the appended source list, a digest's pages included."""
    out: dict[int, list[str]] = {}
    tail = source_entries(text)[0]
    for m in SOURCE_ENTRY_RE.finditer(tail):
        more = DIGEST_LINE_RE.match(tail, m.end())
        urls = [m.group(2), *(URL_RE.findall(more.group(1)) if more else [])]
        for n in _numbers(m.group(1)):
            out[n] = list(dict.fromkeys(urls))
    return out


def cited_urls(text: str) -> set[str]:
    """The addresses the report's prose cites, not everything the search turned up: the addresses
    written there, and its numbered citations looked up in the appended source list."""
    body = prose(text)
    # one page per number: a citation through a digest counts as one host, not as all it names
    by_number = {n: url for numbers, url in source_entries(text)[1] for n in _numbers(numbers)}
    cited = {u.rstrip(".,;:") for u in URL_RE.findall(body)}
    for citation in CITATION_RE.findall(body):
        cited.update(by_number.get(n, "") for n in _numbers(citation))
    return cited - {""}


def publisher_mismatches(text: str, publishers: dict) -> dict:
    """Sentences of the prose that name a declared publisher and cite, but no address on one of its
    domains: how many, and their citation numbers. "backed" counts the sentences that cite the
    publisher and another site beside it. It marks, it does not judge: another site may report what
    a publisher said."""
    by_number = pages_by_number(text)
    names = {
        name: (re.compile(rf"(?<!\w){re.escape(name)}(?!\w)"), domains)
        for name, domains in publishers.items()
    }
    sentences, backed, marked = 0, 0, set()
    for line in prose(text).splitlines():
        for sentence in SENTENCE_END_RE.split(TRAILING_CITATION_RE.sub(r"\2\1\n", line)):
            numbers = {n for c in CITATION_RE.findall(sentence) for n in _numbers(c)}
            cited = [*URL_RE.findall(sentence), *(u for n in numbers for u in by_number.get(n, ()))]
            hosts = {public_host(u) for u in cited} - {""}
            if not hosts:
                continue
            words = URL_RE.sub("", sentence)
            named = [domains for pattern, domains in names.values() if pattern.search(words)]
            if any(not any(_is_site_host(h, d) for h in hosts) for d in named):
                sentences += 1
                marked |= {
                    n
                    for n in numbers
                    if not any(
                        _is_site_host(public_host(u), d)
                        for d in named
                        for u in by_number.get(n, ())
                    )
                }
            elif any(not all(_is_site_host(h, d) for h in hosts) for d in named):
                backed += 1
    return {"sentences": sentences, "backed": backed, "numbers": sorted(marked)}


def publisher_notice(numbers: list[int]) -> str:
    """The one line a reader of the report is shown: the citation numbers only, at most
    NOTICE_NUMBERS of them; "" when there are none."""
    if not numbers:
        return ""
    shown = ", ".join(f"[{n}]" for n in numbers[:NOTICE_NUMBERS])
    if len(numbers) > NOTICE_NUMBERS:
        shown += f" and {len(numbers) - NOTICE_NUMBERS} more"
    return (
        f"{len(numbers)} citations name a publisher but lead to another site, please check: {shown}"
    )


def judge_cited(
    text: str,
    template: str,
    list_doc: dict,
    min_hosts: int,
    private_domains=(),
) -> tuple[str, str]:
    """What a report that passed the floors really found, read from what its prose cites and from
    its headings. An address the query itself gave (a list entry's) that the appended source list
    does not hold is not a finding."""
    given = {str(e.get("url", "")).rstrip("/") for e in list_doc.get("entries", [])}
    listed = {url.rstrip("/") for _n, url in source_entries(text)[1]}
    hosts = {
        public_host(u, private_domains)
        for u in cited_urls(text)
        if u.rstrip("/") in listed or u.rstrip("/") not in given
    } - {""}
    if all(any(h == e or h.endswith("." + e) for e in ENCYCLOPAEDIAS) for h in hosts):
        return NO_RESULT, "no source outside the general encyclopaedias"
    if len(hosts) < min_hosts:
        return NO_RESULT, f"fewer than {min_hosts} distinct public hosts cited"
    wanted = {
        slug(m.group(2))
        for ln in template.splitlines()
        if (m := HEADING_RE.match(ln)) and slug(m.group(2)) != "sources"
    }
    bodies = [body for _level, title, body in sections(text) if slug(title) in wanted]
    if bodies and not any(has_content(b) for b in bodies):
        return NO_RESULT, "every section of the report is not found"
    return OK, ""


# ----------------------------------------------------------------------------- tags (no model)


def sections(text: str) -> list[tuple[int, str, str]]:
    """Markdown sections (level, title, body); a body runs to the next heading of the same or a higher level."""
    lines = text.splitlines()
    heads = [
        (i, len(m.group(1)), m.group(2))
        for i, ln in enumerate(lines)
        if (m := HEADING_RE.match(ln))
    ]
    out = []
    for k, (i, level, title) in enumerate(heads):
        end = len(lines)
        for i2, level2, _ in heads[k + 1 :]:
            if level2 <= level:
                end = i2
                break
        out.append((level, title, "\n".join(lines[i + 1 : end])))
    return out


def slug(title: str) -> str:
    """A heading for comparison: lower case, words joined by "-", a leading number dropped."""
    return re.sub(r"^[0-9-]+", "", re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-"))


def _says_something(chunk: str) -> bool:
    lines = [ln for ln in chunk.splitlines() if re.search(r"[A-Za-z0-9]", ln)]
    if not lines:
        return False
    # a section that opens "not found ..." declares itself empty, however long the explanation
    # after it is; "not found ..., but <something>" is a finding
    opening = re.split(r"[.;:!(\u2013\u2014]", lines[0].lower(), maxsplit=1)[0]
    opening = " ".join(re.sub(r"[^a-z]+", " ", opening).split())
    if not re.match(rf"({'|'.join(NOT_FOUND)})\b", opening):
        return True
    return bool(re.search(r"\b(but|however|although|except)\b", opening))


def has_content(body: str) -> bool:
    """True when the section, or one of its subsections, holds more than "not found"."""
    return any(_says_something(c) for c in re.split(r"(?m)^#{1,6}[ \t].*$", body))


def dimefil_found(text: str) -> list[str]:
    found = set()
    for _level, title, body in sections(text):
        t = re.sub(r"[^a-z]+", "-", title.lower()).strip("-")
        for inst in DIMEFIL:
            named = t == inst or t.startswith(inst + "-") or t.endswith("-" + inst)
            if (named or inst in t.split("-")) and has_content(body):
                found.add(inst)
    return [i for i in DIMEFIL if i in found]


def make_tags(text: str, job: dict, list_doc: dict) -> dict:
    """The identifiers are those the prose names: a source list holds hundreds of titles and addresses
    the report never uses, and the address of a cited page is not a statement either."""
    said = URL_RE.sub(" ", prose(text))
    return {
        "subject": job["subject"],
        "report_type": job["report_type"],
        "tlp": job.get("tlp", "amber"),
        "dimefil": dimefil_found(text) if list_doc.get("scheme") == "dimefil" else [],
        "cve": sorted({m.upper() for m in CVE_RE.findall(said)}),
        "attack": sorted(set(ATTACK_RE.findall(said))),
    }


# ----------------------------------------------------------------------------- the cited pages
#
# The job writes which pages its report cites; a reader with no credentials fetches them
# (hnx_cti_research_pages.py); the matcher, with no network, shows each cited sentence the passage
# of its source it rests on. A passage is copied from the saved text by code, never typed by a model.

PAGES_LIST_SCHEMA = "hnx-cti-research-pages-list/1"
MATCH_SCHEMA = "hnx-cti-research-match/1"
MATCH_NOTE = (
    "A passage exists in a cited source. It does not show that the claim reads it correctly."
)
MATCHED, WEAK, NOT_FOUND_IN, UNREADABLE = "matched", "weak", "not-found", "source-unreadable"
NOT_JUDGED = "not-judged"  # a report's own advice, or too few words to look for
OUTCOMES = (NOT_JUDGED, UNREADABLE, NOT_FOUND_IN, WEAK, MATCHED)  # what says most comes last
PASSAGE_CHARS = 300
SNIPPET_CHARS = 1000
PAGES_MAX = 400
PAGE_TEXT_BYTES = 8 << 20
MATCH_SCORE, WEAK_SCORE = 0.6, 0.35
QUOTE_WORDS = 3
TEASER_CHARS = 1000
SPANS_MAX, SPAN_CHARS = 2000, 80
REPORT_TEXT_CHARS = 8_000_000  # of all pages of a report; the matcher holds them in memory
MATCH_TRIES = 3
CLAIM_FEATURES = 3  # fewer things said than this cannot be looked for
LISTING_FEATURES = 8  # a line of a listing that says less names who or how, and claims nothing
# parts of a brief that hold its own advice: no source says it, so no passage is no fault
ADVICE_RE = re.compile(r"(?i)what to (?:watch|do)|detection and mitigation|recommend")
# parts that list who and by what means; a line there without a number or date is a label, no claim
LISTING_RE = re.compile(r"(?i)^\W*(?:who\b|how it is observed|caveats?\b|gaps?\b|cross-cutting)")
LIST_MARK_RE = re.compile(r"(?:^|(?<=[:;,]\s)|(?<=\band\s))\s*\(\d{1,2}\)\s|^\s*\d{1,2}[.)]\s")
LEAD_RE = re.compile(r"^\s*(?:[-*]\s+)?\*\*([^*]{3,80})\*\*")
NEGATIONS = frozenset("not no never none nor neither cannot without nothing nobody".split())  # noqa: SIM905
MONTHS = "january february march april may june july august september october november december"
# "$2B+", "RMB 1.9bn" and "2 billion" say the same
SUM_RE = re.compile(
    r"((?:[$\u20ac\u00a3\u00a5]|\b[A-Z]{3}\s)\s?\d[\d.,]*)\s?(bn|[BMKT]|mn?|k|tn?)\b"
)
SUM_WORDS = {"b": "billion", "m": "million", "k": "thousand", "t": "trillion"}
SCALES = {"thousand": 3, "million": 6, "billion": 9, "trillion": 12}
SCALED_RE = re.compile(rf"(?i)\b(\d[\d,]{{0,30}}(?:\.\d{{1,30}})?)\s({'|'.join(SCALES)})\b")
NUMBER_WORDS = {w: str(i) for i, w in enumerate(
    ["two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"], 2)}  # fmt: skip
NUMBER_WORDS |= {w: str(i * 10) for i, w in enumerate(
    "twenty thirty forty fifty sixty seventy eighty ninety".split(), 2)}  # fmt: skip  # noqa: SIM905
TENS_RE = re.compile(
    r"(?i)\b(twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety)-(one|two|three|four|five|six|seven"
    r"|eight|nine)\b"
)
# "CVE-2026-1001, -1002" and "CVE-2026-1001/1002"
SHORT_CVE_RE = re.compile(
    r"(?i)(CVE-(\d{4})-\d{4,7})(?:\s?/\s?-?|,?\s(?:and\s|&\s)?-)(?:(\d{4})-)?(\d{4,7})\b"
)
STOPWORDS = frozenset(
    """a about according after against all also although an and any are as at be because been
    before being between both but by can could did do does during each for from further had has
    have he her here his how however if in including into is it its may might more moreover most
    of on one only or other our out over per said say says she should since so some such than that
    the their them then there these they this those through thus to under until up use used using
    was we were what when where which while who whom why will with within would you""".split()  # noqa: SIM905
)
GAP_RE = re.compile(r"\u2026|\.{3}|\[[^\[\]]*\]")  # what a quote leaves out or puts in
QUOTE_RE = re.compile(
    r'["\u201c\u201e\u00ab]([^"\u201c\u201d\u201e\u00ab\u00bb]{2,})["\u201d\u00bb]'
)
# single marks; an apostrophe inside a word is none
SINGLE_QUOTE_RE = re.compile(
    r"(?<!\w)['\u2018](?=[^\W\d])((?:[^'\u2018\u2019]|(?<=\w)['\u2019](?=\w))+)['\u2019](?!\w)"
)
SEGMENT_END_RE = re.compile(r"(?<=[.!?])[\"'\u201d\u2019)\]]*\s+|\n+(?=[^a-z])")
WORD_RE = re.compile(r"[^\W_](?:[^\W_]|\u00ad)*")
TOKEN_RE = re.compile(r"\d+(?:,\d{3})*(?:\.\d+)?|[^\W\d_](?:[\w]|['\u2019](?=\w))*")
ID_RES = (
    CVE_RE,
    ATTACK_RE,
    re.compile(r"\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b", re.IGNORECASE),
    IPV4_RE,
)
_MONTH = rf"(?:{'|'.join(MONTHS.split())}|(?:jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)\b\.?)"
_DAYS = r"(\d{1,2})(?:st|nd|rd|th)?(?:\s*(?:-|\u2013|and|to)\s*(\d{1,2})(?:st|nd|rd|th)?)?"
DAY_RE = re.compile(rf"(?i)\b{_DAYS}\s+(?:of\s+)?{_MONTH}|\b{_MONTH}\s+{_DAYS}\b(?!,\d)")
ISO_DATE_RE = re.compile(r"\b(\d{4})-(0[1-9]|1[0-2])-(\d{2})\b")
MARKUP_RE = re.compile(rf"\[?{CITATION_RE.pattern}\]?(?:\([^()\s]*\))?|{URL_RE.pattern}")
# a group of citations: markers with nothing but white space and list punctuation between them
CITED_RE = re.compile(rf"(?:{MARKUP_RE.pattern})(?:[\s,;]*(?:{MARKUP_RE.pattern}))*")


def fetchable(url: str, private_domains=(), private_networks=()) -> bool:
    """A page the reader may be asked for: public by form, not out of the library, not in one of
    the site's own ranges. The reader judges the addresses the name resolves to."""
    host = public_host(url, private_domains)
    if not host or LIBRARY_PATH_RE.search(url):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return not any(ip in ipaddress.ip_network(n, strict=False) for n in private_networks)


def cited_claims(text: str) -> list[tuple[str, list[int], list[str], str]]:
    """(claim, its citation numbers, its addresses, its part) for the cited prose; the part is
    "advice", "listing" (see ADVICE_RE and LISTING_RE), "after" for what a sentence says after its
    last citation, or "". A
    claim is what a sentence says up to a group of citations: a sentence that names one source for
    each of its parts is judged part by part, each against its own source."""
    by_number = pages_by_number(text)
    out = []
    heading = lead = ""
    for line in prose(text).splitlines():
        if HEADING_RE.match(line):
            heading, lead = line, ""
            continue
        if not line.strip():
            continue
        found = LEAD_RE.match(line)
        lead = found.group(1) if found else lead
        part = ""
        if ADVICE_RE.search(heading) or ADVICE_RE.search(lead):
            part = "advice"
        elif LISTING_RE.search(heading.lstrip("# ")) or LISTING_RE.search(lead):
            part = "listing"
        parts: list[str] = []
        for piece in SENTENCE_END_RE.split(TRAILING_CITATION_RE.sub(r"\2\1\n", line)):
            # a full stop inside quotation marks does not end the sentence
            if parts and _open_quote(parts[-1]):
                parts[-1] += " " + piece
            else:
                parts.append(piece)
        for sentence in parts:
            start = 0
            for group in CITED_RE.finditer(sentence):
                claim, start = sentence[start : group.end()].strip(" ,;:.\n\t"), group.end()
                numbers = sorted({n for c in CITATION_RE.findall(group[0]) for n in _numbers(c)})
                urls = [u.rstrip(".,;:") for u in URL_RE.findall(group[0])]
                urls += [u for n in numbers for u in by_number.get(n, ())]
                out.append((claim, numbers, list(dict.fromkeys(urls)), part))
            # what follows the last citations is said on their word too, and judged by itself
            rest = sentence[start:].strip(" ,;:.)\u2013\u2014-\n\t")
            if start and WORD_RE.search(rest):
                out.append((rest, *out[-1][1:3], "after"))
    return out


def _open_quote(text: str) -> bool:
    return text.count('"') % 2 == 1 or text.count("\u201c") > text.count("\u201d")


def queue_pages(record: dict, data_root: str, settings: dict, snippets: dict) -> int:
    """Write the list of the pages a record's report cites, for the reader. A refused report gets
    none: nothing of it is fetched or shown. How many pages were listed."""
    if record.get("status") in (PRIVATE_SOURCE, "pending") or record.get("research_status") in (
        PRIVATE_SOURCE,
        "pending",
    ):
        return 0
    domains = settings.get("private_domains") or []
    networks = settings.get("private_networks") or []
    by_number = pages_by_number(record["report"])
    wanted: dict[str, list[int]] = {}
    for _claim, numbers, urls, _part in cited_claims(record["report"]):
        for url in urls:
            if fetchable(url, domains, networks):
                held = wanted.setdefault(url, [])
                held += [n for n in numbers if url in by_number.get(n, ()) and n not in held]
    if not wanted:
        return 0
    most = int(settings.get("pages_max", PAGES_MAX))
    doc = {
        "schema": PAGES_LIST_SCHEMA,
        "run_id": record["run_id"],
        "job": record["job"],
        "tlp": record.get("tlp", "amber"),
        "refuse_domains": domains,
        "refuse_networks": networks,
        "left_out": max(0, len(wanted) - most),
        "pages": [
            {"numbers": sorted(n), "url": u, "snippet": snippets.get(u, "")}
            for u, n in list(wanted.items())[:most]
        ],
    }
    path = os.path.join(data_root, "pages", record["lane"], "in", f"{record['run_id']}.json")
    write_atomic(path, dump(doc), 0o640)  # the directory's group is the reader's
    return len(doc["pages"])


# ----------------------------------------------------------------------------- the match


def _plain(text: str) -> str:
    """Look-alike forms folded, invisible characters dropped, defanged addresses read back (the
    rules of homelabnext.grounding that apply here; this driver imports nothing of the package)."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    text = re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", text)
    return re.sub(r"(?i)\bhxxp", "http", text)


def features(text: str) -> tuple[dict[str, str], bool]:
    """({what a text says: kind}, whether it negates). Kinds: id, number, date, count, name, word.
    A day beside its month and a year are dates: they say when, often of the report and not of the
    fact. A spelled number is a count, often of the writer's own ("three things follow")."""
    text = MARKUP_RE.sub(" ", _plain(text))
    text = SUM_RE.sub(lambda m: f"{m[1]} {SUM_WORDS[m[2][0].lower()]}", text)
    text = TENS_RE.sub(
        lambda m: str(sum(int(NUMBER_WORDS.get(w.lower(), 1)) for w in m.groups())), text
    )
    for _ in range(50):  # a list of ids is often shortened
        text, more = SHORT_CVE_RE.subn(lambda m: f"{m[1]} CVE-{m[3] or m[2]}-{m[4]}", text)
        if not more:
            break
    out: dict[str, str] = {}
    for pattern in ID_RES:
        for m in pattern.finditer(text):
            out[m.group(0).upper()] = "id"
        text = pattern.sub(" ", text)
    months = MONTHS.split()
    text = ISO_DATE_RE.sub(lambda m: f"{m[1]} {months[int(m[2]) - 1].title()} {int(m[3])}", text)
    for m in DAY_RE.finditer(text):
        for number in filter(None, m.groups()):
            out[f"#{int(number)}"] = "date"
    for m in SCALED_RE.finditer(text):
        out[_number(m[1], SCALES[m[2].lower()])] = "number"
    text = SCALED_RE.sub(" ", text)
    negated = False
    for i, m in enumerate(TOKEN_RE.finditer(text)):
        token = m.group(0)
        if token[0].isdigit():
            year = re.fullmatch(r"(?:19|20)\d\d", token)
            number, kind = _number(token), "date" if year else "number"
            if out.get(number) != "date":
                out[number] = kind
            continue
        low = token.lower().replace("\u2019", "'")
        if low in NEGATIONS or low.endswith("n't"):
            negated = True
            continue
        low = low.removesuffix("'s")
        if low in NUMBER_WORDS:
            out.setdefault("#" + NUMBER_WORDS[low], "count")
        elif low in months and token[0].isupper():
            out["@" + low[:3]] = "date"
        elif low not in STOPWORDS:
            # a sentence's first word has its capital anyway
            name = any(c.isdigit() for c in token) or any(c.isupper() for c in token[1:])
            name = name or (token[0].isupper() and i > 0)
            if (name and len(low) > 1) or len(low) > 3:
                out.setdefault(_stem(low), "name" if name else "word")
    return out, negated


def _number(token: str, scale: int = 0) -> str:
    """A number by its value: "2.1 million" and "2,100,000" are the same."""
    whole, _, part = token.replace(",", "")[:60].partition(".")
    part = part.ljust(scale, "0")
    whole, part = (whole + part[:scale]).lstrip("0") or "0", part[scale:].rstrip("0")
    return f"#{whole}.{part}" if part else f"#{whole}"


def _stem(word: str) -> str:
    for end in ("ing", "ed", "es", "s"):
        if word.endswith(end) and len(word) - len(end) >= 4:
            word = word[: -len(end)]
            break
    return word.removesuffix("e") if len(word) > 4 else word


def segments(text: str) -> list[tuple[int, int]]:
    """The spans of a source's sentences and blocks, none longer than a passage."""
    spans, start = [], 0
    for m in [*SEGMENT_END_RE.finditer(text), None]:
        end = m.start() if m else len(text)
        while end - start > PASSAGE_CHARS:  # cut a long one between words
            cut = text.rfind(" ", start + 1, start + 200)
            cut = cut if cut > start else start + 200
            spans.append((start, cut))
            start = cut + (text[cut] == " ")
        if text[start:end].strip():
            spans.append((start, end))
        start = m.end() if m else end
    if len(spans) <= SPANS_MAX:
        return spans
    joined = [spans[0]]  # a page of tiny lines: the work grows with the spans, not with the text
    for start, end in spans[1:]:
        if joined[-1][1] - joined[-1][0] < SPAN_CHARS and end - joined[-1][0] <= PASSAGE_CHARS:
            joined[-1] = (joined[-1][0], end)
        else:
            joined.append((start, end))
    return joined


def _words(text: str) -> tuple[str, list[int], list[tuple[int, int]]]:
    """The text's words in lower case, one space around each; where each starts in that string;
    and each word's span in the text. A quote is its words in their order: capitals, quotation
    marks, commas and line breaks differ between a page and a report that quotes it."""
    out, starts, spans, at = [" "], [], [], 1
    for m in WORD_RE.finditer(text):
        word = unicodedata.normalize("NFKC", m[0]).replace("\u00ad", "").lower()
        starts.append(at)
        spans.append(m.span())
        out.append(word + " ")
        at += len(word) + 1
    return "".join(out), starts, spans


class Source:
    """One cited page as the matcher holds it: kind is page, snippet or none; ``whole`` is false
    for a page whose text the reader cut."""

    def __init__(
        self, url: str, numbers: list[int], status: str, kind: str, text: str, whole: bool = True
    ):
        self.url, self.numbers, self.status, self.kind, self.text = url, numbers, status, kind, text
        self.whole = whole
        self.spans = segments(text)
        self.said = [features(text[a:b]) for a, b in self.spans]
        self.all = {f for said, _ in self.said for f in said}
        self._worded: tuple[str, list[int], list[tuple[int, int]]] | None = None

    def find(self, quote: str) -> tuple[int, int] | None:
        """Where the quoted words stand, whole words only; the first part of a quote with a gap."""
        self._worded = self._worded or _words(self.text)
        hay, starts, spans = self._worded
        first = None
        for part in GAP_RE.split(quote):
            needle, inner, _ = _words(part)
            if not inner:
                continue
            found = hay.find(needle)
            if found < 0:
                return None
            if first is None:
                i = bisect.bisect_left(starts, found + 1)
                first = spans[i][0], spans[i + len(inner) - 1][1]
        return first

    def window(self, weights: dict[str, float], holding: tuple[int, int] | None = None):
        """(score, start, end, what it holds, whether it negates): the passage of at most
        PASSAGE_CHARS that says most of the sentence; with ``holding``, one around that span."""
        total = sum(weights.values()) or 1.0
        hits = [weights.keys() & said.keys() for said, _ in self.said]
        best = None
        for i, (start, _) in enumerate(self.spans):
            held: set[str] = set()
            for j in range(i, len(self.spans)):
                end = self.spans[j][1]
                if end - start > PASSAGE_CHARS:
                    break
                held |= hits[j]
                if holding and not (start <= holding[0] and holding[1] <= end):
                    continue
                score = sum(weights[f] for f in held) / total
                key = (score, start - end)  # then the shortest, then the first
                if best is None or key > best[0]:
                    best = (key, i, j, set(held))
        if best is None:
            if not holding:
                return 0.0, 0, 0, set(), False
            start, end = holding[0], min(holding[1], holding[0] + PASSAGE_CHARS)
            said, negated = features(self.text[start:end])
            held = weights.keys() & said.keys()
            return sum(weights[f] for f in held) / total, start, end, held, negated
        (score, _), i, j, held = best
        top = max(len(h) for h in hits[i : j + 1])
        negated = any(self.said[k][1] for k in range(i, j + 1) if top and len(hits[k]) * 2 >= top)
        return score, self.spans[i][0], self.spans[j][1], held, negated


def judge_claim(claim: str, sources: list[Source], rarity, part: str = "") -> dict:
    """The outcome of one cited claim against the sources it cites, and the passage shown."""
    said, negated = features(LIST_MARK_RE.sub(" ", claim))
    fixed = {"id": 4.0, "number": 3.0, "name": 2.0, "date": 1.0, "count": 1.0}
    weights = {f: fixed.get(kind) or rarity(f) for f, kind in said.items()}
    hard = {f for f, kind in said.items() if kind in ("id", "number")}
    dates = {f for f, kind in said.items() if kind == "date"}
    soft = dates | {f for f, kind in said.items() if kind == "count"}
    readable = [s for s in sources if s.kind != "none"]
    unread = not sources or any(s.kind != "page" or not s.whole for s in sources)
    words = re.sub(rf"\s*(?:{MARKUP_RE.pattern})", "", claim)
    quotes = QUOTE_RE.findall(words) + SINGLE_QUOTE_RE.findall(words)
    quotes = [q for q in quotes if len(q.split()) >= QUOTE_WORDS]
    places = [next(((s, at) for s in readable if (at := s.find(q))), None) for q in quotes]
    absent = hard - {f for s in readable for f in s.all}
    missing = [q for q, place in zip(quotes, places, strict=True) if place is None]
    row = {"outcome": UNREADABLE, "why": "no cited source could be read", "score": 0.0,
           "source": None, "start": 0, "end": 0, "passage": "", "sha256": "", "quotes": len(quotes),
           "quotes_missing": 0 if unread else len(missing),
           "quotes_unchecked": len(missing) if unread else 0}  # fmt: skip
    if len(said) < CLAIM_FEATURES and not quotes:
        return row | {"outcome": NOT_JUDGED, "why": "too few words to look for"}
    label = part == "listing" and not hard and not dates and not quotes
    if label and len(said) < LISTING_FEATURES:
        return row | {"outcome": NOT_JUDGED, "why": "a listing without a number or date"}

    def judged(source, holding, score, held, negates) -> tuple[str, str]:
        if source.kind == "snippet":
            # a snippet that lacks something says nothing about the page
            if score >= WEAK_SCORE or holding:
                return WEAK, "snippet only"
            return UNREADABLE, "page unread, snippet does not settle it"
        if missing:
            fault = "quoted words not in the source"
        elif absent:
            fault = "a number or id is in no cited source"
        elif not holding and score < WEAK_SCORE:
            fault = "too little of the claim in any passage"
        elif negates != negated:
            return WEAK, "one side is negated"
        elif not hard <= held:
            return WEAK, "a number or id is outside the passage"
        elif not soft <= held:
            return WEAK, "a date or a count is outside the passage"
        elif not holding and score < MATCH_SCORE:
            return WEAK, "part of the claim only"
        else:
            return MATCHED, ""
        if unread:  # it may stand on the page that could not be read
            return UNREADABLE, f"{fault}, and a cited page could not be read"
        if part == "advice" and not missing and not absent:
            return NOT_JUDGED, "the report's own advice"
        if part == "listing" and not dates and not missing and not absent:
            return NOT_JUDGED, "a listing without a number or date"
        return NOT_FOUND_IN, fault

    if part == "after" and not hard and not quotes:  # the writer's comment on what is cited
        row.update(outcome=NOT_JUDGED, why="said after the citation, without a number or quotation")
        return row
    best = None
    together: set[str] = set()
    for source in readable:
        holding = next((at for s, at in filter(None, places) if s is source), None)
        score, start, end, held, negates = source.window(weights, holding)
        together |= held
        outcome, why = judged(source, holding, score, held, negates)
        key = (OUTCOMES.index(outcome), holding is not None, score)
        if best is None or key > best[0]:
            best = (key, outcome, why, score, source, start, end)
    if best:
        _, outcome, why, score, source, start, end = best
        whole = sum(weights[f] for f in together) >= MATCH_SCORE * (sum(weights.values()) or 1.0)
        if outcome == NOT_FOUND_IN and not missing and not absent and whole:
            outcome, why = WEAK, "spread over several sources"
        row.update(outcome=outcome, why=why, score=round(score, 3))
        if outcome != UNREADABLE and end > start:
            row.update(source=sources.index(source), start=start, end=end)
            row["passage"] = source.text[start:end]
            row["sha256"] = hashlib.sha256(source.text.encode()).hexdigest()
    return row


def match_report(record: dict, sources: dict[str, Source]) -> dict:
    """The match document of one record. The same inputs give the same document."""
    used: list[Source] = []
    documents = [s.all for s in sources.values() if s.kind != "none"]
    seen: dict[str, int] = {}
    for said in documents:
        for f in said:
            seen[f] = seen.get(f, 0) + 1

    def rarity(f: str) -> float:
        return 0.5 + 0.5 * min(2.0, math.log((len(documents) + 1) / (seen.get(f, 0) + 1)))

    rows = []
    for claim, numbers, urls, part in cited_claims(record["report"]):
        cited = [sources.get(u) or Source(u, [], "not-listed", "none", "") for u in urls]
        row = judge_claim(claim, cited, rarity, part)
        if row["source"] is not None:
            found = cited[row["source"]]
            if found not in used:
                used.append(found)
            row["source"] = used.index(found)
        rows.append({"claim": claim, "numbers": numbers, "part": part, **row})
    marked = {
        o: sorted({n for r in rows if r["outcome"] == o for n in r["numbers"]})
        for o in OUTCOMES
        if o != MATCHED
    }
    statuses: dict[str, int] = {}
    for s in sources.values():
        statuses[s.status] = statuses.get(s.status, 0) + 1
    return {
        "schema": MATCH_SCHEMA,
        "note": MATCH_NOTE,
        "run_id": record["run_id"],
        "job": record["job"],
        "lane": record["lane"],
        "tlp": record.get("tlp", "amber"),
        "report_sha256": record.get("report_sha256", ""),
        "counts": {
            "claims": len(rows),
            **{o: sum(r["outcome"] == o for r in rows) for o in OUTCOMES},
            "quotes_missing": sum(r["quotes_missing"] for r in rows),
            "pages": statuses,
            "snippet_only": sum(s.kind == "snippet" for s in sources.values()),
        },
        "marked": marked,
        "sources": [
            {
                "url": s.url,
                "numbers": s.numbers,
                "kind": s.kind,
                "status": s.status,
                "sha256": hashlib.sha256(s.text.encode()).hexdigest(),
            }
            for s in used
        ],
        "claims": rows,
    }


def _read_bytes(path: str, limit: int) -> bytes:
    """A regular file, never through a link: the reader's directory is not trusted."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError("not a file")
        return f.read(limit)


def load_sources(data_root: str, lane: str, run_id: str, read: bool = True) -> dict[str, Source]:
    """{address: Source} from the list and the reader's manifest; a page's text is used only when
    it is the one the manifest hashed, else the row's snippet. Pages past what the matcher holds in
    memory, and with ``read`` false every page, count as not read."""
    root = os.path.join(data_root, "pages", lane)
    listed = json.loads(_read_bytes(os.path.join(root, "in", f"{run_id}.json"), PAGE_TEXT_BYTES))
    got = json.loads(_read_bytes(os.path.join(root, "got", f"{run_id}.json"), PAGE_TEXT_BYTES))
    rows = {r.get("url"): r for r in got["pages"] if isinstance(r, dict)}
    out: dict[str, Source] = {}
    left = REPORT_TEXT_CHARS if read else 0
    for i, page in enumerate(listed["pages"]):
        row = rows.get(page["url"], {})
        status, text = str(row.get("status", "not-read")), ""
        if status == OK:
            try:
                data = _read_bytes(os.path.join(root, "got", run_id, f"{i}.txt"), PAGE_TEXT_BYTES)
                if hashlib.sha256(data).hexdigest() != row.get("sha256"):
                    raise ValueError("the text is not the one hashed")
                text = data.decode()
                if len(text) > left:
                    raise ValueError("more text than is held for one report")
                left -= len(text)
            except (OSError, ValueError):
                status, text = "not-read", ""
        kind = "page" if text else "none"
        if not text and page.get("snippet"):
            kind, text = "snippet", str(page["snippet"])
        elif 0 < len(text) < TEASER_CHARS:
            kind = "snippet"  # what a pay or login wall lets through says nothing about the rest
        whole = row.get("cut") is not True
        out[page["url"]] = Source(page["url"], page.get("numbers", []), status, kind, text, whole)
    return out


def read_record(path: str) -> dict:
    doc = _read_json(path)
    if not (
        isinstance(doc, dict)
        and isinstance(doc.get("report"), str)
        and doc.get("lane") in LANES
        and RUN_ID_RE.match(str(doc.get("run_id", "")))
        and JOB_RE.match(str(doc.get("job", "")))
    ):
        raise Refused(f"{os.path.basename(path)} is not a record")
    return doc


def match_path(record_path: str) -> str:
    return record_path.removesuffix(".json") + ".match.json"


def write_match(record_path: str, record: dict, data_root: str, read: bool = True) -> dict:
    """The match beside the record, and its counts beside the job's last-run summary."""
    doc = match_report(record, load_sources(data_root, record["lane"], record["run_id"], read))
    write_atomic(match_path(record_path), dump(doc))
    state = os.path.join(data_root, record["lane"], "state", record["job"])
    if (read_last(f"{state}.last.json") or {}).get("run_id") == record["run_id"]:
        keys = ("run_id", "note", "counts", "marked")
        write_atomic(f"{state}.match.json", dump({k: doc[k] for k in keys}))
    return doc


def _mtime(path: str) -> float:
    try:
        return os.stat(path, follow_symlinks=False).st_mtime
    except OSError:
        return 0.0


def _tries(data_root: str, lane: str, run_id: str) -> int:
    """How many matches of this run began and never ended."""
    try:
        return int(_read_bytes(os.path.join(data_root, lane, "state", f"{run_id}.match-tries"), 16))
    except (OSError, ValueError):
        return 0


def cmd_match(args) -> int:
    """Every list of the lanes whose pages are in and whose record has no match as new as them."""
    done: set[str] = set()
    failed = 0
    while True:  # pages that arrive while this runs do not start the unit again: look once more
        todo = []
        for lane in args.lane:
            root = os.path.join(args.data_root, "pages", lane)
            try:
                names = sorted(os.listdir(os.path.join(root, "in")))
            except FileNotFoundError:
                continue
            for name in names:
                run_id = name.removesuffix(".json")
                got = os.path.join(root, "got", name)
                if name.endswith(".json") and RUN_ID_RE.match(run_id) and _mtime(got):
                    todo.append((lane, run_id, os.path.join(root, "in", name), got))
        todo = [t for t in todo if t[:2] not in done]
        if not todo:
            return 1 if failed else 0
        # a run that was killed here leaves its number of tries: it goes last, and is given up
        tries = {t[:2]: _tries(args.data_root, *t[:2]) for t in todo}
        for lane, run_id, listed, got in sorted(todo, key=lambda t: tries[t[:2]]):
            done.add((lane, run_id))
            tried = os.path.join(args.data_root, lane, "state", f"{run_id}.match-tries")
            try:
                job = str(_read_json(listed).get("job", ""))
                if not JOB_RE.match(job):
                    raise Refused("the list names no job")
                path = os.path.join(args.data_root, lane, "out", job, f"{run_id}.json")
                if _mtime(match_path(path)) >= _mtime(got):
                    continue
                record, read = read_record(path), tries[lane, run_id] < MATCH_TRIES
                write_atomic(tried, str(tries[lane, run_id] + 1).encode())
                counts = write_match(path, record, args.data_root, read)["counts"]
                os.unlink(tried)
                if not read:
                    log(f"match {lane}/{run_id}: given up, no page of it is judged")
                    failed += 1
                said = ", ".join(f"{o} {counts[o]}" for o in reversed(OUTCOMES))
                log(f"match {lane}/{run_id}: {counts['claims']} cited claims: {said}")
            except (OSError, ValueError, KeyError, TypeError, AttributeError, Refused) as e:
                log(f"match {lane}/{run_id}: {type(e).__name__}")
                failed += 1


def _show(doc: dict, row: dict) -> str:
    out = f"[{row['outcome']}] {row['claim']}\n"
    if row["why"]:
        out += f"    why: {row['why']}\n"
    if row["source"] is not None:
        source = doc["sources"][row["source"]]
        out += f"    passage ({source['kind']}): {' '.join(row['passage'].split())}\n"
        out += f"    address: {source['url']}\n"
    # a page's text is another's: no control character reaches the terminal
    return "".join(c for c in out if c == "\n" or unicodedata.category(c)[0] != "C")


def cmd_match_show(args) -> int:
    doc = _read_json(match_path(args.record))
    print(MATCH_NOTE)
    print(json.dumps(doc["counts"], sort_keys=True))
    for row in doc["claims"]:
        print(_show(doc, row), end="")
    return 0


def cmd_match_replay(args) -> int:
    """Kept records, without the research service: a record whose pages are in is matched now, one
    without a list gets its list (the reader's unit then fetches; replay again for the match)."""
    settings = load_settings(args.config_dir)
    rows: list[tuple[str, dict, dict]] = []
    for path in args.record:
        record = read_record(path)
        root = os.path.join(args.data_root, "pages", record["lane"])
        name = f"{record['run_id']}.json"
        if _mtime(os.path.join(root, "got", name)):
            doc = write_match(path, record, args.data_root)
            rows += [(record["run_id"], doc, r) for r in doc["claims"]]
            print(json.dumps({"run_id": record["run_id"], **doc["counts"]}, sort_keys=True))
        elif _mtime(os.path.join(root, "in", name)):
            print(f"{record['run_id']}: waiting for the page reader")
        else:
            n = queue_pages(record, args.data_root, settings, {})
            print(f"{record['run_id']}: {n} pages listed for the reader")
    if args.sample:
        picker = random.Random(args.seed)
        for title, chosen in (
            (MATCHED, [r for r in rows if r[2]["outcome"] == MATCHED]),
            ("marked", [r for r in rows if r[2]["outcome"] in (WEAK, NOT_FOUND_IN)]),
        ):
            n = min(args.sample, len(chosen))
            print(f"\n== {title}: {n} of {len(chosen)} (seed {args.seed})")
            for run_id, doc, row in picker.sample(chosen, n):
                print(f"{run_id} {_show(doc, row)}", end="")
    return 0


# ----------------------------------------------------------------------------- files


def write_atomic(path: str, data: bytes, mode: int = 0o600) -> None:
    """A temp file in the same directory, fsync, rename: a reader sees the old file or the new one."""
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    dfd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def dump(doc) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()


def read_credential(name: str) -> str:
    d = os.environ.get("CREDENTIALS_DIRECTORY", "")
    if not d:
        return ""
    try:
        with open(os.path.join(d, name), encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


# ----------------------------------------------------------------------------- notify


def notify(settings: dict, job: str, lane: str, status: str) -> bool | None:
    """One short alert: the job's name, its lane and a status word, never report text. True when
    posted, False when the post failed (an exception or a non-2xx), None when none is configured."""
    url = settings.get("notify_url") or ""
    if not url:
        return None
    headers = {"Content-Type": "text/plain; charset=utf-8"}
    token = read_credential("notify-token") or os.environ.get("HNX_CTI_RESEARCH_NOTIFY_TOKEN", "")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        url, data=f"{job} ({lane}): {status}".encode(), method="POST", headers=headers
    )
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect).open(
            req, timeout=20
        ) as r:
            return 200 <= r.status < 300
    except urllib.error.HTTPError as e:
        e.close()
        return False
    except Exception:
        return False


# ----------------------------------------------------------------------------- run


def run_id_from(dispatched: dict | None) -> str:
    cand = (dispatched or {}).get("run_id") or os.environ.get("HNX_RUN_ID", "")
    if isinstance(cand, str) and RUN_ID_RE.match(cand):
        return cand
    return f"{utc_now().strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"


def read_dispatch(args, instance: str, lane_root: str) -> dict | None:
    """The dispatcher's run file, through its reader (modules/orchestration README, "Module job
    units"): a refusal is a refusal of the run. Without a reader (a run by hand) there is none."""
    if not args.dispatch_reader:
        return None
    cmd = [
        args.dispatch_reader, "--dir", args.dispatch_dir, "--instance", instance,
        "--owner", args.dispatch_owner, "--consumed-dir", os.path.join(lane_root, "consumed"),
    ]  # fmt: skip
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        doc = json.loads(r.stdout) if r.returncode == 0 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        doc = None
    if not isinstance(doc, dict):
        raise Refused("the dispatcher's run file was refused by its reader")
    return doc


def do_research(
    engine: Engine, job: dict, query: str, settings: dict, creds, keep=lambda out: None
) -> dict:
    """Sign in once, start one bounded research, poll it, fetch the report. Returns the judged
    outcome: {status, why, text, sources, research_id, engine_status, signin_s, research_s}."""
    out = {
        "status": UNAVAILABLE, "why": "", "text": "", "sources": [], "research_id": "",
        "engine_status": "", "signin_s": 0.0, "research_s": 0.0,
    }  # fmt: skip
    interval = float(settings.get("poll_interval_s", POLL_INTERVAL_S))
    ceiling = float(job.get("max_runtime_s", settings.get("max_runtime_s", MAX_RUNTIME_S)))
    min_chars = int(job.get("min_report_chars", settings.get("min_report_chars", MIN_REPORT_CHARS)))
    min_sources = int(job.get("min_sources", settings.get("min_sources", MIN_SOURCES)))
    t0 = time.monotonic()
    try:
        engine.sign_in(*creds)
    except EngineUnavailable as e:
        out["why"] = f"sign-in refused or failed: {e}"
        return out
    out["signin_s"] = round(time.monotonic() - t0, 3)
    t1 = time.monotonic()
    rid = ""
    try:
        rid = out["research_id"] = engine.start(query)
        streak = 0
        while True:
            if time.monotonic() - t1 >= ceiling:
                engine.terminate(rid)
                out["status"], out["why"] = (
                    TIMEOUT,
                    f"no result within {int(ceiling)} s; terminated",
                )
                break
            try:
                st = engine.status(rid)
                streak = 0
            except EngineUnavailable as e:
                streak += 1
                if "HTTP 401" in str(e) or streak >= POLL_TRANSIENT_GIVEUP:
                    engine.terminate(rid)
                    out["why"] = f"status unavailable: {e}"
                    break
                time.sleep(interval)
                continue
            out["engine_status"] = st
            if st == "completed":
                payload = engine.report(rid)
                if settings.get("pages_enabled"):
                    # the fallback for a page the reader cannot read; never worth a report
                    with contextlib.suppress(EngineUnavailable):
                        out["snippets"] = engine.snippets(rid)
                text, sources = report_parts(payload)
                out["text"], out["sources"] = text, sources
                out["listed"] = [s["url"] for s in service_sources(payload)]
                if library_paths(text, out["listed"]):
                    keep(out)  # a stop during the library reads must not lose the report
                resolve_library(engine, out, settings.get("private_domains") or [])
                out["status"], out["why"] = judge(
                    out["text"], out["sources"], min_chars, min_sources
                )
                break
            if st in ("failed", "suspended"):
                out["status"], out["why"] = ENGINE_ERROR, f"the service ended the research as {st}"
                break
            time.sleep(interval)
    except EngineUnavailable as e:
        if rid:
            engine.terminate(rid)
        out["why"] = str(e)
    except Stopped:
        if rid:
            engine.terminate(rid)
        raise
    out["research_s"] = round(time.monotonic() - t1, 3)
    return out


def cmd_run(args) -> int:
    job_name, lane = args.job, args.lane
    if args.instance:
        job_name, _, lane = args.instance.rpartition("-")
    instance = f"{job_name}-{lane}"
    if lane not in LANES:
        raise Refused(f"lane must be one of {', '.join(LANES)}")
    jobs, lists, prompts = load_all(args.config_dir)
    if job_name not in jobs:
        raise Refused(f"the job table has no job {job_name!r}")
    job = jobs[job_name]
    settings = load_settings(args.config_dir)
    private_domains = settings.get("private_domains") or []
    private_networks = settings.get("private_networks") or []
    try:
        for n in private_networks:
            ipaddress.ip_network(n, strict=False)
    except (ValueError, TypeError) as e:
        raise Refused(
            "settings.json: private_networks holds something that is not a network"
        ) from e
    lane_root = os.path.join(args.data_root, lane)  # the lane writes only here
    dispatched = read_dispatch(args, instance, lane_root)
    run_id = run_id_from(dispatched)
    signal.signal(signal.SIGTERM, _on_term)

    started = utc_now()
    query = build_query(prompts[job["template"]], job, lists[job["list"]], started)
    log(f"run {run_id}: job {job_name} lane {lane}")
    rec_path = os.path.join(lane_root, "out", job_name, f"{run_id}.json")

    def make_record(outcome: dict, final: str, research_status: str) -> dict:
        return {
            "schema": SCHEMA,
            "run_id": run_id,
            "job": job_name,
            "lane": lane,
            "report_type": job["report_type"],
            "subject": job["subject"],
            "list": job["list"],
            "template": job["template"],
            "status": final,
            "research_status": research_status,
            "why": outcome["why"],
            "tlp": job.get("tlp", "amber"),
            "started": stamp(started),
            "finished": stamp(utc_now()),
            "tags": make_tags(outcome["text"], job, lists[job["list"]]),
            "sources": outcome["sources"],
            "report": outcome["text"],
            "report_sha256": hashlib.sha256(outcome["text"].encode()).hexdigest(),
            "query_sha256": hashlib.sha256(query.encode()).hexdigest(),
            "alerts_failed": 0,
            "engine": {
                "research_id": outcome["research_id"],
                "status": outcome["engine_status"],
                "signin_s": outcome["signin_s"],
                "research_s": outcome["research_s"],
                "sign_ins": 1 if base and all(creds) else 0,
            },
        }

    def keep(outcome: dict) -> None:
        pending = {**outcome, "why": "stopped before the library citations were read"}
        write_atomic(rec_path, dump(make_record(pending, "pending", "pending")))

    creds = (read_credential("research-username"), read_credential("research-password"))
    base = settings.get("research_url", "")
    if not (base and all(creds)):
        outcome = {
            "status": UNAVAILABLE, "why": "no research service url or account is configured",
            "text": "", "sources": [], "research_id": "", "engine_status": "",
            "signin_s": 0.0, "research_s": 0.0,
        }  # fmt: skip
    else:
        outcome = do_research(Engine(base), job, query, settings, creds, keep)

    # what the report cites, judged from the record's own fields. An address that is not public
    # outranks every other status: somebody must read that record before the job runs again
    private = private_addresses(
        outcome["text"], outcome.get("listed", []), private_domains, private_networks
    )
    if private:
        also = f" (also: {outcome['why']})" if outcome["why"] else ""
        outcome["status"] = PRIVATE_SOURCE
        if library := library_references(outcome["text"], outcome.get("listed", [])):
            also = f"; distinct document library paths among them: {library}{also}"
        counts = outcome.get("library") or {}
        if counts.get("restricted"):
            also = f"; points into the restricted collection: {counts['restricted']}{also}"
        if counts.get("none"):
            words = ", ".join(f"{w} {n}" for w, n in counts.get("reasons", {}).items())
            also = (
                f"; points into the account's own library, origin unknown: {counts['none']}"
                f" ({words}){also}"
            )
        outcome["why"] = f"cited addresses that are not public http(s) addresses: {private}{also}"
    elif outcome["status"] == OK:
        outcome["status"], outcome["why"] = judge_cited(
            outcome["text"],
            prompts[job["template"]],
            lists[job["list"]],
            int(job.get("min_public_hosts", settings.get("min_public_hosts", MIN_PUBLIC_HOSTS))),
            private_domains,
        )

    mismatch = publisher_mismatches(outcome["text"], settings.get("publishers") or {})
    notice = publisher_notice(mismatch["numbers"])
    if notice:
        log(f"run {run_id}: {notice}")

    # alerts: on any non-ok status, and on ok when the job asks for them; a failed post never
    # aborts the run, it is counted (LL-676)
    research_status = outcome["status"]
    alerts_failed = 0
    wants_alert = research_status != OK or job.get("alert_on", "failure") == "always"
    if wants_alert and notify(settings, job_name, lane, research_status) is False:
        alerts_failed += 1
    final = FAILED if research_status == OK and alerts_failed else research_status

    record = make_record(outcome, final, research_status)
    record["alerts_failed"] = alerts_failed
    record["publisher_mismatch"] = mismatch
    if "library" in outcome:
        record["library"] = outcome["library"]
    if notice:  # beside the report, never in it; keys are sorted, so near the top
        record["attention"] = notice
    raw = dump(record)
    write_atomic(rec_path, raw)
    last = {
        "job": job_name,
        "lane": lane,
        "run_id": run_id,
        "status": final,
        "research_status": research_status,
        "started": record["started"],
        "finished": record["finished"],
        "alerts_failed": alerts_failed,
        "publisher_mismatch": mismatch,
        "record": rec_path,
        "record_sha256": hashlib.sha256(raw).hexdigest(),
    }
    if notice:
        last["attention"] = notice
    write_atomic(os.path.join(lane_root, "state", f"{job_name}.last.json"), dump(last))
    if settings.get("pages_enabled"):
        try:  # a mark for a reader, later: it never changes the run
            n = queue_pages(record, args.data_root, settings, outcome.get("snippets") or {})
            log(f"run {run_id}: {n} cited pages listed for the page reader")
        except Exception as e:
            log(f"run {run_id}: the cited pages were not listed: {type(e).__name__}")
    log(f"run {run_id}: {final}" + (f" ({outcome['why']})" if outcome["why"] else ""))
    return 0 if final == OK else 1


# ----------------------------------------------------------------------------- validate, status


def cmd_validate(args) -> int:
    jobs, lists, prompts = load_all(args.config_dir)
    load_settings(args.config_dir)  # what every run reads is judged at deploy too
    print(
        json.dumps(
            {"ok": True, "jobs": sorted(jobs), "lists": sorted(lists), "prompts": sorted(prompts)}
        )
    )
    return 0


def cmd_library_check(args) -> int:
    """What the library rules and the publisher check say of one kept record: counts only. Reads
    the record and the service's library; writes nothing and prints no address or text."""
    settings = load_settings(args.config_dir)
    private_domains = settings.get("private_domains") or []
    doc = _read_json(args.record)
    if not isinstance(doc, dict) or not isinstance(doc.get("report"), str):
        raise Refused("the record holds no report")
    raw = doc.get("sources")
    listed = (
        [str(s.get("url", "")) for s in raw if isinstance(s, dict)] if isinstance(raw, list) else []
    )
    paths = library_paths(doc["report"], listed)
    creds = (read_credential("research-username"), read_credential("research-password"))
    base = settings.get("research_url", "")
    if paths and not (base and all(creds)):
        raise Refused("no research service url or account is configured")
    text, counts = doc["report"], dict.fromkeys(ORIGINS, 0)
    if paths:
        rid = str((doc.get("engine") or {}).get("research_id", ""))
        if not re.match(r"^[A-Za-z0-9._-]{1,128}\Z", rid):
            raise Refused("the record names no research")
        engine = Engine(base)
        try:
            engine.sign_in(*creds)
        except EngineUnavailable as e:
            raise Refused(f"sign-in refused or failed: {e}") from e
        counts, resolved = library_outcome(engine, text, listed, rid, private_domains)
        text = resolved["text"] if resolved else text
    mismatch = publisher_mismatches(text, settings.get("publishers") or {})
    print(
        json.dumps(
            {
                "library_paths": len(paths),
                **counts,
                "publisher_sentences": mismatch["sentences"],
                "publisher_backed": mismatch["backed"],
                "publisher_numbers": len(mismatch["numbers"]),
            },
            sort_keys=True,
        )
    )
    return 0


def read_last(path: str) -> dict | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as f:
            doc = json.loads(f.read(1 << 20))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def judge_last(
    last: dict | None, max_age_s: int, now: float, allow_no_run: bool
) -> tuple[bool, str]:
    if last is None:
        return (allow_no_run, "no run yet" if allow_no_run else "no last-run summary")
    if last.get("status") != OK:
        return False, f"the last run was {last.get('status')}"
    if last.get("alerts_failed", 0) != 0:
        return False, "the last run's alert post failed"
    try:
        age = now - parse_stamp(last["finished"])
    except (KeyError, ValueError, TypeError):
        return False, "the last-run summary has no valid finish time"
    if age > max_age_s:
        return False, f"the last success is {int(age)} s old, over {max_age_s} s"
    try:
        fd = os.open(last.get("record"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            ok = hashlib.sha256(f.read()).hexdigest() == last.get("record_sha256")
    except (OSError, TypeError):
        return False, "the record is missing"
    return (True, "") if ok else (False, "the record does not match its recorded hash")


def cmd_status(args) -> int:
    jobs_doc = _read_json(os.path.join(args.config_dir, "jobs.json"))
    jobs = jobs_doc.get("jobs", {}) if isinstance(jobs_doc, dict) else {}
    lanes = args.lane or list(LANES)
    now = time.time()
    rows, healthy = [], True
    for name in sorted(jobs):
        for lane in lanes:
            last = read_last(os.path.join(args.data_root, lane, "state", f"{name}.last.json"))
            ok, why = judge_last(last, int(jobs[name].get("max_age_s", 0)), now, args.allow_no_run)
            healthy &= ok
            rows.append(
                {
                    "job": name,
                    "lane": lane,
                    "ok": ok,
                    "why": why,
                    "max_age_s": jobs[name].get("max_age_s"),
                    "last": last,
                    # shown, never judged: a match is a mark for a reader
                    "match": read_last(
                        os.path.join(args.data_root, lane, "state", f"{name}.match.json")
                    ),
                }
            )
    print(json.dumps({"ok": healthy, "jobs": rows}, indent=2, sort_keys=True))
    return 0 if healthy or not args.check else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="hnx-cti-research")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp, data=False):
        sp.add_argument(
            "--config-dir", default=os.environ.get("HNX_CTI_RESEARCH_CONFIG", ""), required=False
        )
        if data:
            sp.add_argument("--data-root", default=os.environ.get("HNX_CTI_RESEARCH_DATA", ""))

    r = sub.add_parser("run")
    common(r, True)
    r.add_argument("--job")
    r.add_argument("--lane")
    r.add_argument("--instance", help="<job>-<lane>, the unit instance")
    r.add_argument("--dispatch-reader", default="")
    r.add_argument("--dispatch-dir", default="")
    r.add_argument("--dispatch-owner", default="")
    v = sub.add_parser("validate")
    common(v)
    c = sub.add_parser("library-check")
    common(c)
    c.add_argument("--record", required=True)
    m = sub.add_parser("match")
    m.add_argument("--data-root", default=os.environ.get("HNX_CTI_RESEARCH_DATA", ""))
    m.add_argument("--lane", action="append", choices=LANES, required=True)
    sh = sub.add_parser("match-show")
    sh.add_argument("record")
    mr = sub.add_parser("match-replay")
    common(mr, True)
    mr.add_argument("record", nargs="+")
    mr.add_argument("--sample", type=int, default=0)
    mr.add_argument("--seed", type=int, default=0)
    s = sub.add_parser("status")
    common(s, True)
    s.add_argument("--lane", action="append", choices=LANES)
    s.add_argument("--check", action="store_true", help="exit 1 when any job is not healthy")
    s.add_argument(
        "--allow-no-run", action="store_true", help="a job with no run yet is not unhealthy"
    )
    args = p.parse_args(argv)
    try:
        if args.cmd == "match-show":  # reads one file beside the record: no configuration
            return cmd_match_show(args)
        if args.cmd == "match":
            if not args.data_root:
                raise Refused("--data-root is required")
            return cmd_match(args)
        if not args.config_dir:
            raise Refused("--config-dir is required")
        if args.cmd == "run":
            if not (args.instance or (args.job and args.lane)):
                raise Refused("run needs --job and --lane, or --instance")
            if not args.data_root:
                raise Refused("--data-root is required")
            if args.dispatch_reader and not (args.dispatch_dir and args.dispatch_owner):
                raise Refused("--dispatch-reader needs --dispatch-dir and --dispatch-owner")
            return cmd_run(args)
        if args.cmd == "validate":
            return cmd_validate(args)
        if args.cmd == "library-check":
            return cmd_library_check(args)
        if not args.data_root:
            raise Refused("--data-root is required")
        if args.cmd == "match-replay":
            return cmd_match_replay(args)
        return cmd_status(args)
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    except Stopped:
        return 143


if __name__ == "__main__":
    sys.exit(main())

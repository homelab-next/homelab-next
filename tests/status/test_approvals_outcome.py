# SPDX-License-Identifier: Apache-2.0
# ruff: noqa: F811  (pytest fixtures imported from test_approvals are used as arguments)
"""The Approvals page says "nothing was sent" or "refused" only when that is known.  A decision whose
answer was lost, replaced by something in between, or cut off behind the hub (the broker may have
acted) has an unknown outcome, and the page says so."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import types
import urllib.parse

import app_driver
import pytest
import yaml
from agent_helpers import AUTHORIZED, front_door, request
from test_approvals import (  # noqa: F401
    APPROVER,
    RID,
    ROOT,
    SEE_OTHER,
    VIEWER,
    ApprovalsSettings,
    ApprovalsSite,
    _doc,
    _form,
    _loc,
    _log,
    _post,
    broker,
    make_server,
    served,
)

from conformance.protocols.broker import BrokerError, Denied, InvalidArguments
from homelabnext.broker import modified_text_digest
from tests import plain_broker_example

UNKNOWN = (
    "No answer came back, so it is not known whether your decision arrived. "
    "Reload this page: it shows what is recorded."
)
DECIDED = (
    "This request no longer waits for a decision (decided or withdrawn). Your decision may be the "
    "one that counted: see the recent decisions below."
)
EARLIER = "Your earlier decision is still not known: reload this page."
UNSHOWN = (
    "Your decision was recorded, but this page could not show it. Reload this page: it shows what "
    "is recorded."
)
UNKNOWN_FORM = (
    "No answer came back, so it is not known whether your decision arrived. "
    "Open /approvals: it shows what is recorded."
)
ON_FILE = "refused: this request is already approved "
UNCHANGED = "; nothing was changed by this press."
ONLY_DENY = (
    UNCHANGED + " Denying it with the Deny button on this card stops it only if it has not run yet."
)
SIGNED_OUT = "You are signed out, so nothing was sent. Reload this page to sign in."
EDGE = "signed out: load the page again to sign in"
STILL = "This request is still waiting. You can give your decision again."
NOT_SENT = "refused, nothing was sent: broker: "


def _json(base, form):
    status, headers, body = _post(base, form, {**APPROVER, "Accept": "application/json"})
    return status, headers, body.decode()


def _failing(reason, cls=BrokerError, message="boom"):
    def fail(*a, **k):
        if cls is Denied:
            raise Denied("no", reason=reason)
        err = cls(message)
        if reason:
            err.reason = reason
        raise err

    return fail


# ---------------------------------------------------------------- the hub's own answer
@pytest.mark.parametrize("decision", ["approve", "deny"])
def test_a_broker_that_cannot_be_asked_means_nothing_was_sent(served, broker, tmp_path, decision):
    base, site = served()
    form = _form(site, decision=decision)
    broker.down = True
    status, headers, body = _json(base, form)
    assert status == 502 and headers["Content-Type"] == "application/json"
    assert json.loads(body) == {
        "ok": False, "outcome": "refused", "request_id": RID,
        "message": NOT_SENT + "transport-error",
    }  # fmt: skip
    status, _, body = _post(base, form)  # without the script: the same words
    assert status == 502 and body.decode() == NOT_SENT + "transport-error\n"
    assert broker.calls == [] and _log(tmp_path)[-1]["outcome"] == "refused"


@pytest.mark.parametrize(
    "call, decision", [("approve", "approve"), ("deny", "deny"), ("approve", "modify")]
)
@pytest.mark.parametrize(
    "reason, cls",
    [("transport-error", BrokerError), ("internal-error", BrokerError), ("", BrokerError),
     ("", RuntimeError),
     # as they arrive over the socket: the class name where the broker gave no reason of its own
     ("BrokerError", BrokerError), ("broker-error", BrokerError)],
)  # fmt: skip
def test_a_failure_out_of_the_decision_itself_is_unknown(
    served, broker, tmp_path, call, decision, reason, cls
):
    extra = {}
    if decision == "modify":
        broker.rows[0]["params"] = {"content": "one\n"}
        extra = {"modified_text": "two\n", "modified_param": "content"}
    setattr(broker, call, _failing(reason, cls))
    base, site = served()
    form = _form(site, decision=decision, **extra)
    status, _, body = _json(base, form)
    assert status == 502
    assert json.loads(body) == {
        "ok": False, "outcome": "unknown", "request_id": RID, "message": UNKNOWN,
    }  # fmt: skip
    line = _log(tmp_path)[-1]
    assert line["outcome"] == "unknown" and line["decision"] == decision
    assert line["reason"] == f"broker: {reason or cls.__name__}"
    status, _, body = _post(base, form)  # a reload of a form's result would send it again
    assert status == 502 and body.decode() == UNKNOWN_FORM + "\n"


@pytest.mark.parametrize(
    "reason, cls",
    [("approval-self-approved", Denied), ("not-awaiting-approval", BrokerError),
     ("not-pending", BrokerError), ("busy", BrokerError),
     # a refusal by its class, whatever it says for a reason
     ("", Denied), ("Denied", Denied), ("", InvalidArguments),
     ("InvalidArguments", InvalidArguments)],
)  # fmt: skip
def test_a_refusal_by_the_broker_stays_a_refusal(served, broker, tmp_path, reason, cls):
    broker.approve = _failing(reason, cls)
    base, site = served()
    status, _, body = _json(base, _form(site))
    assert status == 403 and body == f"refused: broker: {reason or cls.__name__}\n"
    assert _log(tmp_path)[-1]["outcome"] == "refused"


@pytest.mark.parametrize(
    "cls, reason",
    [(BrokerError, "transport-error"), (BrokerError, "busy"), (RuntimeError, "")],
)
def test_a_failed_decision_leaves_a_trace_without_what_was_sent(served, broker, capfd, cls, reason):
    broker.rows[0]["params"] = {"content": "one\n"}
    base, site = served()
    form = _form(
        site, decision="modify", note="ok",
        modified_text="SECRET-EDIT\n", modified_param="content",
    )  # fmt: skip
    [token] = urllib.parse.parse_qs(form.decode())["token"]
    # only the client's own transport text is printed: anything else might quote what was sent
    quoted = "" if reason == "transport-error" else f" SECRET-EDIT {token}"
    broker.approve = _failing(reason, cls, "broker socket gone" + quoted)
    capfd.readouterr()
    _json(base, form)
    err = capfd.readouterr().err
    assert f"hnx status serve: decide: {cls.__name__}" in err
    assert "SECRET" not in err and token not in err
    if reason == "transport-error":
        assert "broker socket gone" in err and "Traceback" not in err
    elif cls is BrokerError:
        assert f"{cls.__name__}: busy" in err and "gone" not in err  # "ok" leaves "broker" whole
    else:  # a bug: where it happened, not what it said
        assert "approvals.py" in err and "gone" not in err


@pytest.mark.parametrize("broken", [OSError, ValueError])
def test_a_stderr_that_fails_does_not_cost_the_answer(served, broker, monkeypatch, broken):
    class Stderr:
        def write(self, _):
            raise broken("stderr is gone")

        def flush(self):
            raise broken("stderr is gone")

    monkeypatch.setattr("homelabnext.status.approvals.sys", types.SimpleNamespace(stderr=Stderr()))
    broker.approve = _failing("transport-error")
    base, site = served()
    status, _, body = _json(base, _form(site))
    assert status == 502 and json.loads(body)["outcome"] == "unknown"


def test_already_names_the_approval_on_file(served, broker):
    """Who gave it and with what, from the record: not the person pressing."""
    broker.rows[0].update(approved=True, params={"content": "one\n"})
    record = {
        "operation": "approve",
        "outcome": "ok",
        "request_id": RID,
        "at": "2026-01-01T00:00:00Z",
    }
    broker.audit_rows += [
        {**record, "caller": "sso:operator"},  # an approval of mine that ran out
        {**record, "caller": "sso:other", "modified_digest": modified_text_digest("two\n")},
    ]
    base, site = served()
    form = _form(site, decision="modify", modified_text="two\n", modified_param="content")
    status, _, body = _json(base, form)
    doc = json.loads(body)
    assert status == 200 and doc["outcome"] == "already-approved-changes"
    assert doc["message"] == f"Request {RID} was already approved with changes."
    assert "Approved with changes by <b>sso:other</b>" in doc["state_html"]
    status, headers, _ = _post(base, form)
    assert status == SEE_OTHER and "flash=already-approved-changes." in _loc(headers)
    page = request(base, _loc(headers), headers=APPROVER)[2].decode()
    assert f"Request {RID} was already approved with changes." in page


def test_the_access_log_page_shows_an_unknown_outcome(served, broker, tmp_path):
    from homelabnext.status.agents import ActivityStore
    from homelabnext.status.agents.pages import AgentSite

    broker.approve = _failing("transport-error")
    base, site = served()
    _post(base, _form(site))
    agents = AgentSite(ActivityStore(tmp_path / "a.db"), front_door=front_door(tmp_path))
    srv = make_server(lambda: _doc_without_approvals(), agents=agents)
    threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
    try:
        url = "http://{}:{}".format(*srv.server_address[:2])
        page = request(url, "/private/access-log", headers=AUTHORIZED)[2].decode()
    finally:
        srv.shutdown()
        srv.server_close()
    assert "unknown broker: transport-error" in page


def _doc_without_approvals():
    from status_helpers import REGISTRY

    from homelabnext.registry.model import load

    return _doc(load(REGISTRY))


# ---------------------------------------------------------------- pressing twice, a real broker
BODY = "as filed\n"


@pytest.fixture
def tmp_path(short_sock_dir):
    """The broker's socket is under ``tmp_path``, and a Unix socket's path is limited."""
    return short_sock_dir


@contextlib.contextmanager
def _real_broker(tmp_path, clock, registry, action="service.restart"):
    """A broker process on its socket, one request pending, and a hub in front of it."""
    from homelabnext.broker.server import supported
    from homelabnext.broker.service import BrokerService

    if not supported():
        pytest.skip("SO_PEERCRED: the broker socket authenticates peers on Linux only")
    src, dst = plain_broker_example.directory(), tmp_path / "broker"
    shutil.copytree(src, dst)
    doc = yaml.safe_load((src / "manifest.yml").read_text())
    doc.update(dev_identity=False, approval_relays=[{"uid": os.getuid(), "issuer": "sso"}])
    for a in doc["actions"]:
        if a["action"] == "memory.write":
            a["requires_approval"] = True
    (dst / "manifest.yml").write_text(yaml.safe_dump(doc))
    state, sock = tmp_path / "state", tmp_path / "run" / "b.sock"
    svc = BrokerService.from_manifest(dst / "manifest.yml", state, data_root=tmp_path / "data")
    if action == "memory.write":
        rid = svc.submit("profile:triage", action, {"name": "k.md", "content": BODY})
    else:
        rid = svc.submit("profile:triage", action, {"grace_s": 5}, target="svc:queue")
    proc = subprocess.Popen(
        [sys.executable, "-m", "homelabnext.cli", "broker", "serve", "--manifest",
         str(dst / "manifest.yml"), "--state", str(state), "--socket", str(sock),
         "--data-root", str(tmp_path / "data")],
        cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)}, stderr=subprocess.PIPE,
    )  # fmt: skip
    try:
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.1)
        if not sock.exists():
            proc.kill()
            why = proc.communicate(timeout=10)[1].decode(errors="replace")[-2000:]
            pytest.fail(f"the broker's socket never appeared: {why}")
        settings = ApprovalsSettings(
            socket=sock, issuer="sso", approver_groups=frozenset({"hub-approvers"})
        )
        site = ApprovalsSite.from_settings(settings, front_door(tmp_path), clock=clock)
        srv = make_server(lambda: _doc(registry), approvals=site)
        threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
        base = "http://{}:{}".format(*srv.server_address[:2])
        digest = svc.pending()[0]["digest"]

        def press(decision, edit=None, script=True):
            extra = {} if edit is None else {"modified_text": edit, "modified_param": "content"}
            form = _form(
                site, rid=rid, digest=digest, decision=decision, user="operator-one", **extra
            )
            who = {**APPROVER, "X-Auth-Request-Preferred-Username": "operator-one"}
            if script:
                who["Accept"] = "application/json"
            status, _, body = _post(base, form, who)
            text = body.decode()
            return status, json.loads(text)["outcome"] if status == 200 else text.strip()

        try:
            yield svc, rid, press
        finally:
            srv.shutdown()
            srv.server_close()
    finally:
        if proc.poll() is None:
            proc.terminate()
            assert proc.wait(timeout=10) == 0


def test_the_same_decision_twice_files_one(tmp_path, clock, registry):
    """What "you can give your decision again" rests on."""
    with _real_broker(tmp_path, clock, registry) as (svc, rid, press):
        assert press("approve") == (200, "approved")
        assert press("approve") == (200, "already-approved")
        assert len(svc.state.approvals(rid)) == 1


@pytest.mark.parametrize(
    "action, decision, edit, first, again",
    [
        ("service.restart", "approve", None, "approved", "already-approved"),
        ("service.restart", "deny", None, "denied", "already-denied"),
        ("memory.write", "modify", "mine\n", "approved-changes", "already-approved-changes"),
    ],
)
def test_one_form_sent_three_times_files_one(
    tmp_path, clock, registry, action, decision, edit, first, again
):
    """A browser repeats a POST by itself when the line closes without an answer: the same token,
    digest and person (the clock stands still, so the three forms are the same bytes)."""
    with _real_broker(tmp_path, clock, registry, action) as (svc, rid, press):
        answers = [press(decision, edit) for _ in range(3)]
        assert answers == [(200, first), (200, again), (200, again)]
        operation = "deny" if decision == "deny" else "approve"
        records = svc.audit_documents(operation=operation, request_id=rid)
        assert [r["outcome"] for r in records] == ["ok"]
        [decided] = svc.state.approvals(rid)  # a denial is a record of the same kind
        assert (decided.get("decision") == "denied") == (decision == "deny")


def test_a_deny_after_an_approve_that_arrived_stops_the_request(tmp_path, clock, registry):
    with _real_broker(tmp_path, clock, registry) as (svc, rid, press):
        assert press("approve") == (200, "approved")
        assert press("deny") == (200, "denied")
        assert svc.state.state_of(rid) == "denied"


def test_an_approve_after_a_deny_that_arrived_is_refused(tmp_path, clock, registry):
    with _real_broker(tmp_path, clock, registry) as (svc, rid, press):
        assert press("deny") == (200, "denied")
        assert press("approve") == (409, "refused: not awaiting approval")
        assert len(svc.state.approvals(rid)) == 1


def test_the_same_approve_after_it_ran_is_refused_and_files_nothing(tmp_path, clock, registry):
    with _real_broker(tmp_path, clock, registry) as (svc, rid, press):
        assert press("approve") == (200, "approved")
        svc.state.claim(rid, {"op": "run", "by": "profile:triage", "at": "2026-10-01T00:00:00Z"})
        assert press("approve") == (409, "refused: not awaiting approval")
        assert press("deny") == (409, "refused: not awaiting approval")
        assert len(svc.state.approvals(rid)) == 1


@pytest.mark.parametrize(
    "first, second, how",
    [
        (None, "mine\n", "without your changes"),
        ("mine\n", None, "with changes"),
        ("mine\n", "other\n", "with other changes than yours"),
        ("mine\n", "mine\n", None),
        (None, None, None),
    ],
)
def test_already_only_for_the_text_on_file(tmp_path, clock, registry, first, second, how):
    with _real_broker(tmp_path, clock, registry, "memory.write") as (svc, rid, press):

        def give(edit, script=True):
            if edit is None:
                return press("approve", script=script)
            return press("modify", edit, script=script)

        assert give(first)[0] == 200
        if how is None:
            word = "already-approved" + ("-changes" if first else "")
            assert give(second) == (200, word)
        else:
            assert give(second) == (409, ON_FILE + how + ONLY_DENY)
            # without the script there is no card that still has a Deny button
            assert give(second, script=False) == (409, ON_FILE + how + UNCHANGED)
        assert len(svc.state.approvals(rid)) == 1
        assert press("deny") == (200, "denied")


# ---------------------------------------------------------------- the script
def _inline_script(html):
    [script] = re.findall(r"<script>(.*?)</script>", html, flags=re.S)
    return script


def test_the_policy_hash_is_that_of_the_script_served(served):
    base, _ = served()
    _, headers, body = request(base, "/approvals", headers=APPROVER)
    script = _inline_script(body.decode())
    want = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"script-src 'sha256-{want}'" in headers["Content-Security-Policy"]
    assert json.dumps(UNKNOWN) in script and json.dumps(DECIDED) in script
    assert json.dumps(STILL) in script and json.dumps(EARLIER) in script


def _jsdom_dir():
    d = os.environ.get("HNX_JSDOM_DIR")
    return d if d and shutil.which("node") and os.path.isdir(os.path.join(d, "jsdom")) else None


needs_jsdom = pytest.mark.skipif(
    _jsdom_dir() is None,
    reason="jsdom is not installed (set HNX_JSDOM_DIR to a node_modules that has it)",
)


def _drive(base, scenario, arg=None, errors=False):
    """One scenario in a window of its own, in the node process this worker's tests share."""
    given = {"base": base, "headers": APPROVER, "scenario": scenario, "arg": arg}
    said = json.loads(app_driver.OUTCOME.ask(given))
    sys.stderr.write(said["stderr"])  # for the report of the test whose scenario said it
    assert not said["stdout"], said["stdout"]  # the page prints nothing
    out = said["out"]
    if errors:
        out["stderr"] = said["stderr"]
    return out


@needs_jsdom
@pytest.mark.parametrize("decision", ["approve", "deny"])
def test_a_lost_answer_then_a_poll_says_it_was_decided(served, broker, decision):
    """An approval keeps the request, without its token; a denial takes it off the list."""
    base, _ = served()
    out = _drive(base, "lost", [decision, True])
    assert [c[0] for c in broker.calls] == [decision]
    assert out["at_once"]["said"] == UNKNOWN
    assert out["after_polls"]["said"] == DECIDED and out["after_polls"]["there"]
    assert out["after_polls"]["buttons"] == 0


@needs_jsdom
def test_a_lost_answer_then_a_poll_of_a_waiting_request_offers_it_again(served, broker):
    base, _ = served()
    out = _drive(base, "lost", ["approve", False])
    assert broker.calls == [] and out["at_once"]["said"] == UNKNOWN
    assert out["after_polls"]["said"] == STILL and out["after_polls"]["buttons"] >= 2
    assert out["at_once"]["above"] and out["after_polls"]["above"]  # the words are with the buttons


@needs_jsdom
def test_an_answer_to_the_second_press_takes_the_mark_away(served, broker):
    base, _ = served()
    out = _drive(base, "again")
    assert [c[0] for c in broker.calls] == ["approve"]
    assert out["marked_before"] and not out["after"]["marked"]
    assert out["after"]["said"] is None and "Approved by" in out["after"]["state"]


@needs_jsdom
def test_a_refused_second_press_does_not_settle_the_lost_first_one(served, broker):
    base, _ = served()
    out = _drive(base, "again-refused")["refused"]
    assert out["said"] == "refused: not awaiting approval. " + EARLIER and out["marked"]
    broker.rows[0]["approved"] = False
    out = _drive(base, "again-refused-then-polled")
    assert out["after_polls"]["said"] == DECIDED


@needs_jsdom
def test_a_dead_card_comes_back_when_the_request_waits_again(served, broker):
    """The approval ran out unused: the card that said "no longer waits" takes decisions again."""
    base, _ = served()
    out = _drive_waiting_again(base, broker)
    assert out["dead"] == {"said": DECIDED, "buttons": 0}
    assert out["back"]["said"] is None and out["back"]["buttons"] >= 2
    assert out["back"]["note"] == "half a thought"


def _drive_waiting_again(base, broker):
    def lapse():
        for row in broker.rows:
            row["approved"] = False

    proc = subprocess.Popen(
        ["node", str(ROOT / "tests/status/fixtures/approvals_outcome_smoke.js"), base,
         json.dumps(APPROVER), "waits-again", "null"],
        env={**os.environ, "NODE_PATH": _jsdom_dir()}, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )  # fmt: skip
    try:
        assert proc.stdout.readline() == "DEAD\n", proc.communicate(timeout=30)
        lapse()
        out, err = proc.communicate("go\n", timeout=60)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == 0, err
    return json.loads(out)


@needs_jsdom
def test_an_error_after_a_known_success_does_not_say_no_answer_came(served, broker):
    base, _ = served()
    out = _drive(base, "settle-throws", errors=True)
    said = f"Request {RID} approved. " + UNSHOWN
    assert out["after"]["said"] == said and out["after"]["buttons"] == 0
    assert "settle broke" in out["stderr"]


@needs_jsdom
def test_a_filter_chip_does_not_swap_the_board_while_a_decision_is_on_its_way(served, broker):
    base, _ = served()
    out = _drive(base, "chip")
    assert out["during"]["there"] and out["during"]["address"] == "?refresh=30"
    assert out["after"]["there"] and "Approved by" in out["after"]["state"]


@needs_jsdom
def test_a_viewer_who_lost_the_right_is_not_told_it_was_decided(served, broker):
    base, _ = served()
    out = _drive(base, "rights-gone", VIEWER["X-Auth-Request-Groups"])
    assert out["after"]["said"] is None


@needs_jsdom
def test_an_approval_on_file_keeps_its_words_the_text_and_the_deny_button(served, broker):
    broker.rows[0]["params"] = {"content": "one\n"}
    base, _ = served()
    out = _drive(base, "on-file")
    assert out["after"]["said"] == ON_FILE + "without your changes" + ONLY_DENY + "\n"
    assert out["after"]["text"] == "my edit\n" and out["after"]["deny"]


@needs_jsdom
def test_a_poll_asked_for_before_the_loss_does_not_say_it_still_waits(served, broker):
    base, _ = served()
    out = _drive(base, "stale-poll")
    assert out["after_stale"]["said"] == UNKNOWN


@needs_jsdom
@pytest.mark.parametrize("decision", ["approve", "deny"])
def test_a_poll_while_the_answer_is_on_its_way_says_nothing(served, broker, decision):
    base, _ = served()
    out = _drive(base, "in-flight", decision)
    assert out["during"]["there"] and out["during"]["said"] is None
    assert out["after"]["said"] is None and out["after"]["state"]


@needs_jsdom
def test_a_card_that_lost_nothing_keeps_its_own_words(served, broker):
    base, _ = served()
    said = _drive(base, "nothing-lost")["after_polls"]["said"]
    assert "no longer awaiting a decision" in said and "nothing was sent" in said


ON_FILE_SAID = ON_FILE + "without your changes" + ONLY_DENY + "\n"


@needs_jsdom
@pytest.mark.parametrize(
    "status, body, said",
    [
        (409, ON_FILE_SAID, ON_FILE_SAID),  # its Deny button, not a reload
        (401, EDGE, SIGNED_OUT + " " + EARLIER),
    ],
)
def test_what_follows_a_lost_answer(served, status, body, said):
    base, _ = served()
    assert _drive(base, "lost-then", [status, body])["after"]["said"] == said


@needs_jsdom
@pytest.mark.parametrize("board", ["poll", "chip"])
def test_a_board_from_before_the_answer_is_dropped(served, board):
    base, _ = served()
    after = _drive(base, "stale-after", board)["after"]
    assert after["there"] and after["buttons"] == 0 and "Approved by" in after["state"]
    assert after["address"] == "?refresh=30"


@needs_jsdom
def test_the_on_file_words_give_way_when_that_approval_runs_out(served, broker):
    broker.rows[0]["params"] = {"content": "one\n"}
    base, _ = served()
    proc = subprocess.Popen(
        ["node", str(ROOT / "tests/status/fixtures/approvals_outcome_smoke.js"), base,
         json.dumps(APPROVER), "on-file-lapses", "null"],
        env={**os.environ, "NODE_PATH": _jsdom_dir()}, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )  # fmt: skip
    try:
        for word, change in [("REFUSED", {}), ("WAITS", {"approval_state": "expired"})]:
            assert proc.stdout.readline() == word + "\n", proc.communicate(timeout=30)
            broker.rows[0].update(approved=False, **change)
            proc.stdin.write("go\n")
            proc.stdin.flush()
        out = json.loads(proc.stdout.readline())
        assert proc.wait(timeout=30) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
    assert out["no_approval"] == ON_FILE_SAID and out["lapsed"] == STILL


PAGE = "<!doctype html><html><body><h1>502 Bad Gateway</h1></body></html>"


def _j(**doc):
    return json.dumps({"ok": False, "outcome": "refused", "request_id": RID, **doc})


OURS = _j(message=NOT_SENT + "transport-error")


@needs_jsdom
@pytest.mark.parametrize(
    "status, body, said",
    [
        (502, PAGE, UNKNOWN), (503, PAGE, UNKNOWN), (504, "", UNKNOWN),
        (502, "Bad Gateway", UNKNOWN), (504, '{"message": "upstream timeout"}', UNKNOWN),
        (500, "refused: a proxy's words\n", UNKNOWN), (403, PAGE, UNKNOWN), (200, PAGE, UNKNOWN),
        (403, "refused: bad or expired form token\n", "refused: bad or expired form token\n"),
        (403, "forbidden: host not allowed\n", "forbidden: host not allowed\n"),
        (502, OURS, NOT_SENT + "transport-error"),
        (502, _j(outcome="unknown", message=UNKNOWN), UNKNOWN),
        # a proxy's JSON, however like the hub's, is not the hub's
        (502, '{"ok": false, "message": "upstream connect error"}', UNKNOWN),
        (502, '{"ok": false, "outcome": "refused", "message": "no healthy upstream"}', UNKNOWN),
        (502, _j(request_id="req-ffffffffffffffff", message="x"), UNKNOWN),
        (502, _j(outcome=None, message="x"), UNKNOWN),
        (200, '{"ok": true}', UNKNOWN),
        (200, _j(ok=True, outcome="approved"), UNKNOWN),
        (200, '{"ok": true, "state_html": "<p>done</p>"}', UNKNOWN),
        # 401 from in front of the hub is a known refusal; the hub's own two forms keep their words
        (401, EDGE, SIGNED_OUT),
        (401, PAGE, SIGNED_OUT),
        (401, _j(message="refused: the hub says so"), "refused: the hub says so"),
    ],
)  # fmt: skip
def test_what_something_in_between_answers_is_not_the_hubs_word(served, status, body, said):
    base, _ = served()
    after = _drive(base, "answer", [status, body])["after"]
    assert after["said"] == said and after["html"] == 0 and after["buttons"] >= 2

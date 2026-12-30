# SPDX-License-Identifier: Apache-2.0
"""Picking a memory entry from the tick to the changed file and back (ADR-0070 decision 14): the
real hub, memory reader and ``memory-files`` commands on made-up files.  Only ssh and the broker
are stand-ins, and the person who approves is the test."""

from __future__ import annotations

import os
import re
import threading

import pytest
from agent_helpers import front_door
from test_approvals import KEY, SETTINGS, FakeBroker, _doc
from test_memory_page import get
from test_memory_pick import fields, post

from homelabnext.broker.server import supported
from homelabnext.status.approvals import ApprovalsSite
from homelabnext.status.memory_page import MemorySite
from homelabnext.status.serve import make_server
from tests.modules.test_memory_files_send import SendLab
from tests.modules.test_memory_files_takeout import CANARY, PLANTED
from tests.status.test_memory_reader import Served
from tests.status.test_memory_reader_propose import Broker, Machine, reader

pytestmark = pytest.mark.skipif(not supported(), reason="needs SO_PEERCRED and pidfd (Linux)")


@pytest.mark.parametrize("action, to", [("take-out", ""), ("send", "notes")])
def test_from_the_tick_to_the_file_and_back(
    tmp_path, short_sock_dir, capsys, registry, clock, action, to
):
    lab = SendLab(tmp_path, capsys)
    lab.file("session/m.md", f"# T\n\n{PLANTED}\n\nanother paragraph here\n")
    lab.scan()
    before = lab.bytes()
    broker = Broker()
    served = Served(reader(Machine(tmp_path, lab), broker), short_sock_dir / "r.sock", os.getuid())
    approvals = ApprovalsSite(FakeBroker(), SETTINGS, front_door(tmp_path), clock=clock, key=KEY)
    memory = MemorySite(approvals, served.path, pick=True)
    doc = _doc(registry, approvals=True)
    hub = make_server(lambda: doc, approvals=approvals, memory=memory)
    threading.Thread(target=hub.serve_forever, args=(0.005,), daemon=True).start()
    base = "http://{}:{}".format(*hub.server_address[:2])
    try:
        page = get(base, "/memory?tab=all")[1]
        assert CANARY in page and ('data-to="notes"' in page)
        picked = lab.ids(PLANTED)
        assert f'data-id="{picked[0]}"' in page
        form = fields(page, action=action, to=to, entries=picked[0])
        status, head, _ = post(base, form)
        assert (status, head["Location"]) == (303, "/memory?tab=all&said=made&n=1")
        ((what, made),) = broker.filed
        assert what == "proposal.file" and CANARY not in repr(made)
        assert lab.bytes() == before  # a proposal changes nothing

        name = lab.approve(made)
        command = "send" if action == "send" else "take-out"
        assert lab.run(command, "--note", name)[0] == 0
        assert CANARY not in (lab.tree / "session/m.md").read_text()
        assert (CANARY in lab.target.read_text()) == (action == "send")
        out = get(base, "/memory?tab=taken-out")[1]
        said = "Sent to notes" if action == "send" else "Taken out"
        assert CANARY in out and re.search(rf"{said} [^<]* by note {re.escape(name)}", out)

        assert lab.run("put-back", "--note", name)[0] == 0
        assert lab.bytes() == before
        assert "Nothing is taken out." in get(base, "/memory?tab=taken-out")[1]
        assert CANARY not in (tmp_path / "access.jsonl").read_text()
    finally:
        hub.shutdown()
        hub.server_close()
        served.close()

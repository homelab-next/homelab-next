# SPDX-License-Identifier: Apache-2.0
"""One Approvals page of a broker without records, as it is compared with the stored page of
before records (``fixtures/approvals_before_records.html``, drawn by commit 81f96b9bd).  A later
change of the page or of the hub's frame changes it: then store what :func:`page` gives anew."""

from __future__ import annotations

import base64
import hashlib
import re
import socket
from email.message import Message
from pathlib import Path

from agent_helpers import front_door
from test_approvals import APPROVER, KEY, ROOT, SETTINGS, T0, FakeBroker, _doc

from homelabnext.registry.model import load
from homelabnext.status.approvals import ApprovalsSite


def page(tmp: Path) -> str:
    """The page's ``Content-Security-Policy``, a line, and the page without what the frame puts
    around it (its style and menu).  The hashes and the form tokens are left out, after each
    script's hash is checked against the policy."""
    site = ApprovalsSite(FakeBroker(), SETTINGS, front_door(tmp), clock=lambda: T0, key=KEY)
    headers = Message()
    for name, value in APPROVER.items():
        headers[name] = value
    doc = _doc(load(ROOT / "examples" / "services.yml"), approvals=True)
    code, _type, body, said = site.handle(
        "/approvals", "", doc, socket.gethostbyname("localhost"), headers
    )
    assert code == 200
    html = re.sub(r"(?s)<style>.*?</style>", "", body.decode(), count=1)
    policy = said["Content-Security-Policy"]
    for script in re.findall(r"(?is)<script>(.*?)</script>", html):
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        assert f"'sha256-{digest}'" in policy
    html = re.sub(r"(?s)<nav\b.*?</nav>", "", html)
    html = re.sub(r'name="token" value="[^"]*"', 'name="token"', html)
    csp = re.sub(r"style-src [^;]*", "style-src", policy)
    csp = re.sub(r"'sha256-[^']*'", "'sha256'", csp)
    return f"{csp}\n{html}"

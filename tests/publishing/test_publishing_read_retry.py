# SPDX-License-Identifier: Apache-2.0
"""A read that the network dropped is asked again, within a bound per run; a write is not."""

from __future__ import annotations

import http.client
import urllib.error

import pytest

from homelabnext.publishing import r2
from homelabnext.publishing.transport import Request, Response


class Flaky:
    def __init__(self, *outcomes):
        self.outcomes, self.methods = list(outcomes), []

    def send(self, request: Request) -> Response:
        self.methods.append(request.method)
        out = self.outcomes.pop(0)
        if isinstance(out, BaseException):
            raise out
        return Response(out, {}, b"ok")


def client(transport, slept):
    return r2.R2Client(
        "https://objects.example.com", "podcasts", "k", "s", transport, sleep=slept.append
    )


EOF_ERROR = urllib.error.URLError("EOF occurred in violation of protocol")


@pytest.mark.parametrize("first", [EOF_ERROR, http.client.IncompleteRead(b""), 503, 429])
def test_a_read_that_fails_once_is_asked_again(first):
    t, slept = Flaky(first, 200), []
    assert client(t, slept).get("episodes/a.json") == b"ok"
    assert t.methods == ["GET", "GET"] and slept == [2]


def test_a_read_that_keeps_failing_is_an_r2_error_after_the_last_pause():
    t, slept = Flaky(*[EOF_ERROR] * 4), []
    with pytest.raises(r2.R2Error, match="EOF occurred"):
        client(t, slept).get("episodes/a.json")
    assert slept == list(r2.READ_RETRY_DELAYS_S) and len(t.methods) == 4


@pytest.mark.parametrize("status", [403, 404])
def test_a_refused_read_is_not_asked_again(status):
    t, slept = Flaky(status), []
    with pytest.raises(r2.R2Error):
        client(t, slept).head_sha256("episodes/a.mp3")
    assert slept == [] and t.methods == ["HEAD"]


@pytest.mark.parametrize("outcome", [EOF_ERROR, 503])
def test_a_write_is_never_repeated(outcome):
    t, slept = Flaky(outcome), []
    with pytest.raises((OSError, r2.R2Error)):
        client(t, slept).put_new("episodes/a.mp3", b"x", "audio/mpeg", "0" * 64)
    assert slept == [] and t.methods == ["PUT"]


def test_the_run_stops_retrying_once_it_has_lost_the_budget():
    now = [0.0]

    def slow(*_a):
        now[0] += 120
        raise EOF_ERROR

    t = Flaky()
    t.send = slow
    budget, slept = r2.RetryBudget(), []
    for _item in range(3):
        c = client(t, slept)
        c.budget, c.monotonic = budget, lambda: now[0]
        with pytest.raises(r2.R2Error):
            c.get("episodes/a.json")
    assert slept == [2] and now[0] == 4 * 120  # two tries for the first item, one after that

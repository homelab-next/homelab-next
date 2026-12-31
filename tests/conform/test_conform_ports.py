# SPDX-License-Identifier: Apache-2.0
"""A port picked for a service another process opens later: never one the kernel may hand to an
outgoing connection in between."""

import socket

import pytest

from homelabnext.conform import ports

HOST = "localhost"


def _range(tmp_path, monkeypatch, text: str) -> None:
    (tmp_path / "range").write_text(text)
    monkeypatch.setattr(ports, "RANGE", tmp_path / "range")


def test_the_port_is_below_the_range_of_outgoing_connections(tmp_path, monkeypatch):
    _range(tmp_path, monkeypatch, "20000\t60999\n")
    got = {ports.free_port(HOST) for _ in range(50)}
    assert all(20000 - ports.SPAN <= p < 20000 for p in got) and len(got) > 1


def test_a_port_somebody_holds_is_not_given(tmp_path, monkeypatch):
    monkeypatch.setattr(ports, "SPAN", 2)
    with socket.socket() as held:  # hold one port of a range of two: only the other is left
        for start in range(21000, 22000, 2):
            try:
                held.bind((HOST, start))
            except OSError:
                continue
            with socket.socket() as other:
                try:
                    other.bind((HOST, start + 1))
                except OSError:
                    pytest.skip("the neighbour port is taken on this host")
            break
        _range(tmp_path, monkeypatch, f"{start + 2} 60999")
        assert {ports.free_port(HOST) for _ in range(20)} == {start + 1}


@pytest.mark.parametrize("text", ["1024 65535", "1 65535"])
def test_a_range_from_the_bottom_leaves_the_choice_to_the_kernel(tmp_path, monkeypatch, text):
    _range(tmp_path, monkeypatch, text)
    assert ports.free_port(HOST) >= 1024


def test_an_unreadable_range_counts_as_the_default(tmp_path, monkeypatch):
    _range(tmp_path, monkeypatch, "")
    assert 32768 - ports.SPAN <= ports.free_port(HOST) < 32768
    monkeypatch.setattr(ports, "RANGE", tmp_path / "none")
    assert ports.free_port(HOST) < 32768

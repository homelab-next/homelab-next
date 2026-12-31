# SPDX-License-Identifier: Apache-2.0
"""The middle of the lab map: the lines of counts and the agents' number never lie on each other."""

import itertools
import re
import types

import pytest

from homelabnext.status import lab_map as L
from homelabnext.status import lab_map_agents as AG

#: a text is centred on its y; its figures and capitals reach this share of the size either way
REACH = 0.4


def _size(css, selector):
    return float(re.search(re.escape(selector) + r"\{[^}]*font-size:(\d+)px", css)[1])


#: (lines, the agents' number, a narrow screen): the biggest type of each width
SIZES = {
    False: {"big": 40, "sub": 19, "busy": 58},
    True: {"big": 52, "sub": 24, "busy": 64},
}


def test_the_sizes_are_the_styles():
    wide, narrow = L._CSS, AG.CSS
    assert _size(wide, ".big") == 40 and _size(wide, ".sub") == 19
    assert ".whole .sub,.tally .sub{font-size:24px}.busy{font-size:64px}" in narrow
    assert ".big{font-size:52px}" in wide and _size(narrow, ".busy") == 58


@pytest.mark.parametrize("narrow", [False, True])
@pytest.mark.parametrize("lines", [0, 1, 2, 3])
@pytest.mark.parametrize("working", [0, 12, 345])
def test_no_two_texts_of_the_middle_lie_on_each_other(lines, working, narrow):
    agents = {str(n): types.SimpleNamespace(working=n < working) for n in range(max(48, working))}
    roster = types.SimpleNamespace(error="", agents=agents)
    said = tuple(f"{n} warnings" for n in range(lines))
    board = L.Board(0.0, [], {}, lambda key: "", roster=None)
    layout = types.SimpleNamespace(groups=[], machines=[])
    middle = L.Middle("fine", said)
    board.roster = roster
    with pytest.MonkeyPatch.context() as m:
        m.setattr(AG, "badges_svg", lambda *a, **k: ("", ""))
        m.setattr(L, "_places", lambda layout: ({}, []))
        svg = L._svg(layout, board, middle)
    texts = [(c, float(y)) for c, y in re.findall(r'<text class="(big|sub|busy)" y="(-?\d+)"', svg)]
    assert len(texts) == 1 + max(1, lines) + 2
    boxes = sorted((y - REACH * SIZES[narrow][c], y + REACH * SIZES[narrow][c]) for c, y in texts)
    for (_, bottom), (top, _) in itertools.pairwise(boxes):
        assert bottom <= top, texts
    assert boxes[-1][1] < L._PLATE[0]  # inside the ring

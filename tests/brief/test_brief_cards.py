# SPDX-License-Identifier: Apache-2.0
"""A card of "What fired": it names its hosts and it opens to its alerts."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "status"))

from brief_rig import END, NOW, D, H, Lake, quiet_week, settings
from test_brief_page import get

from homelabnext.brief import build, cli, store, words
from homelabnext.status.app import AppSite
from homelabnext.status.brief import BriefSite


def doc_of(lake, tmp_path, **extra):
    return cli.make_document(lake, settings(tmp_path, **extra), END, NOW)


def cards(doc):
    return {r["rule"]: r for r in doc["sections"]["fired"]["rows"]}


def written(doc, tmp_path):
    root = tmp_path / "briefs"
    store.write(root, doc)  # refuses a document that does not fit the schema
    return root


def phone(root):
    site = AppSite.__new__(AppSite)
    site.brief = BriefSite(root, clock=NOW.timestamp)
    code, said = site._brief()
    assert code == 200
    [fired] = [s for s in said["page"]["sections"] if s["id"] == "fired"]
    return fired["cards"]


def test_up_to_three_hosts_are_named_and_the_rest_counted(tmp_path):
    lake = Lake()
    for name in ("host-e", "host-b", "host-d", "host-a", "host-c"):
        lake.finding(name, END - H, rule="five")
    for name in ("host-b", "host-a"):
        lake.finding(name, END - H, rule="two")
    doc = doc_of(lake, tmp_path)
    five, two = cards(doc)["siem:five"], cards(doc)["siem:two"]
    assert (five["hosts"], five["host"], five["host_names"]) == (
        5,
        "",
        ["host-a", "host-b", "host-c"],
    )
    html = get(written(doc, tmp_path))
    assert "host-a, host-b, host-c and 2 more" in html and "host-a, host-b ·" in html
    assert "5 hosts" not in html and two["hosts"] == 2


def test_a_file_of_an_earlier_release_renders_as_before(tmp_path):
    doc = doc_of(quiet_week(), tmp_path)
    for row in doc["sections"]["fired"]["rows"]:
        for new in ("host_names", "alerts", "titles"):
            del row[new]
    root = written(doc, tmp_path)
    html = get(root)
    assert "2 hosts · 2 in 24 h" in html and "<details" not in html
    assert all("opens" not in c and "also" not in c for c in phone(root))


def test_a_card_opens_to_its_alerts_newest_first(tmp_path):
    lake = quiet_week()
    for i in range(25):
        lake.finding(
            "host-a", END - H - i * D / 100, rule="many", title=f"find /srv/example/{i % 3}.tar"
        )
    lake.finding("host-a", END - 2 * D, rule="many", title="yesterday's")
    doc = doc_of(lake, tmp_path)
    row = cards(doc)["siem:many"]
    assert len(row["alerts"]) == 20 and row["titles"] == 3
    times = [a["time"] for a in row["alerts"]]
    assert times == sorted(times, reverse=True)
    assert row["alerts"][1]["title"] == "find /srv/example/1.tar"
    root = written(doc, tmp_path)
    html = get(root)
    assert html.count("<details") == html.count("<summary>") == 2
    for said in (
        "and 2 other titles",
        "10 Mar 11:00 UTC · host-a",
        "and 5 more not shown",
        "Rule many · T1110",
    ):
        assert said in html, said
    assert (
        "yesterday" not in html
        and "<script" not in html
        and "<a " not in html.split("<details")[1].split("</details>")[0]
    )
    [card] = [c for c in phone(root) if c.get("opens", {}).get("id") == "siem:many"]
    assert card["also"] == "and 2 other titles" and len(card["opens"]["alerts"]) == 20
    assert card["opens"]["more"] == "and 5 more not shown"


def test_one_other_title_is_said_in_the_singular():
    assert words.titles_text(2) == "and 1 other title" and words.titles_text(1) == ""


def test_a_private_host_opens_without_titles_and_the_card_names_the_setting(tmp_path):
    lake = quiet_week()
    lake.finding("Host-P", END - H, rule="mine", title="a path on my own machine")
    lake.finding("host-a", END - H, rule="shared", title="shared title")
    lake.finding("host-p", END - 2 * H, rule="shared", title="a private title")
    doc = doc_of(lake, tmp_path, fired={"private_hosts": ["host-p"]})
    assert "my own machine" not in json.dumps(doc) and "private title" not in json.dumps(doc)
    mine, shared = cards(doc)["siem:mine"], cards(doc)["siem:shared"]
    assert mine["title"] == words.WITHHELD_TITLE and "fired.private_hosts" in mine["title"]
    assert mine["alerts"] == [
        {"time": "2026-03-10T11:00:00Z", "host": "Host-P", "title": "", "withheld": True}
    ]
    assert mine["titles"] == 0 and shared["titles"] == 1
    html = get(written(doc, tmp_path))
    assert words.WITHHELD in html and "10 Mar 11:00 UTC · Host-P" in html


def test_text_of_an_alert_is_escaped_cleaned_and_cut(tmp_path):
    lake = Lake()
    lake.finding(
        "host\x1b[2J<b>", END - H, title='<a href="http://x.example">\x01\n\u202e' + "y" * 4000
    )
    doc = doc_of(lake, tmp_path)
    [alert] = cards(doc)["siem:rule-1"]["alerts"]
    assert alert["host"] == "host[2J<b>" and 490 < len(alert["title"]) <= 500
    assert alert["title"].startswith('<a href="http://x.example"> yyy')
    html = get(written(doc, tmp_path))
    assert "<a href=&quot;" not in html and '<a href="http://x' not in html and "\u202e" not in html


def test_the_alerts_are_one_bounded_statement_for_the_shown_rules(tmp_path):
    lake = quiet_week()
    for i in range(4):
        lake.finding("host-a", END - H, rule=f"r{i}", sev=4)
    doc = doc_of(lake, tmp_path, fired={"show": 2})
    [(sql, params)] = [s for s in lake.statements if "row_number" in s[0]]
    assert ">= :since" in sql and "< :until" in sql and "LIMIT 41" in sql
    assert {params["u0"], params["u1"]} == {r["rule"][5:] for r in cards(doc).values()}
    assert "u2" not in params


def test_the_alerts_of_all_cards_fit_the_file(tmp_path, monkeypatch):
    lake = Lake()
    for i in range(3):
        lake.finding("host-a", END - H, rule=f"r{i}", title="\U0001f4c1" * 400, n=20)
    monkeypatch.setattr(build, "MAX_ALERT_BYTES", 10_000)
    rows = cards(doc_of(lake, tmp_path))
    held = [len(r["alerts"]) for r in rows.values()]
    assert min(held) >= 1 and max(held) - min(held) <= 1 and sum(held) <= 6


def test_cards_stay_when_their_alerts_cannot_be_read(tmp_path, monkeypatch):
    def fails(*_args):
        raise cli.SourceError("alerts: the query ran out of time")

    monkeypatch.setattr(cli, "read_alerts", fails)
    lake = quiet_week()
    lake.finding("host-a", END - H, rule="many")
    doc = doc_of(lake, tmp_path)
    assert doc["sections"]["fired"]["status"] != "failed"
    said = "Its alerts could not be read: alerts: the query ran out of time"
    root = written(doc, tmp_path)
    assert said in get(root) and "<details" in get(root)
    [card] = [c for c in phone(root) if c.get("opens", {}).get("id") == "siem:many"]
    assert card["opens"]["alerts"] == [] and card["opens"]["more"].startswith(said)


def test_a_title_that_is_cut_says_so(tmp_path):
    lake = quiet_week()
    lake.finding("host-a", END - H, rule="long", title="x" * 600)
    lake.finding("host-a", END - H, rule="exact", title="y" * 500)
    lake.finding("host-a", END - H, rule="controls", title="\x01" * 20 + "z" * 600)
    rows = cards(doc_of(lake, tmp_path))
    cut = rows["siem:long"]["alerts"][0]["title"]
    assert len(cut) == 500 and cut == "x" * 499 + "\u2026"
    assert rows["siem:exact"]["alerts"][0]["title"] == "y" * 500
    assert rows["siem:controls"]["alerts"][0]["title"].endswith("z\u2026")

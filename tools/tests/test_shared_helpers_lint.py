# SPDX-License-Identifier: Apache-2.0
"""tools/shared_helpers_lint.py (checklist M-03): private notify/state/lake helpers are found."""

import sys
import textwrap
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import shared_helpers_lint as lint

REPO = Path(__file__).resolve().parents[2]


def _rules(src: str) -> list[str]:
    return [f.rule for f in lint.lint_source(textwrap.dedent(src))]


@pytest.mark.parametrize(
    ("src", "rule"),
    [
        (
            """
            import urllib.request
            def page(msg):
                req = urllib.request.Request("https://ntfy.example.internal/ops", data=msg)
                urllib.request.urlopen(req)
            """,
            "notify",
        ),
        (
            """
            import requests
            def alert(url, msg):
                requests.post(url, data=msg, headers={"Priority": "5", "Tags": "warning"})
            """,
            "notify",
        ),
        ("import smtplib\n", "notify"),
        (
            """
            import json, os
            def save(path, doc):
                tmp = path + ".tmp"
                with open(tmp, "w") as f:
                    json.dump(doc, f)
                os.replace(tmp, path)
            """,
            "state",
        ),
        (
            """
            import json
            def remember(state_file, doc):
                state_file.write_text(json.dumps(doc))
            """,
            "state",
        ),
        (
            """
            import json
            def remember(doc):
                with open("/var/lib/check/last.state.json", "w") as f:
                    json.dump(doc, f)
            """,
            "state",
        ),
        (
            """
            import json
            def save(p, doc):
                tmp = p.with_suffix(".tmp")
                tmp.write_text(json.dumps(doc))
                tmp.replace(p)
            """,
            "state",
        ),
        (
            """
            import json
            def save(p, doc):
                tmp = p.with_name("x.tmp")
                tmp.write_text(json.dumps(doc))
                tmp.rename(p)
            """,
            "state",
        ),
        ("import trino.dbapi\n", "lake"),
        ("from duckdb import connect\n", "lake"),
        ("import sqlite3\n", "lake"),
        ("from pyiceberg.catalog import load_catalog\n", "lake"),
        ('URL = "/v1/statement"\n', "lake"),
        (
            """
            def file_note(root, name, text):
                (root / "inbox" / name).write_text(text)
            """,
            "records",
        ),
        (
            """
            import os
            def file_note(root, name, tmp):
                os.link(tmp, os.path.join(root, "records/inbox", name))
            """,
            "records",
        ),
        (
            """
            from homelabnext.records.notes import AGENT_LANE
            def file_note(root, name, text):
                with open(root / AGENT_LANE / name, "x") as fh:
                    fh.write(text)
            """,
            "records",
        ),
        ('RANK = {"read": 0, "write": 1, "execute": 2, "privileged": 3}\n', "tiers"),
        (
            'def rank(t):\n    return {"privileged": 9, "read": 0, "execute": 2, "write": 1}[t]\n',
            "tiers",
        ),
        ("from referencing import Registry\nreg = Registry()\n", "schema"),
        ("from referencing import Registry as R\nreg = R()\n", "schema"),
        (
            "from referencing import Resource\ndef f(d):\n    return Resource.from_contents(d)\n",
            "schema",
        ),
        ("import referencing.jsonschema as j\nr = j.DRAFT202012.create_resource({})\n", "schema"),
    ],
)
def test_flags_private_helpers(src, rule):
    assert rule in _rules(src), src


@pytest.mark.parametrize(
    "src",
    [
        '"""Pages through ntfy via the shared notifier."""\nfrom homelabnext.notify import Notifier\n',
        "import urllib.request\ndef fetch(u):\n    return urllib.request.urlopen(u).read()\n",
        "import json\ndef report(out, doc):\n    out.write_text(json.dumps(doc))\n",
        # str.replace (two arguments) is not a rename
        "import json\ndef report(out, doc):\n    out.write_text(json.dumps(doc).replace('a', 'b'))\n",
        "from homelabnext.state import StateStore\nStateStore('x.json').set('k', 1)\n",
        "from homelabnext.lake import FakeLake\nFakeLake().query('SELECT 1')\n",
        # reading an inbox, or naming a records-inbox lane kind, is not writing one
        "def notes(root):\n    return (root / 'inbox').read_text()\n",
        "def kind(lane, out):\n    out.write_text(lane.kind == 'records-inbox')\n",
        "from homelabnext.records.inbox import write_inbox\nwrite_inbox(3, 'n.md', b'x')\n",
        "from homelabnext.grants import TIER_RANK\nTIER_RANK['read']\n",
        # a subset of the tiers is not a ranking of them
        'LEVEL = {"read": "read", "write": "write"}\n',
        "from homelabnext.schema_registry import validator\nvalidator('ids', 'common.schema.json')\n",
        # a Registry that is not referencing's (the invariants' own) is not a schema registry
        "from homelabnext.invariants.api import Registry\nreg = Registry()\n",
    ],
)
def test_allows_shared_library_use(src):
    assert _rules(src) == [], src


def _tree(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text))
    return tmp_path


def test_bad_tree_fails_and_allowlist_with_reason_passes(tmp_path, capsys):
    root = _tree(tmp_path, {"pkg/pager.py": "import smtplib\n"})
    assert lint.main([str(root)]) == 1
    assert "[notify]" in capsys.readouterr().err
    (root / "tools").mkdir()
    (root / lint.DEFAULT_ALLOWLIST).write_text(
        "allow:\n  - {path: pkg/pager.py, rule: notify, reason: fake reviewed exemption}\n"
    )
    assert lint.main([str(root)]) == 0


def test_owners_and_tests_are_out_of_scope(tmp_path):
    root = _tree(
        tmp_path,
        {
            "homelabnext/lake/fake.py": "import sqlite3\n",
            "homelabnext/schema_registry.py": "from referencing import Registry\nRegistry()\n",
            "tests/lake/test_x.py": "import duckdb\n",
            "pkg/test_y.py": "import smtplib\n",
        },
    )
    assert lint.main([str(root)]) == 0


def test_stale_entry_and_missing_reason(tmp_path, capsys):
    root = _tree(tmp_path, {"pkg/ok.py": "x = 1\n"})
    allow = root / "allow.yml"
    allow.write_text("allow:\n  - {path: pkg/ok.py, rule: lake, reason: fake stale entry}\n")
    assert lint.main([str(root), "--allowlist", str(allow)]) == 1
    assert "stale" in capsys.readouterr().err
    allow.write_text("allow:\n  - {path: pkg/ok.py, rule: lake}\n")
    assert lint.main([str(root), "--allowlist", str(allow)]) == 2


@pytest.mark.static
def test_the_repository_has_no_private_helpers():
    assert lint.main([str(REPO)]) == 0


@pytest.mark.parametrize(
    "src",
    [
        "def _inside(root, rel):\n    return (root / rel).resolve().is_relative_to(root)\n",
        "def _under(p, top):\n    return p == top or top in p.parents\n",
        "def within(p: Path, top):\n    return top in p.parents\n",
        "import os\ndef is_within(p, top):\n    return os.path.realpath(p).startswith(top)\n",
        "def _contained(d, rel):\n    return (d / rel).is_symlink()\n",
        "def _inside_root(p, r):\n    return p.resolve().is_relative_to(r)\n",
        "def _within_root(p, r):\n    return p.resolve(strict=True)\n",
        "def _is_path_inside(p, r):\n    return p.is_relative_to(r)\n",
        "import os\ndef _safe_join(r, p):\n    return os.path.realpath(os.path.join(r, p))\n",
        "import os\ndef _inside(p, r):\n    return os.path.abspath(p).startswith(r)\n",
        "import os\ndef _inside(p, r):\n    return os.path.relpath(p, r)[:2] != '..'\n",
        "from os.path import islink\ndef _inside(p, r):\n    return islink(p)\n",
        "import os\ndef _inside(p, r):\n    return os.lstat(p)\n",
    ],
)
def test_a_new_containment_helper_fails(src):
    assert [f.rule for f in lint.lint_source(src, "homelabnext/x.py")] == ["paths"]


@pytest.mark.parametrize(
    "src,rel",
    [
        ("def _under(route, roots):\n    return route.startswith(roots)\n", "homelabnext/x.py"),
        ("def within(resolver, name):\n    return resolver.resolve(name)\n", "homelabnext/x.py"),
        ("def within(node, group):\n    return group in node.parents\n", "homelabnext/x.py"),
        (
            "from homelabnext import _paths\ndef _inside(r, p):\n"
            "    _paths.escape(r, p)\n    return (r / p).resolve()\n",
            "homelabnext/x.py",
        ),
        ("def _inside(p, t):\n    return t in p.parents\n", "modules/m/roles/r/files/x.py"),
    ],
)
def test_what_is_not_a_private_copy(src, rel):
    assert lint.lint_source(src, rel) == []


def test_the_one_open_copy_is_the_brokers():
    src = (Path(__file__).resolve().parents[2] / "homelabnext/broker/service.py").read_text()
    found = lint.lint_source(src, "homelabnext/broker/service.py")
    assert [f.detail for f in found if f.rule == "paths"] == ["_inside: judges a path itself"]

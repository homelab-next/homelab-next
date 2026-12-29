# SPDX-License-Identifier: Apache-2.0
"""The hunt results' way into ``endpoint_forensics.hunts``: the sender, its masking, its status
file and check, and the query over the table, all on the in-memory lake."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime

import jsonschema
import pytest
import yaml

from homelabnext.conform.adapters.lake import make_insert_lake, make_lake
from homelabnext.lake.errors import LakeError
from homelabnext.lake.fake import FakeLake
from homelabnext.lake.tables import Column, load_schemas
from tests.lake.fake_lab import FakeLab, parse_using
from tests.modules import endpoint_forensics_hunts_sample as SAMPLE
from tests.modules.endpoint_forensics_module import MID, MODULE, ROOT
from tests.modules.endpoint_forensics_script import FILES, catalog_doc, load

SENDER = load("hunt_sender", FILES / f"hnx_{MID}_lake.py")
CHECK = load("hunt_sender_check", FILES / f"hnx_{MID}_check.py")
NAME = "results-in-lake"
HOUR, GRACE = 3600, 6 * 3600
EPOCH = datetime(2000, 1, 1, tzinfo=UTC)
KEY_BLOCK = "\n".join(
    [
        "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
        "b3BlbnNzaA" * 4,
        "-----END OPENSSH PRIVATE KEY-----",
    ]
)
WORD = "Sw0rd" + "fish9"  # made of parts: no sign-in stands in the file


@pytest.fixture
def lake():
    return FakeLake(load_schemas(FILES / "schemas"))


@pytest.fixture
def dirs(tmp_path):
    (tmp_path / "results").mkdir()
    return tmp_path / "results", tmp_path / "lake" / "status.json"


def line(hunt, day, row, *, client="C.1", source="CronTabs", read=1, host="host-a"):
    return {
        "time": f"2026-03-{day:02}T0{read}:00:00Z", "hunt_started": f"2026-03-{day:02}T00:00:00Z",
        "hunt_id": hunt, "artifact": "Linux.Example", "source": source, "category": "cron",
        "client_id": client, "hostname": host, "row": row,
    }  # fmt: skip


def marks_of(results):
    return results.parent / "marks"


def mark(results, hunt, done=True, **more):
    marks_of(results).mkdir(exist_ok=True)
    text = json.dumps({"done": done, "tries": 0, **more})
    (marks_of(results) / f"{hunt}.json").write_text(text)


def write(results, hunt, lines):
    mark(results, hunt)
    (results / f"hunts-{hunt}.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines))


def send(dirs, lake, now=1000.0):
    return SENDER.send(dirs[0], dirs[1], lambda: lake, marks=marks_of(dirs[0]), clock=lambda: now)


def stored(lake):
    return lake.query("SELECT * FROM hunts WHERE artifact <> '' ORDER BY time, client_id, data")


def down():
    raise LakeError("no engine")


def test_a_file_read_again_adds_only_what_is_new(dirs, lake):
    first = [line("H.A", 1, {"Command": "one"}), line("H.A", 1, {"Command": "two"})]
    write(dirs[0], "H.A", first)
    assert send(dirs, lake)["hunts"]["H.A"]["in_lake"] == 2
    again = [line("H.A", 1, x["row"], read=2) for x in first]
    write(dirs[0], "H.A", [*again, line("H.A", 1, {"Command": "three"}, read=2)])
    doc = send(dirs, lake)
    assert (doc["hunts"]["H.A"]["rows"], doc["hunts"]["H.A"]["in_lake"], len(stored(lake))) == (
        3,
        3,
        3,
    )
    assert {r["time"].day for r in stored(lake)} == {1}
    (dirs[1]).unlink()  # the record is lost: everything is sent again and nothing lands twice
    send(dirs, lake)
    assert len(stored(lake)) == 3


def test_equal_rows_stay_two_and_a_changed_machine_name_adds_none(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"}), line("H.A", 1, {"Command": "x"})])
    send(dirs, lake)
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"}, host="renamed")] * 2)
    send(dirs, lake)
    assert len(stored(lake)) == 2


def test_an_unchanged_file_that_is_in_is_not_sent_again(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"})])
    send(dirs, lake)
    doc = SENDER.send(dirs[0], dirs[1], down, marks=marks_of(dirs[0]), clock=lambda: 2000.0)
    assert doc["problems"] == [] and doc["hunts"]["H.A"]["pending_since"] is None


def test_a_hunt_is_sent_when_it_is_read_and_then_said_to_be_there(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"})])
    mark(dirs[0], "H.A", done=False)
    doc = send(dirs, lake, 100.0)
    assert doc["problems"] == [] and doc["hunts"]["H.A"]["pending_since"] == 100.0
    assert not lake.query("SELECT * FROM hunts")
    mark(dirs[0], "H.A")
    assert send(dirs, lake, 200.0)["hunts"]["H.A"]["pending_since"] is None
    said = lake.query("SELECT hunt_id, source FROM hunts WHERE artifact = '' AND path = ''")
    assert said == [{"hunt_id": "H.A", "source": SENDER.SENT}]


def test_a_hunt_with_rows_missing_is_not_said_to_be_there(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"}), line("H.A", 1, {"Command": "y"})])
    SENDER.send(dirs[0], dirs[1], lambda: Losing(lake), marks=marks_of(dirs[0]))
    assert not lake.query("SELECT * FROM hunts WHERE artifact = ''")


def test_a_lake_that_does_not_answer_is_recorded_and_the_file_sent_later(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"})])
    doc = SENDER.send(dirs[0], dirs[1], down, marks=marks_of(dirs[0]), clock=lambda: 100.0)
    assert doc["hunts"]["H.A"]["pending_since"] == 100.0 and "LakeError" in doc["problems"][0]
    assert CHECK.criterion(NAME, dirs[1], 100.0 + HOUR)[0] == 100  # nothing is in yet: not proven
    SENDER.send(dirs[0], dirs[1], down, marks=marks_of(dirs[0]), clock=lambda: 100.0 + GRACE)
    assert CHECK.criterion(NAME, dirs[1], 101.0 + GRACE)[0] == 1
    send(dirs, lake, 200.0 + GRACE)
    assert CHECK.criterion(NAME, dirs[1], 200.0 + GRACE)[0] == 0


class Losing:
    """A lake that says it wrote and keeps the first row only."""

    def __init__(self, lake):
        self.lake, self.query = lake, lake.query

    def write_batch(self, table, rows, **kw):
        return self.lake.write_batch(table, rows[:1], **kw)


def test_rows_the_lake_does_not_count_are_missing_whatever_the_write_said(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"}), line("H.A", 1, {"Command": "y"})])
    SENDER.send(
        dirs[0], dirs[1], lambda: Losing(lake), marks=marks_of(dirs[0]), clock=lambda: 100.0
    )
    SENDER.send(
        dirs[0], dirs[1], lambda: Losing(lake), marks=marks_of(dirs[0]), clock=lambda: 101.0 + GRACE
    )
    rc, said = CHECK.criterion(NAME, dirs[1], 101.0 + GRACE)
    assert rc == 1 and "1 of 2 rows" in said


def test_unusable_lines_are_counted_and_the_others_are_sent(dirs, lake):
    old = line("H.A", 1, {"Command": "old"})
    del old["hunt_started"]
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"}), old, line("H.B", 1, {})])
    doc = send(dirs, lake)
    assert doc["hunts"]["H.A"]["bad_lines"] == 2 and len(stored(lake)) == 1
    assert doc["hunts"]["H.A"]["pending_since"] is not None


def test_a_file_that_goes_before_it_is_sent_stays_owed(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"})])
    SENDER.send(dirs[0], dirs[1], down, marks=marks_of(dirs[0]), clock=lambda: 100.0)
    (dirs[0] / "hunts-H.A.jsonl").unlink()
    doc = send(dirs, lake, 200.0)
    assert doc["hunts"]["H.A"]["pending_since"] == 100.0 and "gone" in doc["problems"][0]


def test_a_switched_off_sender_is_neither_red_nor_proven(tmp_path):
    status = tmp_path / "status.json"
    status.write_text('{"enabled": false}')
    rc, said = CHECK.criterion(NAME, status, 1e12)  # however old: nothing writes to the lake
    assert rc == 0 and "switched off" in said and "nothing is claimed" in said


def test_the_check_does_not_prove_what_it_cannot_see(dirs, lake):
    assert CHECK.criterion(NAME, dirs[1], 0.0)[0] == 100  # off, or never ran
    send(dirs, lake)
    assert CHECK.criterion(NAME, dirs[1], 1000.0)[0] == 100  # no results file yet
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"})])
    send(dirs, lake)
    assert CHECK.criterion(NAME, dirs[1], 1000.0)[0] == 0
    assert CHECK.criterion(NAME, dirs[1], 1000.0 + 4 * HOUR)[0] == 100  # the sender stopped


def test_the_positive_control_fails():
    fixture = MODULE / "fixtures" / "results-not-in-lake.json"
    assert CHECK.main([NAME, "--control", str(fixture)]) == 1


HIDE = [
    "mysql -uroot -p{w} db", "mysqldump -p{w} db", "sudo mariadb -p{w}", "7z x -p{w} a.7z",
    "sshpass -p {w} ssh host", "sshpass -p{w} ssh host", "docker login -u me -p {w} reg",
    "{c} -u me:{w} https://example.com", "{c} -sSu me:{w} https://example.com",
    "{c} --user=me:{w} https://example.com", "{c} -ume:{w} https://example.com",
    "{c} -H 'X-API-Key: {w}' https://example.com", "tool --password {w}", "tool --db-password={w}",
    "PGPASSWORD={w} psql", "export API_TOKEN='{w}'", "redis-cli -a {w} ping",
    "ldapsearch -w {w}", "openssl enc -passin pass:{w}", "htpasswd -b file me {w}",
    "zip -P {w} a.zip f", "zip -P{w} a.zip f",
    "sqlcmd -S host -U sa -P {w}", "snmpwalk -v2c -c {w} host", "snmpget -c{w} host oid",
    "snmpbulkwalk -c {w} host", "snmpset -c {w} host oid i 1",
    "net user me {w}", "mc alias set a http://example.com id {w}",
    "smbclient //h/s -U me%{w}", "sh -c 'mysql -p{w}'", "mkdir -p /x && mysqldump \\\n  -p{w} db",
    'command="mysql -p{w}" ssh-ed25519 AAAA me', "useradd -p {w} me",
]  # fmt: skip
KEEP = [
    "ssh -p 8080 host", "nc -p8080 host", "su -u root", "sudo -u root id", "mkdir -p /srv/a",
    "tar -pxf a.tar", "docker run -p 8080:80 -u 1000:1000 image", "curl -u root https://example.com",
    "mysql -P 3306 -u root", "ssh-keygen -p -f /root/.ssh/id", "tool --password-file /etc/pw",
    "openssl req -passin file:/etc/pw", "find / -name passwd", "cp -p a b", "zip -r a.zip dir", "sort -c file", "grep -c root /etc/passwd", "useradd -u 1000 me",
    "ops ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart app",
    "ops ALL=(root) NOPASSWD:/usr/local/sbin/backup", "%wheel ALL=(ALL) PASSWD: ALL",
    "tool --key /etc/ssl/host.key", "ssh -o PasswordAuthentication=no host", "sort -k 2 file",
]  # fmt: skip


@pytest.mark.parametrize("command", HIDE)
def test_a_password_on_a_command_line_does_not_leave(command):
    out = SENDER.mask_row({"Command": command.format(w=WORD, c="curl")})["Command"]
    assert WORD not in out and "[redacted credential]" in out


@pytest.mark.parametrize("command", KEEP)
def test_what_is_no_password_stays_readable(command):
    assert SENDER.mask_row({"Command": command}) == {"Command": command}


def test_no_credential_and_no_hash_of_one_reaches_the_table(dirs, lake):
    script = {"OSPath": "/etc/rc.d/start", "SHA256": "ab" * 32, "Content": f"mysql -p{WORD}\n"}
    plain = {"OSPath": "/etc/init.d/a", "SHA256": "cd" * 32, "Content": "true\n"}
    keys = {
        "OSPath": "/root/.ssh/authorized_keys",
        "Content": f"# c\nssh-ed25519 AAAA a\n{KEY_BLOCK}\n",
    }
    write(dirs[0], "H.A", [
        line("H.A", 1, script, source="Rc"), line("H.A", 1, plain, source="Rc"),
        line("H.A", 1, keys, source="SSHAuthorizedKeys"),
    ])  # fmt: skip
    send(dirs, lake)
    text = " ".join(r["data"] for r in stored(lake))
    assert WORD not in text and "b3BlbnNzaA" not in text and "ab" * 32 not in text
    assert "cd" * 32 in text
    lines = sorted(
        json.loads(r["data"]).get("Line", "") for r in stored(lake) if r["source"] != "Rc"
    )
    assert lines == ["[redacted credential]", "ssh-ed25519 AAAA a"]


def test_a_row_too_large_is_cut_and_says_so(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Content": "x " * 200_000})])
    send(dirs, lake)
    (row,) = stored(lake)
    assert row["truncated"] and len(row["data"]) == SENDER.MAX_DATA and row["tlp"] == "red"


def test_the_query_names_what_is_new_what_is_gone_and_who_is_missing(dirs, lake):
    for hunt, found in SAMPLE.files().items():
        write(dirs[0], hunt, found)
        read = {f"Linux.Example/{x}" for x in ("CronTabs", "SSHAuthorizedKeys")}
        read |= {f"Linux.Example/{x['source']}" for x in found}
        mark(dirs[0], hunt, sources=sorted(read))
    send(dirs, lake)
    lake.write_batch("hunts", SAMPLE.half_sent(), idempotency_key="half")
    found = lake.query(SAMPLE.QUERY, {"since": EPOCH})
    assert SAMPLE.answer(found) == sorted(SAMPLE.EXPECTED)
    seen = {r["client_id"]: str(r["last_seen"])[:10] for r in found}
    assert (seen["C.2"], seen["C.3"]) == ("2026-03-02", "2026-03-01")


@pytest.mark.parametrize(
    "empty, expected", [(False, SAMPLE.EXPECTED_SEEN), (True, SAMPLE.EXPECTED_SEEN_EMPTY)]
)
def test_each_source_is_compared_with_the_last_hunt_that_read_it(lake, empty, expected):
    lake.write_batch("hunts", SAMPLE.seen_rows(empty), idempotency_key="seen")
    assert SAMPLE.answer(lake.query(SAMPLE.QUERY, {"since": EPOCH})) == sorted(expected)


def test_the_statement_without_a_table_holds_the_same_query():
    for made in (SAMPLE.rows(), SAMPLE.seen_rows()):
        text = SAMPLE.statement(made)
        assert text.startswith("WITH hunts (") and len(text) < 15000 and ":since" not in text


def test_a_missing_setting_is_refused_before_anything_is_read(monkeypatch, capsys):
    monkeypatch.delenv("HNX_VL_RESULTS_DIR", raising=False)
    assert SENDER.main(["run"]) == 2
    assert "HNX_VL_RESULTS_DIR" in capsys.readouterr().err


def test_the_table_record_and_its_columns():
    record = yaml.safe_load((MODULE / "lake" / "endpoint_forensics.hunts.table.yml").read_text())
    schema = json.loads((ROOT / "schemas/platform/lake_table.schema.json").read_text())
    jsonschema.validate(record, schema)
    assert record["owner"] == MID and (MODULE / record["schema"]).is_file()
    assert load_schemas(FILES / "schemas")["hunts"].key == ("time", "uid")


def test_the_marks_directory_decides_who_may_read_a_mark(tmp_path):
    cycle = load("hunt_cycle_marks", FILES / f"hnx_{MID}.py")
    marks = tmp_path / "marks"
    marks.mkdir()
    for directory, mark in ((0o750, 0o640), (0o700, 0o600)):  # the role sets 2750 (vars/main.yml)
        marks.chmod(directory)
        cycle._write_mark({"state_dir": str(tmp_path)}, "H.A", {"done": True, "tries": 0}, {})
        assert (marks / "H.A.json").stat().st_mode & 0o777 == mark


class Stopped(BaseException):
    """The run is killed: nothing catches it."""


def test_a_run_that_is_killed_forgets_nothing_it_owes(dirs, lake):
    for hunt in ("H.A", "H.B", "H.C"):
        write(dirs[0], hunt, [line(hunt, 1, {"Command": hunt})])
    SENDER.send(dirs[0], dirs[1], down, marks=marks_of(dirs[0]), clock=lambda: 100.0)
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "H.A"}), line("H.A", 1, {"Command": "2"})])
    (dirs[0] / "hunts-H.C.jsonl").unlink()  # owed, and its file is gone

    class Kill:
        query = lake.query

        def write_batch(self, table, rows, **kw):
            if rows[0]["hunt_id"] == "H.B":
                raise Stopped
            return lake.write_batch(table, rows, **kw)

    with pytest.raises(Stopped):
        SENDER.send(dirs[0], dirs[1], Kill, marks=marks_of(dirs[0]), clock=lambda: 100.0 + GRACE)
    held = json.loads(dirs[1].read_text())["hunts"]
    assert held["H.A"]["pending_since"] is None
    assert held["H.B"]["pending_since"] == held["H.C"]["pending_since"] == 100.0
    assert CHECK.criterion(NAME, dirs[1], 101.0 + GRACE)[0] == 1


def test_a_first_run_that_is_killed_already_owes_every_file(dirs):
    for hunt in ("H.A", "H.B"):
        write(dirs[0], hunt, [line(hunt, 1, {"Command": hunt})])

    def kill():
        raise Stopped

    with pytest.raises(Stopped):
        send_with(dirs, kill)
    # nothing was saved yet or both are owed; the next save holds both
    send_with(dirs, down)
    assert set(json.loads(dirs[1].read_text())["hunts"]) == {"H.A", "H.B"}


def send_with(dirs, open_lake, now=100.0):
    return SENDER.send(dirs[0], dirs[1], open_lake, marks=marks_of(dirs[0]), clock=lambda: now)


def said_of(lake):
    return lake.query(
        "SELECT hunt_id, time FROM hunts WHERE artifact = '' AND path = '' ORDER BY hunt_id"
    )


def test_a_hunt_with_unusable_lines_is_not_said_to_be_there(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"}), {"hunt_id": "H.A"}])
    assert send(dirs, lake)["hunts"]["H.A"]["pending_since"] is not None
    assert said_of(lake) == []


@pytest.mark.parametrize("file", [True, False])
def test_a_hunt_with_no_rows_is_said_to_be_there_at_its_marks_start(dirs, lake, file):
    started = datetime(2026, 3, 4, tzinfo=UTC)
    if file:
        write(dirs[0], "H.A", [])
    mark(dirs[0], "H.A", started=started.timestamp() + 0.5, **({} if file else {"missing": ["x"]}))
    for now in (100.0, 200.0):
        doc = send(dirs, lake, now)
        assert doc["problems"] == [] and doc["hunts"]["H.A"]["pending_since"] is None
    assert said_of(lake) == [{"hunt_id": "H.A", "time": started}]


def test_a_hunt_with_no_rows_and_no_start_in_its_mark_is_left_out(dirs, lake):
    write(dirs[0], "H.A", [])
    doc = send(dirs, lake)
    assert doc["problems"] == [] and doc["hunts"]["H.A"]["pending_since"] is None
    assert said_of(lake) == []


def test_one_hunt_that_cannot_be_made_into_rows_does_not_stop_the_next(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"}, host="bad\udcff")])
    write(dirs[0], "H.B", [line("H.B", 2, {"Command": "y"})])
    doc = send(dirs, lake)
    assert doc["problems"] == ["hunt H.A: not sent (UnicodeEncodeError)"]
    assert doc["hunts"]["H.B"]["pending_since"] is None
    assert [r["hunt_id"] for r in said_of(lake)] == ["H.B"]


@pytest.mark.parametrize(
    "name, said",
    [
        ("PERMISSION_DENIED", " PERMISSION_DENIED"),
        ("", ""),
        ("Access Denied: a row", ""),
        ("A" * 65, ""),
        ("DENIED\n", ""),
    ],
)
def test_the_line_names_the_engines_error_and_never_its_message(dirs, lake, name, said):
    class EngineError(LakeError):
        error_name = name

    def refused():
        raise EngineError("a message that quotes a row")

    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"})])
    doc = send_with(dirs, refused)
    assert doc["problems"] == [f"hunt H.A: not sent (EngineError{said})"]


def test_the_mark_is_read_before_the_file(dirs, lake, monkeypatch):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"})])
    mark(dirs[0], "H.A", done=False)
    real = SENDER._mark

    def then_finished(marks, hunt_id):
        found = real(marks, hunt_id)
        # the cycle replaces the file and marks it done right after the mark was read
        write(dirs[0], "H.A", [line("H.A", 1, {"Command": c}) for c in ("x", "y")])
        return found

    monkeypatch.setattr(SENDER, "_mark", then_finished)
    monkeypatch.setattr(SENDER, "_nothing_read", lambda marks: set())  # it reads marks too
    send(dirs, lake)
    assert stored(lake) == []


def items(rows, source="CronTabs", key=SAMPLE.KEY):
    data = "".join(json.dumps(line("H.A", 1, r, source=source)) + "\n" for r in rows).encode()
    return [r["item"] for r in SENDER.rows_of("H.A", data, lambda: key)[0]]


def test_a_change_the_mask_hides_still_changes_the_item():
    two = [{"Command": f'app --token "$(curl https://{h}.example.com/t)"'} for h in "ab"]
    assert SENDER.mask_row(two[0]) == SENDER.mask_row(two[1])
    first, second = items(two)
    assert first != second and items(two) == [first, second]
    assert items(two, key=b"k" * 32)[0] != first  # nothing to guess from without the key
    unit = [{"ExecStart": [f"/bin/app --password {WORD}"], "SHA256": d * 64} for d in "ab"]
    a, b = items(unit, "SystemdUnitFiles")
    assert a != b
    plain = items([{"Command": "app"}], key=b"k" * 32)
    assert plain == items([{"Command": "app"}])  # a row with nothing masked takes no key


def test_the_key_is_made_once_private_and_stays_beside_the_status(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"})])
    send(dirs, lake)
    key = dirs[1].with_name(SENDER.KEY_NAME)
    assert not key.exists()  # nothing was masked
    write(dirs[0], "H.B", [line("H.B", 2, {"Command": f"tool --password {WORD}"})])
    send(dirs, lake)
    held = key.read_bytes()
    assert len(held) == 32 and key.stat().st_mode & 0o777 == 0o600
    assert SENDER.item_key(key) == held
    assert held.hex() not in dirs[1].read_text() and held.hex() not in str(stored(lake))


def test_a_loaded_kernel_module_is_compared_by_name_size_and_taint():
    def module(line_):
        return items([{"Line": line_}], "KernelModules")[0]

    was = module("nf_tables 372736 6 nft_compat,nft_nat, Live 0xffffffffc0a00000 (OE)")
    assert module("nf_tables 372736 9 nft_compat, Live 0xffffffffc0f00000 (OE)") == was
    assert module("nf_tables 380928 6 nft_compat,nft_nat, Live 0xffffffffc0a00000 (OE)") != was
    assert module("nf_tables 372736 6 nft_compat,nft_nat, Live 0xffffffffc0a00000") != was


def test_the_file_times_of_a_row_are_not_compared():
    was = items([{"OSPath": "/a", "Mtime": "1", "Ctime": "1"}], "PAMConfig")
    assert items([{"OSPath": "/a", "Mtime": "2", "Ctime": "3"}], "PAMConfig") == was


def test_a_newest_hunt_with_no_rows_shows_every_machine_missing(dirs, lake):
    for hunt, found in SAMPLE.files().items():
        write(dirs[0], hunt, found)
    write(dirs[0], "H.Z", [])
    mark(dirs[0], "H.Z", started=datetime(2026, 3, 5, tzinfo=UTC).timestamp())
    send(dirs, lake)
    found = lake.query(SAMPLE.QUERY, {"since": EPOCH})
    assert SAMPLE.answer(found) == sorted(SAMPLE.EXPECTED_EMPTY)


def by_line(content, source="Sudoers", key=SAMPLE.KEY):
    """(line, item) of one file cut into lines."""
    one = line("H.A", 1, {"OSPath": "/f", "Content": content}, source=source)
    data = (json.dumps(one) + "\n").encode()
    rows = SENDER.rows_of("H.A", data, lambda: key)[0]
    return [(json.loads(r["data"])["Line"], r["item"]) for r in rows]


@pytest.mark.parametrize("source", ["Sudoers", "SSHAuthorizedKeys"])
def test_a_change_the_mask_hides_in_one_line_changes_that_lines_item(source):
    text = 'kept line\nrun --token "$(curl https://{}.example.com/t)"\n'
    a, b = by_line(text.format("a"), source), by_line(text.format("b"), source)
    assert a[1][0] == b[1][0]  # the masked lines are equal
    assert a[0] == b[0] and a[1][1] != b[1][1]
    assert a == by_line(text.format("a"), source)
    assert a[0] == by_line("kept line\n", source)[0]  # an untouched line takes no key


def test_where_masked_lines_cannot_be_paired_a_change_shows_on_every_line():
    def text(body):
        return "\n".join(["first", *KEY_BLOCK.replace("b3BlbnNzaA", body).split("\n"), "last"])

    a, b = by_line(text("b3BlbnNzaA")), by_line(text("QUFBQUFBQU"))
    assert [x for x, _ in a] == [x for x, _ in b] and len(a) < 5
    assert all(i != j for (_, i), (_, j) in zip(a, b, strict=True))
    assert a == by_line(text("b3BlbnNzaA"))


def test_a_run_killed_on_a_sent_hunt_leaves_a_grown_one_owed(dirs, lake):
    for hunt in ("H.A", "H.B"):
        write(dirs[0], hunt, [line(hunt, 1, {"Command": hunt})])
    send_with(dirs, lambda: lake)
    for hunt in ("H.A", "H.B"):
        write(dirs[0], hunt, [line(hunt, 1, {"Command": c}) for c in (hunt, "more")])

    def kill():
        raise Stopped

    with pytest.raises(Stopped):
        send_with(dirs, kill, now=200.0)
    held = json.loads(dirs[1].read_text())["hunts"]
    assert held["H.A"]["pending_since"] == held["H.B"]["pending_since"] == 200.0


def test_a_given_up_hunt_whose_file_was_deleted_is_not_said_again(dirs, lake):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"})])
    mark(dirs[0], "H.A", missing=["a part"], started=datetime(2026, 3, 2, tzinfo=UTC).timestamp())
    send(dirs, lake)
    (dirs[0] / "hunts-H.A.jsonl").unlink()
    for now in (2000.0, 3000.0):
        doc = send(dirs, lake, now)
        assert doc["hunts"]["H.A"]["rows"] == 1 and doc["problems"] == []
    assert len(said_of(lake)) == 1


def test_a_file_that_comes_after_the_listing_is_read(dirs, lake, monkeypatch):
    mark(dirs[0], "H.A", missing=["a part"], started=1.0)
    real = SENDER._nothing_read

    def then_written(marks):
        found = real(marks)
        write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"})])
        mark(dirs[0], "H.A", missing=["a part"], started=1.0)
        return found

    monkeypatch.setattr(SENDER, "_nothing_read", then_written)
    doc = send(dirs, lake)
    assert doc["hunts"]["H.A"]["rows"] == 1 and len(stored(lake)) == 1


@pytest.mark.parametrize("broken", ["short", "directory"])
def test_an_unusable_key_file_is_named_and_deleting_it_mends(dirs, lake, broken):
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": f"tool --password {WORD}"})])
    key = dirs[1].with_name(SENDER.KEY_NAME)
    if broken == "short":
        key.parent.mkdir(parents=True, exist_ok=True)
        key.write_bytes(b"short")
    else:
        key.mkdir(parents=True)
    doc = send(dirs, lake)
    assert doc["problems"] == ["hunt H.A: not sent: the key file item.key is unusable"]
    key.unlink() if broken == "short" else key.rmdir()
    assert send(dirs, lake, 2000.0)["problems"] == []


# --- the cron folders' scripts, and a source the hunt before did not read -------------------------

CRON = "Linux.Sys.Crontab"
TABS, SCRIPTS = f"{CRON}/CronTabs", f"{CRON}/CronScripts"


def script(hunt, day, path, content, mtime="a"):
    row = {"OSPath": path, "Content": content, "Mtime": mtime}
    return {**line(hunt, day, row, source="CronScripts"), "artifact": CRON}


def tab(hunt, day):
    return {**line(hunt, day, {"Command": "kept"}), "artifact": CRON}


def hunted(dirs, hunt, day, *scripts, **said):
    write(dirs[0], hunt, [tab(hunt, day), *(script(hunt, day, *s) for s in scripts)])
    mark(dirs[0], hunt, **said)


def changed(dirs, lake):
    send(dirs, lake)
    found = lake.query(SAMPLE.QUERY, {"since": EPOCH})
    return sorted((r["change"], r["path"]) for r in found)


def test_a_changed_script_is_one_new_row_and_a_new_file_time_alone_is_none(dirs, lake):
    both = [TABS, SCRIPTS]
    hunted(dirs, "H.A", 1, ("/e/same", "true"), ("/e/edited", "true"), sources=both)
    hunted(dirs, "H.B", 2, ("/e/same", "true", "b"), ("/e/edited", "false"), sources=both)
    assert changed(dirs, lake) == [("gone", "/e/edited"), ("new", "/e/edited")]


@pytest.mark.parametrize("said", [{"sources": [TABS]}, {}])  # a mark of before lists none
def test_the_first_hunt_that_reads_a_source_reports_a_first_look_only(dirs, lake, said):
    hunted(dirs, "H.A", 1, **said)
    hunted(dirs, "H.B", 2, ("/e/one", "true"), ("/e/two", "true"), sources=[TABS, SCRIPTS])
    assert changed(dirs, lake) == [("first-look", "")]
    (row,) = lake.query(SAMPLE.QUERY, {"since": EPOCH})
    assert (row["source"], row["n_rows"]) == ("CronScripts", 2)


def parts_of(lake):
    found = lake.query("SELECT path FROM hunts WHERE artifact = '' AND path <> ''")
    return {r["path"] for r in found}


@pytest.mark.parametrize(
    "said, parts",
    [
        ({"sources": [TABS]}, {TABS}),  # rows of the scripts, read in part
        ({"missing": ["x"]}, set()),  # a mark of before that gave up
        ({"missing": ["x"], "accepted": True}, set()),
        ({}, set(SENDER.UNSAID)),  # a mark of before of a hunt read whole
    ],
)
def test_a_source_is_read_only_when_the_mark_says_so(dirs, lake, said, parts):
    hunted(dirs, "H.A", 1, ("/e/one", "true"), **said)
    send(dirs, lake)
    assert parts_of(lake) == parts and len(stored(lake)) == 2


def test_a_source_a_later_read_finds_empty_is_said_although_the_file_is_the_same(dirs, lake):
    hunted(dirs, "H.A", 1, sources=[TABS])
    send(dirs, lake)
    assert parts_of(lake) == {TABS}
    mark(dirs[0], "H.A", sources=[TABS, SCRIPTS])
    doc = send(dirs, lake, 2000.0)
    assert parts_of(lake) == {TABS, SCRIPTS} and doc["hunts"]["H.A"]["pending_since"] is None
    assert doc["hunts"]["H.A"]["parts"] == sorted([TABS, SCRIPTS])


def test_a_first_file_in_a_folder_that_was_read_and_empty_is_new(dirs, lake):
    hunted(dirs, "H.A", 1, sources=[TABS, SCRIPTS])
    hunted(dirs, "H.B", 2, ("/e/planted", "true"), sources=[TABS, SCRIPTS])
    assert changed(dirs, lake) == [("new", "/e/planted")]


def test_a_source_the_newest_hunt_could_not_read_is_not_gone(dirs, lake):
    hunted(dirs, "H.A", 1, ("/e/one", "true"), sources=[TABS, SCRIPTS])
    hunted(dirs, "H.B", 2, sources=[TABS])
    assert changed(dirs, lake) == []


def test_a_password_in_a_script_does_not_leave_and_its_change_still_shows(dirs, lake):
    for hunt, day, word in (("H.A", 1, WORD), ("H.B", 2, WORD + "x")):
        body = f"#!/bin/sh\nmysqldump -p{word} db\n"
        hunted(dirs, hunt, day, ("/e/backup", body), sources=[TABS, SCRIPTS])
    assert changed(dirs, lake) == [("gone", "/e/backup"), ("new", "/e/backup")]
    held = str(stored(lake))
    assert WORD not in held and "mysqldump" in held


def test_what_a_mark_without_a_list_stands_for_is_the_catalogue_without_the_scripts():
    parts = {
        f"{a['name']}/{s}" if s else a["name"]
        for a in catalog_doc()["artifacts"]
        for s in a.get("sources") or [""]
    }
    assert set(SENDER.UNSAID) == parts - {SCRIPTS}


# --- through the query engine alone (make_insert_lake) --------------------------------------------


@pytest.fixture
def engine(monkeypatch):
    with FakeLab() as fl:
        fl.schemas = load_schemas(FILES / "schemas")
        monkeypatch.setenv("HNX_ENDPOINT_LAKE_QUERY", fl.url)
        yield fl


def make_table(engine):
    """What a site does once, as an administrator (README)."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("HNX_ENDPOINT_LAKE_CATALOG", engine.url)
        make_lake(
            namespace=SENDER.NAMESPACE, user="admin", warehouse="w", domain="example.invalid",
            schemas=list(engine.schemas.values()), ensure=False,
        ).ensure_tables()  # fmt: skip
    engine.auth.clear()


def through(engine):
    return make_insert_lake(
        namespace=SENDER.NAMESPACE, user="w", domain="example.invalid",
        schemas=list(engine.schemas.values()),
    )  # fmt: skip


def uids(engine):
    found = through(engine).query("SELECT uid, count(*) AS n FROM hunts GROUP BY uid")
    return sorted(r["n"] for r in found)


def test_a_run_after_a_lost_answer_completes_the_hunt_with_every_row_once(dirs, engine):
    make_table(engine)
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": c}) for c in ("x", "y")])
    engine.proxy_errors["INSERT"] = [504]  # the engine ran it; the answer never came
    doc = send(dirs, through(engine))
    assert doc["hunts"]["H.A"]["pending_since"] == 1000.0 and len(doc["problems"]) == 1
    doc = send(dirs, through(engine), 1900.0)
    assert doc["problems"] == [] and doc["hunts"]["H.A"]["pending_since"] is None
    assert set(uids(engine)) == {
        1
    }  # no key twice, the rows and the ones that say the hunt is there
    (rows,) = through(engine).query("SELECT count(*) AS n FROM hunts WHERE artifact <> ''")
    assert rows["n"] == 2
    assert all(path.startswith("/v1/statement") for _, path, _ in engine.auth)  # no catalog


def test_a_missing_table_is_one_line_however_many_hunts_wait(dirs, engine):
    for hunt in ("H.A", "H.B", "H.C"):
        write(dirs[0], hunt, [line(hunt, 1, {"Command": "x"})])
    doc = send(dirs, through(engine))
    assert doc["problems"] == [
        "the table endpoint_forensics.hunts does not exist: make the table first (README)"
    ]
    assert all(h["pending_since"] == 1000.0 for h in doc["hunts"].values())


def test_a_table_that_differs_is_one_line_and_takes_no_row(dirs, engine):
    lake = through(engine)  # the columns the sender knows
    hunts = engine.schemas["hunts"]
    # the stand-in's table has one column more than that
    wider = replace(hunts, columns=(*hunts.columns, Column("added", "string")))
    engine.schemas["hunts"] = wider
    make_table(engine)
    write(dirs[0], "H.A", [line("H.A", 1, {"Command": "x"})])
    doc = send(dirs, lake)
    (said,) = doc["problems"]
    assert said.startswith("the table endpoint_forensics.hunts differs from the schema: ")
    assert "added" in said and doc["hunts"]["H.A"]["pending_since"] == 1000.0
    sent = [parse_using(s)[0] for s in engine.statements]
    assert any(s.startswith("SHOW COLUMNS") for s in sent)
    assert not any(s.startswith("INSERT") for s in sent)

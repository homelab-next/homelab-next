# SPDX-License-Identifier: Apache-2.0
"""The identity provider's sign-ins (modules/keycloak README, "Sign-in events") as rows of the
``authentication`` table: one per sign-in, a person's or a client's own, none for a token renewal,
with the account's id and never a name: people type their password into the name field.  The lines have
the shape a Keycloak 26.8.4 with the module's settings wrote; every name, id and address in them is
invented."""

from __future__ import annotations

import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

MODULE_CODE = (
    Path(__file__).resolve().parents[2] / "modules" / "vector" / "roles" / "vector" / "files"
)
sys.path.insert(0, str(MODULE_CODE))  # the module's own package, as the deployment puts it

from hnx_modules.vector import mask, ocsf, sidecar

from homelabnext.lake import rows as lake_rows
from homelabnext.lake import tables as lake_tables
from homelabnext.lake import validate as lake_validate
from tests.modules.vector_addrs import DOC_A, UNLISTED

NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
ACCOUNT = "11111111-2222-4333-8444-555555555555"
HEAD = "Dec 23 07:00:00 idp-1 keycloak-keycloak[812]: "
LOGGER = "2026-12-23 07:00:00,123 {} [org.keycloak.events] (executor-thread-7) "


def line(kind, *, client="app-one", user=ACCOUNT, ip=DOC_A, error=None, head=HEAD, **details):
    level = "WARN " if error else "INFO "
    fields = [("type", kind), ("realmId", "9d2c"), ("realmName", "lab"), ("clientId", client)]
    fields += [("userId", user)] + ([] if error else [("sessionId", "invented-1")])
    fields += [("ipAddress", ip)] + ([("error", error)] if error else [])
    return head + LOGGER.format(level) + ", ".join(f'{k}="{v}"' for k, v in [*fields, *details.items()])  # fmt: skip


def event(full_log, **more):
    return {
        "timestamp": "2026-12-23T07:00:00.200+0000",
        "agent": {"id": "009", "name": "idp-1", "ip": UNLISTED},
        "manager": {"name": "m"},
        "decoder": {"name": "keycloak-events"},
        "location": "journald",
        "full_log": full_log,
        **more,
    }


def rows(full_log, **more) -> dict:
    made = ocsf.map_event(event(full_log, **more), "siem", "vector/siem-archives", NOW)
    assert len({table for table, _ in made}) == len(made), "two rows of one table"
    return dict(made)


def test_a_sign_in_names_the_account_the_address_and_the_client():
    row = rows(line("LOGIN", username="user-one", auth_method="openid-connect"))["authentication"]
    assert (row["user_name"], row["src_endpoint"], row["status_id"]) == (ACCOUNT, {"ip": DOC_A}, 1)  # fmt: skip
    assert (row["auth_protocol"], row["activity_id"], row["severity_id"]) == ("sso", 1, 1)
    assert row["message"] == f"LOGIN client=app-one realm=lab account={ACCOUNT}"
    assert row["metadata"]["log_source"] == "idp-1"
    schema = lake_tables.get_schema("authentication")
    row["labels"] = {"hnx_tlp": "amber"}  # the sidecar's part
    lake_validate.normalize_rows(
        schema, [lake_rows.row_from_event(row, schema)]
    )  # raises on a bad row


TYPED = "Invented-Secret-1"


@pytest.mark.parametrize(
    "user,error,name",
    [(ACCOUNT, "invalid_user_credentials", ACCOUNT), ("null", "user_not_found", "unknown")],
)
def test_a_failed_sign_in_never_stores_what_was_typed(user, error, name):
    row = rows(line("LOGIN_ERROR", user=user, error=error, username=TYPED))["authentication"]
    assert (row["user_name"], row["status_id"], row["severity_id"]) == (name, 2, 2)
    assert row["message"].endswith(f"error={error}")
    assert TYPED not in str(row)


ROUTE = "vector/siem-alerts"
FAILED = {"error": "invalid_user_credentials", "auth_method": "openid-connect", "code_id": "c-1"}


def stored(item) -> str:
    """Every row the sidecar makes of one line of the stream, as text."""
    route = {"kind": "siem", "observe": "agent"}
    cfg = sidecar.load_config({"schema": sidecar.CONFIG_SCHEMA, "routes": {ROUTE: route}})
    tables = (sidecar.RuntimeTable(), sidecar.SourceTable())
    out = sidecar.handle_line(
        json.dumps({"route": ROUTE} | item), cfg, *tables, NOW, sidecar.Counters()
    )
    assert out
    return "\n".join(out)


def test_a_password_typed_as_the_name_is_in_no_column_of_any_row():
    one = line("LOGIN_ERROR", username=TYPED, **FAILED)
    text = stored({"event": event(one)})
    assert TYPED not in text and mask.REDACTED in text
    for kept in ("app-one", '\\"lab\\"', ACCOUNT, DOC_A, "c-1", "invalid_user_credentials"):
        assert kept in text


def test_a_series_alert_that_repeats_the_earlier_lines_holds_none_of_them_either():
    lines = [line("LOGIN_ERROR", username=f"{TYPED}{n}", **FAILED) for n in range(6)]
    rule = {"id": "1", "level": 10, "frequency": 6, "description": "six refused", "groups": ["x"]}
    more = {"rule": rule, "data": {"dstuser": ACCOUNT}, "previous_log": lines[4]}
    text = stored({"event": event(lines[5], previous_output="\n".join(lines[:5]), **more)})
    assert TYPED not in text
    assert text.count("LOGIN_ERROR") >= 7 and '"detection_finding"' in text  # the lines are there


def test_a_line_that_does_not_parse_is_kept_without_its_text():
    broken = json.dumps(event(line("LOGIN_ERROR", username=TYPED, **FAILED)))[:-5]
    text = stored({"line": broken})
    assert TYPED not in text and "raw_archive" in text


PERSONAL = ["username", "email", "updated_email", "first_name", "updated_phoneNumber", "credential_user_label"]  # fmt: skip
PERSONAL += ["impersonator", "identity_provider_identity", "reason", "a-field.of_tomorrow"]


@pytest.mark.parametrize("key", PERSONAL)
@pytest.mark.parametrize(
    "typed",
    [TYPED, f'x\\", {TYPED}=\\"', f"{TYPED}\\\\", f'a\\", realmName=\\"{TYPED}', f"two words, {TYPED}", ", realmName=", "null", ""],
)  # fmt: skip
def test_a_value_that_is_not_on_the_list_is_masked_whatever_was_typed(key, typed):
    made = mask.mask_text(line("UPDATE_PROFILE", **{key: typed, "code_id": "c-1"}))
    assert made == line("UPDATE_PROFILE", **{key: mask.REDACTED, "code_id": "c-1"})


def test_what_says_what_happened_stays_in_a_sign_in_and_in_an_administrators_change():
    kept = {
        "auth_type": "code",
        "grant_type": "password",
        "redirect_uri": "https://a.example.test/x?y=1",
    }
    kept |= {"credential_type": "webauthn", "num_failures": "3", "impersonator_id": ACCOUNT}
    said = line("LOGIN_ERROR", error="invalid_user_credentials", **kept)
    assert mask.mask_text(said) == said
    change = [
        ("operationType", "UPDATE"),
        ("realmId", "9d2c"),
        ("realmName", "lab"),
        ("clientId", "c"),
    ]
    change += [("userId", ACCOUNT), ("ipAddress", DOC_A), ("resourceType", "USER")]
    change += [("resourcePath", f"users/{ACCOUNT}"), ("username", "{}")]
    text = HEAD + LOGGER.format("INFO ") + ", ".join(f'{k}="{v}"' for k, v in change)
    assert mask.mask_text(text.replace("{}", TYPED)) == text.replace("{}", mask.REDACTED)


@pytest.mark.parametrize("cut", ["", "\\", '\\"', '\\" more'])
@pytest.mark.parametrize("key", ["username", "updated_phoneNumber", "redirect_uri"])
def test_a_line_that_was_cut_is_masked_from_where_it_cannot_be_read_on(key, cut):
    whole = line("LOGIN", username="user-one", code_id="c-1")
    text = line("LOGIN_ERROR", **{"code_id": "c-1", key: TYPED})[:-1] + cut + "\n" + whole
    first, second = mask.mask_text(text).split("\n")
    assert first == line("LOGIN_ERROR", code_id="c-1") + ", " + mask.REDACTED
    assert second == whole.replace("user-one", mask.REDACTED)


def test_a_line_that_goes_on_in_another_way_is_masked_from_there():
    text = line("LOGIN") + f", stackTrace=a.b.C {TYPED}"
    assert mask.mask_text(text) == line("LOGIN") + ", " + mask.REDACTED


def test_the_same_words_in_another_programs_line_stay():
    text = 'app[1]: username="user-one", email="user-one@example.test"'
    assert mask.mask_text(text) == text


def test_another_programs_line_with_the_loggers_name_in_a_request_keeps_its_end():
    head = "Dec 23 07:00:00 web-1 other[812]: "
    asked = 'GET /?q=[org.keycloak.events] (x) type="LOGIN", HTTP/1.1 '
    end = 'status=200 agent="curl", reason="blocked", phone="1"'
    assert mask.mask_text(head + asked + end) == head + asked + end
    assert mask.mask_text(head + asked + f'username="{TYPED}", ' + end) == (
        head + asked + f'username="{mask.REDACTED}", ' + end
    )


def test_a_typed_name_or_client_cannot_pass_for_another_field():
    forged = 'x\\", userId=\\"0\\", ipAddress=\\"' + UNLISTED + '\\", error=\\"none'
    row = rows(line("LOGIN_ERROR", client=forged, user="null", error="client_not_found"))
    row = row["authentication"]
    assert (row["user_name"], row["src_endpoint"]) == ("unknown", {"ip": DOC_A})
    assert row["message"] == "LOGIN_ERROR realm=lab error=client_not_found"


@pytest.mark.parametrize("kind", ["REFRESH_TOKEN", "CODE_TO_TOKEN", "LOGOUT", "USER_INFO_REQUEST"])
def test_a_token_event_stays_in_the_raw_archive(kind):
    assert set(rows(line(kind, token_id="t-1"))) == {"raw_archive"}


def test_an_administrators_change_is_no_sign_in():
    changed = HEAD + LOGGER.format("INFO ") + 'operationType="CREATE", realmId="9d2c"'
    assert set(rows(changed)) == {"raw_archive"}


@pytest.mark.parametrize(
    "head",
    [
        "Dec 23 07:00:00 web-1 other[812]: ",
        "Dec 23 07:00:00 web-1 other[1]: GET /?q=Dec 23 07:00:00 h keycloak-keycloak[1]: ",
        "",
    ],
)
def test_the_same_words_from_another_program_are_no_sign_in(head):
    assert "authentication" not in rows(line("LOGIN", head=head), decoder={"name": "other"})


def test_an_alert_on_a_sign_in_makes_one_row_not_two():
    rule = {"id": "1", "level": 5, "description": "x", "groups": ["authentication_failed"]}
    made = rows(line("LOGIN_ERROR", error="invalid_user_credentials"), rule=rule, data={"dstuser": "z"})  # fmt: skip
    assert made["authentication"]["user_name"] == ACCOUNT


@pytest.mark.parametrize(
    "typed",
    ["\\\\" * 200_000 + ", a=" * 50_000, 'x", ' + 'a="b", ' * 100_000, 'x", ' + "a" * 400_000],
    ids=["one-value", "many-fields", "no-field"],
)
def test_a_hostile_line_is_read_in_proportion_to_its_length(typed):
    started = time.process_time()
    rows(line("LOGIN_ERROR", error="user_not_found", username=typed))
    assert time.process_time() - started < 5

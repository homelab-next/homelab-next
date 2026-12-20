# SPDX-License-Identifier: Apache-2.0
"""``hnx github-usage check`` on recorded (synthetic) responses; nothing here touches a network."""

from __future__ import annotations

import json

import pytest

from homelabnext import cli, github_usage

ORG = "example-org"


def row(repo="pub", net=0.0, gross=10.0, sku="Actions Linux"):
    return {
        "product": "actions",
        "sku": sku,
        "repositoryName": repo,
        "grossAmount": gross,
        "discountAmount": gross - net,
        "netAmount": net,
        "organizationName": ORG,
    }


def budget(action="billing.budget_create", amount=0, limit="PreventFurtherUsage", target="actions"):
    return {
        "action": action,
        "actor": "ghost",
        "target_amount": amount,
        "budget_limit_type": limit,
        "pricing_target_id": target,
    }


def fake(items, events=None, repos=("priv",), fail=None):
    def get(path):
        if fail and fail[0] in path:
            raise github_usage.CouldNotMeasure(f"{path.split('?')[0]}: HTTP {fail[1]}")
        if "billing/usage" in path:
            return {"usageItems": items}
        if "/repos" in path:
            return [{"name": n, "private": True} for n in repos]
        if "audit-log" in path:
            return events if events is not None else [budget()] * 4
        raise AssertionError(path)

    return get


def run(capsys, fetch, *extra):
    code = github_usage.main(
        ["check", "--org", ORG, "--included", "300", "--warn-at", "0.5", *extra], fetch=fetch
    )
    return code, capsys.readouterr().out


def test_clean_line(capsys):
    code, out = run(capsys, fake([row("pub", gross=2989.99), row("priv", gross=0.0)]))
    assert code == 0
    assert out.strip() == "$0.00 charged, $0.00 of $300 included"


def test_net_charge_is_high(capsys):
    code, out = run(capsys, fake([row("priv", net=0.01, gross=1.0)]))
    assert code == 1
    assert "HIGH: net charge $0.01" in out


def test_private_gross_150_is_a_warning_exit_0(capsys):
    code, out = run(capsys, fake([row("priv", gross=150.0), row("pub", gross=9999.0)]), "--json")
    doc = json.loads(out)
    assert code == 0 and doc["status"] == "warning"
    assert doc["private_gross"] == 150.0 and len(doc["warnings"]) == 1 and not doc["high"]


def test_just_below_the_warning_is_clean(capsys):
    code, out = run(capsys, fake([row("priv", gross=149.99)]))
    assert code == 0 and "WARNING" not in out


def test_budget_update_to_50_is_high(capsys):
    ev = [budget(), budget("billing.budget_update", amount=50)]
    code, out = run(capsys, fake([], ev))
    assert code == 1
    assert "budget changed" in out and "target_amount=50" in out


def test_budget_delete_is_high(capsys):
    code, out = run(capsys, fake([], [budget("billing.budget_delete")]))
    assert code == 1 and "budget changed" in out


def test_create_with_soft_limit_is_high(capsys):
    code, out = run(capsys, fake([], [budget(limit="AllowFurtherUsage")]))
    assert code == 1 and "not a $0 hard stop" in out


def test_create_with_nonzero_amount_is_high(capsys):
    code, _ = run(capsys, fake([], [budget(amount=5)]))
    assert code == 1


@pytest.mark.parametrize("failing", ["billing/usage", "audit-log", "/repos"])
def test_api_error_is_could_not_measure(capsys, failing):
    code, out = run(capsys, fake([], fail=(failing, 403)))
    assert code == 2 and "could not measure" in out and "403" in out


def test_json_could_not_measure(capsys):
    code, out = run(capsys, fake([], fail=("audit-log", 403)), "--json")
    assert code == 2 and json.loads(out)["status"] == "could-not-measure"


def test_odd_answer_is_could_not_measure(capsys):
    code, _ = run(capsys, lambda path: {"message": "moved"} if "usage" in path else [])
    assert code == 2


def test_usage_errors_exit_2(capsys):
    assert github_usage.main(["check", "--org", ORG, "--month", "2026-13"], fetch=fake([])) == 2
    assert github_usage.main(["check", "--org", ORG, "--warn-at", "0"], fetch=fake([])) == 2


def test_registered_in_hnx_cli(capsys):
    assert "github-usage" in cli.COMMANDS
    assert cli.main(["github-usage", "check", "--help"]) == 0

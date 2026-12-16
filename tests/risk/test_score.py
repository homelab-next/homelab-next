# SPDX-License-Identifier: Apache-2.0
import math
import random
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from homelabnext.risk.model import Observation, hour_of
from homelabnext.risk.score import Settings, score
from homelabnext.risk.tactics import tactics_of

AT = datetime(2031, 3, 10, 12, 0, tzinfo=UTC)
EXEC = "T1059"  # execution
DISC = "T1087"  # discovery
PERS = "T1136"  # persistence
CRED = "T1003"  # credential-access
LAT = "T1021"  # lateral-movement


def obs(rule, ago=0.0, *, techniques=(), severity=3, count=1, entity="host-a", at=AT):
    last = at - timedelta(hours=ago)
    return Observation(
        entity=entity,
        rule=rule,
        hour=hour_of(last),
        count=count,
        severity=severity,
        first=last,
        last=last,
        techniques=tuple(techniques),
        title=f"title {rule}",
    )


def run(observations, window=168, settings=None, at=AT):
    return score("host-a", observations, window, at, settings or Settings())


def points(result, rule):
    return next(c.points for c in result.contributions if c.rule == rule)


def test_table_assumptions():
    assert tactics_of(EXEC) == ("execution",) and tactics_of(DISC) == ("discovery",)
    assert tactics_of(PERS) == ("persistence",) and tactics_of(CRED) == ("credential-access",)
    assert tactics_of(LAT) == ("lateral-movement",)


def test_no_observations_is_zero():
    r = run([])
    assert (r.value, r.breadth, r.contributions) == (0, 0, ())


def test_three_quiet_things_over_41_hours_beat_each_alone():
    things = [
        obs("p:one", 41, techniques=[EXEC]),
        obs("p:two", 20, techniques=[DISC]),
        obs("p:three", 1, techniques=[PERS]),
    ]
    together = run(things, 168)
    assert together.breadth == 3 and together.factor == 2.0
    for t in things:
        alone = run([t], 168)
        assert alone.breadth == 1 and alone.value > 0
        assert together.value > alone.value


def test_one_finding_or_five_hundred_score_the_same():
    a = run([obs("p:r", 2, techniques=[EXEC], count=1)])
    b = run([obs("p:r", 2, techniques=[EXEC], count=500)])
    assert a.value == b.value
    assert b.contributions[0].count == 500


def test_same_rule_in_many_hours_adds_nothing():
    one = run([obs("p:r", 3, techniques=[EXEC])])
    many = run([obs("p:r", h, techniques=[EXEC]) for h in range(3, 40)])
    assert many.value == pytest.approx(one.value)
    assert many.contributions[0].count == 37


def test_zero_confidence_rule_adds_no_points_and_no_breadth():
    cfg = Settings(rule_confidence={"p:quiet": 0.0})
    base = run([obs("p:a", 1, techniques=[EXEC], severity=5)], settings=cfg)
    both = run(
        [
            obs("p:a", 1, techniques=[EXEC], severity=5),
            obs("p:quiet", 1, techniques=[DISC], severity=5),
        ],
        settings=cfg,
    )
    assert both.value == base.value and both.breadth == base.breadth == 1
    assert [c.rule for c in both.contributions] == ["p:a"]


def test_one_rule_with_three_tactics_has_breadth_one():
    tech = [EXEC, DISC, PERS]
    r = run([obs("p:wide", 0, techniques=tech, severity=5)], settings=Settings(confidence=1.0))
    assert r.breadth == 1 and r.factor == 1.0
    assert len(r.contributions) == 1 and len(r.contributions[0].tactics) == 3
    # paid once: no more than the rule's own points
    assert r.value == pytest.approx(90.0)


def test_technique_with_several_tactics_is_paid_once():
    assert len(tactics_of("T1078")) > 1
    r = run([obs("p:r", 0, techniques=["T1078"], severity=5)], settings=Settings(confidence=1.0))
    assert r.value == pytest.approx(90.0) and r.breadth == 1


def test_breadth_never_exceeds_rules_with_points():
    wide = obs("p:w", 0, techniques=[EXEC, DISC, PERS, CRED], severity=5)
    other = obs("p:o", 0, techniques=[EXEC], severity=3)
    r = run([wide, other], settings=Settings(confidence=1.0))
    assert r.breadth <= len(r.contributions) == 2


def test_input_order_does_not_change_the_result():
    items = [
        obs(f"p:r{i}", i * 3, techniques=[t], severity=1 + i % 5)
        for i, t in enumerate([EXEC, DISC, PERS, CRED, LAT, EXEC])
    ]
    items += [obs("p:r0", 30, techniques=[EXEC], count=4)]
    ref = run(items)
    rng = random.Random(7)
    for _ in range(5):
        shuffled = items[:]
        rng.shuffle(shuffled)
        assert run(shuffled) == ref


def test_technique_cap_bites_and_others_count_thirty_percent():
    cfg = Settings(
        rule_weight={"p:a": 400.0, "p:b": 400.0, "p:c": 40.0, "p:d": 20.0}, confidence=1.0
    )
    # two rules on one technique: best in full, the other at 30 %, then the cap of 100
    capped = run([obs("p:a", 0, techniques=[EXEC]), obs("p:b", 0, techniques=[EXEC])], settings=cfg)
    assert capped.value == pytest.approx(100.0)
    # below the cap: 40 + 0.3 x 20
    low = run([obs("p:c", 0, techniques=[EXEC]), obs("p:d", 0, techniques=[EXEC])], settings=cfg)
    assert low.value == pytest.approx(46.0)
    assert points(low, "p:c") > points(low, "p:d")


def test_tactic_cap_bites():
    cfg = Settings(rule_weight={"p:a": 400.0, "p:b": 400.0, "p:c": 400.0}, confidence=1.0)
    three = [
        obs("p:a", 0, techniques=["T1059.001"]),
        obs("p:b", 0, techniques=["T1059.003"]),
        obs("p:c", 0, techniques=["T1059.004"]),
    ]
    r = run(three, settings=cfg)
    assert r.value == pytest.approx(120.0)  # 3 x 100 per technique, cut to the tactic cap
    assert r.breadth == 1


def test_points_halve_after_one_half_life():
    cfg = Settings(confidence=1.0)
    now = run([obs("p:r", 0, techniques=[EXEC], severity=4)], window=24, settings=cfg)
    later = run(
        [obs("p:r", 24, techniques=[EXEC], severity=4)], window=24, settings=cfg
    )  # execution: 24 h
    assert later.value == pytest.approx(now.value / 2)
    # the long window multiplies the half-life by four
    slow = run([obs("p:r", 24, techniques=[EXEC], severity=4)], window=168, settings=cfg)
    assert slow.value == pytest.approx(now.value * 0.5 ** (24 / 96))


def test_future_and_old_observations_are_ignored_and_the_past_can_be_recomputed():
    items = [obs("p:r", 2, techniques=[EXEC]), obs("p:late", -3, techniques=[DISC], severity=5)]
    assert [c.rule for c in run(items).contributions] == ["p:r"]
    assert run([obs("p:r", 25, techniques=[EXEC], severity=5)], window=24).contributions == ()
    earlier = AT - timedelta(hours=10)
    r = run(
        [obs("p:r", 12, techniques=[EXEC]), obs("p:x", 5, techniques=[EXEC], severity=5)],
        at=earlier,
    )
    assert [c.rule for c in r.contributions] == ["p:r"] and r.at == earlier


def test_other_entities_are_ignored():
    assert run([obs("p:r", 1, techniques=[EXEC], entity="host-b")]).contributions == ()


def test_unknown_technique_and_no_technique():
    r = run([obs("p:u", 0, techniques=["T9999"], severity=5), obs("p:n", 0, severity=5)])
    assert r.value > 0 and r.breadth == 0 and r.factor == 1.0
    assert all(c.tactics == ("unknown",) for c in r.contributions)


def test_unknown_next_to_known_is_left_out_of_the_split():
    r = run(
        [obs("p:m", 0, techniques=["T9999", EXEC], severity=5)], settings=Settings(confidence=1.0)
    )
    assert r.contributions[0].tactics == ("execution",) and r.value == pytest.approx(90.0)


def test_severity_zero_and_unlisted_count_as_one_and_minimum_points_drops_small_rules():
    cfg = Settings(confidence=1.0)
    for sev in (0, 9):
        assert run(
            [obs("p:r", 0, techniques=[EXEC], severity=sev)], settings=cfg
        ).value == pytest.approx(5.0)
    # 5 points over a window of 168 h at execution (96 h half-life) falls under 0.5 after ~319 h
    assert run([obs("p:r", 160, techniques=[EXEC], severity=1)], settings=cfg).value > 0.5
    assert (
        run([obs("p:r", 0, techniques=[EXEC])], settings=replace(cfg, minimum_points=50.0)).value
        == 0
    )


def test_breadth_factor_is_bounded():
    cfg = Settings(confidence=1.0)
    techs = [EXEC, DISC, PERS, CRED, LAT]
    r = run(
        [obs(f"p:r{i}", 0, techniques=[t], severity=5) for i, t in enumerate(techs)], settings=cfg
    )
    assert r.breadth == 5 and r.factor == 3.0


@pytest.mark.parametrize(
    "bad",
    [
        {"confidence": -0.1},
        {"confidence": 1.5},
        {"confidence": math.nan},
        {"rule_confidence": {"p:r": 2.0}},
        {"rule_weight": {"p:r": -1.0}},
        {"tactic_cap": math.inf},
        {"minimum_points": -1.0},
        {"breadth_step": math.nan},
        {"half_life_hours": {"execution": 0.0}},
        {"weight_by_severity": {1: -5.0}},
    ],
)
def test_settings_refuse_bad_numbers(bad):
    with pytest.raises(ValueError):
        Settings(**bad)


def test_a_time_without_a_zone_is_refused():
    with pytest.raises(ValueError):
        score("host-a", [], 24, datetime(2031, 3, 10, 12, 0), Settings())


def test_sum_property_on_random_inputs():
    rng = random.Random(20310310)
    pool = [EXEC, DISC, PERS, CRED, LAT, "T1078", "T1059.001", "T9999", "T1053.005", ""]
    for _ in range(60):
        items = []
        for _ in range(rng.randint(0, 25)):
            techs = [t for t in rng.sample(pool, rng.randint(0, 3)) if t]
            items.append(
                obs(
                    f"p:r{rng.randint(0, 11)}",
                    rng.uniform(0, 200),
                    techniques=techs,
                    severity=rng.randint(0, 6),
                    count=rng.randint(1, 50),
                )
            )
        cfg = Settings(
            confidence=rng.choice([0.3, 0.5, 1.0]),
            rule_weight={f"p:r{k}": rng.choice([5, 90, 800]) for k in range(0, 12, 3)},
        )
        window = rng.choice([24, 168])
        r = run(items, window, cfg)
        assert sum(c.points for c in r.contributions) * r.factor == pytest.approx(r.value, abs=1e-6)
        assert r.breadth <= len(r.contributions)
        assert r.factor <= cfg.breadth_maximum
        assert all(c.points >= 0 for c in r.contributions)
        assert r.value >= 0 and math.isfinite(r.value)

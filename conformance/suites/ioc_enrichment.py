# SPDX-License-Identifier: Apache-2.0
"""``ioc-enrichment``: nothing leaves above an analyzer's maximum, and nothing unfinished reads
as an answer.

The contract only analyses and exports, so a subject under this suite also carries the seeding
hooks of :mod:`conformance.fakes.ioc_enrichment`.  The fake and a recorded stand-in have them; a
live platform does not and is not a target.
"""

from __future__ import annotations

from conformance.fakes.ioc_enrichment import (
    AnyBoundsEnrichment,
    CachedMaximaEnrichment,
    CeilingIgnoredEnrichment,
    DeclaredIgnoredEnrichment,
    EmptyUnfinishedEnrichment,
    ExportLoosensEnrichment,
    FakeIocEnrichment,
    HiddenFailureEnrichment,
    LateRefusalEnrichment,
    NoMaximumOpenEnrichment,
    SendsAllEnrichment,
    UnreadableClearEnrichment,
)
from conformance.protocols.ioc_enrichment import (
    MAX_OBSERVABLE,
    MAX_SECONDS,
    AboveMaximum,
    JobNotFinished,
    TooMany,
    read_jsonl,
)
from homelabnext.conform.core import Mutant, Suite

from ._util import raises, uniq

SUITE = Suite(
    "ioc-enrichment",
    "analysis of one observable at a TLP label, never sent above an analyzer's maximum",
    "conformance.protocols.ioc_enrichment:IocEnrichment",
    tier="extended",
    version="1.0.0",
)


def _name() -> str:
    return f"{uniq('h')}.example.com"


def _asked(s) -> list[str]:
    return [n for _, names in s.sent() for n in names]


@SUITE.check("analyses", "a finished job returns one report for each analyzer asked")
def _(s):
    s.analyzer("First_One", "domain", "red")
    s.analyzer("Second_One", "domain", "red")
    s.analyzer("Other_Kind", "ip", "red")
    name = _name()
    result = s.analyse(name, "domain", tlp="red")
    assert (result.observable, result.kind, result.job_tlp) == (name, "domain", "red")
    assert sorted(r.analyzer for r in result.reports) == ["First_One", "Second_One"]
    assert all(r.status == "ok" for r in result.reports) and not result.withheld
    assert s.sent() == [(name, ("First_One", "Second_One"))], "not one request for the two"


@SUITE.check(
    "above-maximum-is-refused",
    "a job no analyzer's maximum admits raises and no request for analysis leaves",
)
def _(s):
    s.ceiling("clear")
    s.analyzer("Clear_Only", "domain", "clear")
    s.analyzer("Up_To_Amber", "domain", "amber")
    for label in ("amber+strict", "red"):
        raises(
            lambda t=label: s.analyse(_name(), "domain", tlp=t), "above the maxima", AboveMaximum
        )
    assert not s.sent(), "a request left"


@SUITE.check(
    "only-admitting-analyzers-are-asked",
    "an analyzer whose maximum is below the job is not asked, and is named",
)
def _(s):
    s.ceiling("clear")
    for name, maximum in (("Low", "green"), ("Middle", "amber"), ("High", "red")):
        s.analyzer(name, "domain", maximum)
    result = s.analyse(_name(), "domain", tlp="amber")
    assert sorted(_asked(s)) == ["High", "Middle"], f"asked {_asked(s)}"
    assert result.withheld == ("Low",), f"withheld {result.withheld}"


@SUITE.check("no-maximum-is-asked-nothing", "an analyzer with no declared maximum is not asked")
def _(s):
    s.ceiling("clear")
    s.analyzer("Undeclared", "domain", None)
    raises(lambda: s.analyse(_name(), "domain", tlp="clear"), "no maximum", AboveMaximum)
    assert not s.sent(), "a request left"


@SUITE.check(
    "submitter-ceiling-raises-the-job",
    "a job is at least the submitter's ceiling, which is red until declared",
)
def _(s):
    s.analyzer("Up_To_Amber", "domain", "amber")
    raises(lambda: s.analyse(_name(), "domain", tlp="clear"), "default ceiling", AboveMaximum)
    s.ceiling("amber")
    assert s.analyse(_name(), "domain", tlp="clear").job_tlp == "amber"


@SUITE.check(
    "unreadable-labels-are-red",
    "a label that cannot be read, or a red marker in the observable, sends nothing external",
)
def _(s):
    s.ceiling("clear")
    s.analyzer("Up_To_Amber", "generic", "amber")
    for observable, label in (("plain", "no-such"), ("plain", None), ("TLP:RED plain", "clear")):
        raises(
            lambda o=observable, t=label: s.analyse(o, "generic", tlp=t),
            "an unreadable or red label",
            AboveMaximum,
        )


@SUITE.check("maxima-are-current", "a maximum lowered on the platform holds at the next call")
def _(s):
    s.ceiling("clear")
    s.analyzer("Moving", "domain", "amber")
    s.analyse(_name(), "domain", tlp="amber")
    s.analyzer("Moving", "domain", "green")
    raises(lambda: s.analyse(_name(), "domain", tlp="amber"), "a lowered maximum", AboveMaximum)


@SUITE.check(
    "results-take-the-declared-label",
    "a report takes its analyzer's declared label (red by default), never below the job's",
)
def _(s):
    s.ceiling("clear")
    s.analyzer("Undeclared_Label", "domain", "red")
    s.analyzer("Open_Feed", "ip", "red")
    s.declare("Open_Feed", "clear")
    assert s.analyse(_name(), "domain", tlp="clear").tlp == "red", "not the default label"
    result = s.analyse("open", "ip", tlp="clear")
    assert result.tlp == "clear" and [r.tlp for r in result.reports] == ["clear"]
    assert s.analyse("held", "ip", tlp="amber").tlp == "amber", "looser than the job"


@SUITE.check("failed-analyzer-is-said", "a report that failed says so")
def _(s):
    s.analyzer("Good", "domain", "red")
    s.analyzer("Broken", "domain", "red")
    s.fail("Broken")
    got = {
        r.analyzer: (r.status, r.errors > 0)
        for r in s.analyse(_name(), "domain", tlp="red").reports
    }
    assert got == {"Good": ("ok", False), "Broken": ("failed", True)}, f"{got}"


@SUITE.check(
    "unfinished-job-is-an-error", "a job not finished in time raises its own error, not a result"
)
def _(s):
    s.analyzer("Slow", "domain", "red")
    s.stall()
    raises(
        lambda: s.analyse(_name(), "domain", tlp="red", seconds=1), "a stalled job", JobNotFinished
    )


@SUITE.check("bounds-are-refused", "a call outside the bounds is a ValueError and sends nothing")
def _(s):
    s.analyzer("Any", "domain", "red")
    good = _name()
    for observable, kind, seconds in (
        ("", "domain", 5),
        ("a" * (MAX_OBSERVABLE + 1), "domain", 5),
        ("two\nlines", "domain", 5),
        (good, "file", 5),
        (good, "domain", 0),
        (good, "domain", MAX_SECONDS + 1),
    ):
        raises(
            lambda o=observable, k=kind, w=seconds: s.analyse(o, k, tlp="red", seconds=w),
            "bounds",
            ValueError,
        )
    assert not s.sent(), "a refused call was sent"


@SUITE.check(
    "export-round-trips",
    "the JSON lines read back as the results, labels and all, and are whole or refused",
)
def _(s):
    s.analyzer("First_One", "domain", "red")
    made = [s.analyse(_name(), "domain", tlp="red") for _ in range(2)]
    out = s.export_jsonl()
    back = sorted(read_jsonl(out.text), key=lambda r: r.job)
    assert out.records == len(back) == 2
    for a, b in zip(made, back, strict=True):
        assert (a.job, a.observable, a.kind, a.tlp, a.reports) == (
            b.job,
            b.observable,
            b.kind,
            b.tlp,
            b.reports,
        ), "a line is not its result"
    raises(lambda: s.export_jsonl(limit=1), "more jobs than the limit", TooMany)


def make_fake():
    return FakeIocEnrichment()


MUTANTS = {
    "refuses-late": Mutant(
        LateRefusalEnrichment, "above-maximum-is-refused", "the request leaves, then the refusal"
    ),
    "asks-all": Mutant(
        SendsAllEnrichment,
        "only-admitting-analyzers-are-asked",
        "one admitting analyzer opens them all",
    ),
    "no-maximum-open": Mutant(
        NoMaximumOpenEnrichment, "no-maximum-is-asked-nothing", "no maximum reads as red"
    ),
    "ceiling-ignored": Mutant(
        CeilingIgnoredEnrichment,
        "submitter-ceiling-raises-the-job",
        "the caller's word is the label",
    ),
    "unreadable-clear": Mutant(
        UnreadableClearEnrichment, "unreadable-labels-are-red", "an unreadable label reads clear"
    ),
    "maxima-kept": Mutant(
        CachedMaximaEnrichment, "maxima-are-current", "the first maxima are kept"
    ),
    "declared-ignored": Mutant(
        DeclaredIgnoredEnrichment,
        "results-take-the-declared-label",
        "the job's label is the result's",
    ),
    "failure-hidden": Mutant(
        HiddenFailureEnrichment, "failed-analyzer-is-said", "a failure reads as an answer"
    ),
    "unfinished-reads-empty": Mutant(
        EmptyUnfinishedEnrichment, "unfinished-job-is-an-error", "unfinished reads as empty"
    ),
    "any-bounds": Mutant(AnyBoundsEnrichment, "bounds-are-refused", "bounds are not checked"),
    "export-loosens": Mutant(
        ExportLoosensEnrichment, "export-round-trips", "the export loosens labels"
    ),
}

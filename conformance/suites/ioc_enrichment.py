# SPDX-License-Identifier: Apache-2.0
"""``ioc-enrichment``: nothing leaves above an analyzer's maximum, and nothing unfinished reads
as an answer.

The contract only analyses and exports, so a subject under this suite also carries the seeding
hooks of :mod:`conformance.fakes.ioc_enrichment`.  The fake and a recorded stand-in have them; a
live platform does not and is not a target.
"""

from __future__ import annotations

from conformance.fakes.ioc_enrichment import (
    AnotherJobEnrichment,
    AnyBoundsEnrichment,
    AsGivenEnrichment,
    CachedMaximaEnrichment,
    CeilingIgnoredEnrichment,
    ConnectorsEnrichment,
    DeclaredIgnoredEnrichment,
    DropsMissingEnrichment,
    EmptyUnfinishedEnrichment,
    ExportLoosensEnrichment,
    ExtraAnalyzerEnrichment,
    FakeIocEnrichment,
    ForeignTrustedEnrichment,
    HiddenFailureEnrichment,
    LateRefusalEnrichment,
    MarkersIgnoredEnrichment,
    NoMaximumOpenEnrichment,
    PartExportEnrichment,
    PivotsHiddenEnrichment,
    PlatformLabelIgnoredEnrichment,
    RefusalReadsOutageEnrichment,
    SendsAllEnrichment,
    TellsClearEnrichment,
    UnreadableClearEnrichment,
)
from conformance.protocols.ioc_enrichment import (
    MAX_OBSERVABLE,
    MAX_SECONDS,
    AboveMaximum,
    EnrichmentError,
    JobNotFinished,
    JobRefused,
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
        ("a[.]example.com", "domain", 5),
        ("http://example.com/a\\b", "url", 5),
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


@SUITE.check("no-connector-runs", "a connector the platform has configured is not asked for")
def _(s):
    s.analyzer("Any", "domain", "red")
    s.connector("To_Elsewhere")
    s.analyse(_name(), "domain", tlp="red")
    assert not s.connectors_run(), f"ran {s.connectors_run()}"


@SUITE.check(
    "the-platform-is-told-no-looser", "the platform is told a label no looser than the job's"
)
def _(s):
    s.ceiling("clear")
    s.analyzer("Any", "domain", "red")
    for label in ("amber", "amber+strict", "red"):
        s.analyse(_name(), "domain", tlp=label)
    told = s.told()
    assert told[0] in ("amber", "red") and told[1:] == ["red", "red"], f"told {told}"


@SUITE.check(
    "the-platforms-label-tightens", "a job the platform calls stricter than asked reads so"
)
def _(s):
    s.ceiling("clear")
    s.analyzer("Any", "domain", "red")
    s.declare("Any", "clear")
    s.platform_says("red")
    result = s.analyse(_name(), "domain", tlp="clear")
    assert (result.job_tlp, result.tlp) == ("red", "red"), f"{result.job_tlp} {result.tlp}"


@SUITE.check(
    "report-markers-raise-the-label",
    "a TLP marker in a report's data, in text or as a field, raises its label",
)
def _(s):
    s.ceiling("clear")
    s.analyzer("Feed", "ip", "red")
    s.declare("Feed", "clear")
    s.reports("Feed", {"seen": True, "note": ["shared as TLP:AMBER"]})
    result = s.analyse("one", "ip", tlp="clear")
    assert [r.tlp for r in result.reports] == ["amber"] and result.tlp == "amber", result.tlp
    for said, want in (("AMBER", "amber"), (["red"], "red"), ("white", "clear"), ("?", "red")):
        s.reports("Feed", {"pulses": [{"TLP": said}]})
        assert s.analyse("one", "ip", tlp="clear").tlp == want, said


@SUITE.check(
    "sent-as-the-platform-keeps-it",
    "an observable is trimmed, and a name or hash lower-cased, before it is sent",
)
def _(s):
    s.analyzer("Any", "domain", "red")
    name = f" {uniq('H').upper()}.Example.COM "
    result = s.analyse(name, "domain", tlp="red")
    want = name.strip().lower()
    assert result.observable == want and [o for o, _ in s.sent()] == [want]


@SUITE.check("another-job-is-an-error", "a reply about another observable is not the answer")
def _(s):
    s.analyzer("Any", "domain", "red")
    s.answers_another()
    raises(lambda: s.analyse(_name(), "domain", tlp="red"), "another job", EnrichmentError)


@SUITE.check("an-unasked-analyzer-is-an-error", "a job in which another analyzer ran raises")
def _(s):
    s.analyzer("Any", "domain", "red")
    s.runs_also("Never_Asked")
    raises(lambda: s.analyse(_name(), "domain", tlp="red"), "an extra report", EnrichmentError)


@SUITE.check("a-missing-report-is-failed", "an analyzer that ran and left no report is failed")
def _(s):
    s.analyzer("Heard", "domain", "red")
    s.analyzer("Unheard", "domain", "red")
    s.silent("Unheard")
    result = s.analyse(_name(), "domain", tlp="red")
    got = {r.analyzer: r.status for r in result.reports}
    assert got == {"Heard": "ok", "Unheard": "failed"}, f"{got}"


@SUITE.check("pivots-are-said", "follow-up jobs the platform tells of are named in the result")
def _(s):
    s.analyzer("Any", "domain", "red")
    s.pivot("Follow_Up")
    assert s.analyse(_name(), "domain", tlp="red").pivots == ("Follow_Up",)


@SUITE.check("a-refused-job-is-said", "a request the platform refuses is JobRefused")
def _(s):
    s.analyzer("Any", "domain", "red")
    s.refuses()
    raises(lambda: s.analyse(_name(), "domain", tlp="red"), "a refusal", JobRefused)


@SUITE.check(
    "export-floors-the-label",
    "another client's job is exported no looser than its markers and the submitter's ceiling",
)
def _(s):
    s.declare("Foreign_One", "clear")
    s.ceiling("amber")
    s.foreign("plain", "generic", "clear")
    s.foreign("TLP:RED plain", "generic", "clear")
    got = [r.job_tlp for r in sorted(read_jsonl(s.export_jsonl().text), key=_job)]
    assert got == ["amber", "red"], f"{got}"


@SUITE.check("export-in-part-is-refused", "a list of jobs that came in part is never exported")
def _(s):
    s.analyzer("Any", "domain", "red")
    for _ in range(2):
        s.analyse(_name(), "domain", tlp="red")
    s.page_short()
    raises(s.export_jsonl, "a part of the list", EnrichmentError)


def _job(result):
    return result.job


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
    "connectors-asked": Mutant(ConnectorsEnrichment, "no-connector-runs", "connectors are run"),
    "tells-clear": Mutant(
        TellsClearEnrichment, "the-platform-is-told-no-looser", "every job is sent as clear"
    ),
    "platform-label-ignored": Mutant(
        PlatformLabelIgnoredEnrichment,
        "the-platforms-label-tightens",
        "a red job reads as asked",
    ),
    "markers-ignored": Mutant(
        MarkersIgnoredEnrichment, "report-markers-raise-the-label", "report data is not read"
    ),
    "sent-as-given": Mutant(
        AsGivenEnrichment, "sent-as-the-platform-keeps-it", "a capital reads as another job"
    ),
    "another-job-taken": Mutant(
        AnotherJobEnrichment, "another-job-is-an-error", "any job is taken for the answer"
    ),
    "extra-analyzer-taken": Mutant(
        ExtraAnalyzerEnrichment, "an-unasked-analyzer-is-an-error", "any report is taken"
    ),
    "missing-dropped": Mutant(
        DropsMissingEnrichment, "a-missing-report-is-failed", "a silent analyzer is not said"
    ),
    "pivots-hidden": Mutant(PivotsHiddenEnrichment, "pivots-are-said", "pivots are not said"),
    "refusal-reads-outage": Mutant(
        RefusalReadsOutageEnrichment, "a-refused-job-is-said", "a refusal reads as an outage"
    ),
    "foreign-trusted": Mutant(
        ForeignTrustedEnrichment, "export-floors-the-label", "the platform's label as it stands"
    ),
    "part-exported": Mutant(
        PartExportEnrichment, "export-in-part-is-refused", "a part is exported as the whole"
    ),
}

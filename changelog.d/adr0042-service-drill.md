---
group: Added
---
The first half of the service restore drill: `hnx recovery drills target` renders a drill's conformance target and refuses a live address or secret; a library runner restores a dump into a throw-away instance, compares its fingerprint, runs the capability's suite, holds the row's `rto` and records the result at `services.<row>.service` of `drills.json`; `smoke.sh --service-drill` does it for the lab-in-a-box's catalog database in the nightly (tested with a stand-in docker only) (ADR-0042 step 3).

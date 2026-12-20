---
group: Added
---
Status hub: the signed-in home page, "the HUD" (read-only, no script). With a `hud:` block in `views.yml` (schema 1.12) and a front door, `GET /` answers by the viewer's grant: a signed-in viewer gets eight sections, Control plane cards, "Needs you now", "Incoming" and linked lines of stations, every figure written in words with its unit, state word and limit, and `no source yet` where no source feeds it; every other request gets the public page unchanged. Its worded lists are under `/hud` (withheld, `red`); the HUD's reloads are access-logged at most once per person per hour. ADR-0013 and ADR-0033 are amended.

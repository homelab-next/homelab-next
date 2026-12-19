---
group: Added
---
Status hub: the HUD's Pinned column and trend lines. `hud.pins` in `views.yml` (schema 1.13) names the lab's default pinned readings; each shows its value with unit, state word, meaning against its limit, a trend line with its words, its limit and its normal range. `hnx status collect --hud-history FILE` keeps a 7-day value history (one SQLite file; `serve --hud-history FILE` reads it, a page never writes it), the `status_hub` role takes `status_hub_hud_history`, and every reading on the HUD's lists carries its trend and "usually X to Y (last 7 days)" once there are 24 h of samples. A pin that cannot be read says UNKNOWN, never its last value.

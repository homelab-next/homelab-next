---
group: Changed
---
StackStorm rule D08 (pack `act-finding-request`, shadow) no longer has its agent read the titles of older proposals: the records server's own search for older notes refuses a repeated request, so the agent needs only the alert findings (docs/stackstorm.md).

---
group: Added
---
lab-checks: `hnx-lab-probe notify-canary` publishes one minimum-priority synthetic message to a `hnxconf-*` scratch topic and reads it back with the publish token (exit 1 when refused, unreachable or not served back; exit 100 and nothing sent for any other topic or the page topic), so a criterion can prove the notify path receives, not only accepts (LL-616).

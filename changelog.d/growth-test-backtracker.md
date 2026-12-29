---
group: Fixed
---
- The credential masker's growth test measured `url-password` on both sides of Go's regexp backtracker limit on slower runners, and failed a linear pattern. It now starts above that limit, and `tools/go_test_policy.py` prints a failed test's last 20 lines.

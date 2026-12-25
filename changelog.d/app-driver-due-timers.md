---
group: Fixed
---
Status hub tests: a jsdom scenario no longer fails now and then with "left a timer of node running". jsdom sets timers of 0 ms itself, and a fast scenario ended before they ran; both drivers now wait for them, at most a quarter of a second.

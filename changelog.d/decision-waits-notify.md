---
group: Added
---
StackStorm rule N05 (pack `decision-waits-notify`, shadow): a request the broker holds for a person pages `notify.page` with fixed words that a decision waits on the Approvals page, normally one page per half hour for all agents together (two requests in the same moment may give two). A request filed inside that half hour is not paged later.

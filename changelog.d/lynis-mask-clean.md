---
group: Fixed
---
The `lynis` role no longer leaves the package's `lynis.timer` in a failed state. Masking a running timer ends it `failed
(Result: resources)`, with `mask --now` too, so the role now runs `disable --now` first and masks after that. A host where the timer is
already masked and failed is healed by the next run (`reset-failed`), which changes nothing after that.

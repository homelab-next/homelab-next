---
group: Added
---
Status hub (ADR-0065): *Dismiss* and *Undo* (`status_hub_item_store`, default off). A signed-in approver takes a card off their own lists until it gets worse or comes back, seven days at most (or for one or 7 days); it keeps its colour and everybody else keeps seeing it, security alerts, waiting requests and never-connected sources have no *Dismiss*, and the home page lists what is dismissed with an *Undo*. `views.yml` can mark a source `security` (views 1.26).

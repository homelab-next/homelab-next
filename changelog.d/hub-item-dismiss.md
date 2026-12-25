---
group: Added
---
Status hub (ADR-0065): *Dismiss* and *Undo* (`status_hub_item_store`, default off). A signed-in approver takes a card off their own lists until it gets worse or comes back, seven days at most (or for one day); it keeps its colour and everybody else keeps seeing it, security alerts, waiting requests and never-connected sources have no *Dismiss*, and the home page lists what is dismissed with an *Undo*. `views.yml` can mark a source `security` (views 1.26).
With the item store, *Send an agent* names an occurrence by the store's episode; a `waits` name of the views also stands for `name@digest`.

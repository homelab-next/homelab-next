---
group: Fixed
---
workflows: a StackStorm step whose call the broker's risk gate holds now files the request, so it waits for a person and runs after the approval (ADR-0054 decision 14); before, it ended `denied` and nobody was told. No effect while the gate runs in shadow mode.

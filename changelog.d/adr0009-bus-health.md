---
group: Added
---
Event bus health (ADR-0009 decision 5): `hnx events health` writes dead-letter depth, consumer lag and forwarder liveness as textfile metrics (`Consumer.pending()` on the bus adapter and fake), with lab criteria N-46, N-47 and N-48 that fail on a dead letter, lag over the bound, a silent forwarder or anything unmeasured.

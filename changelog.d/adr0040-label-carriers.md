---
group: Added
---
Label carriers (ADR-0040 decision 3): `homelabnext.modules.labels` names one carrier per kind of object a module creates elsewhere and the reserved `hnx:core` and `hnx:site` labels; the realm generator stamps an `hnx.module` attribute on every client (`--module-row ROW=MODULE` names a row's module), the egress ruleset puts `hnx:<id>` on the rule that enters each module chain, and the loader refuses a manifest, service-rows file or unit spec that carries a label itself.

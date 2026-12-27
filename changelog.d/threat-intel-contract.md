---
group: Added
---
The `threat-intel` slot has a contract (1.0): look up an indicator, list what changed since a mark, export STIX 2.1, read-only, with a fake, a suite and the adapter of `modules/misp`. The module can append indicators to the lake table `threat_intel.indicators` on a timer; it is off until a site sets `misp_indicators_enabled`. Consumers of the slot now require `version: "1.0"` in place of `provisional`.

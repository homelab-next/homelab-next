---
group: Added
---
The new `cti-graph` slot has a contract (1.0): run a bounded query of the intel graph and export what it returns as STIX 2.1. It cannot write: the adapter of `modules/synapse-cortex` sends every query read-only, and only after the product has refused a probe write in the same call. The module keeps its `graph-store` slot for what writes. Not yet measured on an instance.

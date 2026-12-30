---
group: Added
---
- Broker: a third kind of approver, `policy` (manifest 1.16, ADR-0069, proposed), may approve a
  `vault.gate` request unchanged when its manifest entry names the header (`only`).
  `hnx broker gate policy on|off|status` is its own switch; no shipped manifest names one.
- Broker: a manifest with an approver of the issuer `policy` and any other kind no longer starts
  (ADR-0069).

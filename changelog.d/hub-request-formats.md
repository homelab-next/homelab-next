---
group: Added
---
Status hub, Approvals page and phone app: `request_formats` in `views.yml` (schema 1.23) names the programs of a site that file texts for a decision, and the fixed lines by which the hub takes such a text apart: header, proposal and a reviewer's answer. Named, they take the place of the built-in format. Without it the hub reads the vault bridge's format as before; an empty list shows every request as it is. A format decides how a request looks and whether *Approve* and *Approve with changes* are offered, never its digest.

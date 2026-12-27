---
group: Added
---
The LLM gateway checks the text of a request for a role that leaves the lab before it is sent (ADR-0061): a secret, a private address, a raw log or content it cannot read is refused with 403 `prompt_refused`. It enforces by default with a new gateway image; `mode: observe` records without refusing, and an operator can release one refused prompt once. Module `gateway`: `gateway_prompt_check`, `gateway_prompt_check_operator_uids`.

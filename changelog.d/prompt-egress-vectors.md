---
group: Added
---
Shared test vectors for the prompt check (`conformance/fixtures/prompt_egress_vectors.json`, ADR-0061 decision 6): an allowed and a refused prompt for each content class, checked against the Python rule by `tools/prompt_egress_vectors.py --check`. The gateway's Go rule, when built, has to pass the same file.

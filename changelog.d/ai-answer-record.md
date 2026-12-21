---
group: Added
---
`ai_answer` record (ADR-0061 slice 3; draft schema `platform/ai_answer`): `homelabnext.provenance` builds it from a cascade decision, and `Decision.to_dict()` now carries it as an additive `ai_answer` key: source (code, model or human), producer, the model role asked (model answers only) and one `why` entry per cheaper tier with its recorded outcome; names only, no text from an item or a rationale. Backend model id, digest and request id are not known to the cascade and are left to callers.

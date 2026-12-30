---
group: Changed
---
- CI: each test shard now loads only its own test files, dealt by their recorded seconds, so a shard starts its first test sooner and the longest shard is shorter; `test-ok` still proves every test ran once (CONTRIBUTING.md, Shards; `docs/ci-capacity.md`).

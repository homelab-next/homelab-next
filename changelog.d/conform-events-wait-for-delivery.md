---
group: Fixed
---
Conformance, `events` 1.0.1: a check that expects a message now waits for it (up to 1 s, below the redelivery lease) instead of judging one fetch, so a bus that acknowledges a publish before its consumers can be handed the message (NATS JetStream) no longer fails `nack-redelivers-with-attempt-count` and its neighbours now and then. A new defective fake, a bus that never redelivers a nacked message, is caught.

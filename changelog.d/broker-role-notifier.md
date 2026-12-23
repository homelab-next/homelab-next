---
group: Added
---
Role `broker`: `broker_notify_topic` and its companions configure the notifier of `hnx broker serve` (topic in a file only the broker reads, token by `secret:` reference, TLP ceiling, endpoint, notify-pairs directory), refused at the start of the role when `serve` could not send; off by default, with the unit and environment files unchanged. Turning it on also lets the risk gate's `auto_notify` actions run in `enforce` (without a notifier they are held) and sends approval pages.

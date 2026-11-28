---
group: Fixed
---
the cloud-posture audit role's mutelist checks match a real entry: two patterns meant "not a quote or a backslash" but the template engine's string escapes left the regex with an escaped bracket, so every deploy carrying a mutelist entry failed ("bad escape \Z"). A new static test compiles every task regex literal as the engine renders it.

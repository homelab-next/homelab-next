---
group: Fixed
---
`tools/leak_scan.py` (and so `private_leak_check.py`) no longer reports prose and notation as credentials: a keyed value that is `null`/`true`/`false`, a short number, a `secret:<area>/*` reference or a value wrapped in markup or backticks (`<code>max_tokens: 4096</code>`), a `Token::Name` scope operator, a private-key header followed by `...`, and a `KEY=number` or `Key=KEY=model-name` setting are not findings. Random-looking values, real key bodies and known token prefixes still are.

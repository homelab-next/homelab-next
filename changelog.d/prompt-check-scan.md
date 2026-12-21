---
group: Added
---
`hnx prompt-check scan` and `homelabnext.prompt_egress` (AI answer safety, slice 2): a content check on a whole prompt before it leaves for a cloud model. It refuses a prompt that holds a private key, JWT, vendor token, keyed secret, deny-list term, private address or a raw log, or that is not UTF-8 or too large; any fault inside the check refuses. The record (hash, size, verdict, class names, counts and line numbers) never holds the prompt or a matched value. `mode: observe` reports without refusing; an `allow` entry lets one exact public value through. Exit 0 allowed, 3 refused. Nothing calls it yet.

---
group: Fixed
---
The `codemode-executor` conformance check `broker-error-is-an-error` no longer fails by chance for an executor that declares a fixed broker port: the unreachable endpoint takes a number of its own on the broker's host instead of binding the declared one a second time.

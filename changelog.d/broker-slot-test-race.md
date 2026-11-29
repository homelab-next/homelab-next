- tests: the broker's per-uid slot test waits for the closed connection's handler thread to give its slot back before
  asserting nothing leaked (it read 7 of 8 on loaded CI shards and failed unrelated PRs); it now also requires the
  per-uid count to drain.

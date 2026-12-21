# Example CTI feed list

`feeds.opml` is the lab's FreshRSS feed list as an example: 259 public security and threat-intelligence
feeds, grouped by category, exported from FreshRSS on 2026-11-20. The FreshRSS module
subscribes a list like this one: set `freshrss_opml_src` to the file on the control
host and `freshrss_opml_sha256` to its sha256.

Changes from the live export:

- Three feeds (Dark Reading, CISO Series, Tripwire Blog) refuse FreshRSS's default user agent. The live
  list sets a browser user agent on them (`frss:CURLOPT_USERAGENT`); this copy leaves it out, so set
  one in FreshRSS if they fail to refresh.
- One feed description that carried a publisher's contact address is dropped, and the export time is
  set to midnight UTC.

Every feed is a public address. None carries a token or an account.

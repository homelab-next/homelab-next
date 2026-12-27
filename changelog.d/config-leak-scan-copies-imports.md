---
group: Fixed
---
config_leak_scan: the role copies every file the scanner imports. It left out the published-media reader (so the scan could not start on a host) and the Go lexer (needed for a `.go` file).

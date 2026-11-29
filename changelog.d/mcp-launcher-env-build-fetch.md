---
group: Fixed
---
MCP server records and grants can no longer set the variables the launchers' build and fetch steps read: the C toolchain (`CC`, `CXX`, `LDSHARED`, `*FLAGS`, `MAKE*`, `GCC_*`, `COMPILER_PATH`), `PKG_CONFIG*`, `CARGO_*`/`RUSTC*`, `GOFLAGS`/`GOPROXY`, git's `SSH_ASKPASS*`/`KRB5*`/`GSS_*` hooks and every `*_DOWNLOAD_*` host. The Go grants loader and the grants schema carry the same pattern.

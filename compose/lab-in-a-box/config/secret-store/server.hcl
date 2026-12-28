# SPDX-License-Identifier: Apache-2.0
# The lab's secret store in server mode (server-secrets.yml): raft storage, sealed after every
# start.  Loopback or the lab's own network only, so no TLS; production uses TLS (docs/recovery.md).
ui = false
storage "raft" {
  path    = "/openbao/file"
  node_id = "lab"
}
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}
api_addr     = "http://secrets.svc.example.internal:8200"
cluster_addr = "http://127.0.0.1:8201"

# SPDX-License-Identifier: Apache-2.0
# The module census's reader (census_read.py, README.md "The census reader"): the names
# and metadata of the KV version 2 mount `secret`, never a value. Nothing on secret/data.
path "secret/metadata/*" {
  capabilities = ["list", "read"]
}

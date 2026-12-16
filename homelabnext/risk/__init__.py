# SPDX-License-Identifier: Apache-2.0
"""Risk scoring: many small findings on one host, remembered for days and added up by how
different they are.

A repeat never adds; a second kind of suspicious thing on the same host does.  The scorer reads
findings from the lake as hourly buckets, keeps them in a ledger, and scores every host it can see.
A host it cannot see gets no score, never a zero."""

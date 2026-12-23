# SPDX-License-Identifier: Apache-2.0
"""Agent watch: the broker's refused requests, told once a day as findings (docs/agent-watch.md).

A job reads the broker's audit records and the grants (the broker's manifest) and writes one finding
for each caller, action and UTC day.  It is plain code: no model is called.  It tells and does nothing
else: it sends nothing, asks the broker for nothing, and changes no grant.  A finding holds names,
counts, times and the caller's grant, never a request's arguments.
"""

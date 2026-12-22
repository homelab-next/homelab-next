# SPDX-License-Identifier: Apache-2.0
"""The daily brief: one dated JSON document a day, written by a job from the lake.

The job is plain code: no model is called.  It reads the lake's finding and raw-archive tables
with bounded, time-filtered statements, never the SIEM's API or index, and it sends nothing.  A
section with no source says so; a source that is empty, stale or unreadable is named as that and
is never shown as a zero or as all clear.  Documents are kept: nothing here deletes one.  The hub
page that renders them only reads the folder.
"""

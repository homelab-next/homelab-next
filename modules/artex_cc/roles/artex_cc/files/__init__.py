# SPDX-License-Identifier: Apache-2.0
"""ARTEX-CC: the assessment-engine MCP surface for pm204 Phase B (``hnx-assess-01``).

Role-internal package deployed to ``{{ artex_cc_data_root }}/`` by ``modules/artex_cc`` and run
by the ``artex-cc.service`` systemd unit. The module owns the whole surface; there is no
``homelabnext`` import path at runtime so a deploy does not require the full
``homelabnext`` wheel on the target.

This ship: the two read-only scope tools -- ``scope_show`` and ``scope_classify``. The other
tools in the design (``range_build``, ``range_teardown``, ``caldera_operation_run``,
``atomic_run``, ``stratus_detonate``, ``rule_audit``) land in later pull requests to this
same module.
"""

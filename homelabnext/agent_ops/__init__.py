# SPDX-License-Identifier: Apache-2.0
"""Agent-run spans in the lake and the two invariants over them (ADR-0047 step 8, module
``agent-ops``): :mod:`.spans` projects the records each hop already keeps, :mod:`.judge` says
whether a finished run's trace is whole and its spend within budget, :mod:`.sources` calls the
readers the repository already has."""

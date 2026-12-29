# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: memory-files-package
#   kind: tool
#   purpose: Mark the memory-files module's package.
#   owner: platform
#   trigger: [manual]
#   inputs: nothing (imported, never run)
#   outputs: nothing
#   exit:
#     "0": imported
"""An index of memory kept as markdown files (modules/memory-files/README.md). Read-only: nothing
here writes into a scanned folder. Only the ``page`` command prints text of a memory."""

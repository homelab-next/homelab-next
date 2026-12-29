# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: memory-files
#   kind: tool
#   purpose: Index folders of markdown memory read-only and report counts and copies by id.
#   owner: platform
#   trigger: [manual]
#   inputs: a configuration file naming the folders, and the folders (read only)
#   outputs: counts, ids and line ranges on stdout; an index and a key in the state folder
#   exit:
#     "0": done
#     "2": misconfigured, or something cannot be read
from .cli import main

raise SystemExit(main())

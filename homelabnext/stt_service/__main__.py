# SPDX-License-Identifier: Apache-2.0
"""``python -m homelabnext.stt_service``: serve until stopped."""

import sys

from .server import main

sys.exit(main())

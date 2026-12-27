# SPDX-License-Identifier: Apache-2.0
"""``hnx recovery drills check``, ``order`` and ``ups plan | run`` (ADR-0042 decisions 4, 7, 9)."""

from __future__ import annotations

import sys

from . import drills, order


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "dumps":
        from . import dumps

        return dumps.main(argv[1:])
    if argv and argv[0] == "drills":
        return drills.main(argv[1:])
    if argv and argv[0] == "order":
        return order.main(argv[1:])
    if argv and argv[0] == "ups" and argv[1:2] == ["plan"]:
        from . import ups_cli

        return ups_cli.main(argv[2:])
    if argv and argv[0] == "ups" and argv[1:2] == ["run"]:
        from . import ups_run

        return ups_run.main(argv[2:])
    help_asked = bool(argv) and argv[0] in ("-h", "--help")
    print(
        "usage: hnx recovery drills check --records drills.json [--max-age 90d] [--interval 30d] "
        "[--require ID,ID] [--require-export N] [--strict]\n"
        "       hnx recovery drills target --registry services.yml --row NAME --target FILE "
        "--endpoint CAPABILITY=URL (--site site.yml | --no-site) [--out FILE]\n"
        "       hnx recovery order --registry services.yml [--guests DIR] [--site site.yml] "
        "[--selection modules.yml --modules DIR] [--json] [--out boot-order.json [--check]]",
        file=sys.stdout if help_asked else sys.stderr,
    )
    print(
        "       hnx recovery dumps check --registry services.yml [--manifests PATH...] [--json]",
        file=sys.stdout if help_asked else sys.stderr,
    )
    print(
        "       hnx recovery ups plan --registry services.yml --guests DIR --site site.yml "
        "--monitor UPS=HOST [--stop-point MACHINE=PATH] [--selection modules.yml --modules DIR] "
        "[--json] [--out ups-plan.json [--check]]\n"
        "       hnx recovery ups run --config ups-runner.json [--check]",
        file=sys.stdout if help_asked else sys.stderr,
    )
    return 0 if help_asked else 2

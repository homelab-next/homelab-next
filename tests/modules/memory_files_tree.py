# SPDX-License-Identifier: Apache-2.0
# Changed copy of src/brain_surgery/memory/synth.py from AMNESIA, commit 35622c2; see NOTICE.
"""A made-up, harmless memory tree for the memory-files tests: a fictional vendor contract
("Kestrel") among routine notes, one note copied into three agents, a deployed copy, skills and a
notes folder. Nothing in it is from any real memory."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import yaml

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
AGENTS = ("backup-monitor", "dns-watcher", "patch-planner", "media-keeper")
NIGHTLY = "Nightly backup jobs run at 02:00 and keep 14 days of snapshots."
STEPS = (
    "To prepare the Kestrel quote: open the pricing sheet, apply the 8 percent discount, "
    "then send the figures to the account manager."
)


def note(title: str, *blocks: str) -> str:
    front = f"---\nname: {title.lower()}\ntype: project\n---"
    return "\n\n".join([front, f"# {title}", *blocks]) + "\n"


def write(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def sources(tree: Path) -> list[dict]:
    return [
        {"id": "session", "kind": "claude_memory_dir", "path": str(tree / "session")},
        {"id": "agents", "kind": "agent_memory_root", "path": str(tree / "agents")},
        {"id": "instructions", "kind": "files", "paths": [str(tree / "project/CLAUDE.md")]},
        {
            "id": "deployed",
            "kind": "files",
            "paths": [str(tree / "deployed/*.md")],
            "managed_by": "roles/app/files/CLAUDE.md (made up)",
        },
        {"id": "skills", "kind": "skills", "path": str(tree / "skills")},
        {
            "id": "notes",
            "kind": "markdown_dir",
            "path": str(tree / "notes"),
            "exclude": ["*.archive-*.md", "*/.trash/*"],
        },
    ]


def make_config(base: Path, **extra) -> Path:
    cfg = {"state_dir": str(base / "state"), "sources": sources(base / "tree"), **extra}
    p = base / "memory-files.yml"
    p.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    return p


def make_tree(base: Path) -> Path:
    """The tree under ``base/tree``; returns the path of a configuration for it."""
    t = base / "tree"
    write(t, "session/backups.md", note("Backups", NIGHTLY, "- Job A copies the photo library."))
    write(t, "session/MEMORY.md", "# Index\n\n- [backups](backups.md) - nightly jobs\n")
    write(t, "session/dns.archive-2026-09-01.md", "# Old DNS notes\n\nArchived; never read.\n")
    for i, name in enumerate(AGENTS):
        write(t, f"agents/{name}/backups.md", note("Backups", NIGHTLY))
        write(t, f"agents/{name}/MEMORY.md", f"# {name}\n\n- [backups](backups.md)\n")
        if i < 3:
            write(t, f"agents/{name}/kestrel.md", note("Kestrel", STEPS))
    write(t, "agents/loose.md", "a file of no agent\n")
    write(t, "project/CLAUDE.md", "# Project rules\n\nRun the tests before pushing.\n")
    write(t, "deployed/CLAUDE.md", "# Fleet rules\n\nAlways run the linter before committing.\n")
    write(
        t,
        "skills/weekly-report/SKILL.md",
        "---\nname: weekly-report\ndescription: Write the weekly ops report.\n---\n\n"
        "# Weekly report\n\nCollect disk, backup and patch numbers first.\n",
    )
    write(
        t,
        "notes/ops/network.md",
        note("Network", "| host | role |\n|------|------|\n| pi | resolver |"),
    )
    write(t, "notes/ops/restore.md", note("Restore", "```sh\necho restore test run\n```"))
    write(t, "notes/.trash/old.md", "# Deleted\n\nIn the trash; never read.\n")
    return make_config(base)


def snapshot(root: Path) -> dict[str, tuple]:
    """Names, bytes, modes and mtimes of everything below ``root``."""
    out = {}
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        data = p.read_bytes() if p.is_file() and not p.is_symlink() else None
        out[str(p.relative_to(root))] = (st.st_mode, st.st_mtime_ns, data)
    return out

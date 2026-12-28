# SPDX-License-Identifier: Apache-2.0
"""What ``hnx guests validate`` holds a site's ``access.ssh`` against (site 1.7, ADR-0045
decision 8).

A site with no ``access`` section is judged as before: nothing here refuses it, and when the SSH
CA's spec lies beside the site file a line says so. With ``access.ssh: certificates`` a guest names
no SSH key but the break-glass one and gives passwordless root to the deploy account only. With
``access.ssh: static`` and a CA spec, the static deploy key must still be an accepted exception.
"""

from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from typing import Any

from homelabnext import sshca
from homelabnext.secretseed import SeedError, load_spec, standing

from .model import Fleet, Problem

CA_SPEC = "ssh-ca.yml"
SECRETS_SPEC = "secrets.yml"
#: the name a transitional standing exception of ``secrets.yml`` carries for the static deploy key
STATIC_DEPLOY_KEY = "deploy/ssh-key"
MODES = ("certificates", "static")
_KEY_NAME = re.compile(r"[a-z][a-z0-9_-]*\Z")
_ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")


def _static_key_problem(secrets: Path, today: dt.date) -> str | None:
    """Why no standing exception keeps the static deploy key in force, or None when one does."""
    if not secrets.is_file():
        return f"there is no {SECRETS_SPEC} beside the site file"
    try:
        spec = load_spec(secrets)
        found = [e for e in spec.exceptions if e.match == STATIC_DEPLOY_KEY and not e.permanent]
        if not found:
            return f"{SECRETS_SPEC} has no transitional exception for {STATIC_DEPLOY_KEY}"
        live = tuple(e for e in found if e.expires is not None and e.expires >= today)
        if not live:
            return f"the exception for {STATIC_DEPLOY_KEY} has expired"
        late = standing.date_problems(secrets, live, today)
    except (SeedError, standing.StandingError) as exc:
        return str(exc)
    return late[0] if late else None


def _ca_problems(ca: Path, has_ca: bool, deploy: str | None, users: set[str]) -> list[str]:
    """What the CA spec says against certificates. ``users``: the accounts the guests sign in as."""
    # without a CA that signs for the deploy, no certificate reaches any guest
    if not has_ca:
        return [f"access.ssh: certificates needs {CA_SPEC} beside the site file"]
    try:
        roles = sshca.load(ca).roles
    except (sshca.SpecError, OSError) as exc:
        return [f"{CA_SPEC} cannot be read: {exc}"]
    out = []
    if not any(r.kind == "deploy" for r in roles):
        out.append(f"{CA_SPEC} has no role for: deploy")
    if deploy is None:
        return out
    # a principal is not an account: the deploy account is one a guest signs in as, or one a role
    # names; anything else is a typing mistake
    if users and deploy not in users | {p for r in roles for p in r.principals}:
        out.append(f"access.deploy_account {deploy} is no guest's cloudinit.user and no principal")
    out += [
        f"{CA_SPEC}: the handler role {r.name} signs for the principal {deploy}, the deploy "
        "account: a handler would have its rights"
        for r in roles
        if r.kind == "broker" and deploy in r.principals
    ]
    return out


def problems(
    fleet: Fleet, site_doc: Any, site_path: str | Path, today: dt.date
) -> tuple[list[Problem], list[str]]:
    """``(problems, notes)``; notes are printed and refuse nothing."""
    beside = Path(site_path).parent
    ca = beside / CA_SPEC
    has_ca = ca.exists() or ca.is_symlink()
    if not isinstance(site_doc, dict) or "access" not in site_doc:
        notes = []
        if has_ca:
            notes.append(
                f"{CA_SPEC} lies beside the site file, but the site has no access.ssh: nothing is "
                "refused for it. Set access.ssh (site 1.7) when the certificate switch is made"
            )
        return [], notes
    access = site_doc["access"]
    if not isinstance(access, dict) or access.get("ssh") not in MODES:
        return [Problem("site", f"access.ssh is one of {', '.join(MODES)}")], []
    if access["ssh"] == "static":
        why = _static_key_problem(beside / SECRETS_SPEC, today) if has_ca else None
        if why is None:
            return [], []
        return [
            Problem(
                "site",
                f"access.ssh: static with {CA_SPEC} beside the site file needs the static deploy "
                f"key's standing exception in force: {why}",
            )
        ], []

    out: list[Problem] = []
    key = access.get("break_glass_key")
    if not isinstance(key, str) or not _KEY_NAME.match(key):
        out.append(Problem("site", "access.ssh: certificates needs access.break_glass_key"))
        key = None
    deploy = access.get("deploy_account")
    if not isinstance(deploy, str) or not _ACCOUNT.match(deploy) or deploy == "root":
        out.append(
            Problem("site", "access.ssh: certificates needs access.deploy_account (never root)")
        )
        deploy = None
    if key and not fleet.keys:
        out.append(
            Problem(
                "site",
                "access.ssh: certificates: give --keys, so that access.break_glass_key can be "
                "held against the site's keys file",
            )
        )
    elif key and key not in fleet.keys:
        out.append(Problem("site", f"access.break_glass_key {key} is not in the keys file"))
    live = [g for g in fleet.sorted() if g.raw.get("status") != "retired"]
    users = {str(g.cloudinit["user"]) for g in live if g.cloudinit.get("user")}
    out += [Problem("site", why) for why in _ca_problems(ca, has_ca, deploy, users)]
    for g in live:
        ci = g.cloudinit
        if ci.get("user") == "root":
            out.append(Problem(g.id, "access.ssh: certificates: cloudinit.user is never root"))
        others = sorted(k for k in ci.get("ssh_authorized_keys", []) if k != key)
        if others:
            out.append(
                Problem(
                    g.id,
                    f"access.ssh: certificates: cloudinit.ssh_authorized_keys names "
                    f"{', '.join(others)}; only the break-glass key ({key or 'not named'}) may be "
                    "listed",
                )
            )
        if ci.get("sudo") == "nopasswd" and ci.get("user") != deploy:
            out.append(
                Problem(
                    g.id,
                    f"access.ssh: certificates: cloudinit.sudo: nopasswd is for the deploy account "
                    f"({deploy or 'not named'}) only, not {ci.get('user')}",
                )
            )
    return out, []

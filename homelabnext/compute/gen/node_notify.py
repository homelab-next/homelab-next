# SPDX-License-Identifier: Apache-2.0
"""Hypervisor notifications to ntfy (``_nodes.yml`` ``notify``).

Proxmox VE (the notification system arrived in 8.1; this target was proved on 9.2) sends its own
notifications (a failed backup job, fencing, replication, the mail cron and ZFS send to root)
through ``/etc/pve/notifications.cfg``.  Out of the box one matcher sends all of them to
``mail-to-root``: the email address of ``root@pam``, through the node's own MTA.  A node with no
relay host delivers that mail nowhere (an external mailbox rejects it from a residential address),
so a failed backup reaches no one.

A node that declares ``notify: {url, topic, severities, priority, default_mail}`` gets, under
``notify/<node>/``:

* ``hnx-notify.sh``: run on the node (as root), it creates or updates a webhook target
  ``hnx-notify-<node>`` that POSTs each notification as JSON (``topic``, ``title``, ``message``,
  ``priority``, ``tags``) to the topic at ``url``, and a matcher ``hnx-notify-<node>-route`` that
  routes the listed severities raised on this node (``hostname`` field) to it.  No MTA is involved.
  It then sends a test notification through the target and exits non-zero (pvesh's status) if that
  fails; only after a delivered test, and unless ``default_mail: true``, does it turn off the
  built-in ``default-matcher``, so mail is never turned off in favour of a target that does not
  deliver.  The test goes straight to the target, not through the matcher: it proves the server,
  not the severity and ``hostname`` match (a real failed vzdump on a live node proved that). A
  re-run changes nothing that is already right but sends one more test, so the script is for a
  manual run or a deploy, not for cron.  ``--test`` sends only the test; ``--remove`` first turns
  ``default-matcher`` back on (whatever ``default_mail`` says: the Proxmox default, harmless when
  it is already on), then deletes this node's matcher and target.  A node whose ``notify`` is
  deleted from ``_nodes.yml`` renders no script, so nothing rendered later can undo an apply: run
  the old script's ``--remove`` first.

``info_priority`` (optional) adds a second target ``hnx-notify-<node>-quiet`` and matcher
``hnx-notify-<node>-quiet-route``: the node's ``info`` notifications (a backup that succeeded) go
to the same topic at that priority (2: shown, without a sound) instead of through the built-in
mail matcher at whatever priority the mail forwarder uses.  Deleting the key later leaves both on
the node: run ``--remove`` with the old script, then apply.

``notifications.cfg`` is shared by every node of a cluster: the names and the ``hostname`` match
are per node so two nodes never overwrite or answer for each other, but ``default-matcher`` is
one entry for the whole cluster, so in a cluster give every node a ``notify`` before turning it
off.  The body is a fixed template rendered here and carried base64-encoded, the form ``pvesh``
takes, so no value of the node's entry reaches the shell outside double quotes.  Proxmox fills
``{{ title }}``, ``{{ message }}`` and ``{{ severity }}`` when it sends (its ``escape`` helper
makes the first two JSON string content; the severity is a fixed word).

A notification can be far larger than a notify server takes.  Proxmox puts the whole log of a
backup job in ``message`` (57 KB for one run of fifteen guests), and its template language has no
helper that shortens a value (``url-encode``, ``escape`` and ``json`` are all it has).  ntfy
refuses a JSON publish whose body is twice its message limit or more with 413 (the limit is 4096
bytes unless the server sets another) and one whose message alone reaches the limit with 400
(it would be an attachment, and the server keeps none), so the page for a failed backup, the
longest notification a node sends, was the one that never arrived.  The target therefore publishes
in ntfy's template mode: the POST goes to the topic's own URL with ``X-Template: yes``, the JSON
above is the templates' data, and the server itself cuts the message to its first
:data:`MESSAGE_BYTES` bytes (``X-Message``; a last line says how much there was) and takes the
title from the body (``X-Title``).  Priority and tags are headers, since a template publish reads
neither from the body.  A backup job's summary (its error, then the table of guests) is the top of
its message, so the cut keeps it.  What remains is the server's request limit: in template mode
ntfy reads a body of up to 128 KiB or its message limit, whichever is larger, and answers 413 above
that, so a site whose nodes hold many guests raises the server's limit (the ``ntfy`` module's
``ntfy_message_size_limit``).  The two templates are ntfy's, not Proxmox's: each ``{{`` of theirs
is written ``\\{{`` in the header, which Proxmox's renderer sends on as ``{{``.

With no ``credential`` the server must accept publishing with none: a re-run removes any header or
secret added by hand.  With ``credential: secret:<name>`` (a deny-all server), the target also
sends ``Authorization: Bearer {{ secrets.<name> }}`` and holds the token as its Proxmox
notification secret ``<name>`` (kept in ``/etc/pve/priv/``, never shown by ``pvesh get``).  The
value is never in ``_nodes.yml`` or the rendered script, nor in the script's own arguments: an
apply reads it from ``HNX_NOTIFY_SECRET`` or, when that is unset and stdin is not a terminal, the
first line of stdin, and refuses to change anything without it (``--test`` and ``--remove`` do not
need it).  Every apply stores it again with the headers, so a re-run converges both and rotates
the token.  ``pvesh`` takes parameters only as arguments, so the value (base64-encoded) is in the
``pvesh`` command line while that call runs, readable by every local account of a stock node
(``/proc`` is mounted without ``hidepid``; mount it with ``hidepid=2`` if the node has accounts
other than administrators), and never run the script under ``sh -x``, which prints it.  Use the
environment variable for an unattended run: the stdin read waits for a line or end of file.
Renaming the credential leaves the old secret on the target: run the old script's ``--remove``,
then apply.

This is deliberately not a client of the ``notify`` capability: a hypervisor must be able to
alert when no guest (the notify service included) is up, so the node talks to the server named in
its own entry, in that server's JSON publish shape, and ``hnx swap`` of the notify product does
not move it.
"""

from __future__ import annotations

import base64
import json
import re

from homelabnext.compute.model import ComputeError, Fleet
from homelabnext.generators.safe import checked

from ._text import HEADER

#: one hypervisor node applies this output: ``hnx guests render --node`` may narrow it to one
PER_NODE = True

#: made of the node's ``_nodes.yml`` entry, not its guests (an empty node is no hazard)
RENDERS_GUESTS = False

#: the prefix of the webhook target and the matcher the script owns.  Targets and matchers share
#: one namespace in notifications.cfg (and one file per cluster), so the names carry the node and
#: the two differ.
PREFIX = "hnx-notify"


def names(node: str) -> tuple[str, str]:
    """``(target, matcher)`` for ``node``."""
    return f"{PREFIX}-{node}", f"{PREFIX}-{node}-route"


#: the Proxmox built-in matcher that sends everything to ``mail-to-root``
DEFAULT_MATCHER = "default-matcher"
#: where an apply reads the publish credential's value (else the first line of stdin)
SECRET_ENV = "HNX_NOTIFY_SECRET"


def quiet_names(node: str) -> tuple[str, str]:
    """``(target, matcher)`` of the node's ``info`` notifications (``info_priority``)."""
    return f"{PREFIX}-{node}-quiet", f"{PREFIX}-{node}-quiet-route"


def auth_header(secret: str) -> str:
    """The ``Authorization`` header value, a Proxmox template naming the target's secret."""
    return f"Bearer {{{{ secrets.{secret} }}}}"


#: how much of a notification's message the server keeps, in bytes: under ntfy's default message
#: limit (4096) with room for the line that says it was cut
MESSAGE_BYTES = 3500


def title_template() -> str:
    """ntfy's template for the title: the body's ``title`` (the node's name, then Proxmox's)."""
    return "{{.title}}"


def message_template(limit: int = MESSAGE_BYTES) -> str:
    """ntfy's template for the message: the body's ``message`` whole when it fits ``limit``
    bytes, else its first ``limit`` bytes and one line saying how much there was.  No backslash
    (the line break is ``printf "%c" 10``): the only ones Proxmox sees are :func:`for_hypervisor`'s."""
    return (
        f"{{{{if gt (len .message) {limit}}}}}{{{{.message | trunc {limit}}}}}"
        f'{{{{printf "%c" 10}}}}[cut: {limit} of {{{{len .message}}}} bytes; '
        "the rest is in the task log on the node]{{else}}{{.message}}{{end}}"
    )


def for_hypervisor(template: str) -> str:
    """``template`` (one of ntfy's) as a Proxmox header value.  The header is itself a Proxmox
    template, in which a literal ``{{`` is written ``\\{{``."""
    return template.replace("{{", "\\{{")


def headers(priority: int, secret: str | None = None) -> list[tuple[str, str]]:
    """The target's headers in order, ``(name, value)``: each value a Proxmox template.
    ``X-Template: yes`` makes the body the data of ``X-Title`` and ``X-Message``."""
    out = [
        ("Content-Type", "application/json"),
        ("X-Template", "yes"),
        ("X-Title", for_hypervisor(title_template())),
        ("X-Message", for_hypervisor(message_template())),
        ("X-Priority", str(priority)),
        ("X-Tags", "hypervisor,{{ severity }}"),
    ]
    if secret is not None:
        out.append(("Authorization", auth_header(secret)))
    return out


#: the guest schema's placement.node pattern: the node name becomes a directory of the render
NODE_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")


def body(node: str, topic: str, priority: int) -> str:
    """The JSON body, with Proxmox's template fields left for Proxmox to fill: the data of the
    server's templates (``title`` and ``message``; the other keys say what the page is)."""
    doc = {
        "topic": topic,
        "title": f"[{node}] {{{{ escape title }}}}",
        "message": "{{ escape message }}",
        "priority": priority,
        "tags": ["hypervisor", "{{ severity }}"],
    }
    return json.dumps(doc, separators=(",", ":"))


#: the script's variable for each header's value
_HEADER_VARS = {
    "Content-Type": "CTYPE",
    "X-Template": "TEMPLATE",
    "X-Title": "TITLE",
    "X-Message": "MESSAGE",
    "X-Priority": "PRIORITY",
    "X-Tags": "TAGS",
    "Authorization": "AUTH",
}


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def script(node: str, spec: dict) -> str:
    node = checked(node, "node", "shell")
    url = checked(spec["url"], f"node {node}: notify.url", "shell")
    topic = checked(spec["topic"], f"node {node}: notify.topic", "shell")
    sev = ",".join(
        checked(s, f"node {node}: notify.severities", "shell") for s in spec["severities"]
    )
    payload = _b64(body(node, topic, spec["priority"]))
    keep_mail = spec["default_mail"]
    cred = spec.get("credential")
    if cred is not None:
        cred = checked(cred, f"node {node}: notify.credential", "shell")
    name, matcher = names(node)
    quiet = spec.get("info_priority")
    quiet_name, quiet_matcher = quiet_names(node)
    # every header as a shell variable holding its base64 value, the form pvesh takes
    hdrs = [(h, _HEADER_VARS[h], value) for h, value in headers(spec["priority"], cred)]
    sent = [f'    --header "name={h},value=${var}" \\' for h, var, _ in hdrs]
    L = [
        "#!/bin/sh",
        f"# {HEADER}",
        f"# Node {node}: send hypervisor notifications of severity {sev} to topic {topic}",
        f"# at {url} (webhook target {name}, matcher {matcher}).",
        "# Idempotent, but each apply ends with a test notification: run it by hand or from a",
        "# deploy, not from cron.  --test sends only the test; --remove takes this node's target",
        "# and matcher off and turns the built-in mail matcher back on.",
        "set -eu",
        f'NODE="{node}"',
        f'NAME="{name}"',
        f'MATCHER="{matcher}"',
        f'URL="{url}"',
        "# the topic's own address: where a template publish goes (the body names no topic then)",
        f'TOPIC_URL="${{URL}}{topic}"',
        f'SEVERITIES="{sev}"',
        "# the JSON body, base64 as pvesh takes it: " + body(node, topic, spec["priority"]),
        f'BODY="{payload}"',
        "# the headers.  X-Template makes the body the data of the server's own templates:",
        f"# X-Message keeps the first {MESSAGE_BYTES} bytes of a message (a backup job sends its",
        "# whole log, which the server refuses otherwise), X-Title is the body's title",
    ]
    L += [f'{var}="{_b64(value)}"' for h, var, value in hdrs if h != "Authorization"]
    if quiet is not None:
        L += [
            f"# info notifications (a backup that succeeded): a second target at priority {quiet}",
            f'QUIET_NAME="{quiet_name}"',
            f'QUIET_MATCHER="{quiet_matcher}"',
            f'QUIET_PRIORITY="{_b64(str(quiet))}"',
        ]
    L += [
        f'DEFAULT_MATCHER="{DEFAULT_MATCHER}"',
        f'COMMENT="hnx: {sev} to notify topic {topic}"',
        "WEBHOOKS=/cluster/notifications/endpoints/webhook",
        "MATCHERS=/cluster/notifications/matchers",
    ]
    if cred is not None:
        L += [
            f"# the publish credential: secret {cred} of the target, sent as " + auth_header(cred),
            f'SECRET_NAME="{cred}"',
            f'{_HEADER_VARS["Authorization"]}="{_b64(auth_header(cred))}"',
        ]
    L += [
        "",
        "exists() {",
        '  pvesh get "$1" >/dev/null 2>&1',
        "}",
        "",
        'mode="apply"',
        'case "${1:-}" in',
        '  "") ;;',
        '  --test) mode="test" ;;',
        '  --remove) mode="remove" ;;',
        '  *) echo "usage: $0 [--test | --remove]" >&2; exit 2 ;;',
        "esac",
        'if [ "$#" -gt 1 ]; then',
        '  echo "usage: $0 [--test | --remove]" >&2',
        "  exit 2",
        "fi",
        "",
        'if [ "$mode" = test ]; then',
        '  pvesh create "/cluster/notifications/targets/$NAME/test"',
        *(['  pvesh create "/cluster/notifications/targets/$QUIET_NAME/test"'] if quiet else []),
        "  exit 0",
        "fi",
        "",
        'if [ "$mode" = remove ]; then',
        "  # mail back on first, whatever default_mail says now (it may have been false at apply):",
        "  # a delete that fails below (set -e) then leaves two routes, not none",
        '  pvesh set "$MATCHERS/$DEFAULT_MATCHER" --delete disable',
        "  # the matcher names the target, so it goes before it",
        '  if exists "$MATCHERS/$MATCHER"; then pvesh delete "$MATCHERS/$MATCHER"; fi',
        '  if exists "$WEBHOOKS/$NAME"; then pvesh delete "$WEBHOOKS/$NAME"; fi',
        *(
            [
                '  if exists "$MATCHERS/$QUIET_MATCHER"; then pvesh delete "$MATCHERS/$QUIET_MATCHER"; fi',
                '  if exists "$WEBHOOKS/$QUIET_NAME"; then pvesh delete "$WEBHOOKS/$QUIET_NAME"; fi',
            ]
            if quiet
            else []
        ),
        "  exit 0",
        "fi",
        "",
    ]
    if cred is None:
        target = [
            "# the target first: the matcher must name a target that exists",
            'if exists "$WEBHOOKS/$NAME"; then',
            '  pvesh set "$WEBHOOKS/$NAME" --method post --url "$TOPIC_URL" --body "$BODY" \\',
            *sent,
            '    --comment "$COMMENT" --delete disable --delete secret',
            "else",
            '  pvesh create "$WEBHOOKS" --name "$NAME" --method post --url "$TOPIC_URL" \\',
            '    --body "$BODY" \\',
            *sent,
            '    --comment "$COMMENT"',
            "fi",
        ]
        L += target
    else:
        L += [
            "# the credential's value, before anything changes: the environment, else the first",
            "# line of stdin (never an argument, never this file); none, and nothing is touched",
            "# (a private name, unset first: an inherited, exported one would reach every child)",
            "unset hnx_value",
            f'hnx_value="${{{SECRET_ENV}:-}}"',
            f"unset {SECRET_ENV}",
            'if [ -z "$hnx_value" ] && [ ! -t 0 ]; then',
            "  IFS= read -r hnx_value || true",
            "fi",
            'if [ -z "$hnx_value" ]; then',
            f'  echo "$0: the publish credential (secret $SECRET_NAME): set {SECRET_ENV} or give it '
            'on stdin" >&2',
            "  exit 2",
            "fi",
            'case "$hnx_value" in',
            "  *[![:graph:]]*)",
            '    echo "$0: the publish credential holds a space or a control character" >&2',
            "    exit 2 ;;",
            "esac",
            "hnx_value=$(printf '%s' \"$hnx_value\" | base64 | tr -d '\\n')",
            "# no pipefail in sh: a base64 that failed leaves nothing, never an empty secret",
            'if [ -z "$hnx_value" ]; then',
            '  echo "$0: could not encode the publish credential (base64)" >&2',
            "  exit 2",
            "fi",
        ]
        target = [
            "# the target first: the matcher must name a target that exists.  The headers and the",
            "# secret are given in full on every apply: a re-run converges them (and rotates the",
            "# token); disable is the one key to drop",
            'if exists "$WEBHOOKS/$NAME"; then',
            '  pvesh set "$WEBHOOKS/$NAME" --method post --url "$TOPIC_URL" --body "$BODY" \\',
            *sent,
            '    --secret "name=$SECRET_NAME,value=$hnx_value" --comment "$COMMENT" \\',
            "    --delete disable",
            "else",
            '  pvesh create "$WEBHOOKS" --name "$NAME" --method post --url "$TOPIC_URL" \\',
            '    --body "$BODY" \\',
            *sent,
            '    --secret "name=$SECRET_NAME,value=$hnx_value" --comment "$COMMENT"',
            "fi",
        ]
        L += target
    if quiet is not None:
        L += [
            "# the quiet target: the same address, body and headers, its own name and priority",
            'NAME="$QUIET_NAME"',
            'PRIORITY="$QUIET_PRIORITY"',
            f'COMMENT="hnx: info to notify topic {topic}, without a sound"',
            *target,
        ]
    if cred is not None:
        L.append("hnx_value=")
    if quiet is not None:
        L += [
            'if exists "$MATCHERS/$QUIET_MATCHER"; then',
            '  pvesh set "$MATCHERS/$QUIET_MATCHER" --mode all --match-severity info \\',
            '    --match-field "exact:hostname=$NODE" --target "$NAME" --comment "$COMMENT" \\',
            "    --delete disable --delete invert-match --delete match-calendar",
            "else",
            '  pvesh create "$MATCHERS" --name "$QUIET_MATCHER" --mode all --match-severity info \\',
            '    --match-field "exact:hostname=$NODE" --target "$NAME" --comment "$COMMENT"',
            "fi",
            'pvesh create "/cluster/notifications/targets/$NAME/test"',
            "# back to the loud target for what follows",
            f'NAME="{name}"',
            f'COMMENT="hnx: {sev} to notify topic {topic}"',
        ]
    L += [
        "# only what this node raises: notifications.cfg is one file for the whole cluster.",
        "# A re-run also drops what a hand edit added: a disable, an inversion, a calendar rule.",
        'if exists "$MATCHERS/$MATCHER"; then',
        '  pvesh set "$MATCHERS/$MATCHER" --mode all --match-severity "$SEVERITIES" \\',
        '    --match-field "exact:hostname=$NODE" --target "$NAME" --comment "$COMMENT" \\',
        "    --delete disable --delete invert-match --delete match-calendar",
        "else",
        '  pvesh create "$MATCHERS" --name "$MATCHER" --mode all --match-severity "$SEVERITIES" \\',
        '    --match-field "exact:hostname=$NODE" --target "$NAME" --comment "$COMMENT"',
        "fi",
        "# prove the path before anything else changes: a failed test exits here (set -e)",
        'pvesh create "/cluster/notifications/targets/$NAME/test"',
    ]
    if not keep_mail:
        L += [
            "# root@pam's mail has no relay to leave by: stop sending everything to it",
            'pvesh set "$MATCHERS/$DEFAULT_MATCHER" --disable 1',
        ]
    return "\n".join(L) + "\n"


def readme(notifies: dict[str, dict]) -> str:
    L = [f"<!-- {HEADER} -->", "# Hypervisor notifications", ""]
    if not notifies:
        L.append("No node declares `notify` in `_nodes.yml`.")
    else:
        L += [
            "Each node below sends its hypervisor notifications of the listed severities to the",
            "server's topic. Copy `<node>/hnx-notify.sh` to the node and run it as root; each run",
            "ends with a test notification (so run it by hand or from a deploy, not from cron),",
            "and the built-in mail matcher is turned off only after it was delivered. With no",
            "credential the server must accept publishing with none; with one (a deny-all server)",
            f"give its value as `{SECRET_ENV}` or on stdin, never as an argument: the target sends",
            "it as a bearer token held in the node's notification secrets. A backup job sends",
            "through this only with `notification-mode notification-system` (or `auto` with no",
            "`mailto`). The node keeps",
            "no other route: watch the topic for the test. `hnx-notify.sh --remove` turns the",
            "built-in mail matcher back on and deletes the node's target and matcher. Deleting a",
            "node's `notify` renders no script for it, so run the old script's `--remove` on the",
            "node before deleting the key.",
            "",
            "| Node | Notify server | Topic | Severities | Built-in mail matcher | Credential |",
            "|---|---|---|---|---|---|",
        ]
        for node, n in notifies.items():
            sev = ", ".join(f"`{checked(s, 'severity', 'markdown')}`" for s in n["severities"])
            if "info_priority" in n:
                sev += f"; `info` at priority {int(n['info_priority'])}"
            mail = "kept" if n["default_mail"] else "turned off"
            cred = n.get("credential")
            cred = f"`secret:{checked(cred, 'notify.credential', 'markdown')}`" if cred else "none"
            L.append(
                f"| `{checked(node, 'node', 'markdown')}` "
                f"| `{checked(n['url'], 'notify.url', 'markdown')}` "
                f"| `{checked(n['topic'], 'notify.topic', 'markdown')}` | {sev} | {mail} "
                f"| {cred} |"
            )
    return "\n".join(L) + "\n"


def render(fleet: Fleet) -> dict[str, str]:
    notifies = {n: spec["notify"] for n, spec in sorted(fleet.nodes.items()) if "notify" in spec}
    for node in notifies:
        if not NODE_RE.match(node):
            raise ComputeError(
                f"node {node!r}: a notifying node's name must be one a guest can name"
            )
    out = {"notify/README.md": readme(notifies)}
    for node, spec in notifies.items():
        out[f"notify/{node}/hnx-notify.sh"] = script(node, spec)
    return out

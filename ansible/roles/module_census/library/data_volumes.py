# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: data-volumes
#   kind: tool
#   purpose: List the names of what a host persists under the module data root (folders, mount points, writable container binds) and its container volumes, never contents, for the module census.
#   owner: platform
#   trigger: [role:module_census]
#   inputs: the module data root, the container engine's command and socket, the kernel's mount table
#   outputs: per item its kind and name, a count of unused anonymous volumes, and what could not be read and why (JSON, as an Ansible module)
#   exit:
#     "0": answered; what could not be read is listed under unread, never reported as empty
#     "1": the arguments are not absolute paths
"""Ansible module (role-local): the names of what a host persists, for ``hnx modules gather``
(ADR-0040 plan step 4).

* ``folder``: the folders (and links) directly in the data root, never what is in them;
* ``mount``: the mount points under the data root (``/proc/self/mountinfo``);
* ``bind``: the source of every writable bind mount of a container that lies under the data root;
* ``volume``: every named volume, with its compose project and volume name and, for a volume
  that is a bind of a host folder, that folder;
* ``anonymous``: an anonymous volume a container (running or stopped) uses, named by its compose
  project and service (else its image) and the path in the container, with the container's name
  and image.  Unused ones are only counted: their names are random and say nothing.

Names only.  No file is opened inside the data root, and of the engine's answers only these
fields leave the host.  A character outside ``[A-Za-z0-9._/@:+=~-]`` is percent-encoded.

It runs as whoever the task runs it as (the connection user; root only where the site sets the
role's ``module_census_volumes_become``).  Whatever it may not read or ask is listed
under ``unread`` with a fixed reason, so it is never taken for empty.  Read-only; supports check
mode.  Standard library plus Ansible's own module_utils.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import threading
from urllib.parse import quote

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = r"""
module: data_volumes
short_description: List the names of the mounts and named volumes a host persists
options:
  data_root:
    description: The module data root.
    type: str
    required: true
  docker:
    description: The engine's command (a test points it at a stand-in).
    type: str
    default: docker
  socket:
    description: The system engine's socket.
    type: str
    default: /run/docker.sock
  podman:
    description: The podman command, only looked for.
    type: str
    default: podman
  mountinfo:
    description: The kernel's mount table.
    type: str
    default: /proc/self/mountinfo
"""

EXAMPLES = r"""
- name: List what this host persists
  data_volumes:
    data_root: /var/lib/hnx-modules
  register: module_census_volumes
"""

RETURN = r"""
found: {description: "Each item's kind and name (a volume also its compose project, volume and device; an anonymous one its container, image and target).", type: list, returned: always}
unused_anonymous: {description: "How many anonymous volumes no container uses.", type: int, returned: always}
unread: {description: "What could not be read, and why; empty when the answer is whole.", type: list, elements: str, returned: always}
"""

#: the most items one host's answer carries, and the longest name (``hnx modules gather`` too)
MAX_ITEMS = 4096
MAX_NAME = 512
#: the most the items of one host add up to as JSON: ``hnx modules gather`` reads a host's answer
#: file up to 1,000,000 bytes, and the other kinds are in that file too
MAX_ANSWER_BYTES = 128 * 1024
#: the most one engine command may print, and how long it may take
MAX_OUTPUT = 8 * 1024 * 1024
TIMEOUT = 60
CHUNK = 100
#: made by the disk cap (homelabnext.modules.limits) and by mkfs: no module's
OWN_FOLDERS = ("lost+found", ".images")
#: a container id or a volume name as the engine takes it back; a name over MAX_NAME is not asked
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
_HEX = re.compile(r"[0-9a-f]{64}")
CONTAINER_FORMAT = (
    '{"name":{{json .Name}},"image":{{json .Config.Image}},'
    '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
    '"mounts":{{json .Mounts}}}'
)
VOLUME_FORMAT = '{"name":{{json .Name}},"labels":{{json .Labels}},"options":{{json .Options}}}'


class Unread(Exception):
    """A part of the answer that cannot be had; the text is fixed, never the host's."""


class TooLong(Unread):
    """One name over :data:`MAX_NAME`: that item is left out and counted, nothing else."""


def shown(value: object) -> str:
    """A name as the answer carries it."""
    if not isinstance(value, str) or not value:
        raise Unread("the container engine answered something that is no name")
    text = quote(os.fsencode(value), safe="/@:+=~")
    return fitting(text)


def fitting(text: str) -> str:
    if len(text) > MAX_NAME:
        raise TooLong(f"a name is over {MAX_NAME} characters")
    return text


def under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def rooted(path: str, data_root: str) -> str | None:
    """``path`` as one under ``data_root`` (also when it names the folder the root links to), or
    None when it lies elsewhere."""
    path = os.path.normpath(path)
    for root in (data_root, os.path.realpath(data_root)):
        if under(path, root):
            return os.path.normpath(data_root + path[len(root) :])
    return None


def named_item(kind: str, path: str, out: list[dict], skipped: list[str]) -> None:
    try:
        out.append({"kind": kind, "name": shown(path)})
    except TooLong:
        skipped.append(kind)


def folders(data_root: str, skipped: list[str]) -> list[dict]:
    try:
        with os.scandir(data_root) as entries:
            names = sorted(
                e.name
                for e in entries
                if e.name not in OWN_FOLDERS and (e.is_symlink() or e.is_dir(follow_symlinks=False))
            )
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise Unread(f"the data root cannot be listed ({exc.strerror})") from None
    out: list[dict] = []
    for n in names:
        named_item("folder", f"{data_root}/{n}", out, skipped)
    return out


def mount_points(data_root: str, mountinfo: str, skipped: list[str]) -> list[dict]:
    try:
        with open(mountinfo, "rb") as fh:
            data = fh.read(MAX_OUTPUT + 1)
    except OSError as exc:
        raise Unread(f"the mount table cannot be read ({exc.strerror})") from None
    if len(data) > MAX_OUTPUT:
        raise Unread("the mount table is over the size read")
    out = []
    for line in data.split(b"\n"):
        fields = line.split()
        if len(fields) < 5:
            continue
        point = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8) & 0xFF]), fields[4])
        path = rooted(os.fsdecode(point), data_root)
        if path is not None and path != data_root:
            named_item("mount", path, out, skipped)
    return out


def run(argv: list[str]) -> str:
    """One engine command's output, bounded in size and time."""
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise Unread(f"the container engine's command does not start ({exc.strerror})") from None
    timer = threading.Timer(TIMEOUT, proc.kill)
    timer.start()
    try:
        out = proc.stdout.read(MAX_OUTPUT + 1)
        if len(out) > MAX_OUTPUT:
            proc.kill()
            raise Unread("the container engine's answer is over the size read")
        if proc.wait() != 0:
            raise Unread("the container engine refused or did not answer")
    finally:
        timer.cancel()
        proc.stdout.close()
        if proc.poll() is None:
            proc.kill()
        proc.wait()
    return out.decode("utf-8", "surrogateescape")


def inspected(cli: list[str], ids: list[str], form: str) -> list[dict]:
    if len(ids) > MAX_ITEMS:
        raise Unread(f"the container engine lists over {MAX_ITEMS} objects")
    if not all(_ID.fullmatch(i) for i in ids):
        raise Unread("the container engine answered something that is no id")
    out: list[dict] = []
    for i in range(0, len(ids), CHUNK):
        for line in run([*cli, "inspect", "--format", form, *ids[i : i + CHUNK]]).splitlines():
            try:
                doc = json.loads(line)
            except (ValueError, RecursionError):
                raise Unread("the container engine's answer is not the JSON asked for") from None
            if not isinstance(doc, dict):
                raise Unread("the container engine's answer is not the JSON asked for")
            out.append(doc)
    if len(out) != len(ids):
        raise Unread("the container engine did not answer for every object")
    return out


def _mapping(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _image(ref: object) -> str:
    """An image reference without its tag and digest."""
    name = str(ref).partition("@")[0]
    head, colon, tag = name.rpartition(":")
    return head if colon and "/" not in tag else name


def volume_item(vol: dict, name: str, labels: dict, data_root: str) -> dict:
    item = {"kind": "volume", "name": shown(name)}
    for key in ("project", "volume"):
        if labels.get(f"com.docker.compose.{key}"):
            item[key] = shown(labels[f"com.docker.compose.{key}"])
    options = _mapping(vol.get("options"))
    device = options.get("device")
    if "bind" in str(options.get("o", "")).split(",") and str(device).startswith("/"):
        item["device"] = shown(rooted(str(device), data_root) or os.path.normpath(str(device)))
    return item


def anonymous_item(box: dict, destination: object) -> dict:
    project, service = box.get("project"), box.get("service")
    owner = f"{project}/{service}" if project else _image(box.get("image"))
    target = shown(destination)
    item = {
        "kind": "anonymous",
        "name": fitting(f"anonymous:{shown(owner)}:{target}"),
        "container": shown(str(box.get("name") or "").lstrip("/")),
        "image": shown(box.get("image")),
        "target": target,
    }
    if project:
        item["project"] = shown(project)
    return item


def engine_items(cli: list[str], data_root: str, skipped: list[str]) -> tuple[list[dict], int]:
    """The binds under the data root and the volumes the engine holds, and how many anonymous
    volumes no container uses."""
    ids = run([*cli, "ps", "--all", "--quiet", "--no-trunc"]).split()
    containers = inspected(cli, ids, CONTAINER_FORMAT)
    listed = run([*cli, "volume", "ls", "--quiet"]).split()
    names = [n for n in listed if len(n) <= MAX_NAME]
    skipped += ["volume"] * (len(listed) - len(names))
    volumes = inspected([*cli, "volume"], names, VOLUME_FORMAT)

    anonymous, out = set(), []
    for vol in volumes:
        name, labels = vol.get("name"), _mapping(vol.get("labels"))
        if not isinstance(name, str):
            raise Unread("the container engine answered a volume with no name")
        if "com.docker.volume.anonymous" in labels or _HEX.fullmatch(name):
            anonymous.add(name)
            continue
        try:
            out.append(volume_item(vol, name, labels, data_root))
        except TooLong:
            skipped.append("volume")

    used = set()
    for box in containers:
        mounts = box.get("mounts")
        if not isinstance(mounts, list):
            raise Unread("the container engine answered a container with no mount list")
        for m in mounts:
            m = _mapping(m)
            if m.get("Type") == "bind" and m.get("RW") is not False:
                path = rooted(str(m.get("Source", "")), data_root)
                if path is not None:
                    named_item("bind", path, out, skipped)
            elif m.get("Type") == "volume" and m.get("Name") in anonymous:
                used.add(m["Name"])
                try:
                    out.append(anonymous_item(box, m.get("Destination")))
                except TooLong:
                    skipped.append("anonymous")
    return out, len(anonymous - used)


def held(found: list[dict]) -> tuple[list[dict], int]:
    """Each item once, in order, as many as fit the answer, and how many do not."""
    unique = sorted({json.dumps(i, sort_keys=True) for i in found})
    size, kept = 0, []
    for text in unique:
        size += len(text) + 2
        if len(kept) == MAX_ITEMS or size > MAX_ANSWER_BYTES:
            break
        kept.append(json.loads(text))
    return kept, len(unique) - len(kept)


def gather(data_root: str, docker: str, socket: str, podman: str, mountinfo: str) -> dict:
    found: list[dict] = []
    unread: list[str] = []
    unused = 0
    skipped: list[str] = []
    for part, read in (
        ("folders", lambda: folders(data_root, skipped)),
        ("mount points", lambda: mount_points(data_root, mountinfo, skipped)),
    ):
        try:
            found += read()
        except Unread as exc:
            unread.append(f"{part}: {exc}")
    cli = shutil.which(docker)
    try:
        has_socket = stat.S_ISSOCK(os.stat(socket).st_mode)
    except FileNotFoundError:
        has_socket = False
    except OSError:
        has_socket = True
    try:
        if shutil.which(podman):
            unread.append("container volumes and binds: podman is installed and is not read")
        if cli is not None:
            items, unused = engine_items([cli, "--host", f"unix://{socket}"], data_root, skipped)
            found += items
        elif has_socket:
            raise Unread("there is an engine socket and no docker command")
    except Unread as exc:
        why = str(exc)
        if has_socket and not os.access(socket, os.R_OK | os.W_OK):
            why = "the connection user may not ask the container engine (module_census_volumes_become)"
        unread.append(f"container volumes and binds: {why}")
    kept, left = held(found)
    if skipped:
        unread.append(
            f"{len(skipped)} item(s) with a name over {MAX_NAME} characters are not listed"
        )
    if left:
        unread.append(
            f"{left} item(s) are not listed: one host's answer is held to {MAX_ITEMS} items "
            f"and {MAX_ANSWER_BYTES} bytes"
        )
    return {"found": kept, "unused_anonymous": min(unused, MAX_ITEMS), "unread": unread}


def main() -> None:
    module = AnsibleModule(
        argument_spec={
            "data_root": {"type": "str", "required": True},
            "docker": {"type": "str", "default": "docker"},
            "socket": {"type": "str", "default": "/run/docker.sock"},
            "podman": {"type": "str", "default": "podman"},
            "mountinfo": {"type": "str", "default": "/proc/self/mountinfo"},
        },
        supports_check_mode=True,
    )
    p = module.params
    for key in ("data_root", "socket", "mountinfo"):
        if not p[key].startswith("/") or ".." in p[key].split("/"):
            module.fail_json(msg=f"module_census: {key} is an absolute path")
    answer = gather(
        os.path.normpath(p["data_root"]), p["docker"], p["socket"], p["podman"], p["mountinfo"]
    )
    module.exit_json(changed=False, **answer)


if __name__ == "__main__":
    main()

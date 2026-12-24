# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: assemblyline-configure
#   kind: tool
#   purpose: Inside the file-triage appliance's ui container, create the first account, queue the wanted services that are missing, point the CAPE service at its backend and enable it (or disable it), and report which services are enabled.
#   owner: operator
#   trigger: [role:assemblyline]
#   inputs: the mode and its settings in the environment (HNX_MODE and the others named below), the appliance's datastore
#   outputs: one HNX-<label> line on stdout
#   exit:
#     "0": done
#     "3": the CAPE service is not installed yet and a backend is configured (the role retries)
# Run INSIDE the appliance's ui container (``python3 -`` on stdin; it has the AssemblyLine libraries and
# the datastore settings). Parameters come through the environment; it prints HNX-<label> lines.
#   HNX_MODE=admin    create the first account when the datastore holds none (HNX_ADMIN_USER,
#                     HNX_ADMIN_PASSWORD), the way upstream's own bootstrap does
#   HNX_MODE=password set HNX_ADMIN_USER's password to the value on the first line of stdin, only
#                     when it differs (this mode runs as ``python3 -c``, so stdin is the value's)
#   HNX_MODE=handin   an account that can only hand in files (HNX_HANDIN_USER): its one API key, named
#                     ``folder``, takes the value on the first line of stdin (``python3 -c`` as above);
#                     no password anybody knows, no right to read a result, a file or a setting
#   HNX_MODE=wanted   queue every service of the configured list that is not installed: the updater reads that
#                     list only while the appliance is empty, so a service added later would never come
#   HNX_MODE=cape     HNX_CAPE_BACKEND (json {host, port}) + HNX_CAPE_TOKEN: set the CAPE service's
#                     remote host and enable it; HNX_CAPE_BACKEND empty: set an installed CAPE disabled
#   HNX_MODE=report   print {service: enabled} for the installed services
import json
import os
import sys

from assemblyline.common import forge

ds = forge.get_datastore()
mode = os.environ["HNX_MODE"]

if mode == "admin":
    from assemblyline.common.security import get_password_hash
    from assemblyline.odm.models.user import User
    from assemblyline.odm.models.user_settings import UserSettings

    user = os.environ["HNX_ADMIN_USER"]
    if ds.user.get_if_exists(user):
        print("HNX-ADMIN present")
    else:
        ds.user.save(
            user,
            User(
                {
                    "agrees_with_tos": "NOW",
                    "classification": "RESTRICTED",
                    "name": "Admin user",
                    "password": get_password_hash(os.environ["HNX_ADMIN_PASSWORD"]),
                    "uname": user,
                    "type": ["admin", "user", "signature_importer"],
                }
            ),
        )
        ds.user_settings.save(user, UserSettings())
        print("HNX-ADMIN created")

elif mode == "password":
    from assemblyline.common.security import get_password_hash, verify_password

    user = os.environ["HNX_ADMIN_USER"]
    value = sys.stdin.readline().rstrip("\n")
    account = ds.user.get_if_exists(user, as_obj=False)
    if not value or account is None:
        sys.exit("HNX-PASSWORD nothing to set: no account or no value")
    if verify_password(value, account["password"]):
        print("HNX-PASSWORD unchanged")
    else:
        account["password"] = get_password_hash(value)
        ds.user.save(user, account)
        ds.user.commit()
        print("HNX-PASSWORD changed")

elif mode == "handin":
    import secrets

    from assemblyline.common.security import get_password_hash, verify_password
    from assemblyline.odm.models.apikey import Apikey, get_apikey_id
    from assemblyline.odm.models.user import User

    user = os.environ["HNX_HANDIN_USER"]
    value = sys.stdin.readline().rstrip("\n")
    if len(value) < 32:
        sys.exit("HNX-HANDIN nothing to set: no value, or shorter than 32 characters")
    # what makes it one of these: a person's account of the same name is never taken over
    mark = "Hands in files, reads nothing"
    want = {
        "type": ["custom"],
        "roles": ["apikey_access", "submission_create"],
        "can_impersonate": False,
    }
    account = ds.user.get_if_exists(user, as_obj=False)
    if account is not None and (account["name"] != mark or account["type"] != ["custom"]):
        sys.exit("HNX-HANDIN refused: that account exists and is not one of these")
    if account is not None and not account["is_active"]:
        # switched off by an administrator, perhaps because its key got out: an apply does not undo that
        print("HNX-HANDIN left switched off")
        raise SystemExit(0)
    changed = False
    if account is None or {**account, "roles": sorted(account["roles"])} != {**account, **want}:
        base = account or {
            "agrees_with_tos": "NOW",
            "name": mark,
            "uname": user,
            "submission_quota": 50,
            # the field is required; the value is thrown away, so nobody can sign in with it
            "password": get_password_hash(secrets.token_urlsafe(48)),
        }
        ds.user.save(user, User({**base, **want}))
        ds.user.commit()
        changed = True
    key_id = get_apikey_id("folder", user)
    key = ds.apikey.get_if_exists(key_id, as_obj=False)
    if (
        key is None
        or key["roles"] != ["submission_create"]
        or key["acl"] != ["C"]
        or key.get("expiry_ts")
        or not verify_password(value, key["password"])
    ):
        ds.apikey.save(
            key_id,
            Apikey(
                {
                    "acl": ["C"],
                    "roles": ["submission_create"],
                    "password": get_password_hash(value),
                    "uname": user,
                    "key_name": "folder",
                }
            ),
        )
        ds.apikey.commit()
        changed = True
    print("HNX-HANDIN " + ("changed" if changed else "unchanged"))

elif mode == "wanted":
    from assemblyline.remote.datatypes import get_client
    from assemblyline.remote.datatypes.hash import Hash

    conf = forge.get_config()
    installed = set(ds.service_delta.keys())
    missing = [s for s in conf.core.updater.auto_install if s.name not in installed]
    if not installed or not missing:
        # an empty appliance is the updater's own job
        print("HNX-WANTED nothing to queue")
    else:
        redis = conf.core.redis.persistent
        queue = Hash("container-install", get_client(redis.host, redis.port, False))
        for s in missing:
            queue.add(s.name, {"image": s.image})
        print("HNX-WANTED queued " + " ".join(sorted(s.name for s in missing)))

elif mode == "cape":
    delta = ds.service_delta.get_if_exists("CAPE", as_obj=False)
    backend = os.environ.get("HNX_CAPE_BACKEND", "")
    if delta is None:
        # not installed yet: with no backend that is the wanted state, with one the updater must finish first
        print("HNX-CAPE absent" if not backend else "HNX-CAPE not-installed")
        raise SystemExit(0 if not backend else 3)
    config = dict(delta.get("config") or {})
    if backend:
        be = json.loads(backend)
        config["remote_host_details"] = {
            "hosts": [
                {
                    "ip": be["host"],
                    "port": int(be["port"]),
                    "token": os.environ["HNX_CAPE_TOKEN"],
                    "internet_connected": False,
                    "inetsim_connected": False,
                }
            ]
        }
        images = list(be.get("images") or [])
        if images:
            # the service sends a file to a machine whose name holds one of these and asks CAPE for that tag
            config["allowed_images"] = images
            config["auto_architecture"] = {
                "win": {"x64": images, "x86": []},
                "ub": {"x64": [], "x86": []},
            }
        want = True
        # one copy of the service for each analysis machine: a further copy only waits for a machine, and its file
        # is given up at the service's time limit (800 s, about three analyses). What no copy takes waits in the queue
        copies = max(1, len(images))
    else:
        want = False
        copies = delta.get("licence_count")
    if (
        delta.get("enabled") == want
        and delta.get("config") == config
        and delta.get("licence_count") == copies
    ):
        print("HNX-CAPE unchanged %s" % ("enabled" if want else "disabled"))
    else:
        delta["config"] = config
        delta["enabled"] = want
        if copies is not None:
            delta["licence_count"] = copies
        ds.service_delta.save("CAPE", ds.service_delta.model_class(delta))
        # what the UI sends after a change: the scaler restarts the service, which reads its settings only at start
        from assemblyline.odm.messages.changes import Operation
        from assemblyline.remote.datatypes.events import EventSender

        redis = forge.get_config().core.redis.nonpersistent
        EventSender("changes.services", host=redis.host, port=redis.port).send(
            "CAPE", {"operation": Operation.Modified, "name": "CAPE"}
        )
        print("HNX-CAPE %s" % ("enabled" if want else "disabled"))

elif mode == "report":
    # the merged view: a service's delta holds only what was changed, so often neither its name nor its state
    rows = {
        d["name"]: bool(d.get("enabled")) for d in ds.list_all_services(as_obj=False, full=False)
    }
    print("HNX-SERVICES " + json.dumps(rows, sort_keys=True))

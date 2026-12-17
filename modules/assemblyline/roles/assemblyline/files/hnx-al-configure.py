# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: assemblyline-configure
#   kind: tool
#   purpose: Inside the file-triage appliance's ui container, create the first account, point the CAPE service at its backend and enable it (or disable it), and report which services are enabled.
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
#   HNX_MODE=cape     HNX_CAPE_BACKEND (json {host, port}) + HNX_CAPE_TOKEN: set the CAPE service's
#                     remote host and enable it; HNX_CAPE_BACKEND empty: set an installed CAPE disabled
#   HNX_MODE=report   print {service: enabled} for the installed services
import json
import os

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
        want = True
    else:
        want = False
    if delta.get("enabled") == want and delta.get("config") == config:
        print("HNX-CAPE unchanged %s" % ("enabled" if want else "disabled"))
    else:
        delta["config"] = config
        delta["enabled"] = want
        ds.service_delta.save("CAPE", ds.service_delta.model_class(delta))
        print("HNX-CAPE %s" % ("enabled" if want else "disabled"))

elif mode == "report":
    # the merged view: a service's delta holds only what was changed, so often neither its name nor its state
    rows = {
        d["name"]: bool(d.get("enabled")) for d in ds.list_all_services(as_obj=False, full=False)
    }
    print("HNX-SERVICES " + json.dumps(rows, sort_keys=True))

# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: lab-init
#   kind: job
#   purpose: Initialise the lab object store and Iceberg catalog once (idempotent).
#   owner: lab-in-a-box
#   trigger: [compose:lab-in-a-box/lab-init]
#   inputs: endpoints and the fake credentials from the environment
#   outputs: a bucket, a key and a warehouse; progress lines on stdout
#   exit:
#     "0": ready
#     "1": a step failed or a variable is missing
"""One-shot initialiser for the lab-in-a-box stack (stdlib only, idempotent).

1. object store (Garage admin API v2): assign the single-node layout, import the fixed fake
   access key (allowed to create buckets, for the conformance suite) and delete every other key,
   create the bucket and
   grant the key on it;
2. catalog: bootstrap the Iceberg REST catalog and create the warehouse that points at that
   bucket.

All endpoints and credentials come from the environment (see ``.env.example``); there are no
defaults, so a missing variable fails loudly.  Safe to run again: every step checks first.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise SystemExit(f"lab_init: environment variable {name} is required")
    return value


def call(
    method: str, url: str, body: Any = None, headers: dict[str, str] | None = None
) -> tuple[int, Any]:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, raw.decode(errors="replace")


def wait_for(url: str, headers: dict[str, str] | None = None, tries: int = 60) -> None:
    for _ in range(tries):
        try:
            status, _ = call("GET", url, headers=headers)
            if status < 500:
                return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(2)
    raise SystemExit(f"lab_init: {url} never became reachable")


def init_object_store(admin: str, token: str, access: str, secret: str, bucket: str) -> None:
    """Garage admin API v2 (Garage >= 2.0): every call is ``/v2/<OperationName>``, as listed in
    Garage's ``doc/api/garage-admin-v2.json``."""
    auth = {"Authorization": f"Bearer {token}"}
    wait_for(f"{admin}/v2/GetClusterStatus", auth)
    code, info = call("GET", f"{admin}/v2/GetNodeInfo?node=self", headers=auth)
    if code != 200 or not isinstance(info, dict) or len(info.get("success") or {}) != 1:
        raise SystemExit(f"lab_init: node info failed: {code} {info}")
    node = next(iter(info["success"].values()))["nodeId"]
    code, layout = call("GET", f"{admin}/v2/GetClusterLayout", headers=auth)
    if code != 200 or not isinstance(layout, dict):
        raise SystemExit(f"lab_init: layout read failed: {code} {layout}")
    if not layout.get("roles"):
        role = {"id": node, "zone": "lab", "capacity": 1_000_000_000, "tags": []}
        code, out = call("POST", f"{admin}/v2/UpdateClusterLayout", {"roles": [role]}, auth)
        if code >= 300:
            raise SystemExit(f"lab_init: layout stage failed: {code} {out}")
        code, out = call(
            "POST", f"{admin}/v2/ApplyClusterLayout", {"version": layout["version"] + 1}, auth
        )
        if code >= 300:
            raise SystemExit(f"lab_init: layout apply failed: {code} {out}")
    # The key is imported once and never re-imported: Garage v2 refuses ImportKey for an id it
    # has ever held (409 KeyAlreadyExists, even once deleted).  So a changed LAB_S3_SECRET_KEY
    # does not reach a kept volume; rotating it needs `docker compose down -v` (a fresh store).
    key = urllib.parse.quote(access, safe="")
    code, out = call("GET", f"{admin}/v2/GetKeyInfo?id={key}", headers=auth)
    if code not in (200, 404):
        raise SystemExit(f"lab_init: key lookup failed: {code} {out}")
    if code == 404:
        code, out = call(
            "POST",
            f"{admin}/v2/ImportKey",
            {"accessKeyId": access, "secretAccessKey": secret, "name": "lab-fake-key"},
            auth,
        )
        if code >= 300:
            raise SystemExit(f"lab_init: key import failed: {code} {out}")
    # no other key survives: a kept volume may still hold the key of an earlier run (the public
    # .env.example placeholder, say) with full rights on the bucket
    code, listing = call("GET", f"{admin}/v2/ListKeys", headers=auth)
    if code != 200 or not isinstance(listing, list):
        raise SystemExit(f"lab_init: key listing failed: {code} {listing}")
    for item in listing:
        other = item.get("id") if isinstance(item, dict) else None
        if not other or other == access:
            continue
        code, out = call(
            "POST", f"{admin}/v2/DeleteKey?id={urllib.parse.quote(other, safe='')}", headers=auth
        )
        if code >= 300:
            raise SystemExit(f"lab_init: removing the stale key {other} failed: {code} {out}")
    # the object-store conformance suite creates its own buckets through the S3 API
    code, out = call(
        "POST", f"{admin}/v2/UpdateKey?id={key}", {"allow": {"createBucket": True}}, auth
    )
    if code >= 300:
        raise SystemExit(f"lab_init: key permission update failed: {code} {out}")
    alias = urllib.parse.quote(bucket, safe="")
    code, info = call("GET", f"{admin}/v2/GetBucketInfo?globalAlias={alias}", headers=auth)
    if code == 404:
        code, info = call("POST", f"{admin}/v2/CreateBucket", {"globalAlias": bucket}, auth)
    if code >= 300:
        raise SystemExit(f"lab_init: bucket lookup or create failed: {code} {info}")
    grant = {
        "bucketId": info["id"],
        "accessKeyId": access,
        "permissions": {"read": True, "write": True, "owner": True},
    }
    code, out = call("POST", f"{admin}/v2/AllowBucketKey", grant, auth)
    if code >= 300:
        raise SystemExit(f"lab_init: bucket allow failed: {code} {out}")
    print("lab_init: object store ready", flush=True)


def init_catalog(base: str, warehouse: str, s3: dict[str, Any]) -> None:
    wait_for(f"{base}/health")
    _, info = call("GET", f"{base}/management/v1/info")
    if isinstance(info, dict) and not info.get("bootstrapped"):
        code, out = call("POST", f"{base}/management/v1/bootstrap", {"accept-terms-of-use": True})
        if code >= 300:
            raise SystemExit(f"lab_init: catalog bootstrap failed: {code} {out}")
    _, listing = call("GET", f"{base}/management/v1/warehouse")
    names = [w.get("name") for w in (listing or {}).get("warehouses", [])]
    if warehouse not in names:
        # How a catalog client reaches the table files.  Lakekeeper >= 0.11 vends a temporary
        # credential by default to a client that sends no X-Iceberg-Access-Delegation header,
        # where it can.  Both modes are stated, not left to defaults: with STS off and an
        # access-key credential no credential is vended, so clients get remote signing (as on
        # 0.9) or nothing.  Trino sets vended-credentials-enabled=false and reads the object
        # store with its own keys (config/trino/catalog/iceberg.properties).
        doc = {
            "warehouse-name": warehouse,
            "storage-profile": {
                "type": "s3",
                "bucket": s3["bucket"],
                "key-prefix": "warehouse",
                "region": s3["region"],
                "endpoint": s3["endpoint"],
                "path-style-access": True,
                "flavor": "s3-compat",
                "sts-enabled": False,
                "remote-signing-enabled": True,
            },
            "storage-credential": {
                "type": "s3",
                "credential-type": "access-key",
                "aws-access-key-id": s3["access"],
                "aws-secret-access-key": s3["secret"],
            },
        }
        code, out = call("POST", f"{base}/management/v1/warehouse", doc)
        if code >= 300:
            raise SystemExit(f"lab_init: warehouse create failed: {code} {out}")
    print("lab_init: catalog ready", flush=True)


def main() -> int:
    access, secret = env("LAB_S3_ACCESS_KEY"), env("LAB_S3_SECRET_KEY")
    bucket = env("LAB_S3_BUCKET")
    init_object_store(
        env("LAB_OBJECT_STORE_ADMIN_URL"),
        env("LAB_OBJECT_STORE_ADMIN_TOKEN"),
        access,
        secret,
        bucket,
    )
    init_catalog(
        env("LAB_CATALOG_URL"),
        env("LAB_WAREHOUSE"),
        {
            "bucket": bucket,
            "region": env("LAB_S3_REGION"),
            "endpoint": env("LAB_S3_URL"),
            "access": access,
            "secret": secret,
        },
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

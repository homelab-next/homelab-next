#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: pin-freshness
#   kind: tool
#   purpose: Report the version pins dependabot cannot parse against their upstream's newest release past the 14-day cooldown.
#   owner: maintainers
#   trigger: [ci:pin-freshness/report, manual, script:end-of-life]
#   inputs: the tree (role defaults, the public modules' role defaults, workflow env, the Terraform provider block, the Makefile); upstream release lists over HTTPS (report only)
#   outputs: inventory - the pins found, as JSON; report - a Markdown report for the tracking issue, and with --json the same as data
#   exit:
#     "0": inventory listed, or report written (pins that are behind are reported, never a failure)
#     "1": inventory --check found a pin with no upstream source, or a source with no pin
#     "2": usage error, an unreadable tree or an unwritable --out file
"""Which pins are behind upstream, for the ones dependabot cannot see.

    python tools/pin_freshness.py inventory [--check]
    python tools/pin_freshness.py report [--out FILE] [--json FILE] [--cooldown-days 14] [--now ISO]

Dependabot updates actions, the hashed constraints, compose images, Dockerfiles and pre-commit
hooks.  It cannot parse these, so they drift unseen:

* an Ansible role's ``*_version`` and ``*_image`` defaults (``ansible/roles/*/defaults/main.yml``
  and a public module's ``modules/*/roles/*/defaults/main.yml``), including an empty version that
  installs whatever the vendor repository serves;
* a workflow's ``*_VERSION`` env (``.github/workflows/*.yml``), usually beside the checksum that
  must move with it (``*_SHA256``, ``*_SHA512``, ``*_SUM_SHA256``), and ``GO_VERSION``;
* the Terraform provider constraint the compute generator writes;
* uv, which ``make constraints`` runs at whatever version is installed.

``inventory`` finds them offline; ``--check`` fails when one has no upstream in :data:`SOURCES`
(or a source names a pin that is gone), so a new pin is never silently unwatched.  ``report``
asks each upstream for its releases and, honouring the same cooldown as dependabot and ``make
constraints`` (a release younger than 14 days is held back, and listed as such), writes one
Markdown report: for each pin the newest release on its own line (same major.minor) and the
newest overall.  Being behind is reported, never an exit status: the scheduled workflow puts the
report in one tracking issue, and an upstream release never turns a pull request red.  A source
that cannot be read is reported as not checked.  ``--json`` also writes the report as data
(``schemas/platform/pin_freshness.schema.json``: when it was made and one row for each pin), which
the end-of-life check reads.

The GitHub token (``GH_TOKEN`` or ``GITHUB_TOKEN``) is sent to the GitHub API only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MARKER = "<!-- hnx:pin-freshness -->"
COOLDOWN_DAYS = 14
GITHUB_HOST = "api.github.com"
GITHUB_API = f"https://{GITHUB_HOST}"
PYPI = "https://pypi.org/pypi"
GO_PROXY = "https://proxy.golang.org"
TIMEOUT = 30
MAX_BYTES = 20 * 1024 * 1024  # the largest answer read; the PyPI JSON of a big project is ~5 MB
MAX_ERROR = 200  # characters of an upstream error shown in the issue

# Where each pin's releases are published: ("github", "owner/repo") for GitHub releases,
# ("pypi", "name"), ("go-toolchain", "") or ("none", "why it is not compared").
SOURCES: dict[str, tuple[str, str]] = {
    "ci:GO_VERSION": ("go-toolchain", ""),
    "ci:ACTIONLINT_VERSION": ("github", "rhysd/actionlint"),
    "ci:NATS_SERVER_VERSION": ("github", "nats-io/nats-server"),
    "ci:ZIZMOR_VERSION": ("pypi", "zizmor"),
    "ci:CADDY_VERSION": ("github", "caddyserver/caddy"),
    "ci:GITLEAKS_VERSION": ("github", "gitleaks/gitleaks"),
    "role:docker_engine/docker_engine_version": (
        "none",
        "moby/moby tags engine releases docker-vX.Y.Z, which the github source does not parse: "
        "compare with its releases page by hand",
    ),
    "role:prowler/prowler_version": ("pypi", "prowler"),
    "role:caldera/caldera_version": ("github", "apache/caldera"),
    "role:stratus/stratus_version": ("github", "DataDog/stratus-red-team"),
    "role:ghidra/ghidra_version": (
        "none",
        "releases are tagged Ghidra_X.Y_build, which the github source does not parse: compare "
        "with the releases page of NationalSecurityAgency/ghidra by hand",
    ),
    "role:assemblyline/assemblyline_core_image": (
        "none",
        "the file-triage appliance's release tags read x.y.z.stableN, which the github source does not parse: "
        "compare with the project's releases page (github.com/CybercentreCanada/assemblyline-docker-compose, .env) by hand",
    ),
    "role:assemblyline/assemblyline_rust_image": (
        "none",
        "one of the five images of the file-triage appliance's release: moves with assemblyline_core_image",
    ),
    "role:assemblyline/assemblyline_ui_image": (
        "none",
        "one of the five images of the file-triage appliance's release: moves with assemblyline_core_image",
    ),
    "role:assemblyline/assemblyline_socketio_image": (
        "none",
        "one of the five images of the file-triage appliance's release: moves with assemblyline_core_image",
    ),
    "role:assemblyline/assemblyline_frontend_image": (
        "none",
        "one of the five images of the file-triage appliance's release: moves with assemblyline_core_image",
    ),
    "role:assemblyline/assemblyline_elasticsearch_image": (
        "none",
        "the datastore image upstream's compose pins (docker.elastic.co): follow upstream's compose file by hand, "
        "a patch version only (the appliance's own release decides a minor one)",
    ),
    "role:assemblyline/assemblyline_redis_image": (
        "none",
        "the Docker official image (docker.io/library/redis): compare its tags with the Redis release page by hand, "
        "within the pinned major version",
    ),
    "role:assemblyline/assemblyline_nginx_image": (
        "none",
        "the appliance's TLS front (docker.io/cccs/nginx-ssl-frontend), published by its project under a moving tag only: "
        "re-read the digest from the registry by hand and bump the label with it",
    ),
    "role:raptor/raptor_version": ("github", "gadievron/raptor"),
    "role:raptor/raptor_semgrep_version": ("pypi", "semgrep"),
    "role:raptor/raptor_gosec_version": ("github", "securego/gosec"),
    "role:raptor/raptor_codeql_version": ("github", "github/codeql-cli-binaries"),
    "role:raptor/raptor_snyk_version": ("github", "snyk/cli"),
    "role:caddy/caddy_image": ("github", "caddyserver/caddy"),
    "role:caddy/caddy_lego_version": ("github", "go-acme/lego"),
    "role:caddy_auth_proxy/caddy_auth_proxy_image": ("github", "oauth2-proxy/oauth2-proxy"),
    "role:docker_engine/docker_engine_containerd_version": ("github", "containerd/containerd"),
    "role:docker_engine/docker_engine_buildx_version": ("github", "docker/buildx"),
    "role:docker_engine/docker_engine_compose_version": ("github", "docker/compose"),
    "role:nvidia_container_toolkit/nvidia_container_toolkit_version": (
        "github",
        "NVIDIA/nvidia-container-toolkit",
    ),
    "role:events_bus/events_bus_version": ("github", "nats-io/nats-server"),
    "role:zeek/zeek_base_image": ("github", "zeek/zeek"),
    "role:suricata/suricata_package_version": (
        "none",
        "an OS package version (Debian security updates move the +debNuN suffix): compare with the "
        "distribution's package tracker by hand; the upstream project is OISF/suricata",
    ),
    "role:example_service/example_service_version": ("none", "a fictitious example package"),
    "role:publishing_gate/publishing_gate_wrangler_version": (
        "none",
        "an npm package (wrangler) pinned by its lockfile's sha256, released from cloudflare/workers-sdk "
        "as wrangler@X.Y.Z tags the github source does not parse: compare with the npm registry by hand, "
        "and move only to a release at least 14 days old (playbooks/upgrade.yml)",
    ),
    "role:publishing_gate/publishing_gate_target_wrangler_version": (
        "none",
        "the upgrade hook's target: empty unless an upgrade is under way, never a standing pin",
    ),
    "role:garage/garage_image": (
        "none",
        "Garage is released from git.deuxfleurs.fr (no GitHub release feed): compare its tags "
        "(docker.io/dxflrs/garage) with the project's release page by hand, within the pinned major version",
    ),
    "role:vector/vector_image": (
        "none",
        "the aggregator's image is released from vectordotdev/vector with -debian tags the GitHub "
        "release parse does not read: compare its tags with the project's release page by hand, "
        "and move only to a release at least 14 days old (playbooks/upgrade.yml)",
    ),
    "role:openwebui/openwebui_concierge_image": (
        "none",
        "the Docker official python image (docker.io/library/python), the same pin as the repository's "
        "own container images: compare its tags with the release page by hand, within the pinned minor version",
    ),
    "role:vector/vector_sidecar_image": (
        "none",
        "the Docker official python image (docker.io/library/python), the same pin as the repository's "
        "own container images: compare its tags with the release page by hand, within the pinned minor version",
    ),
    "role:iceberg_rest/iceberg_rest_image": (
        "none",
        "a build of the Apache Iceberg main branch the project published only as :latest (pinned by "
        "digest to the build the old lake runs): compare with the project's release tags by hand, and "
        "move only with a catalog-file backup in hand",
    ),
    "role:documents/documents_image": ("github", "paperless-ngx/paperless-ngx"),
    "role:documents/documents_broker_image": (
        "none",
        "the Docker official image (docker.io/library/redis): compare its tags with the Redis "
        "release page by hand, within the pinned major version (the broker holds only queued tasks)",
    ),
    "role:freshrss/freshrss_image": ("github", "FreshRSS/FreshRSS"),
    "role:research/research_image": ("github", "LearningCircuit/local-deep-research"),
    "role:gitea/gitea_image": ("github", "go-gitea/gitea"),
    "role:update_relay/update_relay_image": (
        "none",
        "the Canonical-maintained squid image (docker.io/ubuntu/squid, tag <squid version>-<ubuntu release>_<channel>), "
        "rebuilt for security fixes: compare its tags on the registry by hand and keep the stable channel",
    ),
    "role:searxng/searxng_image": (
        "none",
        "the project publishes dated container builds (docker.io/searxng/searxng, tag <year>.<month>.<day>-<commit>) "
        "and no releases: compare its tags with the project's commit log by hand, a build at least 14 days old",
    ),
    "role:synapse_cortex/synapse_cortex_image": ("github", "vertexproject/synapse"),
    "role:intelowl/intelowl_image": ("github", "intelowlproject/IntelOwl"),
    "role:intelowl/intelowl_nginx_image": ("github", "intelowlproject/IntelOwl"),
    "role:intelowl/intelowl_postgres_image": (
        "none",
        "the Docker official image (docker.io/library/postgres): compare its tags with the PostgreSQL "
        "release page by hand, a minor version only (a major one is a dump and a restore)",
    ),
    "role:intelowl/intelowl_redis_image": (
        "none",
        "the Docker official image (docker.io/library/redis): compare its tags with the Redis release "
        "page by hand, within the pinned major version (the broker holds queued tasks only)",
    ),
    "role:keycloak/keycloak_image": ("github", "keycloak/keycloak"),
    "role:keycloak/keycloak_postgres_image": (
        "none",
        "the Docker official image (docker.io/library/postgres): compare its tags with the "
        "PostgreSQL release page by hand, within the pinned major version",
    ),
    "role:lakekeeper/lakekeeper_image": ("github", "lakekeeper/lakekeeper"),
    "role:lakekeeper/lakekeeper_postgres_image": (
        "none",
        "the Docker official image (docker.io/library/postgres): compare its tags with the "
        "PostgreSQL release page by hand, within the pinned major version",
    ),
    "role:lakekeeper/lakekeeper_tls_image": (
        "none",
        "the unprivileged nginx image (docker.io/nginxinc/nginx-unprivileged), the same pin as "
        "vulnerability_scanner_nginx_image: move the two together",
    ),
    "role:media/media_image": ("github", "jellyfin/jellyfin"),
    "role:velociraptor_server/velociraptor_server_image": ("github", "Velocidex/velociraptor"),
    "role:velociraptor_client/velociraptor_client_version": ("github", "Velocidex/velociraptor"),
    "role:misp/misp_core_image": ("github", "MISP/MISP"),
    "role:misp/misp_nginx_image": ("github", "MISP/MISP"),
    "role:misp/misp_modules_image": ("github", "MISP/misp-modules"),
    "role:misp/misp_db_image": (
        "none",
        "the Docker official image (docker.io/library/mariadb): compare its tags with the MariaDB "
        "release page by hand, within the pinned 10.11 series (the series the dump was taken on)",
    ),
    "role:misp/misp_redis_image": (
        "none",
        "the Valkey project's image (docker.io/valkey/valkey): compare its tags with the Valkey "
        "release page by hand, within the pinned 7.2 series (the cache holds nothing that must survive)",
    ),
    "role:media_automation/media_automation_gluetun_image": ("github", "qdm12/gluetun"),
    "role:media_automation/media_automation_qbittorrent_image": (
        "none",
        "an image (modules/media-automation) whose build tag (upstream version plus a -lsNNN build counter) the github source does not parse: compare with qbittorrent/qBittorrent's releases by hand",
    ),
    "role:media_automation/media_automation_nzbget_image": (
        "none",
        "an image (modules/media-automation) whose build tag (upstream version plus a -lsNNN build counter) the github source does not parse: compare with nzbgetcom/nzbget's releases by hand",
    ),
    "role:media_automation/media_automation_prowlarr_image": (
        "none",
        "an image (modules/media-automation) whose build tag (upstream version plus a -lsNNN build counter) the github source does not parse: compare with Prowlarr/Prowlarr's releases by hand",
    ),
    "role:media_automation/media_automation_flaresolverr_image": (
        "github",
        "FlareSolverr/FlareSolverr",
    ),
    "role:media_automation/media_automation_sonarr_image": (
        "none",
        "an image (modules/media-automation) whose build tag (upstream version plus a -lsNNN build counter) the github source does not parse: compare with Sonarr/Sonarr's releases by hand",
    ),
    "role:media_automation/media_automation_radarr_image": (
        "none",
        "an image (modules/media-automation) whose build tag (upstream version plus a -lsNNN build counter) the github source does not parse: compare with Radarr/Radarr's releases by hand",
    ),
    "role:media_automation/media_automation_lidarr_image": (
        "none",
        "an image (modules/media-automation) whose build tag (upstream version plus a -lsNNN build counter) the github source does not parse: compare with Lidarr/Lidarr's releases by hand",
    ),
    "role:media_automation/media_automation_seerr_image": ("github", "seerr-team/seerr"),
    "role:media_automation/media_automation_tdarr_image": ("github", "HaveAGitGat/Tdarr"),
    "role:nifi/nifi_image": ("github", "apache/nifi"),
    "role:ntfy/ntfy_image": ("github", "binwiederhier/ntfy"),
    "role:technitium/technitium_image": ("github", "TechnitiumSoftware/DnsServer"),
    "role:llamacpp/llamacpp_image": (
        "none",
        "ggml-org/llama.cpp tags builds bNNNNN, which the github source does not parse, and only "
        "some builds have an image: compare with the server-<backend>-bNNNNN tags of "
        "ghcr.io/ggml-org/llama.cpp by hand",
    ),
    "role:strata/strata_image": (
        "none",
        "the lab's own build of a Niko1221/Strata release (modules/strata/image): there is no registry "
        "tag to age, the pin is the manifest digest the operator built; compare the release with "
        "Niko1221/Strata's releases by hand",
    ),
    "role:dfir_iris/dfir_iris_app_image": ("github", "dfir-iris/iris-web"),
    "role:dfir_iris/dfir_iris_db_image": ("github", "dfir-iris/iris-web"),
    "role:dfir_iris/dfir_iris_nginx_image": ("github", "dfir-iris/iris-web"),
    "role:dfir_iris/dfir_iris_broker_image": (
        "none",
        "the Docker official image (docker.io/library/rabbitmq): the same pin as the stackstorm "
        "module's (one image, one pin: tools/tests/test_pin_consistency.py), so move both together; "
        "compare its tags with the RabbitMQ release notes by hand",
    ),
    "role:wazuh/wazuh_manager_image": ("github", "wazuh/wazuh"),
    "role:wazuh/wazuh_indexer_image": ("github", "wazuh/wazuh"),
    "role:wazuh/wazuh_dashboard_image": ("github", "wazuh/wazuh"),
    "role:openproject/openproject_image": ("github", "opf/openproject"),
    "role:openproject/openproject_postgres_image": (
        "none",
        "the Docker official image (docker.io/library/postgres): compare its tags with the "
        "PostgreSQL release page by hand, within the pinned major version",
    ),
    "role:openproject/openproject_cache_image": (
        "none",
        "the Docker official image (docker.io/library/memcached): compare its tags with the "
        "memcached release notes by hand",
    ),
    "role:prometheus/prometheus_image": ("github", "prometheus/prometheus"),
    "role:prometheus/prometheus_blackbox_image": ("github", "prometheus/blackbox_exporter"),
    "role:prometheus/prometheus_snmp_image": ("github", "prometheus/snmp_exporter"),
    "role:stackstorm/stackstorm_mongo_image": (
        "none",
        "the Docker official image (docker.io/library/mongo), held on the 7.0 line (the newest the "
        "pinned StackStorm release names): compare its 7.0 tags by hand, and the passing 5.0 and 6.0 "
        "tags in vars/main.yml",
    ),
    "role:stackstorm/stackstorm_rabbitmq_image": (
        "none",
        "the Docker official image (docker.io/library/rabbitmq), within the pinned minor line",
    ),
    "role:stackstorm/stackstorm_redis_image": (
        "none",
        "the Docker official image (docker.io/library/redis), within the pinned minor line",
    ),
    "role:stackstorm/stackstorm_python_provisioner_image": ("github", "astral-sh/uv"),
    "role:stackstorm/stackstorm_python_version": (
        "none",
        "the CPython 3.11 patch the one-shot provisioner downloads: compare with the 3.11 "
        "release page by hand",
    ),
    "role:open_webui/open_webui_image": ("github", "open-webui/open-webui"),
    "role:openwebui/openwebui_image": ("github", "open-webui/open-webui"),
    "role:openbao/openbao_version": ("github", "openbao/openbao"),
    "role:openbao/openbao_lego_version": ("github", "go-acme/lego"),
    "role:tailscale_node/tailscale_node_version": ("github", "tailscale/tailscale"),
    "role:tunnel/tunnel_image": ("github", "cloudflare/cloudflared"),
    "role:trino/trino_image": ("github", "trinodb/trino"),
    "role:trivy/trivy_version": ("github", "aquasecurity/trivy"),
    "role:vllm_server/vllm_server_version": ("pypi", "vllm"),
    "role:wazuh_agent/wazuh_agent_version": ("github", "wazuh/wazuh"),
    "terraform:bpg/proxmox": ("github", "bpg/terraform-provider-proxmox"),
    "tool:uv": ("pypi", "uv"),
    "role:vulnerability_scanner/vulnerability_scanner_gvmd_image": (
        "none",
        "a Greenbone Community Edition image pinned by digest from its stable channel tag (registry.community.greenbone.net has no release feed the sources parse): compare with the community containers release notes by hand and move the tag and digest together",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_gsad_image": (
        "none",
        "a Greenbone Community Edition image pinned by digest from its stable channel tag (registry.community.greenbone.net has no release feed the sources parse): compare with the community containers release notes by hand and move the tag and digest together",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_gsa_image": (
        "none",
        "a Greenbone Community Edition image pinned by digest from its stable channel tag (registry.community.greenbone.net has no release feed the sources parse): compare with the community containers release notes by hand and move the tag and digest together",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_pg_image": (
        "none",
        "a Greenbone Community Edition image pinned by digest from its stable channel tag (registry.community.greenbone.net has no release feed the sources parse): compare with the community containers release notes by hand and move the tag and digest together",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_pg_migrator_image": (
        "none",
        "a Greenbone Community Edition image pinned by digest from its stable channel tag (registry.community.greenbone.net has no release feed the sources parse): compare with the community containers release notes by hand and move the tag and digest together",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_ospd_image": (
        "none",
        "a Greenbone Community Edition image pinned by digest from its stable channel tag (registry.community.greenbone.net has no release feed the sources parse): compare with the community containers release notes by hand and move the tag and digest together",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_scanner_image": (
        "none",
        "a Greenbone Community Edition image pinned by digest from its stable channel tag (registry.community.greenbone.net has no release feed the sources parse): compare with the community containers release notes by hand and move the tag and digest together",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_redis_image": (
        "none",
        "a Greenbone Community Edition image pinned by digest from its stable channel tag (registry.community.greenbone.net has no release feed the sources parse): compare with the community containers release notes by hand and move the tag and digest together",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_gpg_image": (
        "none",
        "a Greenbone Community Edition image pinned by digest from its stable channel tag (registry.community.greenbone.net has no release feed the sources parse): compare with the community containers release notes by hand and move the tag and digest together",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_tools_image": (
        "none",
        "a Greenbone Community Edition image pinned by digest from its stable channel tag (registry.community.greenbone.net has no release feed the sources parse): compare with the community containers release notes by hand and move the tag and digest together",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_nginx_image": (
        "none",
        "a Greenbone Community Edition image pinned by digest from its stable channel tag (registry.community.greenbone.net has no release feed the sources parse): compare with the community containers release notes by hand and move the tag and digest together",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_vt_image": (
        "none",
        "a feed-data image (the baseline the first start imports): the weekly feeds job pulls the channel tag, so the digest is only a starting point and has no release to compare",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_notus_image": (
        "none",
        "a feed-data image (the baseline the first start imports): the weekly feeds job pulls the channel tag, so the digest is only a starting point and has no release to compare",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_scap_image": (
        "none",
        "a feed-data image (the baseline the first start imports): the weekly feeds job pulls the channel tag, so the digest is only a starting point and has no release to compare",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_cert_bund_image": (
        "none",
        "a feed-data image (the baseline the first start imports): the weekly feeds job pulls the channel tag, so the digest is only a starting point and has no release to compare",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_dfn_cert_image": (
        "none",
        "a feed-data image (the baseline the first start imports): the weekly feeds job pulls the channel tag, so the digest is only a starting point and has no release to compare",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_objects_image": (
        "none",
        "a feed-data image (the baseline the first start imports): the weekly feeds job pulls the channel tag, so the digest is only a starting point and has no release to compare",
    ),
    "role:vulnerability_scanner/vulnerability_scanner_report_formats_image": (
        "none",
        "a feed-data image (the baseline the first start imports): the weekly feeds job pulls the channel tag, so the digest is only a starting point and has no release to compare",
    ),
}

# A note shown beside a pin in the report: what else moves with it.
NOTES: dict[str, str] = {
    "ci:NATS_SERVER_VERSION": "moves with the lab-in-a-box NATS image (dependabot raises that one)",
    "ci:CADDY_VERSION": "the example registries' `impl: caddy` version moves with it",
    "ci:ZIZMOR_VERSION": "docs/private-overlay.md names it",
    "role:wazuh_agent/wazuh_agent_version": "never newer than the manager it reports to",
    "role:docker_engine/docker_engine_version": "docker-ce and docker-ce-cli move with it",
    "role:nvidia_container_toolkit/nvidia_container_toolkit_version": (
        "the four packages move together; the vendor's and the CUDA repository serve the same versions"
    ),
    "role:open_webui/open_webui_image": "an image: bump the tag and its digest together",
    "role:openwebui/openwebui_image": (
        "an image (modules/openwebui): bump the tag and its digest together, in this role's default "
        "and the core open_webui role's (a test holds them equal), with product.version in "
        "modules/openwebui/module.yml and the lab registry's version; the upgrade playbook exports "
        "the data directory first (the database migrates forward on the first start)"
    ),
    "role:caddy/caddy_image": (
        "an image (modules/caddy): bump the tag and its digest together, with product.version in "
        "modules/caddy/module.yml, the lab registry's version and the CI CADDY_VERSION/CADDY_SHA512"
    ),
    "role:raptor/raptor_gosec_version": "moves with raptor_gosec_sha256, from the release's checksums file",
    "role:raptor/raptor_codeql_version": "moves with raptor_codeql_sha256, the codeql-bundle release's checksum file",
    "role:raptor/raptor_snyk_version": "moves with raptor_snyk_sha256, from static.snyk.io's snyk-linux.sha256",
    "role:trivy/trivy_version": (
        "moves with trivy_checksums_release and trivy_checksums (x86_64 and aarch64), taken from the "
        "release's trivy_<version>_checksums.txt"
    ),
    "role:caddy/caddy_lego_version": (
        "moves with caddy_lego_checksums and caddy_lego_checksums_release, and with role openbao's "
        "lego pin (tools/tests/test_pin_consistency.py holds them equal)"
    ),
    "role:caddy_auth_proxy/caddy_auth_proxy_image": (
        "an image (modules/caddy, the -alpine variant): bump the tag and its digest together, with "
        "the lab registry's auth-proxy version"
    ),
    "role:keycloak/keycloak_image": (
        "an image (modules/keycloak): bump the tag and its digest together, with product.version "
        "in modules/keycloak/module.yml and the lab registry's version"
    ),
    "role:assemblyline/assemblyline_core_image": (
        "an image (modules/assemblyline): bump the five AssemblyLine images (core, rust, ui, socketio, frontend) together "
        "to one release tag, each with its digest, through the upgrade playbook (the results are exported first; the "
        "components migrate their own datastore on first start and cannot go back)"
    ),
    "role:assemblyline/assemblyline_rust_image": (
        "an image (modules/assemblyline): the tag and its digest together with assemblyline_core_image, the same release tag "
        "(the upgrade hook refuses a set that differs)"
    ),
    "role:assemblyline/assemblyline_ui_image": (
        "an image (modules/assemblyline): the tag and its digest together with assemblyline_core_image, the same release tag "
        "(the upgrade hook refuses a set that differs)"
    ),
    "role:assemblyline/assemblyline_socketio_image": (
        "an image (modules/assemblyline): the tag and its digest together with assemblyline_core_image, the same release tag "
        "(the upgrade hook refuses a set that differs)"
    ),
    "role:assemblyline/assemblyline_frontend_image": (
        "an image (modules/assemblyline): the tag and its digest together with assemblyline_core_image, the same release tag "
        "(the upgrade hook refuses a set that differs)"
    ),
    "role:assemblyline/assemblyline_elasticsearch_image": (
        "an image (modules/assemblyline): the tag and its digest together, a patch version only; the appliance release "
        "names the datastore version it supports"
    ),
    "role:assemblyline/assemblyline_redis_image": (
        "an image (modules/assemblyline): the tag and its digest together, within the pinned major version"
    ),
    "role:assemblyline/assemblyline_nginx_image": (
        "an image (modules/assemblyline): the digest read from the registry again and the label bumped with it"
    ),
    "role:intelowl/intelowl_image": (
        "an image (modules/intelowl): bump the tag and its digest together with intelowl_nginx_image "
        "(one release), product.version in modules/intelowl/module.yml and the lab registry's version; "
        "the same or a newer release only (the application migrates its database forward on first start "
        "and cannot go back; the upgrade playbook refuses an older one and exports first). Check the "
        "candidate image's library versions before a bump that is meant to fix a library CVE; move "
        "modules/intelowl/image/Dockerfile's FROM with it (and rebuild the lab's own image where one is used)"
    ),
    "role:intelowl/intelowl_nginx_image": (
        "an image (modules/intelowl): the tag and its digest together with intelowl_image, the same "
        "release tag (the upgrade playbook refuses a pair that differs)"
    ),
    "role:intelowl/intelowl_postgres_image": (
        "an image (modules/intelowl): the tag and its digest together, a minor version only "
        "(a major one is a dump and a restore)"
    ),
    "role:intelowl/intelowl_redis_image": (
        "an image (modules/intelowl): the tag and its digest together, within the pinned major version; "
        "the broker holds queued tasks only, nothing to migrate"
    ),
    "role:keycloak/keycloak_postgres_image": (
        "an image (modules/keycloak): the tag and its digest together, a minor version only "
        "(a major one is a dump and a restore)"
    ),
    "role:lakekeeper/lakekeeper_image": (
        "an image (modules/lakekeeper): bump the tag and its digest together, with product.version in "
        "modules/lakekeeper/module.yml and the lab registry's version; the upgrade playbook dumps the "
        "database first, because the schema migration a newer version runs is one way"
    ),
    "role:lakekeeper/lakekeeper_postgres_image": (
        "an image (modules/lakekeeper): the tag and its digest together, a minor version only "
        "(a major one is a dump and a restore)"
    ),
    "role:media_automation/media_automation_gluetun_image": (
        "an image (modules/media-automation): bump the tag and its digest together, one app at a time "
        "with the upgrade playbook (the config is exported first; a library manager migrates its database on first start and cannot go back)"
    ),
    "role:media_automation/media_automation_qbittorrent_image": (
        "an image (modules/media-automation): bump the tag and its digest together, one app at a time "
        "with the upgrade playbook (the config is exported first; a library manager migrates its database on first start and cannot go back)"
    ),
    "role:media_automation/media_automation_nzbget_image": (
        "an image (modules/media-automation): bump the tag and its digest together, one app at a time "
        "with the upgrade playbook (the config is exported first; a library manager migrates its database on first start and cannot go back)"
    ),
    "role:media_automation/media_automation_prowlarr_image": (
        "an image (modules/media-automation): bump the tag and its digest together, one app at a time "
        "with the upgrade playbook (the config is exported first; a library manager migrates its database on first start and cannot go back)"
    ),
    "role:media_automation/media_automation_flaresolverr_image": (
        "an image (modules/media-automation): bump the tag and its digest together, one app at a time "
        "with the upgrade playbook (the config is exported first; a library manager migrates its database on first start and cannot go back); "
        "move modules/media-automation/image/Dockerfile's FROM with it (and rebuild the lab's own image where one is used)"
    ),
    "role:media_automation/media_automation_sonarr_image": (
        "an image (modules/media-automation): bump the tag and its digest together, one app at a time "
        "with the upgrade playbook (the config is exported first; a library manager migrates its database on first start and cannot go back)"
    ),
    "role:media_automation/media_automation_radarr_image": (
        "an image (modules/media-automation): bump the tag and its digest together, one app at a time "
        "with the upgrade playbook (the config is exported first; a library manager migrates its database on first start and cannot go back)"
    ),
    "role:media_automation/media_automation_lidarr_image": (
        "an image (modules/media-automation): bump the tag and its digest together, one app at a time "
        "with the upgrade playbook (the config is exported first; a library manager migrates its database on first start and cannot go back)"
    ),
    "role:media_automation/media_automation_seerr_image": (
        "an image (modules/media-automation): bump the tag and its digest together, one app at a time "
        "with the upgrade playbook (the config is exported first; a library manager migrates its database on first start and cannot go back)"
    ),
    "role:media_automation/media_automation_tdarr_image": (
        "an image (modules/media-automation): bump the tag and its digest together, one app at a time "
        "with the upgrade playbook (the config is exported first; a library manager migrates its database on first start and cannot go back)"
    ),
    "role:documents/documents_image": (
        "an image (modules/documents): bump the tag and its digest together, with product.version in "
        "modules/documents/module.yml and the lab registry's version; the same or a newer version only "
        "(the application migrates its database forward on first start and cannot go back; the role "
        "refuses an older target), so export the library first (the upgrade playbook does)"
    ),
    "role:documents/documents_broker_image": (
        "an image (modules/documents): the tag and its digest together, within the pinned major version; "
        "the broker holds queued tasks only, nothing to migrate"
    ),
    "role:freshrss/freshrss_image": (
        "an image (modules/freshrss): bump the tag and its digest together, with product.version in "
        "modules/freshrss/module.yml and the lab registry's version; the same or a newer version only "
        "(the application migrates its database forward on first start and cannot go back; the role "
        "refuses an older target), so export every account first (the upgrade playbook does); move "
        "modules/freshrss/image/Dockerfile's FROM with it (and rebuild the lab's own image where one is used)"
    ),
    "role:research/research_image": (
        "an image (modules/research): bump the tag and its digest together, with product.version in "
        "modules/research/module.yml; the same or a newer version only (the application migrates every "
        "account's encrypted database forward on first start and cannot go back; the role refuses an older "
        "target), so export the data directory first (the upgrade playbook does); move "
        "modules/research/image/Dockerfile's FROM with it (and rebuild the lab's own image where one is used)"
    ),
    "role:misp/misp_core_image": (
        "an image (modules/misp): bump the tag and its digest together with role:misp/misp_nginx_image (the same "
        "version) and role:misp/misp_modules_image, with product.version in modules/misp/module.yml and the lab registry's version; the same or a "
        "newer version only (the application migrates its schema forward on first start and cannot go "
        "back; the role refuses an older target), so export the database first (the upgrade playbook does); "
        "move modules/misp/image/Dockerfile's BASE with it (and rebuild the lab's own image where one is used)"
    ),
    "role:misp/misp_nginx_image": (
        "an image (modules/misp): the application's web server; its tag is the application's version, so "
        "bump it together with role:misp/misp_core_image (the role refuses two versions); move "
        "modules/misp/image/Dockerfile.web's first FROM and docker-bake.hcl's recipe commit with it"
    ),
    "role:misp/misp_modules_image": (
        "an image (modules/misp): bump the tag and its digest together with role:misp/misp_core_image; "
        "the same or a newer version only (the upgrade hook refuses an older target)"
    ),
    "role:misp/misp_db_image": (
        "an image (modules/misp): the tag and its digest together, within the pinned 10.11 series; a "
        "different series is a migration of its own (export first)"
    ),
    "role:misp/misp_redis_image": (
        "an image (modules/misp): the tag and its digest together, within the pinned 7.2 series; the "
        "cache holds queued jobs and sessions only, nothing to migrate"
    ),
    "role:velociraptor_server/velociraptor_server_image": (
        "an image (modules/velociraptor): bump the tag and its digest together, with product.version in "
        "modules/velociraptor/module.yml, the lab registry's version AND the endpoint role's "
        "velociraptor_client_version and its pinned sha256 in velociraptor_client_checksums (the server "
        "and its clients must be the same release); the same or a newer version only. The start guard "
        "keeps the configuration and its certificate authority, so a bump cannot rotate it (LL-087); "
        "export the server state first (the upgrade playbook does)"
    ),
    "role:velociraptor_client/velociraptor_client_version": (
        "a release (modules/velociraptor): bump it together with the server image "
        "(role:velociraptor_server/velociraptor_server_image) and add the linux amd64 binary's sha256 to "
        "velociraptor_client_checksums in the same change; the server and its clients must be the same release"
    ),
    "role:synapse_cortex/synapse_cortex_image": (
        "an image (modules/synapse-cortex): bump the tag and its digest together, with product.version in "
        "modules/synapse-cortex/module.yml and the lab's registry version; the same or a newer version only "
        "(the service migrates its storage forward on first start and cannot go back; the role refuses an "
        "older target), so export the graph first (the upgrade playbook does)"
    ),
    "role:media/media_image": (
        "an image (modules/media): bump the tag and its digest together, with product.version in "
        "modules/media/module.yml and the lab registry's version, and regenerate "
        "modules/media/known-migrations.json for it (the media importer's known-migrations command); "
        "a newer server migrates its own databases on first start and an older one cannot open "
        "them, so export the config first (the upgrade playbook does) and never go below the data"
    ),
    "role:garage/garage_image": (
        "an image (modules/garage): bump the tag and its digest together, with product.version in "
        "modules/garage/module.yml and the lab registry's version; the same major version only"
    ),
    "role:vector/vector_image": (
        "an image (modules/vector): bump the tag and its digest together, with product.version in "
        "modules/vector/module.yml and the lab registry's version; read the release notes of every "
        "version crossed (a changed socket, file or object-store sink option stops the aggregator "
        "at start, and the role validates the configuration with the new image first)"
    ),
    "role:openwebui/openwebui_concierge_image": (
        "an image (modules/openwebui): the interpreter the concierge shim runs on; bump the tag and its "
        "digest together within the pinned minor version (the shim uses the standard library only)"
    ),
    "role:vector/vector_sidecar_image": (
        "an image (modules/vector): the interpreter the sidecar runs on; bump the tag and its digest "
        "together within the pinned minor version (the sidecar uses the standard library only)"
    ),
    "role:iceberg_rest/iceberg_rest_image": (
        "an image (modules/iceberg-rest): pinned by digest, the tag labels the build; bump the tag "
        "and its digest together, with product.version in modules/iceberg-rest/module.yml and the "
        "lab registry's version, after exporting the catalog file"
    ),
    "role:trino/trino_image": (
        "an image (modules/trino): bump the tag and its digest together, with product.version in "
        "modules/trino/module.yml and the lab registry's version; read the release notes of every "
        "version crossed (catalog properties and procedure options change between releases)"
    ),
    "role:update_relay/update_relay_image": (
        "an image (modules/update-relay): bump the tag and its digest together, with the default in "
        "the role's argument_specs; the relay keeps no data, so a bump needs no export and the role "
        "only refuses a target that is not pinned by tag and digest of the same repository"
    ),
    "role:searxng/searxng_image": (
        "an image (modules/searxng): bump the tag and its digest together, with product.version in "
        "modules/searxng/module.yml; the service keeps no data (its settings are rendered), so a bump "
        "needs no export and the role only refuses a target that is not pinned by tag and digest"
    ),
    "role:gitea/gitea_image": (
        "an image (modules/gitea, the rootless build): bump the tag and its digest together, with "
        "product.version in modules/gitea/module.yml and the lab registry's version; the upgrade "
        "playbook exports the instance first and refuses a target older than the running version (a "
        "newer version migrates the database forward and an older one cannot open it)"
    ),
    "role:nifi/nifi_image": (
        "an image (modules/nifi): bump the tag and its digest together, with product.version in "
        "modules/nifi/module.yml, nifi_product_version in the role's vars and the lab registry's "
        "version; the upgrade playbook exports the state first and a newer version migrates its "
        "repositories forward only (the role refuses an older target)"
    ),
    "role:llamacpp/llamacpp_image": (
        "an image (modules/llamacpp, the vulkan build): bump the tag and its digest together, with "
        "product.version in modules/llamacpp/module.yml (0.<build>.0), the lab registry's version "
        "and the three other backends' pins in the README; a build at least 14 days old that has "
        "an image for every backend"
    ),
    "role:strata/strata_image": (
        "an image the lab builds (modules/strata/image): rebuild from the new release tag and commit "
        "(the Dockerfile's STRATA_TAG and STRATA_COMMIT), then move the tag "
        "<release>-<commit12> and the manifest digest together with product.version in "
        "modules/strata/module.yml, the lab registry's version and the README's pins; the archive's "
        "sha256 is the operator's record of the build"
    ),
    "role:ntfy/ntfy_image": (
        "an image (modules/ntfy): bump the tag and its digest together, with product.version in "
        "modules/ntfy/module.yml and the lab registry's version"
    ),
    "role:technitium/technitium_image": (
        "an image (modules/technitium): bump the tag and its digest together, with product.version in "
        "modules/technitium/module.yml and the lab registry's version; the zones are exported first "
        "(the upgrade playbook does it) and the config folder keeps its settings"
    ),
    "role:tunnel/tunnel_image": (
        "an image (modules/tunnel): bump the tag and its digest together, with product.version in "
        "modules/tunnel/module.yml and the lab registry's version"
    ),
    "role:dfir_iris/dfir_iris_app_image": (
        "an image (modules/dfir-iris): bump the tag and its digest together, with the database and "
        "front images (one release), product.version in modules/dfir-iris/module.yml and the lab "
        "registry's version; the upgrade playbook exports first and refuses a target older than "
        "the running image (a newer one migrates the database forward as it starts)"
    ),
    "role:dfir_iris/dfir_iris_db_image": (
        "an image (modules/dfir-iris): the tag and its digest together, the same release as the "
        "app image (it carries the product's role and extension set-up on PostgreSQL 12: a major "
        "version is a dump and a restore)"
    ),
    "role:dfir_iris/dfir_iris_nginx_image": (
        "an image (modules/dfir-iris): the tag and its digest together, the same release as the "
        "app image"
    ),
    "role:dfir_iris/dfir_iris_broker_image": (
        "an image (modules/dfir-iris): the tag and its digest together, within the pinned minor line "
        "(the role steps 3.12 to 3.13; 4.x needs a product release that supports it: README, "
        '"Upgrading the broker")'
    ),
    "role:wazuh/wazuh_manager_image": (
        "an image (modules/wazuh): bump the tag and its digest together, with the indexer and the "
        "dashboard images (one release), product.version in modules/wazuh/module.yml, the agent "
        "role's version (an agent is never newer than its manager: move the manager first) and the "
        "lab registry's version; the upgrade playbook exports first and refuses a target older "
        "than the running image"
    ),
    "role:wazuh/wazuh_indexer_image": (
        "an image (modules/wazuh): the tag and its digest together, the same release as the manager "
        "image (a newer indexer migrates its data forward as it starts: export first)"
    ),
    "role:wazuh/wazuh_dashboard_image": (
        "an image (modules/wazuh): the tag and its digest together, the same release as the manager "
        "image"
    ),
    "role:openproject/openproject_image": (
        "an image (modules/openproject, the -slim variant): bump the tag and its digest together, "
        "with product.version in modules/openproject/module.yml and the lab registry's version; "
        "one minor series at a time, the seeder migrates the database"
    ),
    "role:openproject/openproject_postgres_image": (
        "an image (modules/openproject): the tag and its digest together, a minor version only "
        "(a major one is a dump and a restore)"
    ),
    "role:openproject/openproject_cache_image": (
        "an image (modules/openproject): bump the tag and its digest together"
    ),
    "role:stackstorm/stackstorm_mongo_image": (
        "an image (modules/stackstorm): the tag and its digest together, within 7.0 (a newer line "
        "needs a walk in tasks/mongo_lines.yml)"
    ),
    "role:stackstorm/stackstorm_rabbitmq_image": (
        "an image (modules/stackstorm): the tag and its digest together, within the minor line "
        "(the role steps 3.12 to 3.13; 4.x needs a product release that supports it: README, "
        '"Upgrading the broker")'
    ),
    "role:stackstorm/stackstorm_redis_image": (
        "an image (modules/stackstorm): the tag and its digest together, within the minor line"
    ),
    "role:stackstorm/stackstorm_python_provisioner_image": (
        "an image (modules/stackstorm): the tag and its digest together"
    ),
    "role:stackstorm/stackstorm_python_version": (
        "a CPython 3.11 patch (modules/stackstorm): the pack's virtualenv is rebuilt from it on the "
        "next run"
    ),
    "role:prometheus/prometheus_blackbox_image": (
        "an image (modules/prometheus): bump the tag and its digest together; the probe config format is stable across 0.x minors"
    ),
    "role:prometheus/prometheus_snmp_image": (
        "an image (modules/prometheus): bump the tag and its digest together; its bundled snmp.yml (if_mib) is read beside the role's own module"
    ),
    "role:prometheus/prometheus_image": (
        "an image (modules/prometheus): bump the tag and its digest together, with product.version "
        "in modules/prometheus/module.yml and the lab registry's version; a major version also "
        "changes how a kept data directory opens (docs/architecture.md, the metrics service)"
    ),
    "role:openbao/openbao_lego_version": (
        "moves with openbao_lego_checksums and openbao_lego_checksums_release, taken from the "
        "release's lego_<version>_checksums.txt"
    ),
    "role:openbao/openbao_version": (
        "moves with the lab-in-a-box `secrets` image (dependabot raises that one) and with "
        "openbao_checksums, taken from the release's signed checksums.txt"
    ),
}

_VERSION = re.compile(r"^v?(\d+(?:\.\d+){0,3})$")


@dataclass(frozen=True)
class Pin:
    id: str
    path: str
    line: int
    value: str  # as written: a version, an image reference, a constraint, or "" when unpinned
    checksum: str | None = None  # the env key that must move with it, if any
    kind: str = "version"  # version | image | constraint | unpinned


@dataclass(frozen=True)
class Release:
    version: tuple[int, ...]
    tag: str
    published: datetime


@dataclass
class Finding:
    pin: Pin
    current: tuple[int, ...] | None
    line_latest: Release | None = None
    newest: Release | None = None
    held: list[Release] = field(default_factory=list)  # newer, but inside the cooldown
    status: str = ""
    error: str | None = None


def parse_version(text: str) -> tuple[int, ...] | None:
    """``1.26.10`` / ``v1.7.12`` -> ints; a pre-release, a constraint or a word -> None."""
    m = _VERSION.match(text.strip())
    return tuple(int(p) for p in m.group(1).split(".")) if m else None


def _fmt(v: tuple[int, ...] | None) -> str:
    return ".".join(map(str, v)) if v else "-"


# --- inventory: offline --------------------------------------------------------------------


_ROLE_KEY = re.compile(
    r'^(?P<key>[a-z0-9_]+_(?:version|image)):\s*(?P<q>"?)(?P<val>[^"\s#]*)(?P=q)'
)
_ENV_KEY = re.compile(
    r'^\s+(?P<key>[A-Z0-9_]+_VERSION):\s*(?P<q>"?)(?P<val>[^"\s#]+)(?P=q)\s*(?:#.*)?$'
)
_CHECKSUM = ("_SUM_SHA256", "_SHA256", "_SHA512")
_TF = re.compile(
    r'source\s*=\s*"(?P<src>[a-z0-9-]+/[a-z0-9-]+)"\s*\n\s*version\s*=\s*"(?P<val>[^"]+)"'
)


def _lineno(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def inventory(root: Path = ROOT) -> list[Pin]:
    pins: list[Pin] = []
    # the core's roles, then the public modules' roles (modules/<id>/roles/<role>/): one role
    # namespace, so a module role is watched under its own name like a core one
    role_defaults = sorted((root / "ansible" / "roles").glob("*/defaults/main.yml")) + sorted(
        (root / "modules").glob("*/roles/*/defaults/main.yml")
    )
    for f in role_defaults:
        role = f.parent.parent.name
        for n, line in enumerate(f.read_text().splitlines(), 1):
            m = _ROLE_KEY.match(line)
            if not m:
                continue
            key, val = m["key"], m["val"]
            kind = "image" if key.endswith("_image") else ("version" if val else "unpinned")
            pins.append(
                Pin(f"role:{role}/{key}", f.relative_to(root).as_posix(), n, val, None, kind)
            )
    for f in sorted((root / ".github" / "workflows").glob("*.yml")):
        lines = f.read_text().splitlines()
        for n, line in enumerate(lines, 1):
            m = _ENV_KEY.match(line)
            if not m:
                continue
            prefix = m["key"].removesuffix("_VERSION")
            near = "\n".join(lines[max(0, n - 4) : n + 4])
            checksum = next(
                (prefix + s for s in _CHECKSUM if re.search(rf"^\s+{prefix}{s}:", near, re.M)),
                None,
            )
            pins.append(
                Pin(f"ci:{m['key']}", f.relative_to(root).as_posix(), n, m["val"], checksum)
            )
    gen = root / "homelabnext" / "compute" / "gen" / "terraform_proxmox.py"
    if gen.is_file():
        text = gen.read_text()
        for m in _TF.finditer(text):
            pins.append(
                Pin(
                    f"terraform:{m['src']}",
                    gen.relative_to(root).as_posix(),
                    _lineno(text, m.start("val")),
                    m["val"],
                    kind="constraint",
                )
            )
    make = root / "Makefile"
    if make.is_file():
        for n, line in enumerate(make.read_text().splitlines(), 1):
            if re.match(r"^\s+uv pip compile\b", line):
                pins.append(Pin("tool:uv", "Makefile", n, "", kind="unpinned"))
                break
    return pins


def check_inventory(
    pins: list[Pin], sources: dict[str, tuple[str, str]] | None = None
) -> list[str]:
    sources = SOURCES if sources is None else sources
    ids = [p.id for p in pins]
    out = [
        f"{p.path}:{p.line}: {p.id} has no upstream in SOURCES" for p in pins if p.id not in sources
    ]
    out += [f"SOURCES names {i}, which the tree no longer pins" for i in sources if i not in ids]
    out += [f"{i} is pinned twice" for i in sorted({i for i in ids if ids.count(i) > 1})]
    return out


# --- upstream: report only -----------------------------------------------------------------


Fetch = Callable[[str], Any]


class _GitHubOnlyAuth(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https, and carry the token only to the GitHub API host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        if target.scheme != "https":
            raise urllib.error.HTTPError(
                newurl, code, "redirect away from https refused", headers, fp
            )
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and target.hostname != GITHUB_HOST:
            new.remove_header("Authorization")
        return new


def opener(*handlers: urllib.request.BaseHandler) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_GitHubOnlyAuth, *handlers)


def http_fetch(url: str, open_with: urllib.request.OpenerDirector | None = None) -> Any:
    """GET ``url`` as JSON (or text, for a plain-text response).

    The token goes to the GitHub API only, and not along a redirect to another host; an answer
    over :data:`MAX_BYTES` is refused."""
    headers = {"User-Agent": "homelabnext-pin-freshness", "Accept": "application/json"}
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token and url.startswith(GITHUB_API + "/"):
        headers["Authorization"] = f"Bearer {token}"
        headers["Accept"] = "application/vnd.github+json"
    req = urllib.request.Request(url, headers=headers)
    with (open_with or opener()).open(req, timeout=TIMEOUT) as r:  # only the https URLs above
        raw = r.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError(f"answer larger than {MAX_BYTES // (1024 * 1024)} MB refused")
        body = raw.decode()
        return json.loads(body) if "json" in r.headers.get("Content-Type", "") else body


def describe(exc: BaseException) -> str:
    """An upstream failure as one short line safe to put in the issue: the exception type and,
    for HTTP, the status; any other message capped and stripped of what Markdown would act on."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"{type(exc).__name__} {exc.code}"
    text = " ".join(str(exc).split())
    text = re.sub(r"[`|<>\[\]@]", "", text)[:MAX_ERROR]
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _when(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)


def releases(source: tuple[str, str], fetch: Fetch) -> list[Release]:
    kind, name = source
    out: list[Release] = []
    if kind == "github":
        for r in fetch(f"{GITHUB_API}/repos/{name}/releases?per_page=100"):
            v = parse_version(r.get("tag_name", ""))
            if v and not r.get("draft") and not r.get("prerelease") and r.get("published_at"):
                out.append(Release(v, r["tag_name"], _when(r["published_at"])))
    elif kind == "pypi":
        for ver, files in fetch(f"{PYPI}/{name}/json")["releases"].items():
            v = parse_version(ver)
            live = [f for f in files if not f.get("yanked")]
            if v and live:
                out.append(Release(v, ver, min(_when(f["upload_time_iso_8601"]) for f in live)))
    elif kind == "go-toolchain":
        listing = fetch(f"{GO_PROXY}/golang.org/toolchain/@v/list")
        tags = {
            m.group(1)
            for m in re.finditer(r"^v0\.0\.1-go(\d+\.\d+\.\d+)\.linux-amd64$", listing, re.M)
        }
        # newest first, dated one by one: only the head of the list is ever needed
        for tag in sorted(tags, key=lambda t: tuple(map(int, t.split("."))), reverse=True)[:12]:
            info = fetch(f"{GO_PROXY}/golang.org/toolchain/@v/v0.0.1-go{tag}.linux-amd64.info")
            out.append(Release(tuple(map(int, tag.split("."))), tag, _when(info["Time"])))
    else:
        raise ValueError(f"unknown source kind {kind!r}")
    return sorted(out, key=lambda r: r.version)


def current_version(pin: Pin) -> tuple[int, ...] | None:
    if pin.kind == "image":
        ref = pin.value.split("@", 1)[0]
        return parse_version(ref.rsplit(":", 1)[1]) if ":" in ref else None
    if pin.kind == "constraint":
        m = re.match(r"^\s*(?:~>|>=|=)?\s*v?(\d+(?:\.\d+)*)", pin.value)
        return tuple(int(p) for p in m.group(1).split(".")) if m else None
    return parse_version(pin.value)


def _line(v: tuple[int, ...]) -> tuple[int, ...]:
    return v[:2]


def assess(pin: Pin, rels: list[Release], now: datetime, cooldown: int = COOLDOWN_DAYS) -> Finding:
    cur = current_version(pin)
    cutoff = now - timedelta(days=cooldown)
    ripe = [r for r in rels if r.published <= cutoff]
    f = Finding(pin, cur)
    f.newest = ripe[-1] if ripe else None
    if cur:
        same = [r for r in ripe if _line(r.version) == _line(cur)]
        f.line_latest = same[-1] if same else None
        f.held = [r for r in rels if r.published > cutoff and r.version > cur]
    else:
        f.held = [r for r in rels if r.published > cutoff]
    newest = f.newest.version if f.newest else None
    if pin.kind == "unpinned":
        f.status = "unpinned"
    elif pin.kind == "constraint" and pin.value.strip().startswith("~>") and len(cur or ()) < 3:
        # "~> 0.60" allows every later 0.x: for a 0.x provider any minor may break
        f.status = "loose constraint"
    elif cur is None:
        f.status = "unreadable pin"
    elif newest is None or newest <= cur:
        f.status = "current"
    elif newest[0] != cur[0]:
        f.status = "behind (major)"
    elif cur[0] == 0 and newest[1] != cur[1]:
        f.status = "behind (0.x minor)"  # semver: a 0.x minor may break, like a major
    elif newest[1] != cur[1]:
        f.status = "behind (minor)"
    else:
        f.status = "behind (patch)"
    return f


def build(
    pins: list[Pin],
    fetch: Fetch,
    now: datetime,
    cooldown: int = COOLDOWN_DAYS,
    sources: dict[str, tuple[str, str]] | None = None,
) -> list[Finding]:
    sources = SOURCES if sources is None else sources
    out: list[Finding] = []
    cache: dict[tuple[str, str], list[Release] | Exception] = {}
    for pin in pins:
        source = sources.get(pin.id)
        if source is None:
            out.append(
                Finding(
                    pin, current_version(pin), status="no source", error="no upstream in SOURCES"
                )
            )
            continue
        if source[0] == "none":
            out.append(Finding(pin, current_version(pin), status="not compared", error=source[1]))
            continue
        if source not in cache:
            try:
                cache[source] = releases(source, fetch)
            except Exception as exc:  # one unreadable upstream must not hide the rest
                cache[source] = exc
        got = cache[source]
        if isinstance(got, Exception):
            f = assess(pin, [], now, cooldown)  # unpinned and loose stay so; the rest is unknown
            if f.status.startswith(("current", "behind")):
                f.status = "not checked"
            f.error = describe(got)
            out.append(f)
        else:
            out.append(assess(pin, got, now, cooldown))
    return out


ORDER = ["behind (major)", "behind (0.x minor)", "behind (minor)", "behind (patch)", "unpinned", "loose constraint",
         "unreadable pin", "not checked", "no source", "current", "not compared"]  # fmt: skip


def render(findings: list[Finding], now: datetime, cooldown: int = COOLDOWN_DAYS) -> str:
    def rel(r: Release | None) -> str:
        return f"{r.tag} ({r.published:%Y-%m-%d})" if r else "-"

    rows = sorted(
        findings, key=lambda f: (ORDER.index(f.status) if f.status in ORDER else 99, f.pin.id)
    )
    counts = {s: sum(f.status == s for f in findings) for s in ORDER}
    out = [
        MARKER,
        "# Pin freshness",
        "",
        f"Generated {now:%Y-%m-%d %H:%M} UTC by `tools/pin_freshness.py report` (the "
        "`pin-freshness` workflow). These are the pins dependabot cannot parse; it raises the "
        f"rest. A release younger than {cooldown} days is held back, as dependabot's cooldown and "
        "`make constraints` hold it, and listed under *held*. Being behind never fails a check: "
        "bump a version and its checksum together, in a pull request.",
        "",
        "Summary: " + ", ".join(f"{n} {s}" for s, n in counts.items() if n),
        "",
        "| Pin | Where | Pinned | Status | Newest on its line | Newest | Held (cooldown) | Note |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for f in rows:
        p = f.pin
        note = "; ".join(
            x
            for x in (
                f"bump `{p.checksum}` with it" if p.checksum else "",
                NOTES.get(p.id, ""),
                f"`{f.error.replace('`', '')}`" if f.error else "",
            )
            if x
        )
        held = ", ".join(r.tag for r in f.held[-3:]) or "-"
        shown = re.sub(r"@sha256:([0-9a-f]{12})[0-9a-f]+", r"@sha256:\1…", p.value)
        pinned = f"`{shown}`" if p.value else "(unpinned)"
        out.append(
            f"| `{p.id}` | `{p.path}:{p.line}` | {pinned} | {f.status} | {rel(f.line_latest)} | "
            f"{rel(f.newest)} | {held} | {note.replace('|', '/')} |"
        )
    return "\n".join(out) + "\n"


def document(findings: list[Finding], now: datetime) -> dict[str, Any]:
    """The report as data (``platform/pin_freshness`` 1.0); no upstream error text is carried."""

    def tag(r: Release | None) -> str | None:
        return r.tag[:128] if r else None

    return {
        "schema_version": "1.0",
        "made": f"{now.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}",
        "pins": [
            {
                "id": f.pin.id,
                "path": f.pin.path,
                "line": f.pin.line,
                "pinned": f.pin.value,
                "status": f.status,
                "newest_on_line": tag(f.line_latest),
                "newest": tag(f.newest),
            }
            for f in sorted(findings, key=lambda f: (f.pin.id, f.pin.path, f.pin.line))
        ],
    }


# --- command line --------------------------------------------------------------------------


def main(
    argv: list[str] | None = None,
    fetch: Fetch = http_fetch,
    root: Path = ROOT,
    now: datetime | None = None,
) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    inv = sub.add_parser("inventory", help="list the pins found in the tree (offline)")
    inv.add_argument("--check", action="store_true", help="fail on a pin with no upstream source")
    rep = sub.add_parser("report", help="compare each pin with its upstream (network)")
    rep.add_argument("--out", type=Path, help="write the Markdown here (default: stdout)")
    rep.add_argument("--json", type=Path, help="also write the report as data here")
    rep.add_argument("--cooldown-days", type=int, default=COOLDOWN_DAYS)
    rep.add_argument("--now", help="ISO 8601 time to judge the cooldown from (default: now)")
    args = ap.parse_args(argv)
    try:
        pins = inventory(root)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"pin_freshness: cannot read the tree: {exc}", file=sys.stderr)
        return 2
    if args.cmd == "inventory":
        print(json.dumps([p.__dict__ for p in pins], indent=2))
        if args.check:
            problems = check_inventory(pins)
            for line in problems:
                print(f"pin_freshness: {line}", file=sys.stderr)
            return 1 if problems else 0
        return 0
    if args.cooldown_days < 0:
        print("pin_freshness: --cooldown-days must be >= 0", file=sys.stderr)
        return 2
    if args.now:
        try:
            now = _when(args.now)
        except ValueError:
            print(f"pin_freshness: --now is not an ISO 8601 time: {args.now}", file=sys.stderr)
            return 2
    now = now or _utcnow()
    findings = build(pins, fetch, now, args.cooldown_days)
    text = render(findings, now, args.cooldown_days)
    if args.json:
        try:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(json.dumps(document(findings, now), indent=2) + "\n")
        except OSError as exc:
            print(f"pin_freshness: cannot write {args.json}: {exc}", file=sys.stderr)
            return 2
    if args.out:
        try:
            args.out.write_text(text)
        except OSError as exc:
            print(f"pin_freshness: cannot write {args.out}: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

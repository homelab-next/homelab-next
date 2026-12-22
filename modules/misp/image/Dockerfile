# SPDX-License-Identifier: Apache-2.0
# The upstream application image with only its PHP upgraded (modules/misp/README.md, "Own image with a
# newer PHP"): the upstream image's PHP is older than the fix for CVE-2026-109618. Everything else,
# the application, its version, user, entrypoint, command and ports, is the upstream's. FROM is the
# reference the role's default pins (tests hold the two together); move them in one change.
#   docker build --provenance=false --sbom=false -t <repository>:<tag> modules/misp/image
FROM ghcr.io/misp/misp-docker/misp-core:v2.5.44@sha256:0eaa4e423d5cd965b7b76aa5665e81d5c05a35bc46a4ffec2ca52e0cfe627e86
# An exact Debian version. The security archive keeps only its newest one, so a later rebuild
# stops here until this is moved to the version the archive then holds.
ARG PHP_VERSION=8.4.29-1~deb13u1
# Upgrades the installed binary packages of Debian's source package php8.4 (php8.4-* and the web
# server's module) from the image's own signed repositories, then refuses the build when one of
# them or `php -v` is older than wanted, or when any other package changed, appeared or went.
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    listing() { dpkg-query -W -f='${source:Package} ${binary:Package} ${Version} ${db:Status-Status}\n' | awk '$4 == "installed"'; }; \
    listing | awk '$1 != "php8.4"' > /tmp/other.before; \
    wanted=""; for p in $(listing | awk '$1 == "php8.4" {print $2}'); do wanted="$wanted $p=${PHP_VERSION}"; done; \
    [ -n "$wanted" ] || { echo "no installed php8.4 package in the base image"; exit 1; }; \
    apt-get update; \
    apt-get install -y --no-install-recommends --only-upgrade $wanted; \
    listing | awk '$1 == "php8.4" {print $2, $3}' | while read -r p v; do \
      dpkg --compare-versions "$v" ge "$PHP_VERSION" || { echo "$p is $v, below $PHP_VERSION"; exit 1; }; \
    done; \
    have=$(php -v | awk 'NR == 1 {print $2}'); \
    dpkg --compare-versions "$have" ge "${PHP_VERSION%%-*}" || { echo "php -v says $have, below ${PHP_VERSION%%-*}"; exit 1; }; \
    listing | awk '$1 != "php8.4"' > /tmp/other.after; \
    cmp /tmp/other.before /tmp/other.after || { echo "a package other than PHP's changed"; exit 1; }; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /tmp/other.before /tmp/other.after

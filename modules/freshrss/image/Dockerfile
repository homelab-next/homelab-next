# SPDX-License-Identifier: Apache-2.0
# The upstream application image with only its PHP and its Brotli library upgraded (modules/freshrss/README.md, "Own image with a
# newer PHP"): the upstream image's PHP is older than the fix for CVE-2026-109618. Everything else,
# the application, its version, user, entrypoint, command and ports, is the upstream's. FROM is the
# reference the role's default pins (tests hold the two together); move them in one change.
#   docker build --provenance=false --sbom=false -t <repository>:<tag> modules/freshrss/image
FROM docker.io/freshrss/freshrss:1.30.4@sha256:af44385229541bee24aa9148d0ff8f3b40e095373c63a2c0f74e09a27d3c59df
# An exact Debian version. The security archive keeps only its newest one, so a later rebuild
# stops here until this is moved to the version the archive then holds.
ARG PHP_VERSION=8.4.29-1~deb13u1
# The fix for CVE-2026-111497 (actively exploited). Same rule as above: the archive's newest version only.
ARG BROTLI_VERSION=1.1.0-2+deb13u1
# Upgrades the installed binary packages of Debian's source package php8.4 (php8.4-* and the web
# server's module) from the image's own signed repositories, then refuses the build when one of
# them or `php -v` is older than wanted, or when any other package changed, appeared or went.
# Brotli's installed packages are upgraded and checked the same way.
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    listing() { dpkg-query -W -f='${source:Package} ${binary:Package} ${Version} ${db:Status-Status}\n' | awk '$4 == "installed"'; }; \
    listing | awk '$1 != "php8.4" && $1 != "brotli"' > /tmp/other.before; \
    wanted=""; for p in $(listing | awk '$1 == "php8.4" {print $2}'); do wanted="$wanted $p=${PHP_VERSION}"; done; \
    [ -n "$wanted" ] || { echo "no installed php8.4 package in the base image"; exit 1; }; \
    brotli=""; for p in $(listing | awk '$1 == "brotli" {print $2}'); do brotli="$brotli $p=${BROTLI_VERSION}"; done; \
    [ -n "$brotli" ] || { echo "no installed brotli package in the base image"; exit 1; }; \
    apt-get update; \
    apt-get install -y --no-install-recommends --only-upgrade $wanted $brotli; \
    listing | awk '$1 == "php8.4" {print $2, $3}' | while read -r p v; do \
      dpkg --compare-versions "$v" ge "$PHP_VERSION" || { echo "$p is $v, below $PHP_VERSION"; exit 1; }; \
    done; \
    listing | awk '$1 == "brotli" {print $2, $3}' | while read -r p v; do \
      dpkg --compare-versions "$v" ge "$BROTLI_VERSION" || { echo "$p is $v, below $BROTLI_VERSION"; exit 1; }; \
    done; \
    have=$(php -v | awk 'NR == 1 {print $2}'); \
    dpkg --compare-versions "$have" ge "${PHP_VERSION%%-*}" || { echo "php -v says $have, below ${PHP_VERSION%%-*}"; exit 1; }; \
    listing | awk '$1 != "php8.4" && $1 != "brotli"' > /tmp/other.after; \
    cmp /tmp/other.before /tmp/other.after || { echo "a package other than PHP's or Brotli's changed"; exit 1; }; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /tmp/other.before /tmp/other.after

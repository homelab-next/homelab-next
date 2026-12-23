# SPDX-License-Identifier: Apache-2.0
# The upstream application image with its Debian packages upgraded (modules/freshrss/README.md, "Own
# image with a newer PHP"): the upstream image is built once per release and keeps the packages of that
# day, among them a PHP and a web server with published holes. The application, its version, user,
# entrypoint, command and ports are the upstream's. The base reference below is the one the role's
# default pins (tests hold the two together); move them in one change.
#   docker build --no-cache --provenance=false --sbom=false -t <repository>:<tag> modules/freshrss/image
FROM docker.io/freshrss/freshrss:1.30.4@sha256:af44385229541bee24aa9148d0ff8f3b40e095373c63a2c0f74e09a27d3c59df
# The lowest versions a build may end with, each the fix the image must carry: the web server
# (CVE-2026-119618, CVE-2026-137827), PHP (CVE-2026-109618 and later ones) and Brotli (CVE-2026-111497,
# actively exploited).
ARG APACHE_VERSION=2.4.72-1~deb13u1
ARG PHP_VERSION=8.4.29-1~deb13u1
ARG BROTLI_VERSION=1.1.0-2+deb13u1
# Upgrades every installed Debian package from the image's own signed repositories (what is not a
# Debian package, the application and its libraries, stays; an edited configuration file stays), then
# refuses the build when the archive still offers an installed package something or one of the
# versions above was not reached.
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update --error-on=any; \
    apt-get upgrade -y --with-new-pkgs --no-install-recommends -o Dpkg::Options::=--force-confold; \
    apt-get -s dist-upgrade > /tmp/pending; \
    ! grep -E '^(Inst|Remv) ' /tmp/pending || { echo "packages are left behind by the upgrade"; exit 1; }; \
    floor() { \
      dpkg-query -W -f='${source:Package} ${binary:Package} ${Version} ${db:Status-Status}\n' \
        | awk -v s="$1" '$1 == s && $4 == "installed" {print $2, $3}' > /tmp/floor; \
      [ -s /tmp/floor ] || { echo "no installed $1 package in the image"; exit 1; }; \
      while read -r p v; do \
        dpkg --compare-versions "$v" ge "$2" || { echo "$p is $v, below $2"; exit 1; }; \
      done < /tmp/floor; \
    }; \
    floor apache2 "$APACHE_VERSION"; \
    floor php8.4 "$PHP_VERSION"; \
    floor brotli "$BROTLI_VERSION"; \
    have=$(php -v | awk 'NR == 1 {print $2}'); \
    dpkg --compare-versions "$have" ge "${PHP_VERSION%%-*}" || { echo "php -v says $have, below ${PHP_VERSION%%-*}"; exit 1; }; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /tmp/pending /tmp/floor

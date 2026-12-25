# SPDX-License-Identifier: Apache-2.0
# The upstream application image with its Debian packages upgraded (modules/misp/README.md, "Own image
# with a newer PHP"): the upstream image is built once per release and keeps the packages of that day,
# among them a PHP with published holes. Its start scripts are patched so that no password or key is a
# process argument. The application, its version, user, entrypoint, command and ports are the
# upstream's. BASE is the reference the role's default pins (tests hold the two together); move them in
# one change. The web server is not in this image: upstream ships it as one of its own (misp-nginx).
#   docker build --no-cache --provenance=false --sbom=false -t <repository>:<tag> modules/misp/image
# where <tag> ends in -r<N>, N counting up with every change to this directory. For a version that
# upstream has published no image of, docker-bake.hcl beside this file builds BASE from upstream's own
# recipe first, and the web server that goes with it.
ARG BASE=ghcr.io/misp/misp-docker/misp-core:v2.5.54@sha256:9b03c586f77447a9df5ed05d27824d80480689d2e83a11cc4b06e023d0a7acfd
FROM ${BASE}
# The lowest versions a build may end with, each the fix the image must carry: PHP (CVE-2026-109618 and
# later ones) and Brotli (CVE-2026-111497).
ARG PHP_VERSION=8.4.29-1~deb13u1
ARG BROTLI_VERSION=1.1.0-2+deb13u1
# The upstream image runs as uid 33; apt and the patch need root, and USER at the end puts it back.
USER 0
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
    floor php8.4 "$PHP_VERSION"; \
    floor brotli "$BROTLI_VERSION"; \
    have=$(php -v | awk 'NR == 1 {print $2}'); \
    dpkg --compare-versions "$have" ge "${PHP_VERSION%%-*}" || { echo "php -v says $have, below ${PHP_VERSION%%-*}"; exit 1; }; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /tmp/pending /tmp/floor
# The start scripts hand secrets over on stdin or in the environment of one process, never as an
# argument. A changed upstream script fails the build here (exact match counts), and so does one that
# no longer parses afterwards or still names the database password on a client's command line. The
# start runs as uid 33, so the helper must be readable whatever the checkout's umask was.
COPY set_setting.php keep_secrets_off_argv.py /usr/local/share/off-argv/
RUN set -eu; \
    chmod -R a+rX /usr/local/share/off-argv; \
    python3 /usr/local/share/off-argv/keep_secrets_off_argv.py /; \
    for f in /entrypoint.sh /init_misp.sh /entrypoint_fpm.sh /utilities.sh; do bash -n "$f"; done; \
    php -l /usr/local/share/off-argv/set_setting.php; \
    ! grep -n -e '-p\$MYSQL_PASSWORD' /entrypoint*.sh /init*.sh /configure_misp.sh /utilities.sh
# The commit the application must be (docker-bake.hcl gives it: a tag alone can be moved). Empty for
# an upstream image, which its digest pins.
ARG MISP_COMMIT=
RUN [ -z "$MISP_COMMIT" ] || [ "$(cat /var/www/MISP/.git/HEAD)" = "$MISP_COMMIT" ] \
    || { echo "the application is not commit $MISP_COMMIT"; exit 1; }
USER 33

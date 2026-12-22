# SPDX-License-Identifier: Apache-2.0
# The upstream FlareSolverr image with only its Chromium upgraded (modules/media-automation/README.md,
# "Own image with a newer Chromium"): the upstream's newest release holds a Chromium older than the
# fixes for CVE-2026-87491 and CVE-2026-125350. One line is added to the application (utils.py): the
# browser starts on about:blank, because chromedriver attaching to Chromium 156 on its new tab page
# never gets an answer and FlareSolverr does not start. Everything else, the application, its version,
# user, entrypoint, command and ports, is the upstream's. FROM is the reference the role's default pins
# (tests hold the two together); move them in one change.
#   docker build --provenance=false --sbom=false -t <repository>:<tag> modules/media-automation/image
FROM ghcr.io/flaresolverr/flaresolverr:v3.5.2@sha256:c80ae007ce2ccdcd217a12426e4f039ef763ff90738c808d38810c3e59323767
# An exact Debian version. The security archive keeps only its newest one, so a later rebuild
# stops here until this is moved to the version the archive then holds.
ARG CHROMIUM_VERSION=156.0.8078.159-1~deb12u1
USER root
# Upgrades the installed binary packages of Debian's source package chromium from the image's own
# signed repositories, then refuses the build when one of them is older than wanted, or when any
# other package changed, appeared or went. The application drives /app/chromedriver, which the
# upstream moves out of the package: the upgraded driver is moved there the same way (it patches
# that file at run time, so it belongs to the application's user).
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    listing() { dpkg-query -W -f='${source:Package} ${binary:Package} ${Version} ${db:Status-Status}\n' | awk '$4 == "installed"'; }; \
    listing | awk '$1 != "chromium"' > /tmp/other.before; \
    wanted=""; for p in $(listing | awk '$1 == "chromium" {print $2}'); do wanted="$wanted $p=${CHROMIUM_VERSION}"; done; \
    [ -n "$wanted" ] || { echo "no installed chromium package in the base image"; exit 1; }; \
    apt-get update; \
    apt-get install -y --no-install-recommends --only-upgrade $wanted; \
    listing | awk '$1 == "chromium" {print $2, $3}' | while read -r p v; do \
      dpkg --compare-versions "$v" ge "$CHROMIUM_VERSION" || { echo "$p is $v, below $CHROMIUM_VERSION"; exit 1; }; \
    done; \
    mv /usr/bin/chromedriver /app/chromedriver; \
    chown flaresolverr:flaresolverr /app/chromedriver; \
    for have in "$(chromium --version | awk '{print $2}')" "$(/app/chromedriver --version | awk '{print $2}')"; do \
      dpkg --compare-versions "$have" ge "${CHROMIUM_VERSION%%-*}" || { echo "the browser or its driver says $have, below ${CHROMIUM_VERSION%%-*}"; exit 1; }; \
    done; \
    listing | awk '$1 != "chromium"' > /tmp/other.after; \
    cmp /tmp/other.before /tmp/other.after || { echo "a package other than Chromium's changed"; exit 1; }; \
    sed -i "s/^\( *\)options\.add_argument('--no-sandbox')$/&\n\1options.add_argument('about:blank')/" /app/utils.py; \
    [ "$(grep -c "options.add_argument('about:blank')" /app/utils.py)" = 1 ] || { echo "the start page line did not go into utils.py"; exit 1; }; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /tmp/other.before /tmp/other.after
USER flaresolverr

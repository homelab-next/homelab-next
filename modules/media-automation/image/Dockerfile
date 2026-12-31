# SPDX-License-Identifier: Apache-2.0
# The upstream FlareSolverr image with its Debian packages and certifi upgraded
# (modules/media-automation/README.md, "Own image with a newer Chromium"): the upstream's newest release
# keeps the packages of the day it was built, among them a Chromium older than the fixes for
# CVE-2026-87491 and CVE-2026-125350. One line is added to the application (utils.py): the browser
# starts on about:blank, because chromedriver attaching to Chromium 156 on its new tab page never gets
# an answer and FlareSolverr does not start. The application, its version, user, entrypoint, command and
# ports are the upstream's. FROM is the reference the role's default pins (tests hold the two together);
# move them in one change.
#   docker build --no-cache --provenance=false --sbom=false -t <repository>:<tag> modules/media-automation/image
FROM ghcr.io/flaresolverr/flaresolverr:v3.5.2@sha256:c80ae007ce2ccdcd217a12426e4f039ef763ff90738c808d38810c3e59323767
# The Python package and the sha256 of its wheel (from https://pypi.org/pypi/certifi/<version>/json).
# Move the two together. An exact pin in the application's requirements may be passed (it records the
# day it was written), a declared range may not; what the application imports is tried after the build.
ARG CERTIFI_VERSION=2026.10.18
ARG CERTIFI_SHA256=73191c47aaa79da394e8fee2dbc2ec827432cab56311122c9e47abf79e390f62
# The lowest version a build may end with, the fix the image must carry.
ARG CHROMIUM_VERSION=156.0.8078.159-1~deb12u1
USER root
# Upgrades every installed Debian package from the image's own signed repositories (an edited
# configuration file stays; the upstream's two stand-in packages, version 99, are left as they are),
# and, with the image's own pip, certifi, then refuses the build when a package is held or left behind,
# Chromium is below the version above, another Python distribution changed, appeared or went, or pip
# check reports a conflict it did not report before.
# The upgrade can put back what the upstream removes or moves: the hardware decoding libraries are
# removed again, and the new driver is moved to /app/chromedriver, which the application drives (it
# patches that file at run time, so it belongs to the application's user). The browser and the driver
# must then be the same version. Selenium's own download helper goes: it is only asked when no driver is
# named, the application names one always, and it is a program built with an old zip library
# (CVE-2026-115905).
RUN set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    app=/usr/local/bin/python3; \
    printf '%s --hash=sha256:%s\n' "certifi==${CERTIFI_VERSION}" "$CERTIFI_SHA256" > /tmp/wheels.txt; \
    named=$(sed 's/==.*//' /tmp/wheels.txt); \
    dists() { "$app" -I -c 'import importlib.metadata as m, sys; rows = [(str(d.metadata["Name"]).lower(), str(d.version)) for d in m.distributions()]; print(*sorted(sys.prefix + " " + n + " " + ("*" if n in sys.argv[1:] else v) for n, v in rows), sep="\n")' $named; }; \
    conflicts() { "$app" -m pip check --disable-pip-version-check > "$1" || true; [ -s "$1" ] || { echo "pip check said nothing"; exit 1; }; }; \
    dists > /tmp/dists.before; \
    conflicts /tmp/check.before; \
    held=$(apt-mark showhold); \
    [ -z "$held" ] || { echo "held packages would keep their holes: $held"; exit 1; }; \
    apt-get update --error-on=any; \
    apt-get upgrade -y --with-new-pkgs --no-install-recommends -o Dpkg::Options::=--force-confold; \
    apt-get -s dist-upgrade > /tmp/pending; \
    ! grep -E '^(Inst|Remv) ' /tmp/pending || { echo "packages are left behind by the upgrade"; exit 1; }; \
    dpkg-query -W -f='${source:Package} ${binary:Package} ${Version} ${db:Status-Status}\n' \
      | awk '$1 == "chromium" && $4 == "installed" {print $2, $3}' > /tmp/floor; \
    [ -s /tmp/floor ] || { echo "no installed chromium package in the image"; exit 1; }; \
    while read -r p v; do \
      dpkg --compare-versions "$v" ge "$CHROMIUM_VERSION" || { echo "$p is $v, below $CHROMIUM_VERSION"; exit 1; }; \
    done < /tmp/floor; \
    rm -f /usr/lib/x86_64-linux-gnu/libmfxhw* /usr/lib/x86_64-linux-gnu/mfx/*; \
    mv /usr/bin/chromedriver /app/chromedriver; \
    chown flaresolverr:flaresolverr /app/chromedriver; \
    browser=$(chromium --version | awk '{print $2}'); \
    driver=$(/app/chromedriver --version | awk '{print $2}'); \
    [ "$browser" = "$driver" ] || { echo "the browser is $browser, its driver $driver"; exit 1; }; \
    dpkg --compare-versions "$browser" ge "${CHROMIUM_VERSION%%-*}" || { echo "the browser says $browser, below ${CHROMIUM_VERSION%%-*}"; exit 1; }; \
    sed -i "s/^\( *\)options\.add_argument('--no-sandbox')$/&\n\1options.add_argument('about:blank')/" /app/utils.py; \
    [ "$(grep -c "options.add_argument('about:blank')" /app/utils.py)" = 1 ] || { echo "the start page line did not go into utils.py"; exit 1; }; \
    "$app" -m pip install --no-cache-dir --disable-pip-version-check \
      --require-hashes --no-deps --only-binary :all: -r /tmp/wheels.txt; \
    while read -r want _; do \
      have=$("$app" -I -c 'import importlib.metadata as m, sys; print(m.version(sys.argv[1]))' "${want%%==*}"); \
      [ "$have" = "${want#*==}" ] || { echo "${want%%==*} is $have, not ${want#*==}"; exit 1; }; \
    done < /tmp/wheels.txt; \
    helper=/usr/local/lib/python3.11/site-packages/selenium/webdriver/common; \
    rm -r "$helper/linux" "$helper/macos" "$helper/windows" "$helper/selenium-manager.cdx.json" \
      "$helper/selenium-manager-THIRD-PARTY-NOTICES.txt"; \
    "$app" -I -c 'import certifi'; \
    dists > /tmp/dists.after; \
    cmp /tmp/dists.before /tmp/dists.after || { echo "a Python distribution other than the named ones changed, appeared or went"; exit 1; }; \
    conflicts /tmp/check.after; \
    ! grep -vxF -f /tmp/check.before /tmp/check.after | grep -vxF 'No broken requirements found.' \
      || { echo "pip check reports a new conflict"; exit 1; }; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /tmp/wheels.txt /tmp/pending /tmp/floor /tmp/dists.before /tmp/dists.after /tmp/check.before /tmp/check.after
USER flaresolverr

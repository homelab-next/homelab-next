#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: image-off-argv
#   kind: tool
#   purpose: Patch the application image's start scripts at build time so no password or key is a process argument.
#   owner: maintainers
#   trigger: [manual]
#   inputs: optional root directory of the image's files (default /); run by modules/misp/image/Dockerfile
#   outputs: the patched start scripts; on a mismatch, one line per patch that did not fit
#   exit:
#     "0": patched
#     "1": the upstream scripts changed; nothing written
"""Patches the upstream image's start scripts so no password or key is a process argument.

Run by the Dockerfile. Each patch names the exact text it replaces and how often that text must be
there; any other count, in any file, fails the build before a single file is written.

Usage: keep_secrets_off_argv.py [root]     (root: where the image's files are, default /)
"""

import pathlib
import sys

SET_SETTING = "/usr/local/share/off-argv/set_setting.php"

_SET_SETTING_CALL = (
    "sudo -u www-data /var/www/MISP/app/Console/cake Admin setSetting -q "
    '$command_args "$setting" "$default_value"'
)

# the settings named in sensitive_settings get their value on stdin (printf is a shell builtin);
# every other setting keeps the upstream's call
_SET_SETTING_FUNCTION = f"""set_setting() {{
    local command_args="$1" setting="$2" value="$3"
    if [[ " ${{sensitive_settings[@]}} " =~ " ${{setting}} " ]]; then
        printf '%s' "$value" | sudo -u www-data php {SET_SETTING} $command_args "$setting"
    else
        sudo -u www-data /var/www/MISP/app/Console/cake Admin setSetting -q $command_args "$setting" "$value"
    fi
}}

# Check whether passed env variables are defined
"""

_SESSION_LINE = (
    "s|.*session.save_path = .*|session.save_path = '$(echo $REDIS_HOST | grep -E '^\\w+://' "
    "|| echo tcp://$REDIS_HOST):$REDIS_PORT?auth=${ESCAPED}'|"
)

# (file, upstream text, replacement, how often the upstream text must occur)
PATCHES = (
    # the database client reads its password from the environment
    (
        "entrypoint.sh",
        'export MYSQL_CMD="mysql -u $MYSQL_USER -p$MYSQL_PASSWORD -P',
        'export MYSQL_PWD="$MYSQL_PASSWORD"\nexport MYSQL_CMD="mysql -u $MYSQL_USER -P',
        1,
    ),
    # no published default stands in for a missing cache password
    (
        "entrypoint.sh",
        "export REDIS_PASSWORD=${REDIS_PASSWORD:-redispassword}",
        "export REDIS_PASSWORD=${REDIS_PASSWORD:?REDIS_PASSWORD is not set}",
        1,
    ),
    # the database password reaches sed as a script on stdin
    (
        "entrypoint_nginx.sh",
        'safe_sed_i "s/db\\s*password/$MYSQL_PASSWORD/" $MISP_APP_CONFIG_PATH/database.php',
        "printf '%s\\n' \"s/db\\s*password/$MYSQL_PASSWORD/\" "
        "| safe_sed_i -f /dev/stdin $MISP_APP_CONFIG_PATH/database.php",
        1,
    ),
    # so does the cache password of the PHP session store
    (
        "entrypoint_fpm.sh",
        f'sed -i "{_SESSION_LINE}" "$FILE"',
        f'printf \'%s\\n\' "{_SESSION_LINE}" | sed -i -f /dev/stdin "$FILE"',
        1,
    ),
    # the settings the start enforces or fills in
    (
        "utilities.sh",
        _SET_SETTING_CALL,
        'set_setting "$command_args" "$setting" "$default_value"',
        2,
    ),
    (
        "utilities.sh",
        "# Check whether passed env variables are defined\n",
        _SET_SETTING_FUNCTION,
        1,
    ),
    ("utilities.sh", '    "Security.salt"\n', '    "Security.salt"\n    "Proxy.password"\n', 1),
)


def patched(root):
    """{path: new text} for every file, or SystemExit naming each patch that does not fit."""
    texts, wrong = {}, []
    for name, old, new, count in PATCHES:
        path = root / name
        text = texts[path] if path in texts else path.read_text()
        found = text.count(old)
        if found != count:
            wrong.append(f"{name}: expected {count} of {old!r}, found {found}")
        texts[path] = text.replace(old, new)
    if wrong:
        raise SystemExit(
            "the upstream image's scripts changed, nothing patched:\n" + "\n".join(wrong)
        )
    return texts


def main(argv):
    for path, text in patched(pathlib.Path(argv[1] if len(argv) > 1 else "/")).items():
        path.write_text(text)


if __name__ == "__main__":
    main(sys.argv)

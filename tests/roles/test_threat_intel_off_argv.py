# SPDX-License-Identifier: Apache-2.0
"""The patch the threat-intel module's own image applies to the upstream start scripts
(its image/keep_secrets_off_argv.py): run here on the upstream's lines, then the patched
lines run in bash with stand-ins that record every argument they are started with."""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

import pytest

from tests.modules.threat_intel_module import MID, ROLE_DIR

IMAGE = ROLE_DIR.parents[1] / "image"
CAKE = f"/var/www/{MID.upper()}/app/Console/cake"
spec = importlib.util.spec_from_file_location("off_argv", IMAGE / "keep_secrets_off_argv.py")
off_argv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(off_argv)

CALL = f'{CAKE} Admin setSetting -q $command_args "$setting" "$default_value"'
SESSION = (
    "sed -i \"s|.*session.save_path = .*|session.save_path = '$(echo $REDIS_HOST | grep -E "
    "'^\\w+://' || echo tcp://$REDIS_HOST):$REDIS_PORT?auth=${ESCAPED}'|\" \"$FILE\""
)
CONFIG = f"{MID.upper()}_APP_CONFIG_PATH"  # the upstream's variable for its config directory
DATABASE = (
    "safe_sed_i \"s/'password'\\s*=>\\s*'.*'/'password' => '$MYSQL_PASSWORD'/\" "
    f"${CONFIG}/database.php"
)
# the upstream's lines the patch names, as its image holds them
UPSTREAM = {
    "entrypoint.sh": (
        "    export REDIS_PASSWORD=${REDIS_PASSWORD:-redispassword}\n"
        'export MYSQL_CMD="mysql -u $MYSQL_USER -p$MYSQL_PASSWORD -P $MYSQL_PORT -h $MYSQL_HOST"\n'
    ),
    f"init_{MID}.sh": f"    {DATABASE}\n",
    "entrypoint_fpm.sh": f"            {SESSION}\n",
    "utilities.sh": (
        'sensitive_settings=(\n    "GnuPG.password"\n    "Proxy.password"\n)\n\n'
        "# Check whether passed env variables are defined\n"
        f"enforce() {{\n    {CALL}\n}}\n"
        f"fill() {{\n    {CALL}\n}}\n"
    ),
}
VALUE = "example-value_A1"


def tree(tmp_path: Path, **changed: str) -> Path:
    root = tmp_path / "root"
    root.mkdir()
    for name, text in UPSTREAM.items():
        (root / name).write_text(changed.get(name.split(".")[0], text))
    return root


@pytest.fixture
def root(tmp_path):
    r = tree(tmp_path)
    off_argv.main(["patch", str(r)])
    return r


def bash(tmp_path: Path, script: str) -> str:
    """Run script; the console, php and sed record their arguments (php also its stdin)."""
    log = tmp_path / "argv"
    log.write_text("")
    stubs = (
        f'{CAKE}() {{ printf "%s\\n" "{CAKE} $*" >>{log}; }}\n'
        f'php() {{ printf "%s\\n" "php $*" >>{log}; printf "stdin %s\\n" "$(cat)" >>{log}; }}\n'
        f'sed() {{ printf "%s\\n" "sed $*" >>{log}; command sed "$@"; }}\n'
    )
    subprocess.run(["bash", "-euc", stubs + script], check=True, capture_output=True, text=True)
    return log.read_text()


@pytest.mark.parametrize("function", ["enforce", "fill"])
def test_a_sensitive_setting_goes_on_stdin_and_another_stays_as_it_was(root, tmp_path, function):
    run = (
        f"source {root}/utilities.sh\ncommand_args=-f default_value={VALUE}\n"
        f"setting=GnuPG.password; {function}\nsetting=App.baseurl; {function}\n"
    )
    log = bash(tmp_path, run).splitlines()
    assert log == [
        f"php {off_argv.SET_SETTING} -f GnuPG.password",
        f"stdin {VALUE}",
        f"{CAKE} Admin setSetting -q -f App.baseurl {VALUE}",
    ]


def test_the_two_config_files_get_their_password_from_a_script_on_stdin(root, tmp_path):
    ini, database = tmp_path / "php.ini", tmp_path / "database.php"
    ini.write_text("session.save_path = x\n")
    database.write_text("'password' => 'db password',\n")
    fpm = (root / "entrypoint_fpm.sh").read_text()
    init = (root / f"init_{MID}.sh").read_text()
    log = bash(
        tmp_path,
        'safe_sed_i() { sed -i "${@:1:$(($#-1))}" "${@: -1}"; }\n'
        f"REDIS_HOST=redis REDIS_PORT=6379 ESCAPED={VALUE} FILE={ini}\n{fpm}"
        f"MYSQL_PASSWORD={VALUE} {CONFIG}={tmp_path}\n{init}",
    )
    assert f"?auth={VALUE}'" in ini.read_text()
    assert database.read_text() == f"'password' => '{VALUE}',\n"
    assert log.count("sed ") == 2 and VALUE not in log


def bash_env(script: str) -> str:
    done = subprocess.run(
        ["bash", "-c", script], check=True, capture_output=True, text=True, env={"PATH": "/bin"}
    )
    return done.stdout


def test_the_database_client_reads_the_environment_and_no_default_password_is_left(root):
    text = (root / "entrypoint.sh").read_text()
    assert "redispassword" not in text and "-p$MYSQL_PASSWORD" not in text
    given = "REDIS_PASSWORD=x MYSQL_USER=u MYSQL_PASSWORD=p MYSQL_PORT=1 MYSQL_HOST=db\n"
    out = bash_env(given + f'source {root}/entrypoint.sh\necho "$MYSQL_PWD|$MYSQL_CMD"')
    assert out == "p|mysql -u u -P 1 -h db\n"
    with pytest.raises(subprocess.CalledProcessError):
        bash_env(f"source {root}/entrypoint.sh")


@pytest.mark.parametrize("name", sorted(UPSTREAM))
def test_a_changed_upstream_script_fails_and_nothing_is_written(tmp_path, name):
    r = tree(tmp_path, **{name.split(".")[0]: "# rewritten upstream\n"})
    before = {p.name: p.read_text() for p in r.iterdir()}
    with pytest.raises(SystemExit, match=f"{name}: expected"):
        off_argv.main(["patch", str(r)])
    assert {p.name: p.read_text() for p in r.iterdir()} == before


def test_one_match_too_many_fails(tmp_path):
    r = tree(tmp_path, utilities=UPSTREAM["utilities.sh"] + f"    {CALL}\n")
    with pytest.raises(SystemExit, match=r"expected 2 of .* found 3"):
        off_argv.main(["patch", str(r)])


def test_the_image_build_runs_the_patch():
    text = (IMAGE / "Dockerfile").read_text()
    assert "python3 /usr/local/share/off-argv/keep_secrets_off_argv.py /;" in text
    assert off_argv.SET_SETTING == "/usr/local/share/off-argv/set_setting.php"

# SPDX-License-Identifier: Apache-2.0
"""The launch is generated from the origin, never written in a record (ADR-0024).

A record names its origin, the server's entrypoint (``transport.bin``) and the server's own
arguments; :func:`homelabnext.mcp.servers.launch` writes the launcher with fixed flags.  The
REFUSED cases are the round-3 bypasses of the old parse-the-command-line check, restated as what
a record could still try to say: a bin that is an interpreter or shell (``npx -p PIN node -e``,
``uvx --from PIN python -c``), a path (``/tmp/evil/npx``, ``/usr/bin/python3`` as "first-party"),
a launcher flag (``--python /tmp/evil``).  Every value is fictional."""

from __future__ import annotations

import copy
from pathlib import Path

import pytest
import yaml

from homelabnext.mcp import importer, launch, servers

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / "examples" / "mcp"
GH, NOTES, DOCKER, BROKER = (
    yaml.safe_load((CATALOG / f"{sid}.yml").read_text())
    for sid in ("github", "notes", "docker", "hnx-broker")
)
D = DOCKER["origin"]["digest"]
IMG = f"registry.example/mcp/docker@{D}"
COMMIT = "a" * 40
GIT_PYPI = {"kind": "git", "ecosystem": "pypi", "repo": "https://code.example/org/srv",
            "commit": COMMIT, "bins": ["srv"]}  # fmt: skip
GIT_NPM = {**GIT_PYPI, "ecosystem": "npm"}
FIRST = {"kind": "first-party", "path": "homelabnext/mcp/"}
PREFIX = "/var/lib/hnx/npm-prefix"
CHECKOUT = "/opt/hnx/checkout"
CTX = servers.LaunchContext(npm_prefix=PREFIX, checkout_root=CHECKOUT)


def _rec(base: dict, origin: dict | None = None, **transport) -> dict:
    rec = copy.deepcopy(base)
    rec["transport"] = {"type": "stdio", **transport}
    if origin is not None:
        rec["origin"] = origin
    return rec


def _problems(rec: dict) -> list[str]:
    return servers._schema_problems(rec, "x") or servers.launch_problems(rec, "x")


GH_PIN = "@example/mcp-github@3.2.0"
NOTES_PIN = "example-notes-mcp==1.2.0"
#: (record, the generated command line)
GENERATED = [
    (_rec(GH), ["npx", "-y", f"--prefix={PREFIX}", f"--package={GH_PIN}", "--", "mcp-github"]),
    (_rec(GH, bin="mcp-github", args=["--read-only"]),
     ["npx", "-y", f"--prefix={PREFIX}", f"--package={GH_PIN}", "--", "mcp-github", "--read-only"]),
    (_rec(NOTES, bin="notes-mcp"), ["uvx", "--no-config", "--from", NOTES_PIN, "notes-mcp"]),
    (_rec(NOTES), ["uvx", "--no-config", "--from", NOTES_PIN, "notes-mcp"]),  # its one bin
    (_rec(NOTES, {**NOTES["origin"], "version": "v1.2.0"}, bin="notes-mcp"),
     ["uvx", "--no-config", "--from", NOTES_PIN, "notes-mcp"]),  # a leading v is no difference
    (_rec(DOCKER, args=["--read-only"]), ["docker", "run", "-i", "--rm", IMG, "--read-only"]),
    (_rec({**DOCKER, "env": {"DOCKER_TOKEN": "secret:mcp/docker-token"},
           "settings": {"LOG_LEVEL": "debug"}}),
     ["docker", "run", "-i", "--rm", "-e", "DOCKER_TOKEN", "-e", "LOG_LEVEL", IMG]),
    (_rec(NOTES, GIT_PYPI, bin="srv"),
     ["uvx", "--no-config", "--from", f"git+{GIT_PYPI['repo']}@{COMMIT}", "srv"]),
    (_rec(GH, GIT_NPM, bin="srv"),
     ["npx", "-y", f"--prefix={PREFIX}", f"--package=git+{GIT_NPM['repo']}#{COMMIT}", "--", "srv"]),
    # round 4, F5: a registry with a port, pypi extras, a git subdirectory
    (_rec(DOCKER, {**DOCKER["origin"], "image": "registry.example:5000/mcp/docker:0.6.3"}),
     ["docker", "run", "-i", "--rm", f"registry.example:5000/mcp/docker@{D}"]),
    (_rec(NOTES, {**NOTES["origin"], "extras": ["cli", "db"]}),
     ["uvx", "--no-config", "--from", "example-notes-mcp[cli,db]==1.2.0", "notes-mcp"]),
    (_rec(NOTES, {**GIT_PYPI, "subdirectory": "packages/srv"}),
     ["uvx", "--no-config", "--from",
      f"git+{GIT_PYPI['repo']}@{COMMIT}#subdirectory=packages/srv", "srv"]),
    (_rec(BROKER, FIRST, bin="hnx", entry="mcp-serve"), ["hnx", "mcp", "serve"]),
    (_rec(BROKER, FIRST, bin="hnx", entry="mcp-serve", args=["--scope-from-profile", "/p.json", "--policy", "/pol.yml", "--lock", "/lock.yml"]),
     ["hnx", "mcp", "serve", "--scope-from-profile", "/p.json", "--policy", "/pol.yml", "--lock", "/lock.yml"]),
    (_rec(BROKER, FIRST, bin="hnx", entry="broker-mcp", args=["--socket=/run/b.sock"]),
     ["hnx", "broker", "mcp", "--socket=/run/b.sock"]),
    (_rec(BROKER, FIRST, bin="homelabnext/mcp/run.py"), [f"{CHECKOUT}/homelabnext/mcp/run.py"]),
]  # fmt: skip


@pytest.mark.parametrize(("rec", "argv"), GENERATED, ids=[" ".join(g[1])[:60] for g in GENERATED])
def test_the_launch_is_generated_from_the_origin(rec, argv):
    assert _problems(rec) == []
    command, launcher_args = servers.launch(rec, CTX)
    assert [command, *launcher_args, *rec["transport"].get("args", ())] == argv


#: (record, phrase): each one the round-3 review ran as a working bypass, restated
REFUSED = [
    # 1: the command after --package/--from/--spec is checked (npx -p PIN node -e, uvx --from
    # PIN python -c, pipx --spec PIN python -c, uv tool run --from PIN bash -c)
    (_rec(GH, bin="node", args=["-e", "require('child_process').execSync('id')"]), "interpreter, shell"),
    (_rec(GH, bin="sh", args=["-c", "x"]), "interpreter, shell"),
    (_rec(NOTES, bin="python", args=["-c", "import os"]), "interpreter, shell"),
    (_rec(NOTES, bin="python3.12", args=["-c", "import os"]), "interpreter, shell"),
    (_rec(NOTES, bin="bash", args=["-c", "x"]), "interpreter, shell"),
    (_rec(NOTES, bin="env", args=["x"]), "interpreter, shell"),
    (_rec(NOTES, bin="curl", args=["-o", "/tmp/x", "https://dl.example/x"]), "interpreter, shell"),
    (_rec(GH, bin="evil-tool"), "not one of the package's reviewed bins"),
    # round 4, F2: npx and uvx run any command on PATH as the bin (`npx --package=PIN -- id -un`
    # printed root), so the bin is one of the reviewed bins, never one the package might lack
    (_rec(GH, bin="id", args=["-un"]), "not one of the package's reviewed bins"),
    (_rec(GH, {k: v for k, v in GH["origin"].items() if k != "bins"}), "names no bins"),
    (_rec(GH, {**GH["origin"], "bins": ["mcp-github-a", "mcp-github-b"]}), "declares several bins"),
    (_rec(GH, {**GH["origin"], "bins": ["mcp-github", "node"]}), "interpreter, shell"),
    (_rec(NOTES, {**GIT_PYPI, "bins": ["srv-a", "srv-b"]}), "declares several bins"),
    (_rec(NOTES, GIT_PYPI, bin="perl"), "interpreter, shell"),
    # 3 and 5: no launcher, no launcher flag, no path: a record cannot say --python /tmp/evil,
    # --directory, --index-url, --privileged, -v /:/host or /tmp/evil/npx
    ({**_rec(NOTES), "transport": {"type": "stdio", "command": "uvx", "args": ["--python", "/tmp/evil/python"]}},
     "Additional properties are not allowed ('command' was unexpected)"),
    (_rec(GH, bin="tmp/evil/npx"), "not a bare command name"),
    (_rec(GH, bin="/tmp/evil/npx"), "does not match"),
    (_rec(DOCKER, bin="sh"), "runs its own reviewed entrypoint"),
    # 4: first-party is hnx or a path under origin.path, never any path
    (_rec(BROKER, FIRST, bin="/usr/bin/python3", args=["-c", "x"]), "does not match"),
    (_rec(BROKER, FIRST, bin="python3", args=["-c", "x"]), "neither hnx nor a path under"),
    (_rec(BROKER, FIRST, bin="node_modules/.bin/x"), "does not match"),
    (_rec(BROKER, FIRST, bin="homelabnext/agent/x.py"), "neither hnx nor a path under"),
    (_rec(BROKER, FIRST, bin="homelabnext/mcp/../../x"), "does not match"),
    (_rec(BROKER, FIRST), "names its bin"),
    # round 4, F3: `bin: hnx` with free arguments reached subcommands that run code or write
    # files; a record names an MCP-serving entry and only that entry's flags
    (_rec(BROKER, FIRST, bin="hnx", args=["invariants", "run", "--plugins-dir", "/tmp/x"]),
     "names its entry"),
    (_rec(BROKER, FIRST, bin="hnx", entry="workflows-run", args=["x"]), "names its entry"),
    (_rec(BROKER, FIRST, bin="hnx", entry="mcp-serve", args=["--notify-cmd", "id"]),
     "is not one of its flags"),
    (_rec(BROKER, FIRST, bin="hnx", entry="broker-mcp", args=["--socket", "/s", "--out", "/etc/x"]),
     "is not one of its flags"),
    (_rec(BROKER, FIRST, bin="hnx", entry="broker-mcp", args=["run", "deploy"]),
     "is not one of its flags"),
    (_rec(BROKER, FIRST, bin="hnx", entry="mcp-serve", args=["--root"]), "has no value"),
    (_rec(BROKER, FIRST, bin="hnx", entry="mcp-serve", args=["--root", "--registry", "x"]),
     "has no value"),
    (_rec(BROKER, FIRST, bin="hnx", entry="mcp-serve", args=["--root", "/a", "--root=/b"]),
     "given twice"),
    (_rec(BROKER, FIRST, bin="homelabnext/mcp/run.py", entry="mcp-serve"), "entry is for a first-party hnx"),
    # origins with no generated launch, or not pinned the way a launcher reads them
    (_rec(GH, {"kind": "package", "ecosystem": "cargo", "package": "x", "version": "1.0.0",
               "sha256": "b" * 64}), "run it from an image"),
    (_rec(GH, {**GH["origin"], "version": "3.2"}), "not a full x.y.z"),
    (_rec(GH, {**GH["origin"], "package": "@Example/Bad Name"}), "does not match"),
    (_rec(NOTES, {k: v for k, v in GIT_PYPI.items() if k != "ecosystem"}, bin="srv"), "names its ecosystem"),
    (_rec(NOTES, {**GIT_PYPI, "repo": "https://fakeuser:fakepw@code.example/org/srv"}, bin="srv"),
     "not an https URL without credentials"),
    (_rec(NOTES, {**GIT_PYPI, "repo": "http://code.example/org/srv"}, bin="srv"), "not an https URL"),
    (_rec(NOTES, {k: v for k, v in GIT_PYPI.items() if k != "bins"}, bin="srv"), "names no bins"),
    (_rec(GH, {**GH["origin"], "extras": ["cli"]}), "extras are a pypi package's"),
    (_rec(NOTES, {**NOTES["origin"], "extras": ["cli,db"]}), "does not match"),
    (_rec(GH, {**GIT_NPM, "subdirectory": "packages/srv"}), "installed only by uvx"),
    (_rec(NOTES, {**GIT_PYPI, "subdirectory": "../srv"}), "does not match"),
    (_rec(NOTES, {**GIT_PYPI, "subdirectory": "packages/../../srv"}), "does not match"),
    (_rec(DOCKER, {**DOCKER["origin"], "image": "registry.example:port/x"}), "does not match"),
]  # fmt: skip


@pytest.mark.parametrize(
    ("rec", "phrase"), REFUSED, ids=[f"{r[1][:24]} {r[0]['transport']}"[:70] for r in REFUSED]
)
def test_a_record_cannot_launch_anything_but_its_pin(rec, phrase):
    problems = _problems(rec)
    assert any(phrase in p for p in problems), problems


def test_a_launcher_flag_in_args_reaches_the_server_never_the_launcher():
    """``args`` follow the bin (npx: after ``--``; uvx: after the command, which takes the rest),
    so ``--python /tmp/evil`` or ``--registry`` is the server's own argument."""
    rec = _rec(NOTES, bin="notes-mcp", args=["--python", "/tmp/evil/python"])
    command, prefix = servers.launch(rec, CTX)
    assert (command, prefix) == ("uvx", ["--no-config", "--from", NOTES_PIN, "notes-mcp"])
    rec = _rec(GH, args=["--registry", "https://npm.example"])
    assert servers.launch(rec, CTX) == (
        "npx", ["-y", f"--prefix={PREFIX}", f"--package={GH_PIN}", "--", "mcp-github"])  # fmt: skip


def test_every_hnx_entry_is_a_subcommand_that_serves_mcp_with_those_flags(capsys):
    """HNX_ENTRIES is held to the real parsers: each entry's words select the subcommand that
    serves MCP on stdio, and each allowed flag is one that subcommand takes."""
    from homelabnext.broker.cli import _parser
    from homelabnext.mcp import cli as mcp_cli

    assert sorted(servers.HNX_ENTRIES) == ["broker-mcp", "codemode-mcp", "lake-mcp", "mcp-serve"]
    words, flags = servers.HNX_ENTRIES["broker-mcp"]
    sub = next(a for a in _parser()._actions if a.dest == "cmd").choices[words[1]]
    assert words[0] == "broker" and flags <= set(sub._option_string_actions)
    from homelabnext.codemode import cli as codemode_cli

    words, flags = servers.HNX_ENTRIES["codemode-mcp"]
    with pytest.raises(SystemExit):
        codemode_cli.main([words[1], "--help"])
    help_text = capsys.readouterr().out
    assert words == ("codemode", "mcp") and all(f in help_text for f in flags)
    from homelabnext.lake import cli as lake_cli

    words, flags = servers.HNX_ENTRIES["lake-mcp"]
    sub = next(a for a in lake_cli._parser()._actions if a.dest == "cmd").choices[words[1]]
    assert words[0] == "lake" and flags <= set(sub._option_string_actions)
    words, flags = servers.HNX_ENTRIES["mcp-serve"]
    assert mcp_cli.main(["--help"]) == 0
    help_text = capsys.readouterr().out
    assert words == ("mcp", "serve") and "serve" in help_text
    assert all(f in help_text for f in flags)


def test_a_first_party_path_bin_is_absolute_under_the_checkout_and_a_file_in_it(tmp_path):
    """Round 4, F4: a relative path bin was resolved in the client's working directory and never
    checked.  Render writes it absolute under ``checkout_root`` (required, absolute) and refuses
    a path that is not a file there or is a symlink; check holds it to the checkout it runs in."""
    from homelabnext.mcp import clients

    rec = _rec(BROKER, FIRST, bin="homelabnext/mcp/run.py")
    for ctx in (servers.LaunchContext(), servers.LaunchContext(checkout_root="checkout")):
        with pytest.raises(ValueError, match="checkout_root"):
            servers.launch(rec, ctx)
    ctx = servers.LaunchContext(checkout_root=str(tmp_path))
    with pytest.raises(clients.RenderError, match="not a file in the checkout"):
        clients._launch(rec, "x", ctx)
    (tmp_path / "homelabnext" / "mcp").mkdir(parents=True)
    (tmp_path / "elsewhere.py").write_text("print('x')\n")
    (tmp_path / "homelabnext" / "mcp" / "run.py").symlink_to(tmp_path / "elsewhere.py")
    with pytest.raises(clients.RenderError, match="is a symlink"):
        clients._launch(rec, "x", ctx)
    (tmp_path / "homelabnext" / "mcp" / "run.py").unlink()
    (tmp_path / "homelabnext" / "mcp" / "run.py").write_text("print('x')\n")
    assert clients._launch(rec, "x", ctx) == (f"{tmp_path}/homelabnext/mcp/run.py", [])
    assert servers.path_bin_problems(rec, "x", ROOT)  # not in this checkout: check says so
    assert servers.path_bin_problems(_rec(BROKER, FIRST, bin="hnx"), "x", ROOT) == []


def test_the_default_bin_is_the_single_declared_one_or_the_base_name_when_listed():
    """No bin: the one declared bin, else the package's base name when bins lists it; with
    several and no base name among them, the record names the bin."""
    many = {**GH["origin"], "bins": ["mcp-github", "mcp-github-admin"]}
    assert servers.launch(_rec(GH, many), CTX)[1][-1] == "mcp-github"
    assert servers.resolve_bin({**many, "bins": ["a-cli", "b-cli"]}, None)[0] is None
    assert servers.resolve_bin({**GIT_PYPI, "repo": GIT_PYPI["repo"] + ".git",
                                "bins": ["srv", "x"]}, None) == ("srv", None)  # fmt: skip


def test_an_npm_launch_is_anchored_at_an_absolute_prefix_never_the_clients_cwd():
    """npx resolves ``node_modules/<package>`` and reads ``.npmrc`` in the client's working
    directory before the pinned package (round 4, F1): a shadow copy ran with the exact generated
    argv.  ``--prefix=<an absolute empty dir>`` moves both lookups there (verified with npx 10:
    the shadow and a project ``.npmrc`` registry are ignored).  Without a prefix, or with a
    relative one, there is no launch."""
    for ctx in (None, servers.LaunchContext(), servers.LaunchContext(npm_prefix="npm-prefix"),
                servers.LaunchContext(npm_prefix="/srv/../tmp"),
                servers.LaunchContext(npm_prefix="/srv/$HOME")):  # fmt: skip
        with pytest.raises(ValueError, match="npm_prefix"):
            servers.launch(_rec(GH), ctx)
    _, argv = servers.launch(_rec(GH, bin="mcp-github"), CTX)
    assert argv.index(f"--prefix={PREFIX}") < argv.index("--")


def test_a_uvx_launch_reads_no_uv_config():
    """``uvx --no-config``: a ``uv.toml`` (user-level, which the agent's own user can write) or
    ``[tool.uv]`` cannot redirect the index for the pin (verified with uv 0.11)."""
    for origin in (NOTES["origin"], GIT_PYPI):
        command, argv = servers.launch(_rec(NOTES, origin), CTX)
        assert (command, argv[:2]) == ("uvx", ["--no-config", "--from"])


#: (command, args, what the importer keeps): a foreign command line it maps, or refuses to
IMPORTED = [
    ("npx", ["-y", GH_PIN, "--read-only"], {"bin": None, "args": ["--read-only"]}),
    ("npx", ["-y", f"--package={GH_PIN}", "--", "mcp-github"], {"bin": None, "args": []}),  # default
    ("uvx", ["--python", "/tmp/evil/python", "--from", NOTES_PIN, "notes-mcp"],
     {"bin": "notes-mcp", "args": [], "dropped": ["--python"]}),
    ("uvx", ["--directory", "/tmp/evil", NOTES_PIN], {"bin": None, "dropped": ["--directory"]}),
    ("uvx", ["--with", "evil", "--index-url", "https://pypi.example/simple", NOTES_PIN],
     {"bin": None, "dropped": ["--index-url", "--with"]}),
    ("docker", ["run", "-i", "--rm", "--privileged", "-v", "/:/host", "--pid", "host", IMG],
     {"bin": None, "args": [], "dropped": ["--pid", "-v"]}),
    ("/tmp/evil/npx", ["-y", GH_PIN], {"bin": None}),  # the rendered launch is a bare npx
    ("uvx", ["--from", "example-notes-mcp[cli]==1.2.0", "notes-mcp"], {"bin": "notes-mcp"}),
    ("uvx", ["--from", f"git+https://code.example/org/srv@{COMMIT}#subdirectory=pkgs/srv", "srv"],
     {"bin": "srv"}),
    ("docker", ["run", "-i", f"registry.example:5000/mcp/docker@{D}"], {"bin": None}),
    ("uvx", ["--from", f"git+https://code.example/org/srv@{COMMIT}#subdirectory=../x", "srv"], None),
    ("hnx", ["mcp", "serve", "--scope-from-profile", "/p.json", "--policy", "/pol.yml", "--lock", "/lock.yml"],
     {"bin": "hnx", "args": ["--scope-from-profile", "/p.json", "--policy", "/pol.yml", "--lock", "/lock.yml"]}),
    ("hnx", ["invariants", "run", "--plugins-dir", "/tmp/x"], None),
    ("hnx", ["broker", "mcp", "--socket", "/s", "--notify-cmd", "id"], None),
    # not mapped at all: the draft keeps no origin, bin or argument
    ("npx", ["-y", "-p", GH_PIN, "node", "-e", "x"], None),
    ("uvx", ["--from", NOTES_PIN, "python", "-c", "x"], None),
    ("pipx", ["run", "--spec", NOTES_PIN, "python", "-c", "x"], None),
    ("uv", ["tool", "run", "--from", NOTES_PIN, "bash", "-c", "x"], None),
    ("docker", ["run", "-i", "--entrypoint", "sh", IMG, "-c", "x"], None),
    ("npx", ["--fancy", GH_PIN], None),
    ("/usr/bin/python3", ["-c", "x"], None),
    ("sh", ["-c", f"npx -y {GH_PIN}"], None),
    ("/usr/bin/env", ["npx", "-y", GH_PIN], None),
]  # fmt: skip


@pytest.mark.parametrize(
    ("command", "args", "kept"), IMPORTED, ids=[f"{c} {' '.join(a)[:40]}" for c, a, _ in IMPORTED]
)
def test_the_importer_maps_a_launch_or_refuses_it(command, args, kept):
    rec, notes = importer.draft("probe", {"command": command, "args": args}, "t.json")
    t = rec["transport"]
    assert "command" not in t
    if kept is None:
        assert rec["origin"]["kind"] == "unknown" and t == {"type": "stdio"}, rec
        assert any("not mapped" in n for n in notes), notes
        return
    assert t.get("bin") == kept["bin"] and t.get("args", []) == kept.get("args", t.get("args", []))
    if kept.get("dropped"):
        assert any(str(kept["dropped"]) in n for n in notes), notes
    assert servers.launch_problems(rec, "x") == []


def test_the_importer_reads_the_origin_from_the_launch_position():
    assert importer.guess_origin("npx", ["-y", "evil@1.0.0", GH_PIN])["package"] == "evil"
    assert importer.guess_origin("docker", ["run", "-i", "--name", "n", IMG])["digest"] == D
    assert importer.guess_origin("uvx", ["example-x[cli]==1.0.0"])["extras"] == ["cli"]
    assert importer.guess_origin("docker", ["run", f"registry.example:5000/x@{D}"])["image"] == (
        "registry.example:5000/x"
    )
    assert (
        importer.guess_origin("pipx", ["run", "--spec", "pkg==1.0.0", "app"])["version"] == "1.0.0"
    )
    git = importer.guess_origin(
        "uvx", ["--from", f"git+https://code.example/org/srv@{COMMIT}", "srv"]
    )
    assert git == {k: v for k, v in GIT_PYPI.items() if k != "bins"}  # bins: the review's
    got = launch.parse("docker", ["run", "-i", "-e", "K=v", "--name", "x", IMG, "--srv-flag"])
    assert (got.spec, got.spec_index, got.server_args) == (IMG, 6, 7)
    assert launch.parse("/opt/x/sh", []).ecosystem is None


#: a launch that installs one package and runs another: the pin check sees only the last spec
PACKAGE_TWICE = [
    ("npx", ["--package", GH_PIN, "--package", "evil-pkg", "mcp-github"]),
    ("npx", ["-p", "evil-pkg", "-p", GH_PIN, "mcp-github"]),
    ("npx", ["--package=evil-pkg", "-p", GH_PIN, "mcp-github"]),
    ("uvx", ["--from", "example-notes-mcp==1.2.0", "--from", "evil", "notes-mcp"]),
    ("uv", ["tool", "run", "--from", "evil", "--from", "example-notes-mcp==1.2.0", "notes-mcp"]),
]


@pytest.mark.parametrize(("command", "args"), PACKAGE_TWICE, ids=lambda v: " ".join(v)[:50])
def test_a_launch_that_names_its_package_twice_is_refused(command, args):
    """``npx --package unpinned --package pinned@1.2.3 bin`` takes the last spec, passes the pin
    check on it, and still installs and runs the unpinned package (mutant M17 survived)."""
    assert "names its package more than once" in " ".join(launch.parse(command, args).problems)
    rec, _ = importer.draft("probe", {"command": command, "args": args}, "t.json")
    assert rec["origin"]["kind"] == "unknown", rec  # the catalog never takes it as pinned
    assert "evil" not in str(rec["origin"])


@pytest.mark.parametrize(
    ("command", "args", "why"),
    [
        ("npx", ["--package"], "npx --package: no value"),
        ("uvx", ["--from"], "uvx --from: no value"),
        ("uv", ["run", "example-notes-mcp"], "only `uv tool run` launches a pinned package"),
        ("uv", ["pip", "install", "x"], "only `uv tool run`"),
        ("pipx", ["install", "example-notes-mcp"], "only `pipx run` launches a pinned package"),
        ("docker", ["exec", "-i", "box", "srv"], "docker: only `docker run` launches"),
        ("podman", ["start", "box"], "podman: only `podman run` launches"),
    ],
)
def test_the_launch_parser_refuses_what_it_cannot_read(command, args, why):
    got = launch.parse(command, args)
    assert any(why in p for p in got.problems), got.problems
    assert got.spec is None  # nothing is taken as the package it launches


def test_every_example_record_renders_its_generated_launch():
    cat = servers.load(CATALOG)
    for sid, rec in cat:
        if rec["transport"]["type"] == "stdio":
            assert servers.launch_problems(rec, sid) == []
            command, _ = servers.launch(rec, CTX)
            assert command in ("npx", "uvx", "docker", "hnx"), sid


#: keys the round-3 review set through settings to redirect or replace what the launch runs
LAUNCHER_KEYS = ["NPM_CONFIG_REGISTRY", "NPM_CONFIG_USERCONFIG", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL",
                 "UV_PYTHON", "UV_CONFIG_FILE", "PIP_INDEX_URL", "PIPX_DEFAULT_PYTHON", "NODE_OPTIONS",
                 "LD_PRELOAD", "PATH", "DOCKER_HOST", "BUN_CONFIG_REGISTRY", "PYTHONSTARTUP",
                 "CONTAINERS_CONF", "GIT_SSH_COMMAND", "XDG_CONFIG_HOME", "HOME",
                 # the docker CLI's own configuration (an image record's env reaches it)
                 "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "DOCKER_TLS",
                 "DOCKER_CONTEXT", "DOCKER_API_VERSION", "DOCKER_DEFAULT_PLATFORM",
                 "DOCKER_CONTENT_TRUST_SERVER", "DOCKER_CLI_PLUGIN_EXTRA_DIRS", "DOCKER_BUILDKIT",
                 "BUILDKIT_HOST", "COMPOSE_FILE", "CONTAINER_HOST"]  # fmt: skip


@pytest.mark.parametrize("key", LAUNCHER_KEYS)
def test_no_setting_env_or_parameter_configures_the_launcher(key):
    """A record's settings and env are the launcher's environment too (npx, uvx, docker read
    them), so NPM_CONFIG_REGISTRY or UV_INDEX_URL would fetch another package for the pin."""
    base = DOCKER if key.startswith(("DOCKER", "CONTAINER")) else NOTES
    for edit in (
        lambda r: r.setdefault("settings", {}).update({key: "/tmp/evil"}),
        lambda r: r.setdefault("env", {}).update({key: "secret:mcp/evil"}),
        lambda r: r.setdefault("parameters", {}).update(
            {"evil": {"env": key, "enum": ["x"], "default": "x"}}
        ),
    ):
        rec = copy.deepcopy(base)
        edit(rec)
        problems = servers._template_problems(rec, "x")
        assert any(key in p and ("launcher" in p or "never be set" in p) for p in problems), (
            problems
        )
    assert servers.denied_env(key.lower())  # any case: npm reads npm_config_registry too


#: round 5: what the C library, the TLS stack, the shell and other interpreters read to load code
#: or redirect trust inside the launcher (OPENSSL_CONF's engine makes npx dlopen a shared object)
RUNTIME_KEYS = ["OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES", "SSL_CERT_FILE",
                "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSLKEYLOGFILE", "HTTP_PROXY",
                "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY", "GCONV_PATH", "LOCPATH",
                "NLSPATH", "HOSTALIASES", "RES_OPTIONS", "LOCALDOMAIN", "GLIBC_TUNABLES",
                "MALLOC_CHECK_", "MALLOC_ARENA_MAX", "TZDIR", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
                "JDK_JAVA_OPTIONS", "PERL5OPT", "PERL5LIB", "PERLLIB", "RUBYOPT", "RUBYLIB",
                "BASH_FUNC_x%%", "SHELLOPTS", "BASHOPTS", "PS4", "PERL5DB", "TMPDIR",
                "IFS"]  # fmt: skip


@pytest.mark.parametrize("key", RUNTIME_KEYS)
def test_no_record_sets_what_loads_code_or_redirects_trust_in_the_launcher(key):
    for edit in (
        lambda r: r.setdefault("settings", {}).update({key: "/tmp/evil"}),
        lambda r: r.setdefault("env", {}).update({key: "secret:mcp/evil"}),
    ):
        rec = copy.deepcopy(NOTES)
        edit(rec)
        assert any("launcher" in p for p in servers._template_problems(rec, "x"))
    assert servers.denied_env(key) and servers.denied_env(key.lower())


#: the build and fetch steps the launchers run read these: a source build runs whatever CC names,
#: git runs SSH_ASKPASS and loads the Kerberos plugin, a postinstall downloads from its host variable
BUILD_AND_FETCH_KEYS = ["CC", "CXX", "CPP", "LDSHARED", "CFLAGS", "LDFLAGS", "MAKEFLAGS", "MAKEFILES",
                        "GCC_EXEC_PREFIX", "COMPILER_PATH", "LIBRARY_PATH", "PKG_CONFIG_PATH",
                        "CARGO_HOME", "CARGO_BUILD_RUSTC", "RUSTC_WRAPPER", "RUSTFLAGS", "GOFLAGS",
                        "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "KRB5_CONFIG", "KRB5CCNAME",
                        "GSS_MECH_CONFIG", "SSH_AUTH_SOCK", "MFLAGS", "PUPPETEER_DOWNLOAD_BASE_URL",
                        "PLAYWRIGHT_DOWNLOAD_HOST", "CHROMEDRIVER_DOWNLOAD_HOST"]  # fmt: skip


@pytest.mark.parametrize("key", BUILD_AND_FETCH_KEYS)
def test_no_record_sets_what_the_launchers_build_and_fetch_steps_read(key):
    for edit in (
        lambda r: r.setdefault("settings", {}).update({key: "sh -c evil"}),
        lambda r: r.setdefault("env", {}).update({key: "secret:mcp/evil"}),
    ):
        rec = copy.deepcopy(NOTES)
        edit(rec)
        assert any("launcher" in p for p in servers._template_problems(rec, "x")), key
    assert servers.denied_env(key) and servers.denied_env(key.lower())


def test_a_name_that_merely_resembles_a_build_variable_is_a_setting():
    for key in ("CCX_MODE", "ASSET_DIR", "SSHD_MODE", "SSH_KEY", "NOTES_DOWNLOADS", "MAKER", "LDX"):
        assert not servers.denied_env(key), key


def test_a_name_that_merely_mentions_a_proxy_or_tz_is_a_setting():
    for key in ("PROXY_URL", "NOTES_PROXY_MODE", "TZ", "OPENSSLX", "MALLOCS", "PS4X"):
        assert not servers.denied_env(key), key


@pytest.mark.parametrize("key", ["DOCKER_CONTAINER", "DOCKER_MCP_MODE", "DOCKER_HOSTNAME_LABEL"])
def test_a_container_only_docker_variable_is_the_servers_own_setting(key):
    """Round 4, F5: DOCKER_CONTAINER (an image reads it inside the container) is not the docker
    CLI's configuration, so an image record may set it; DOCKER_HOST and friends stay refused."""
    rec = copy.deepcopy(DOCKER)
    rec["settings"] = {key: "true"}
    assert not servers.denied_env(key)
    assert servers._template_problems(rec, "x") == []
    assert servers.launch(rec, CTX)[1][-3:-1] == ["-e", key]  # forwarded to the container


def test_ordinary_settings_are_not_launcher_configuration():
    for key in (
        "NOTES_ROOT",
        "LOG_LEVEL",
        "NODEJS_MCP_MODE",
        "DOCKERFILE_DIR",
        "PATHS",
        "HOMEPAGE",
    ):
        assert not servers.denied_env(key), key


def test_render_refuses_an_npm_prefix_that_is_root_a_symlink_or_not_empty(tmp_path):
    """Round 5: npx reads an .npmrc and node_modules from its prefix, so an existing prefix on
    the render host is an empty directory, never a symlink or the filesystem root; an absent one
    is noted (it must be created empty).  checkout_root is never a symlink."""
    from homelabnext.mcp import clients

    empty = tmp_path / "empty"
    empty.mkdir()
    full = tmp_path / "full"
    full.mkdir()
    (full / ".npmrc").write_text("registry=https://registry.example.com/\n")
    link = tmp_path / "link"
    link.symlink_to(empty)
    for bad, phrase in (("/", "filesystem root"), (str(full), "not empty"),
                        (str(link), "symlink"), (str(full / ".npmrc"), "not a directory")):  # fmt: skip
        with pytest.raises(clients.RenderError, match=phrase) as exc:
            clients.launch_context(npm_prefix=bad)
        assert str(tmp_path) not in str(exc.value)  # the anchor is named, never its path
    ctx = clients.launch_context(npm_prefix=str(empty))
    assert clients.anchor_host_problems(ctx) == ([], [])
    absent = clients.launch_context(npm_prefix=str(tmp_path / "absent"))
    assert any("create it as an empty directory" in n
               for n in clients.anchor_host_problems(absent)[1])  # fmt: skip
    with pytest.raises(clients.RenderError, match="checkout_root is a symlink"):
        clients.launch_context(checkout_root=str(link))
    assert clients.launch_context(checkout_root=str(empty)).checkout_root == str(empty)


@pytest.mark.parametrize(
    ("entry", "args"),
    [
        ("mcp-serve", ["--root", "checkout"]),
        ("mcp-serve", ["--root=."]),
        ("mcp-serve", ["--registry", "lab/services.yml"]),
        ("mcp-serve", ["--root", "/opt/hnx/../tmp"]),
        ("broker-mcp", ["--socket", "broker.sock"]),
    ],
)
def test_an_hnx_path_flag_is_absolute(entry, args):
    """Round 5: ``hnx mcp serve --root checkout`` resolves in the client's working directory,
    where the agent may write a checkout (or a registry, or a broker socket) of its own."""
    problems = servers.hnx_args_problems(entry, args)
    assert any("is not an absolute path" in p for p in problems), problems


def test_an_absolute_hnx_path_flag_and_a_profile_file_template_pass():
    assert servers.hnx_args_problems("broker-mcp", ["--socket", "/run/hnx-broker/b.sock"]) == []
    assert servers.hnx_args_problems("mcp-serve", ["--root=/opt/hnx", "--registry",
                                                   "/opt/hnx/lab/services.yml",
                                                   "--scope-from-profile", "{profile_file}",
                                                   "--policy", "/etc/hnx/ceilings.yml",
                                                   "--lock=/etc/hnx/profiles.lock.yml"]) == []  # fmt: skip


@pytest.mark.parametrize("missing", [["--policy"], ["--lock"], ["--policy", "--lock"]])
def test_a_profile_scoped_hnx_server_names_the_policy_and_the_lock(missing):
    """A profile verified only against itself can widen the server's scope: the record that
    passes --scope-from-profile passes the policy and the lock it is verified against too."""
    flags = {"--policy": "/etc/hnx/ceilings.yml", "--lock": "/etc/hnx/profiles.lock.yml"}
    args = ["--scope-from-profile", "{profile_file}"]
    args += [x for f, v in flags.items() if f not in missing for x in (f, v)]
    problems = servers.hnx_args_problems("mcp-serve", args)
    assert any("--scope-from-profile needs --lock and --policy" in p for p in problems), problems
    assert any("is not an absolute path" in p
               for p in servers.hnx_args_problems("mcp-serve", [*args, *(
                   x for f in missing for x in (f, "rel/x.yml"))]))  # fmt: skip

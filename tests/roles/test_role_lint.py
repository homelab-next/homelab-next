# SPDX-License-Identifier: Apache-2.0
"""Linter fixtures: one compliant role and one defect fixture per rule."""

import importlib.util
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
FX = Path(__file__).parent / "fixtures"
_spec = importlib.util.spec_from_file_location("role_lint", ROOT / "tools" / "role_lint.py")
role_lint = importlib.util.module_from_spec(_spec)
import sys

sys.modules["role_lint"] = role_lint
_spec.loader.exec_module(role_lint)

ROLE_RULES = [
    "RL000",
    "RL001",
    "RL002",
    "RL003",
    "RL004",
    "RL005",
    "RL006",
    "RL007",
    "RL008",
    "RL009",
    "RL010",
    "RL011",
    "RL012",
    "RL013",
    "RL014",
    "RL015",
    "RL016",
    "RL017",
]


def rules(findings):
    return {f.rule for f in findings}


def test_compliant_fixture_is_clean():
    assert role_lint.lint_role(FX / "compliant" / "roles" / "demo_role") == []


@pytest.mark.parametrize("rule", ROLE_RULES)
def test_each_defect_fixture_triggers_its_rule(rule):
    found = role_lint.lint_role(FX / rule / "roles" / "demo_role")
    assert rule in rules(found), found
    if rule != "RL002":  # RL002 fixture also (correctly) trips RL007
        assert rules(found) == {rule}, found


def test_every_rule_has_a_fixture():
    assert set(role_lint.RULES) == set(ROLE_RULES) | {"PB001", "PB002"}


SHIPPED = [
    "access_reads",
    "agent_rehome",
    "agent_users",
    "aide",
    "auditd",
    "break_glass_account",
    "broker",
    "broker_link",
    "chrony",
    "clamav",
    "compose_app",
    "config_leak_scan",
    "criteria_runner",
    "disk_encryption_check",
    "docker_engine",
    "drift_check",
    "etckeeper",
    "events_bus",
    "example_service",
    "gpu_watchdog",
    "greenbone_target",
    "hardware_metrics",
    "hnx_runtime",
    "host_backup",
    "kernel_module_options",
    "last_run",
    "lynis",
    "model_store",
    "module_census",
    "needrestart",
    "nftables_host",
    "nut_ups",
    "nvidia_container_toolkit",
    "open_webui",
    "os_hardening",
    "pci_reset_method",
    "restore_drill",
    "rkhunter",
    "rsyslog_forward",
    "scoped_sudo",
    "siem_agent_watch",
    "siem_enrollment_ca",
    "ssh_hardening",
    "sssd_ldap",
    "status_hub",
    "subnet_router",
    "tailscale_node",
    "thermal_guard",
    "trivy",
    "unattended_upgrades",
    "unit_first_run",
    "vllm_server",
    "wazuh_agent",
]
# Roles named after their product live under a reviewed exemption of the product-name lint
# (tools/product_names.yml, `ansible/roles/<role>/**`) until provider modules ship; they are
# shipped roles all the same, so a role added without either entry still fails here.
EXEMPT = yaml.safe_load((ROOT / "tools" / "product_names.yml").read_text())["allow"]
SHIPPED = sorted(
    SHIPPED
    + [
        e["path"].split("/")[2]
        for e in EXEMPT
        if e["path"].startswith("ansible/roles/") and e["path"].endswith("/**")
    ]
)


@pytest.mark.parametrize("role", SHIPPED)
def test_shipped_roles_pass(role):
    assert role_lint.lint_role(ROOT / "ansible" / "roles" / role) == []


@pytest.mark.static
def test_a_directory_of_roles_is_expanded_not_read_as_one_role(capsys):
    assert role_lint.main([str(ROOT / "ansible" / "roles")]) == 0
    assert "0 finding(s)" in capsys.readouterr().out
    assert [p.name for p in role_lint.expand_roles(ROOT / "ansible" / "roles")] == SHIPPED


def test_loopback_and_unspecified_are_allowed(tmp_path):
    import shutil

    dst = tmp_path / "demo_role"
    shutil.copytree(FX / "compliant" / "roles" / "demo_role", dst)
    (dst / "defaults" / "main.yml").write_text(
        (dst / "defaults" / "main.yml").read_text()
        + 'demo_role_bind: "0.0.0.0"\ndemo_role_loop: "127.0.0.1"\n'
    )
    spec = yaml.safe_load((dst / "meta" / "argument_specs.yml").read_text())
    for k in ("demo_role_bind", "demo_role_loop"):
        spec["argument_specs"]["main"]["options"][k] = {"type": "str", "description": "x"}
    (dst / "meta" / "argument_specs.yml").write_text(yaml.safe_dump(spec))
    assert role_lint.lint_role(dst) == []


def test_playbook_targeting_a_hostname_fails():
    findings = role_lint.lint_playbook(FX / "PB001" / "playbook.yml", FX / "PB001" / "hosts.yml")
    assert rules(findings) == {"PB001"}


def test_playbook_targeting_a_capability_group_passes():
    assert role_lint.lint_playbook(FX / "PB001" / "good.yml", FX / "PB001" / "hosts.yml") == []


def test_one_playbook_flag_takes_every_playbook_a_glob_expands_to(capsys):
    """make and CI pass ``--playbook ansible/playbooks/*.yml``: with two playbooks the second
    must be linted as a playbook, not read as a role directory."""
    pbs = [str(FX / "PB001" / "good.yml"), str(FX / "PB001" / "playbook.yml")]
    code = role_lint.main(["--playbook", *pbs, "--inventory", str(FX / "PB001" / "hosts.yml")])
    assert code == 1
    out = capsys.readouterr().out
    assert "PB001" in out and "not a directory" not in out


@pytest.mark.static
def test_every_shipped_playbook_targets_a_group():
    inv = ROOT / "ansible" / "inventory" / "example" / "hosts.yml"
    pbs = sorted((ROOT / "ansible" / "playbooks").glob("*.yml"))
    assert pbs
    for pb in pbs:
        assert role_lint.lint_playbook(pb, inv) == [], pb


@pytest.mark.static
def test_example_inventory_has_all_capability_groups():
    inv = ROOT / "ansible" / "inventory" / "example" / "hosts.yml"
    hosts, groups = role_lint._inventory_hosts(inv)
    expected = {
        "cap_" + c
        for c in [
            "siem",
            "lake",
            "query",
            "inference",
            "edge",
            "idp",
            "secrets",
            "orchestration",
            "broker",
            "cases",
            "tip",
            "monitoring",
            "decision",
            "nifi",
        ]
    }
    assert expected <= groups
    assert all(h.endswith(".example.internal") for h in hosts)


def test_cli_exit_codes(tmp_path, capsys):
    assert role_lint.main([str(FX / "compliant" / "roles" / "demo_role")]) == 0
    assert role_lint.main([str(FX / "RL003" / "roles" / "demo_role")]) == 1
    assert role_lint.main([str(tmp_path / "nope")]) == 2
    assert role_lint.main([]) == 2


# ------------------------------------------------- RL009 digest, RL011-RL014 (negative + positive)
DIGEST = "sha256:" + "ab" * 32


def mutate(tmp_path, *, main_tasks="", defaults="", template=None):
    """A copy of the compliant role with extra tasks/defaults/template appended."""
    import shutil

    dst = tmp_path / "demo_role"
    shutil.copytree(FX / "compliant" / "roles" / "demo_role", dst)
    if main_tasks:
        main = dst / "tasks" / "main.yml"
        main.write_text(main.read_text() + "\n" + main_tasks)
    if defaults:
        spec = yaml.safe_load((dst / "meta" / "argument_specs.yml").read_text())
        for k in yaml.safe_load(defaults):
            spec["argument_specs"]["main"]["options"][k] = {"type": "raw", "description": "x"}
        (dst / "meta" / "argument_specs.yml").write_text(yaml.safe_dump(spec))
        d = dst / "defaults" / "main.yml"
        d.write_text(d.read_text() + defaults)
    if template is not None:
        (dst / "templates").mkdir(exist_ok=True)
        (dst / "templates" / "x.j2").write_text(template)
    return role_lint.lint_role(dst)


@pytest.mark.parametrize(
    "ref, bad",
    [
        ("example/app:1.2.3", True),  # a tag alone is mutable
        ("example/app:1.2.3@sha256:abc", True),  # malformed digest
        ("example/app", True),
        ("example/app:latest@" + DIGEST, True),
        ("example/app:1.2.3@" + DIGEST, False),
        ("registry.example.internal:5000/app:1.2.3@" + DIGEST, False),
    ],
)
def test_rl009_requires_a_tag_and_a_digest(tmp_path, ref, bad):
    found = mutate(tmp_path, defaults=f'demo_role_image: "{ref}"\n')
    assert ("RL009" in rules(found)) is bad, found


def test_rl009_floating_waiver_needs_a_reason_and_a_tag_and_never_covers_latest(tmp_path):
    ok = 'demo_role_feed_image: "example/feed:community"  # rl009-floating: data, digests are pruned\n'
    assert "RL009" not in rules(mutate(tmp_path, defaults=ok))
    no_reason = 'demo_role_feed_image: "example/feed:community"  # rl009-floating:\n'
    assert "RL009" in rules(mutate(tmp_path / "a", defaults=no_reason))
    latest = 'demo_role_feed_image: "example/feed:latest"  # rl009-floating: data\n'
    assert "RL009" in rules(mutate(tmp_path / "b", defaults=latest))
    untagged = 'demo_role_feed_image: "example/feed"  # rl009-floating: data\n'
    assert "RL009" in rules(mutate(tmp_path / "c", defaults=untagged))


SECRET_TASK = """- name: Write the token
  ansible.builtin.copy:
    dest: /tmp/t
    content: "{{ demo_role_api_token }}"
    mode: "0600"
"""


@pytest.mark.parametrize(
    "tasks, bad",
    [
        (SECRET_TASK, True),
        (SECRET_TASK + "  no_log: false\n", True),
        (SECRET_TASK + "  no_log: true\n", False),
        # inherited from the enclosing block
        ("- block:\n" + "".join("    " + ln + "\n" for ln in SECRET_TASK.splitlines())
         + "  no_log: true\n", False),
        # a loop echoes every item
        ("- name: Loop\n  ansible.builtin.debug:\n    msg: hi\n"
         '  loop: "{{ demo_role_db_password | list }}"\n', True),
        # conditions are evaluated, never echoed; quoted literals are not variables
        ("- name: Gate\n  ansible.builtin.debug:\n    msg: \"{{ lookup('env', 'TOKEN_FILE') }}\"\n"
         '  when: demo_role_secret_key is defined\n', False),
    ],
)  # fmt: skip
def test_rl011_secret_reference_needs_no_log(tmp_path, tasks, bad):
    assert ("RL011" in rules(mutate(tmp_path, main_tasks=tasks))) is bad


@pytest.mark.parametrize(
    "tasks, bad",
    [
        ("- name: s\n  ansible.builtin.shell: echo hi\n  changed_when: false\n", True),
        ("- name: s\n  shell: echo hi\n  changed_when: false\n", True),
        ("- name: r\n  ansible.builtin.raw: echo hi\n", True),
        ('- name: c\n  ansible.builtin.command: "cat /sys/class/net/{{ demo_role_bridge }}/x"\n',
         True),
        ('- name: c\n  ansible.builtin.command:\n    cmd: "ls {{ demo_role_data_dir }}"\n', True),
        ('- name: c\n  ansible.builtin.command: "ls {{ demo_role_data_dir }}"\n'
         "  args:\n    chdir: /\n", True),
        ("- name: c\n  ansible.builtin.command: uptime\n  changed_when: false\n", False),
        ('- name: c\n  ansible.builtin.command:\n    argv: [ls, "{{ demo_role_data_dir }}"]\n'
         "  changed_when: false\n", False),
        # script runs its cmd through a shell, expect splits its command like one: a templated
        # value passes only when every expression ends in | quote
        ('- name: s\n  ansible.builtin.script: "x.py {{ demo_role_data_dir }}"\n', True),
        ('- name: s\n  ansible.builtin.script:\n    cmd: "x.py {{ demo_role_data_dir }}"\n', True),
        ('- name: s\n  ansible.builtin.script:\n    cmd: "x.py {{ demo_role_data_dir | quote }} '
         '{{ demo_role_bridge }}"\n', True),
        ('- name: s\n  ansible.builtin.script:\n    cmd: "x.py {% if demo_role_bridge %}-b{% endif %}"\n',
         True),
        ('- name: e\n  ansible.builtin.expect:\n    command: "passwd {{ demo_role_user }}"\n'
         "    responses: {}\n", True),
        ('- name: s\n  ansible.builtin.script:\n    cmd: "x.py {{ demo_role_data_dir | to_json | quote }}"\n',
         False),
        ("- name: s\n  ansible.builtin.script: x.py --check\n", False),
    ],
)  # fmt: skip
def test_rl012_shell_and_templated_free_form_command(tmp_path, tasks, bad):
    assert ("RL012" in rules(mutate(tmp_path, main_tasks=tasks))) is bad


@pytest.mark.parametrize(
    "tasks, defaults, bad",
    [
        ("- name: u\n  ansible.builtin.uri:\n    url: /x\n    validate_certs: no\n", "", True),
        ('- name: u\n  ansible.builtin.get_url:\n    url: /x\n    dest: /tmp/x\n'
         '    validate_certs: "false"\n', "", True),
        ("", "demo_role_validate_certs: false\n", True),
        ("- name: u\n  ansible.builtin.uri:\n    url: /x\n    validate_certs: true\n", "", False),
        ("", "demo_role_validate_certs: true\n", False),
    ],
)  # fmt: skip
def test_rl013_certificate_validation_off(tmp_path, tasks, defaults, bad):
    found = mutate(tmp_path, main_tasks=tasks, defaults=defaults)
    assert ("RL013" in rules(found)) is bad, found


@pytest.mark.parametrize(
    "template, defaults, bad",
    [
        ("services:\n  a:\n    privileged: true\n", "", True),
        ("services:\n  a:\n    privileged: True\n", "", True),
        ("services:\n  a:\n    volumes: [/var/run/docker.sock:/var/run/docker.sock]\n", "", True),
        ("ExecStart=/usr/bin/docker run --privileged x\n", "", True),
        (None, 'demo_role_socket: "/var/run/docker.sock"\n', True),
        ("services:\n  a:\n    volumes: [/run/containerd/containerd.sock:/c.sock]\n", "", True),
        (None, 'demo_role_socket: "/run/podman/podman.sock"\n', True),
        (None, 'demo_role_socket: "/var/run/crio/crio.sock"\n', True),
        ('services:\n  a:\n    volumes: ["${X:-/}:/host"]\n', "", True),
        ('services:\n  a:\n    volumes: ["${X:-/var/run/docker}.sock:/s"]\n', "", True),
        ("services:\n  a:\n    volumes: [~:/home]\n", "", True),
        (None, 'demo_role_volume: "$HOME/data:/data"\n', True),
        ("services:\n  a:\n    volumes: [./data:/data, /srv/app:/app]\n", "", False),
        ('services:\n  a:\n    environment: {A: "${HOME}"}\n', "", False),
        (None, "demo_role_privileged: yes\n", True),
        ("services:\n  a:\n    privileged: {{ x | bool | to_json }}\n", "", False),
        ("services:\n  a:\n    privileged: false\n", "", False),
        ("# privileged: true is refused by validate.yml\nservices: {}\n", "", False),
    ],
)  # fmt: skip
def test_rl014_privileged_and_docker_socket(tmp_path, template, defaults, bad):
    found = mutate(tmp_path, template=template, defaults=defaults)
    assert ("RL014" in rules(found)) is bad, found


@pytest.mark.static
def test_ansible_cfg_never_disables_host_key_checking():
    import configparser

    cfg = configparser.ConfigParser(inline_comment_prefixes=(";",))
    cfg.read(ROOT / "ansible" / "ansible.cfg")
    assert cfg.getboolean("defaults", "host_key_checking", fallback=True) is True
    for section in cfg.sections():
        for key, value in cfg.items(section):
            if "host_key" in key:
                assert value.strip().lower() not in ("false", "no", "0", "off"), (section, key)
            if key.endswith("ssh_args") or key.endswith("ssh_common_args"):
                assert "StrictHostKeyChecking=no" not in value, (section, key)


# ------------------------------------------------- RL005 and package names (containerd.io)
def _task(module, args):
    return yaml.safe_dump([{"name": "t", module: args}], sort_keys=False)


@pytest.mark.parametrize(
    "tasks, defaults, bad",
    [
        # a package-name argument of a package module names a package, never a host
        (_task("ansible.builtin.apt", {"name": "containerd.io"}), "", False),
        (_task("ansible.builtin.apt", {"name": ["gpg", "containerd.io=2.4.2-*"]}), "", False),
        (_task("apt", {"pkg": "containerd.io={{ demo_role_version }}-*"}), "", False),
        (_task("ansible.builtin.package", {"name": "containerd.io"}), "", False),
        (_task("ansible.builtin.dpkg_selections", {"name": "containerd.io", "selection": "hold"}), "", False),
        # a role variable named *_packages / *_package lists package names
        ("", "demo_role_packages: [containerd.io, docker-ce]\n", False),
        ("", "demo_role_packages:\n  - {name: containerd.io, version: 2.4.2-*}\n", False),
        ("", "demo_role_package: containerd.io\n", False),
        # a real hostname is still caught, inside and outside those contexts
        # only a value that is a package spec as a whole is skipped, and only its name
        (_task("ansible.builtin.apt", {"name": "gpg mirror.example.internal"}), "", True),
        (_task("ansible.builtin.apt", {"name": "x=1 mirror.example.internal"}), "", True),
        (_task("ansible.builtin.apt_repository", {"repo": "deb mirror.example.internal main"}), "", True),
        (_task("ansible.builtin.apt", {"name": "x", "default_release": "mirror.example.internal"}), "", True),
        (_task("ansible.builtin.systemd_service", {"name": "db.example.internal"}), "", True),
        (_task("ansible.builtin.debug", {"msg": "containerd.io"}), "", True),
        ("", "demo_role_packages:\n  - {name: x, mirror: mirror.example.internal}\n", True),
        ("", "demo_role_peers:\n  - {name: db.example.internal}\n", True),
        ("", "demo_role_settings: {apt: {name: db.example.internal}}\n", True),
        ("", "demo_role_mirror: mirror.example.internal\n", True),
        # a CDI device name (<vendor domain>/<class>=<id>) is the container runtime's name for a
        # device; the same domain as a host, or with a path, is still a hostname
        ("", "demo_role_device: nvidia.com/gpu=0\n", False),
        (_task("ansible.builtin.debug", {"msg": "{{ ['nvidia.com/gpu=' ~ idx] }}"}), "", False),
        ("", "demo_role_device: db.example.internal\n", True),
        ("", "demo_role_device: db.example.internal/gpu\n", True),
        # a hostname-shaped value in a package-name context is not a reviewed package name
        ("", "demo_role_package: vault.example.internal\n", True),
        ("", "demo_role_packages: [db2.example.internal]\n", True),
        (_task("ansible.builtin.apt", {"name": "nas.example.internal"}), "", True),
        # the module key must be a task's own: not a mapping inside vars:/args:/module_defaults:
        ("- name: t\n  vars: {apt: {name: containerd.io}}\n  ansible.builtin.debug: {msg: x}\n", "", True),
        ("- name: t\n  module_defaults: {apt: {name: containerd.io}}\n  ansible.builtin.debug: {msg: x}\n", "", True),
        ("- block:\n    - name: t\n      ansible.builtin.apt: {name: containerd.io}\n  tags: [x]\n", "", False),
    ],
)  # fmt: skip
def test_rl005_skips_a_package_name_and_still_catches_a_hostname(tmp_path, tasks, defaults, bad):
    found = mutate(tmp_path, main_tasks=tasks, defaults=defaults)
    assert ("RL005" in rules(found)) is bad, found


@pytest.mark.parametrize(
    "template, defaults, bad",
    [
        ("services:\n  db:\n    image: postgres:16@sha256:" + "0" * 64 + "\n", "", True),
        ("services:\n  db:\n    image: docker.io/library/mariadb:11\n", "", True),
        ("services:\n  db:\n    image: pgvector/pgvector:pg16\n", "", True),
        (None, 'demo_role_db_image: "opensearch:2"\n', True),
        (
            "services:\n  db:\n    image: postgres:16\n",
            "demo_role_recovery:\n  main: {method: pg-dump}\n",
            False,
        ),
        ("services:\n  db:\n    image: postgres:16\n", "demo_role_recovery: {}\n", True),
        ("services:\n  app:\n    image: example/app:1\n", "", False),
        ("services:\n  db:\n    image: {{ demo_role_db_image }}\n", "", False),
        ("# image: postgres:16 is named in a comment only\nservices: {}\n", "", False),
    ],
)  # fmt: skip
def test_rl015_a_database_image_needs_a_recovery_entry(tmp_path, template, defaults, bad):
    found = mutate(tmp_path, template=template, defaults=defaults)
    assert ("RL015" in rules(found)) is bad, found


# --------------------------------------------------------------------- RL016 the shared textfile folder
LOOK = """
- name: Look for the textfile directory
  ansible.builtin.stat:
    path: "{{ demo_role_textfile_dir }}"
  register: demo_role_textfile_stat
"""
MAKE = """
- name: Create it
  ansible.builtin.file:
    path: "{{ demo_role_textfile_dir }}"
    state: directory
    mode: "0755"
"""
LOOP = """
- name: Create directories
  ansible.builtin.file:
    path: "{{ item.path }}"
    state: directory
    mode: "0755"
  loop:
    - {path: "{{ demo_role_data_dir }}"}
    - {path: "{{ demo_role_textfile_dir }}"}
"""


@pytest.mark.parametrize(
    "tasks, bad",
    [
        (MAKE, True),
        (MAKE + "  when: demo_role_textfile_dir != ''\n", True),
        (MAKE.replace("    state: directory\n", ""), True),  # sets the mode of what is there
        (LOOP, True),
        (LOOK + MAKE + "  when: demo_role_textfile_stat.stat.exists\n", True),
        (MAKE + "  when: not demo_role_textfile_stat.stat.exists\n", True),  # nothing looked
        (LOOK + MAKE + "  when: not demo_role_textfile_stat.stat.exists\n", False),
        (
            LOOK + MAKE + "  when:\n    - demo_role_textfile_dir != ''\n"
            "    - not demo_role_textfile_stat.stat.exists\n",
            False,
        ),
        (MAKE.replace('dir }}"', 'dir }}/own"'), False),  # a folder below it is the role's own
    ],
)
def test_rl016_the_textfile_folder_is_only_created_when_missing(tmp_path, tasks, bad):
    spec = "demo_role_textfile_dir: /var/lib/demo-textfile\n"
    assert ("RL016" in rules(mutate(tmp_path, main_tasks=tasks, defaults=spec))) is bad


def test_rl016_holds_in_every_shipped_and_module_role():
    roles = [*ROOT.glob("ansible/roles/*"), *ROOT.glob("modules/*/roles/*")]
    found: list = []
    for role in roles:
        role_lint._check_textfile_dirs(role, found)
    assert roles and found == []

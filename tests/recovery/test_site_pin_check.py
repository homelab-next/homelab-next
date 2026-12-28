# SPDX-License-Identifier: Apache-2.0
"""``hnx pins check``: a site's own compose specs (ADR-0042 decision 10)."""

from __future__ import annotations

import datetime
import json

import pytest
import yaml

from homelabnext import pins

DIGEST = "sha256:" + "a" * 64
TODAY = datetime.date(2027, 1, 1)
REPO = "registry.example.com/web"


def spec(tag="1.2", digest=DIGEST):
    web = {"image": REPO, "tag": tag, "digest": digest}
    return {"x_app": {"compose_app_spec": {"services": {"web": web}}}}


def compose(ref):
    return {"services": {"web": {"image": ref}, "built": {"build": "."}}}


def site(tmp_path, doc, name="ansible/group_vars/all/app.yml"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(doc if isinstance(doc, str) else yaml.safe_dump(doc))
    return path


def run(tmp_path, capsys, *more):
    rc = pins.main(["check", "--root", str(tmp_path), *more], today=TODAY)
    got = capsys.readouterr()
    return rc, got.out + got.err


@pytest.mark.parametrize(
    "doc",
    [spec(), compose(f"{REPO}:1.2@{DIGEST}"), compose(f"registry.example.com:5000/web:1@{DIGEST}")],
)
def test_a_pinned_spec_passes(tmp_path, capsys, doc):
    site(tmp_path, doc)
    rc, out = run(tmp_path, capsys)
    assert rc == 0 and "1 image(s) judged" in out, out


@pytest.mark.parametrize(
    ("doc", "why"),
    [
        (spec(tag="latest"), "tag is latest"),
        (spec(tag=None), "no tag"),
        (spec(digest=None), "no sha256 digest"),
        (spec(digest="sha256:abc"), "no sha256 digest"),
        (spec(digest="sha256:" + "0" * 64), "placeholder"),
        (spec(tag="{{ web_tag }}"), "template"),
        (compose(f"{REPO}:latest@{DIGEST}"), "tag is latest"),
        (compose(f"{REPO}@{DIGEST}"), "no tag"),
        (compose(f"{REPO}:1.2"), "no sha256 digest"),
        (compose("registry.example.com:5000/web"), "no tag"),
        (compose("${WEB_IMAGE}"), "template"),
    ],
)
def test_latest_and_a_missing_digest_are_refused(tmp_path, capsys, doc, why):
    site(tmp_path, doc)
    rc, out = run(tmp_path, capsys)
    assert rc == 1 and why in out and "web" in out, out


def test_a_checkout_and_dot_folders_inside_are_not_the_sites(tmp_path, capsys):
    site(tmp_path, spec())
    site(tmp_path, compose(REPO), "hnx/compose/docker-compose.yml")
    (tmp_path / "hnx" / ".git").mkdir()
    site(tmp_path, compose(REPO), ".github/workflows/x.yml")
    assert run(tmp_path, capsys)[0] == 0


def test_a_file_that_cannot_be_read_is_not_green_and_is_not_quoted(tmp_path, capsys):
    site(tmp_path, spec())
    site(tmp_path, "password: [hunter-two\n", "bad.yml")
    rc, out = run(tmp_path, capsys)
    assert rc == 2 and "bad.yml" in out and "hunter" not in out, out


def test_an_empty_or_missing_folder_is_not_green(tmp_path, capsys):
    assert run(tmp_path, capsys)[0] == 100
    site(tmp_path, {"hosts": ["a"]})
    rc, out = run(tmp_path, capsys)
    assert rc == 100 and "0 image(s) judged" in out, out
    assert pins.main(["check", "--root", str(tmp_path / "none")], today=TODAY) == 2


def test_vault_tags_are_read(tmp_path, capsys):
    site(tmp_path, "a: !vault |\n  x\nservices:\n  web:\n    image: registry.example.com/web\n")
    assert run(tmp_path, capsys)[0] == 1


def allow(tmp_path, **change):
    entry = {"path": "ansible/*", "reason": "the vendor prunes it", "expires": "2027-01-01"}
    entry |= change
    doc = {"allow": [{k: v for k, v in entry.items() if v is not None}]}
    (tmp_path / pins.ALLOW_NAME).write_text(yaml.safe_dump(doc))


def test_an_allow_entry_excuses_until_its_day(tmp_path, capsys):
    site(tmp_path, spec(digest=None))
    allow(tmp_path)
    rc, out = run(tmp_path, capsys)
    assert rc == 0 and "ALLOWED" in out and "the vendor prunes it" in out, out
    allow(tmp_path, expires="2026-12-31")
    rc, out = run(tmp_path, capsys)
    assert rc == 1 and "ran out 2026-12-31" in out, out


@pytest.mark.parametrize("change", [{"service": "db"}, {"path": "elsewhere/*"}])
def test_an_allow_entry_that_excuses_nothing_is_a_finding(tmp_path, capsys, change):
    site(tmp_path, spec())
    allow(tmp_path, **change)
    rc, out = run(tmp_path, capsys)
    assert rc == 1 and "excuses nothing" in out, out


@pytest.mark.parametrize(
    "change", [{"reason": None}, {"expires": None}, {"expires": "soon"}, {"path": "**"}]
)
def test_an_allow_entry_needs_a_reason_a_day_and_a_narrow_path(tmp_path, capsys, change):
    site(tmp_path, spec(digest=None))
    allow(tmp_path, **change)
    assert run(tmp_path, capsys)[0] == 2


def test_a_named_allow_list_that_is_not_there_is_an_error(tmp_path, capsys):
    site(tmp_path, spec())
    assert run(tmp_path, capsys, "--allow", str(tmp_path / "none.yml"))[0] == 2


@pytest.mark.parametrize("ref", [f"{REPO}:$TAG@{DIGEST}", f"$IMG:1@{DIGEST}", f"{REPO}:1@$DIGEST"])
def test_any_variable_is_a_template(tmp_path, capsys, ref):
    site(tmp_path, compose(ref))
    rc, out = run(tmp_path, capsys)
    assert rc == 1 and "template" in out, out


@pytest.mark.parametrize("name", ["compose.json", "compose.YML", "x/docker-compose.Yaml"])
def test_a_compose_file_of_any_spelling_is_read(tmp_path, capsys, name):
    site(tmp_path, spec())
    site(tmp_path, json.dumps(compose(f"{REPO}:latest@{DIGEST}")), name)
    rc, out = run(tmp_path, capsys)
    assert rc == 1 and name in out, out


@pytest.mark.parametrize(
    "doc",
    [
        {"x_compose_app_spec": "{{ other }}"},
        {"compose_app_spec": {"services": "{{ all }}"}},
        {"compose_app_spec": {"services": {"web": "{{ svc }}"}}},
        {"services": {"web": "{{ svc }}", "db": {"image": f"{REPO}:1@{DIGEST}"}}},
    ],
)
def test_a_spec_or_a_service_written_as_a_template_is_a_finding(tmp_path, capsys, doc):
    site(tmp_path, spec())
    site(tmp_path, doc, "other.yml")
    rc, out = run(tmp_path, capsys)
    assert rc == 1 and "cannot be judged" in out, out


def test_a_linked_folder_that_is_not_read_is_a_finding(tmp_path, capsys):
    root = tmp_path / "site"
    site(root, spec())
    site(tmp_path / "outside", compose(REPO), "docker-compose.yml")
    (root / "linked").symlink_to(tmp_path / "outside")
    (root / "inside").symlink_to(root / "ansible")  # read where it is
    rc, out = run(root, capsys)
    assert rc == 1 and "linked: *: a linked folder" in out and "inside" not in out, out


def test_a_service_that_is_only_built_here_is_not_judged(tmp_path, capsys):
    services = {
        "a": {"build": ".", "image": "my-app", "pull_policy": "build"},
        "b": {"build": {"context": "."}, "image": "localhost/x:1"},
        "c": {"build": ".", "image": "my-app:1", "pull_policy": "never"},
    }
    site(tmp_path, {"services": services})
    site(tmp_path, spec(), "s.yml")
    rc, out = run(tmp_path, capsys)
    assert rc == 0 and "1 image(s) judged" in out, out


@pytest.mark.parametrize(
    "service",
    [
        {"build": ".", "image": "registry.example.com/c"},
        {"build": ".", "image": "nginx:latest"},  # compose pulls before it builds
        {"build": ".", "image": "postgres", "pull_policy": "always"},
        {"build": None, "image": "redis:latest"},
        {"build": "", "image": "localhost/x:latest"},
    ],
)
def test_a_pulled_image_does_not_hide_behind_build(tmp_path, capsys, service):
    site(tmp_path, {"services": {"c": service}})
    site(tmp_path, spec(), "s.yml")
    rc, out = run(tmp_path, capsys)
    assert rc == 1 and "2 image(s) judged" in out, out


@pytest.mark.parametrize(
    "change", [{"path": "?*"}, {"path": "*.yml"}, {"path": "**/*.y?ml"}, {"path": "[a-z]*"}]
)
def test_a_path_that_names_nothing_is_refused(tmp_path, capsys, change):
    site(tmp_path, spec(digest=None))
    allow(tmp_path, **change)
    rc, out = run(tmp_path, capsys)
    assert rc == 2 and "every file" in out, out


@pytest.mark.parametrize(
    "text",
    [
        "allow:\n- {path: 'ansible/*', reason: , expires: 2027-01-01}\n",
        "- {path: 'ansible/*', reason: x, expires: 2027-01-01}\n",
    ],
)
def test_an_empty_reason_and_a_top_level_list_are_errors(tmp_path, capsys, text):
    site(tmp_path, spec(digest=None))
    (tmp_path / pins.ALLOW_NAME).write_text(text)
    rc, out = run(tmp_path, capsys)
    assert rc == 2 and "Traceback" not in out, out

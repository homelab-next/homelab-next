# SPDX-License-Identifier: Apache-2.0
"""Every database, queue or persisting cache of a module gets time to stop.

The container runtime kills a service 10 s after asking it to stop unless the compose spec sets
``stop_grace_period``. For every module's compose spec (``tasks/app.yml``): a service whose image is
a known database image and that writes to a bind-mounted data folder must set it. The image is found
by following the variables of the service's ``image`` value through the role's defaults and vars, so a
service whose image cannot be resolved fails the test instead of passing unseen."""

import re
from pathlib import Path

import pytest
import yaml

MODULES = Path(__file__).resolve().parents[2] / "modules"
# the last part of an image repository that is a database, a queue or a cache that can persist
DATABASE_IMAGES = frozenset(
    {
        "postgres", "postgis", "pgvector", "timescaledb", "pg-gvm", "iriswebapp_db", "mariadb", "mysql",
        "mongo", "elasticsearch", "opensearch", "wazuh-indexer", "synapse-cortex", "rabbitmq", "redis",
        "redis-server", "valkey", "cassandra", "clickhouse", "neo4j", "qdrant", "influxdb",
    }
)  # fmt: skip
# handled outside this test, each with its reason
EXEMPT = {
    ("misp", "db"): "its module sets it in a change of its own (remove this line once that is in)",
    ("misp", "redis"): "not set yet: left to that module's change",
}
# services whose image the defaults and vars do not spell out: an application's own image, never a database.
# A new service that lands here fails the test until someone has looked at it.
APPLICATION_IMAGES = frozenset(
    {("caddy", "caddy"), ("caddy", "auth-proxy"), ("context", "context"), ("gateway", "gateway")}
    | {("stackstorm", f"st2{n}") for n in (
        "api", "auth", "stream", "scheduler", "workflowengine", "actionrunner", "rulesengine", "timersengine",
        "garbagecollector", "web")}
)  # fmt: skip
# every service the rule finds today: a change that hides one from the test fails here
EXPECTED = frozenset(
    {
        ("assemblyline", "elasticsearch"), ("assemblyline", "redis"), ("dfir-iris", "broker"), ("dfir-iris", "db"),
        ("documents", "broker"), ("intelowl", "postgres"), ("keycloak", "postgres"), ("lakekeeper", "postgres"),
        ("misp", "db"), ("misp", "redis"), ("openproject", "postgres"), ("stackstorm", "mongo"),
        ("stackstorm", "rabbitmq"), ("synapse-cortex", "app"), ("vulnerability-scanner", "pg"), ("wazuh", "indexer"),
    }
)  # fmt: skip


def spec_services(document):
    """``(name, service)`` for each literal service of every ``compose_app_spec`` in a task file."""
    if isinstance(document, dict):
        services = (
            (document.get("compose_app_spec") or {}) if "compose_app_spec" in document else {}
        )
        if isinstance(services, dict) and isinstance(services.get("services"), dict):
            yield from (
                (n, s)
                for n, s in services["services"].items()
                if isinstance(s, dict) and "image" in s
            )
        for value in document.values():
            yield from spec_services(value)
    elif isinstance(document, list):
        for value in document:
            yield from spec_services(value)


def image_names(expression, variables, seen=()):
    """The repository names (last path part) an image expression can resolve to."""
    names = set()
    literal = re.fullmatch(
        r"(?:[\w.-]+(?::\d+)?/)*([\w.-]+)(?::[\w.-]+)?(?:@sha256:\w+)?", expression
    )
    if literal and "{{" not in expression:
        names.add(literal.group(1))
    for word in re.findall(
        r"\b[a-z_][a-z0-9_]*\b", " ".join(re.findall(r"{{(.*?)}}", expression, re.S))
    ):
        if word in variables and word not in seen and isinstance(variables[word], str):
            names |= image_names(variables[word], variables, (*seen, word))
    return names


def data_volumes(service):
    """Bind mounts the service can write its data to: not read-only, under a data root, not a socket or export folder."""
    volumes = service.get("volumes")
    if not isinstance(volumes, list):
        return []
    return [
        v for v in volumes
        if "data_root" in v.split(":")[0] and not v.endswith(":ro") and not re.search(r"/(run|export)(/|:)", v)
    ]  # fmt: skip


def role_variables(role):
    variables = {}
    for kind in ("defaults", "vars"):
        for path in sorted(role.glob(f"{kind}/*.yml")):
            variables.update(yaml.safe_load(path.read_text()) or {})
    return variables


def databases(modules=MODULES):
    """{(module, service): spec} of every service that runs a database image on a data folder, and the unresolved ones."""
    found, unresolved = {}, []
    for app in sorted(modules.glob("*/roles/*/tasks/app.yml")):
        module, role = app.parts[-5], app.parents[1]
        variables = role_variables(role)
        for name, service in spec_services(yaml.safe_load(app.read_text())):
            names = image_names(str(service["image"]), variables)
            if not names and (module, name) not in APPLICATION_IMAGES:
                unresolved.append((module, name, service["image"]))
            elif names & DATABASE_IMAGES and not isinstance(service.get("volumes", []), list):
                unresolved.append(
                    (module, name, service["volumes"])
                )  # volumes built by a template: cannot be judged
            elif names & DATABASE_IMAGES and data_volumes(service):
                found[module, name] = service
    return found, unresolved


def without_grace(found):
    return sorted(
        key
        for key, service in found.items()
        if key not in EXEMPT and not service.get("stop_grace_period")
    )


def test_every_database_of_every_module_has_a_stop_grace_period():
    found, unresolved = databases()
    assert not unresolved, (
        f"image or volumes this test cannot read through the role's defaults and vars: {unresolved}"
    )
    missing = EXPECTED - set(found)
    assert not missing, (
        f"the rule no longer sees {sorted(missing)}: fix the test, or drop them from EXPECTED"
    )
    assert not without_grace(found), (
        f"set stop_grace_period (the runtime's 10 s kills a database while it writes out): {without_grace(found)}"
    )


def module_tree(root, service):
    role = root / "x" / "roles" / "x"
    for folder in ("tasks", "defaults"):
        (role / folder).mkdir(parents=True)
    spec = {"x_app": {"compose_app_spec": {"services": {"db": service}}}}
    (role / "tasks" / "app.yml").write_text(yaml.safe_dump([{"ansible.builtin.set_fact": spec}]))
    defaults = {
        "x_repository": "{{ x_image.split('@')[0] }}",
        "x_image": "docker.example.com/library/postgres:17@sha256:abc",
    }
    (role / "defaults" / "main.yml").write_text(yaml.safe_dump(defaults))
    return root


DATA = "{{ x_data_root }}/pg:/var/lib/postgresql/data"


@pytest.mark.parametrize(
    ("image", "volumes", "grace", "reported", "unreadable"),
    [
        ("{{ x_repository }}", [DATA], None, True, False),
        ("{{ x_image.split('@')[0].rsplit(':', 1)[0] }}", [DATA], None, True, False),
        ("{{ x_repository }}", [DATA], "60s", False, False),
        ("{{ x_repository }}", ["{{ x_data_root }}/run/redis:/run/redis"], None, False, False),
        ("{{ x_repository }}", ["{{ x_data_root }}/conf:/etc/conf:ro"], None, False, False),
        ("docker.example.com/library/nginx:1", [DATA], None, False, False),
        ("{{ x_elsewhere }}", [DATA], None, False, True),
        ("{{ x_repository }}", "{{ [x_data_root ~ '/pg:/data'] }}", None, False, True),
    ],
)  # fmt: skip
def test_the_rule_reports_a_database_without_one(
    tmp_path, image, volumes, grace, reported, unreadable
):
    service = {
        "image": image,
        "volumes": volumes,
        **({"stop_grace_period": grace} if grace else {}),
    }
    found, unresolved = databases(module_tree(tmp_path, service))
    assert (without_grace(found) == [("x", "db")]) is reported
    assert bool(unresolved) is unreadable

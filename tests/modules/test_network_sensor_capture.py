# SPDX-License-Identifier: Apache-2.0
"""The signature sensor's configuration takes the af-packet ``buffer-size`` from the role's
``<id>_af_packet_buffer_bytes`` (the module is found by its slot, see network_sensor_module)."""

from __future__ import annotations

import json

import jinja2
import pytest
import yaml

from tests.modules.network_sensor_module import MID, ROLE_DIR, var

SIZE = var("af_packet_buffer_bytes")


def rendered(**over) -> str:
    env = jinja2.Environment(
        trim_blocks=True,
        keep_trailing_newline=True,
        undefined=jinja2.StrictUndefined,
        autoescape=jinja2.select_autoescape(default_for_string=False),
    )
    env.filters["to_json"] = json.dumps
    values = yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text())
    values.update({var("capture_interfaces"): ["cap0", "cap1"], **over})
    return env.from_string((ROLE_DIR / "templates" / f"{MID}.yaml.j2").read_text()).render(values)


@pytest.mark.parametrize(("over", "size"), [({}, 32768), ({SIZE: 1048576}, 1048576)])
def test_every_capture_interface_gets_the_declared_buffer_size(over, size):
    interfaces = yaml.safe_load(rendered(**over).replace("%YAML 1.1\n---\n", ""))["af-packet"]
    assert [i["buffer-size"] for i in interfaces] == [size, size]


def test_the_default_leaves_the_rendered_file_as_it_was():
    """32768 is what the template held before the variable reached it."""
    assert rendered().count("\n    buffer-size: 32768\n") == 2
    changed = rendered(**{SIZE: 65536})
    assert changed == rendered().replace("buffer-size: 32768\n", "buffer-size: 65536\n")

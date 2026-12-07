# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the devicetree of the release application image.

The System OFF wake-up node repeats lines that other devices own: these checks keep the copies
in step with their owners.
"""

import pytest


def gpio_line(node, property_name: str, index: int = 0) -> tuple[str, int, int]:
    """A GPIO line of a node property: controller path, pin and flags."""
    specifier = node.props[property_name].val[index]
    return (specifier.controller.path, specifier.data["pin"], specifier.data["flags"])


@pytest.mark.verifies("FW-10")
def test_system_off_wake_up_lines_are_the_boot_button_and_the_nfc_interrupt(
    application_devicetree,
):
    nodes = application_devicetree.label2node
    wake_up = nodes["system_off_wake_up"]
    lines = {
        gpio_line(wake_up, "wake-up-gpios", index)
        for index in range(len(wake_up.props["wake-up-gpios"].val))
    }

    assert lines == {
        gpio_line(nodes["boot_button"], "gpios"),
        gpio_line(nodes["st25dv"], "gpo-gpios"),
    }

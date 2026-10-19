# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/check_zbus_channels.py."""

import pytest

POWER_HEADER = """\
struct power_state_message {
    enum power_source source;
    enum power_charge_state charge;
};
ZBUS_CHAN_DECLARE(power_state_channel);
"""

POWER_CHANNELS = """\
#include <tessera/power.h>
BUILD_ASSERT(sizeof(struct power_state_message) <= 32, "too large");
ZBUS_CHAN_DEFINE(power_state_channel, struct power_state_message, NULL, NULL,
         ZBUS_OBSERVERS_EMPTY, ZBUS_MSG_INIT(0));
"""

PUBLICATION = "void publish(void) { zbus_chan_pub(&power_state_channel, &message, K_NO_WAIT); }\n"


def write_file(path, content=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


@pytest.fixture
def repository(zbus_channels, tmp_path, monkeypatch):
    """A repository in tmp_path with the power channel. Returns a function that writes extra
    files and runs the check."""
    root = tmp_path / "firmware"
    write_file(root / "include" / "tessera" / "power.h", POWER_HEADER)
    write_file(root / "lib" / "platform" / "power" / "power_channels.c", POWER_CHANNELS)
    monkeypatch.setattr(zbus_channels, "REPOSITORY_ROOT", root)

    def check(files=None):
        for relative_path, content in (files or {}).items():
            write_file(root / relative_path, content)
        return zbus_channels.main([])

    return check


@pytest.mark.verifies("FW-02")
def test_publication_by_the_owner_is_accepted(repository):
    assert repository({"lib/platform/power/src/power.c": PUBLICATION}) == 0


@pytest.mark.verifies("FW-02")
@pytest.mark.parametrize(
    "call",
    [
        "zbus_chan_pub(&power_state_channel, &message, K_NO_WAIT)",
        "zbus_chan_notify(&power_state_channel, K_NO_WAIT)",
        "zbus_chan_claim( & power_state_channel, K_NO_WAIT)",
    ],
)
def test_publication_by_another_module_is_rejected(repository, call, capsys):
    source = f"void publish(void)\n{{\n\t{call};\n}}\n"
    assert repository({"lib/services/led/led.c": source}) == 1
    error = capsys.readouterr().err
    assert "lib/services/led/led.c:3:" in error
    assert "owned by lib/platform/power/" in error


@pytest.mark.verifies("FW-02")
def test_publication_by_the_application_on_its_channel_is_accepted(repository):
    files = {
        "include/tessera/application.h": "struct application_state_message { int state; };\n",
        "app/src/application_channels.c": (
            "BUILD_ASSERT(sizeof(struct application_state_message) <= 32, \"\");\n"
            "ZBUS_CHAN_DEFINE(application_state_channel, struct application_state_message,\n"
            "\t\t NULL, NULL, ZBUS_OBSERVERS_EMPTY, ZBUS_MSG_INIT(0));\n"
        ),
        "app/src/state_machine/application_state_machine.c": (
            "void run(void) { zbus_chan_pub(&application_state_channel, &m, K_NO_WAIT); }\n"
        ),
    }
    assert repository(files) == 0


def test_publication_by_the_application_on_a_service_channel_is_rejected(repository, capsys):
    assert repository({"app/src/main.c": PUBLICATION}) == 1
    assert "app/src/main.c:1:" in capsys.readouterr().err


def test_publications_in_tests_are_not_checked(repository):
    assert repository({"tests/lib/services/led/unit/src/test_led.c": PUBLICATION}) == 0


@pytest.mark.parametrize(
    "source",
    [
        "/* zbus_chan_pub(&power_state_channel, &message, K_NO_WAIT); */\n",
        "// zbus_chan_pub(&power_state_channel, &message, K_NO_WAIT);\n",
        'const char *text = "zbus_chan_pub(&power_state_channel";\n',
        "#define PUBLISH(channel) \\\n\tzbus_chan_pub(&power_state_channel, &message, K_NO_WAIT)\n",
    ],
)
def test_comments_literals_and_macro_definitions_are_ignored(repository, source):
    assert repository({"lib/services/led/led.c": source}) == 0


def test_publication_on_a_channel_defined_outside_the_product_code_is_ignored(repository):
    source = "void publish(void) { zbus_chan_pub(&test_channel, &message, K_NO_WAIT); }\n"
    assert repository({"lib/services/led/led.c": source}) == 0


@pytest.mark.verifies("FW-02")
def test_second_definition_is_rejected(repository, capsys):
    assert repository({"lib/services/led/led_channels.c": POWER_CHANNELS}) == 1
    error = capsys.readouterr().err
    assert "lib/services/led/led_channels.c:3:" in error
    assert "already defined at lib/platform/power/power_channels.c:3" in error


def test_definition_in_a_header_is_rejected(repository, capsys):
    files = {"include/tessera/power.h": POWER_HEADER + POWER_CHANNELS}
    assert repository(files) == 1
    assert "defined in a header" in capsys.readouterr().err


@pytest.mark.verifies("FW-02")
def test_pointer_member_is_rejected(repository, capsys):
    header = "struct power_state_message {\n\tconst char *name;\n};\n"
    assert repository({"include/tessera/power.h": header}) == 1
    assert "has a pointer member" in capsys.readouterr().err


@pytest.mark.verifies("FW-02")
def test_pointer_member_in_a_nested_struct_is_rejected(repository, capsys):
    header = (
        "struct power_details {\n\tuint8_t *buffer;\n};\n"
        "struct power_state_message {\n\tstruct power_details details;\n};\n"
    )
    assert repository({"include/tessera/power.h": header}) == 1
    assert "struct 'power_details'" in capsys.readouterr().err


def test_message_that_is_not_a_struct_is_rejected(repository, capsys):
    channels = (
        "BUILD_ASSERT(sizeof(uint32_t) <= 32, \"\");\n"
        "ZBUS_CHAN_DEFINE(power_state_channel, uint32_t, NULL, NULL, ZBUS_OBSERVERS_EMPTY, 0);\n"
    )
    assert repository({"lib/platform/power/power_channels.c": channels}) == 1
    assert "not a struct" in capsys.readouterr().err


def test_unknown_message_struct_is_rejected(repository, capsys):
    assert repository({"include/tessera/power.h": "ZBUS_CHAN_DECLARE(power_state_channel);\n"}) == 1
    assert "not found in the product code" in capsys.readouterr().err


@pytest.mark.verifies("FW-02")
def test_missing_size_assertion_is_rejected(repository, capsys):
    channels = POWER_CHANNELS.replace(
        'BUILD_ASSERT(sizeof(struct power_state_message) <= 32, "too large");\n', ""
    )
    assert repository({"lib/platform/power/power_channels.c": channels}) == 1
    assert "no BUILD_ASSERT(sizeof(struct power_state_message)" in capsys.readouterr().err


def test_repository_passes(zbus_channels):
    assert zbus_channels.main([]) == 0

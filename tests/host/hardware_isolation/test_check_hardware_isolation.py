# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/check_hardware_isolation.py."""

import pytest

# Minimal west projects directory: one header of each SDK include directory.
SDK_HEADERS = (
    "nrf/include/dk_buttons_and_leds.h",
    "nrf/include/bluetooth/services/nus.h",
    "nrfxlib/mpsl/include/mpsl.h",
    "modules/hal/nordic/nrfx/bsp/stable/mdk/system_nrf52840.h",
    "zephyr/include/zephyr/kernel.h",
)


def write_file(path, content=""):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


@pytest.fixture
def workspace(hardware_isolation, tmp_path, monkeypatch):
    """A repository and a west projects directory in tmp_path. Returns a function that writes a
    C file with the given includes into the repository and runs the check on it."""
    repository = tmp_path / "firmware"
    projects = tmp_path / "deps"
    for header in SDK_HEADERS:
        write_file(projects / header)
    monkeypatch.setattr(hardware_isolation, "REPOSITORY_ROOT", repository)

    def check(relative_path, *includes):
        source = "".join(f"#include {include}\n" for include in includes)
        path = write_file(repository / relative_path, source)
        return hardware_isolation.main(["--projects-directory", str(projects), str(path)])

    return check


@pytest.mark.parametrize(
    "include",
    [
        "<nrfx_gpiote.h>",
        "<nrf.h>",
        "<nrf52840.h>",
        "<hal/nrf_gpio.h>",
        "<soc.h>",
        "<soc/nrfx_coredep.h>",
        "<zephyr/drivers/timer/nrf_rtc_timer.h>",
        "<dk_buttons_and_leds.h>",
        "<bluetooth/services/nus.h>",
        "<mpsl.h>",
        "<system_nrf52840.h>",
    ],
)
def test_hardware_header_outside_drivers_is_rejected(workspace, include, capsys):
    assert workspace("lib/services/power/power.c", include) == 1
    assert "lib/services/power/power.c:1:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "include",
    [
        "<zephyr/kernel.h>",
        "<zephyr/drivers/gpio.h>",
        "<stdint.h>",
        "<psa/crypto.h>",
        "<tessera/version.h>",
        '"power_internal.h"',
    ],
)
def test_portable_header_is_accepted(workspace, include):
    assert workspace("app/src/main.c", include) == 0


@pytest.mark.parametrize(
    "relative_path",
    [
        "drivers/power/nrf_power_source.c",
        "boards/tessera/board.c",
        "tests/drivers/power/unit/src/main.c",
        "tests/boards/tessera/src/main.c",
    ],
)
def test_hardware_directories_may_use_hardware_headers(workspace, relative_path):
    assert workspace(relative_path, "<nrfx_power.h>", "<dk_buttons_and_leds.h>") == 0


def test_local_quoted_header_is_accepted_even_with_an_nrf_name(workspace, hardware_isolation):
    repository = hardware_isolation.REPOSITORY_ROOT
    write_file(repository / "lib/services/radio/nrf_names.h")
    assert workspace("lib/services/radio/radio.c", '"nrf_names.h"') == 0


def test_tests_outside_hardware_directories_are_checked(workspace):
    assert workspace("tests/lib/services/power/unit/src/main.c", "<nrfx_power.h>") == 1


def test_non_c_files_are_ignored(workspace):
    assert workspace("lib/services/power/notes.txt", "<nrfx_power.h>") == 0


def test_missing_workspace_is_an_error(hardware_isolation, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(hardware_isolation, "REPOSITORY_ROOT", tmp_path)
    assert hardware_isolation.main(["--projects-directory", str(tmp_path / "missing")]) == 2
    assert "no nRF Connect SDK" in capsys.readouterr().err

# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks: inspections of the release build output.

The checks read the build directory given with --release-build: a tessera/nrf52840 sysbuild
build of app/ with FILE_SUFFIX=release. Without the option they are skipped, so that
the suite can be collected with the host tests. scripts/run_static_checks.sh (builds) builds the
release image and runs them.
"""

import pickle
import re
import sys
from pathlib import Path
from typing import NamedTuple

import pytest

CONFIG_LINE = re.compile(r"^(CONFIG_\w+)=(.*)$")
SYSBUILD_CONFIG_LINE = re.compile(r"^(SB_CONFIG_\w+)=(.*)$")
ZEPHYR_BASE_LINE = re.compile(r"^ZEPHYR_BASE:PATH=(.*)$", re.MULTILINE)


def pytest_addoption(parser):
    parser.addoption(
        "--release-build",
        type=Path,
        help="sysbuild build directory of the tessera/nrf52840 release image",
    )


def pytest_configure(config):
    config.addinivalue_line("markers", "verifies(*identifiers): requirements verified by the test")


def read_configuration(path: Path, line_pattern: re.Pattern = CONFIG_LINE) -> dict[str, str]:
    """Symbols of a Kconfig .config file: set symbols with their value, unset ones absent."""
    configuration = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = line_pattern.match(line)
        if match:
            configuration[match.group(1)] = match.group(2)
    return configuration


@pytest.fixture(scope="session")
def release_build(request) -> Path:
    """Build directory of the release image, or skip when it is not given."""
    directory = request.config.getoption("--release-build")
    if directory is None:
        pytest.skip("no --release-build given")
    if not directory.is_dir():
        pytest.fail(f"release build directory {directory} not found")
    return directory


@pytest.fixture(scope="session")
def sysbuild_configuration(release_build) -> dict[str, str]:
    """Final sysbuild configuration of the release build (SB_CONFIG_ symbols)."""
    path = release_build / "zephyr" / ".config"
    if not path.is_file():
        pytest.fail(f"{path} not found: not a sysbuild build")
    return read_configuration(path, SYSBUILD_CONFIG_LINE)


@pytest.fixture(scope="session")
def application_configuration(release_build) -> dict[str, str]:
    """Final Kconfig configuration of the application image of the release build."""
    path = release_build / "app" / "zephyr" / ".config"
    if not path.is_file():
        pytest.fail(f"{path} not found: not a sysbuild build of app/")
    return read_configuration(path)


@pytest.fixture(scope="session")
def bootloader_configuration(release_build) -> dict[str, str]:
    """Final Kconfig configuration of the b0 image of the release build."""
    path = release_build / "b0" / "zephyr" / ".config"
    if not path.is_file():
        pytest.fail(f"{path} not found: the release build has no b0 image")
    return read_configuration(path)


@pytest.fixture(scope="session", params=["mcuboot", "mcuboot_s1_variant"])
def mcuboot_configuration(request, release_build) -> dict[str, str]:
    """Final Kconfig configuration of each MCUboot image of the release build: slots S0 and S1."""
    path = release_build / request.param / "zephyr" / ".config"
    if not path.is_file():
        pytest.fail(f"{path} not found: the release build has no {request.param} image")
    return read_configuration(path)


@pytest.fixture(scope="session", params=["mcuboot", "mcuboot_s1_variant"])
def mcuboot_elf(request, release_build) -> Path:
    """ELF file of each MCUboot image of the release build: slots S0 and S1."""
    path = release_build / request.param / "zephyr" / "zephyr.elf"
    if not path.is_file():
        pytest.fail(f"{path} not found: the release build has no {request.param} image")
    return path


class MCUbootImage(NamedTuple):
    """An MCUboot image of the release build."""

    # Name of the image: mcuboot (slot S0) or mcuboot_s1_variant (slot S1)
    name: str
    # Final Kconfig configuration
    configuration: dict[str, str]
    # Unsigned binary, from the start of its slot
    binary: bytes
    # Build directory of the image
    directory: Path


@pytest.fixture(scope="session", params=["mcuboot", "mcuboot_s1_variant"])
def mcuboot_image(request, release_build) -> MCUbootImage:
    """Each MCUboot image of the release build: slots S0 and S1."""
    directory = release_build / request.param
    binary = directory / "zephyr" / "zephyr.bin"
    if not binary.is_file():
        pytest.fail(f"{binary} not found: the release build has no {request.param} image")
    return MCUbootImage(
        name=request.param,
        configuration=read_configuration(directory / "zephyr" / ".config"),
        binary=binary.read_bytes(),
        directory=directory,
    )


def read_devicetree(release_build: Path, image: str):
    """Devicetree of an image of the release build (an edtlib EDT).

    The pickle of the build is read with the edtlib of the Zephyr tree that wrote it, found in the
    CMake cache of the image.
    """
    cache = release_build / image / "CMakeCache.txt"
    if not cache.is_file():
        pytest.fail(f"{cache} not found: the release build has no {image} image")
    match = ZEPHYR_BASE_LINE.search(cache.read_text(encoding="utf-8"))
    if match is None:
        pytest.fail(f"no ZEPHYR_BASE in {cache}")
    edtlib_directory = Path(match.group(1)) / "scripts" / "dts" / "python-devicetree" / "src"
    if str(edtlib_directory) not in sys.path:
        sys.path.insert(0, str(edtlib_directory))
    with (release_build / image / "zephyr" / "edt.pickle").open("rb") as pickle_file:
        return pickle.load(pickle_file)


@pytest.fixture(scope="session")
def application_devicetree(release_build):
    """Devicetree of the application image of the release build."""
    return read_devicetree(release_build, "app")


@pytest.fixture(scope="session", params=["mcuboot", "mcuboot_s1_variant"])
def mcuboot_devicetree(request, release_build):
    """Devicetree of each MCUboot image of the release build: slots S0 and S1."""
    return read_devicetree(release_build, request.param)


@pytest.fixture(scope="session", params=["b0", "mcuboot", "mcuboot_s1_variant"])
def bootloader_devicetree(request, release_build):
    """Devicetree of each bootloader image of the release build: b0 and MCUboot S0 and S1."""
    return read_devicetree(release_build, request.param)

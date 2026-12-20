# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

import importlib.util
import sys
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPOSITORY_ROOT / "scripts" / "firmware_version.py"


def pytest_configure(config):
    config.addinivalue_line("markers", "verifies(*identifiers): requirements verified by the test")


@pytest.fixture(scope="session")
def firmware_version():
    """The version script, imported as a module."""
    specification = importlib.util.spec_from_file_location("firmware_version", SCRIPT_PATH)
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module

# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

import importlib.util
import sys
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
LIBRARY_PATH = REPOSITORY_ROOT / "tests" / "system" / "resources" / "boot_timing.py"


@pytest.fixture(scope="session")
def boot_timing():
    """The boot timing library of the system tests, imported as a module."""
    specification = importlib.util.spec_from_file_location("boot_timing", LIBRARY_PATH)
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module

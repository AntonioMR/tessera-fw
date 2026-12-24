# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

import importlib.util
import sys
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
LIBRARY_PATH = REPOSITORY_ROOT / "tests" / "system" / "resources" / "led_pattern.py"


@pytest.fixture(scope="session")
def led_pattern():
    """The LED pattern library of the system tests, imported as a module."""
    specification = importlib.util.spec_from_file_location("led_pattern", LIBRARY_PATH)
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module

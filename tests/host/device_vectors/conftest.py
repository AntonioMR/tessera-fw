# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

import importlib.util
import sys
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPOSITORY_ROOT / "scripts" / "generate_device_vectors.py"


@pytest.fixture(scope="session")
def generator():
    """The vector generator script, imported as a module."""
    specification = importlib.util.spec_from_file_location("generate_device_vectors", SCRIPT_PATH)
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def repository_root():
    """Root of the repository."""
    return REPOSITORY_ROOT

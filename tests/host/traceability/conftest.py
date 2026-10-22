# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

import importlib.util
import sys
from pathlib import Path

import pytest

# The fixture tree contains test files that only exist to be scanned by the script.
collect_ignore = ["fixture_tree"]

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPOSITORY_ROOT / "scripts" / "generate_traceability_matrix.py"
FIXTURE_TREE = Path(__file__).resolve().parent / "fixture_tree"


def pytest_configure(config):
    config.addinivalue_line("markers", "verifies(*ids): requirements verified by the test")


@pytest.fixture(scope="session")
def traceability():
    """The traceability script, imported as a module."""
    specification = importlib.util.spec_from_file_location(
        "generate_traceability_matrix", SCRIPT_PATH
    )
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


@pytest.fixture
def fixture_tree():
    return FIXTURE_TREE


@pytest.fixture
def repository_root():
    return REPOSITORY_ROOT

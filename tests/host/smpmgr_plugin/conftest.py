# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

import importlib.util
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
PLUGIN_PATH = REPOSITORY_ROOT / "scripts" / "smpmgr" / "tessera_group.py"


def pytest_configure(config):
    config.addinivalue_line("markers", "verifies(*identifiers): requirements verified by the test")


@pytest.fixture(scope="session")
def tessera_group():
    """The smpmgr plugin, loaded as smpmgr loads its plugins: not registered in sys.modules."""
    pytest.importorskip("smpmgr", reason="smpmgr is in the test environment (test-python) only")
    specification = importlib.util.spec_from_file_location(PLUGIN_PATH.stem, PLUGIN_PATH)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module

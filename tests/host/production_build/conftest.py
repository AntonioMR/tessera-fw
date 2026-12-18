# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

import importlib.util
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIRECTORY = REPOSITORY_ROOT / "scripts"
SCRIPT_PATH = SCRIPTS_DIRECTORY / "build_production.py"
# Key files of a production keys directory, as build_production.py expects them
KEY_PAIRS = (
    "b0_signing",
    "b0_reserve_1",
    "b0_reserve_2",
    "mcuboot_signing",
    "mcuboot_reserve_1",
    "mcuboot_reserve_2",
)


def pytest_configure(config):
    config.addinivalue_line("markers", "verifies(*identifiers): requirements verified by the test")


@pytest.fixture(scope="session")
def production_build():
    """The production build script, imported as a module (it imports the key check and the boot
    test image script)."""
    # intelhex comes with the nRF Connect SDK tools; the test environment has it through smpclient
    pytest.importorskip("intelhex")
    if str(SCRIPTS_DIRECTORY) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIRECTORY))
    specification = importlib.util.spec_from_file_location("build_production", SCRIPT_PATH)
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


@pytest.fixture
def keys_directory(tmp_path) -> Path:
    """A keys directory with every private and public key file, new P-256 keys."""
    directory = tmp_path / "keys"
    directory.mkdir()
    for name in KEY_PAIRS:
        key = ec.generate_private_key(ec.SECP256R1())
        (directory / f"{name}_private.pem").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (directory / f"{name}_public.pem").write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
    return directory

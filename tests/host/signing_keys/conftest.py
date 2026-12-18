# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
SCRIPT_PATH = REPOSITORY_ROOT / "scripts" / "check_signing_keys.py"
# Size of the RSA key of the test of another key type
RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537


def pytest_configure(config):
    config.addinivalue_line("markers", "verifies(*identifiers): requirements verified by the test")


@pytest.fixture(scope="session")
def signing_keys():
    """The signing key check, imported as a module."""
    specification = importlib.util.spec_from_file_location("check_signing_keys", SCRIPT_PATH)
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


def write_key_pair(directory: Path, name: str, private_key=None, password: bytes | None = None):
    """Write <name>_private.pem and <name>_public.pem, a new P-256 key unless one is given."""
    directory.mkdir(parents=True, exist_ok=True)
    key = private_key or ec.generate_private_key(ec.SECP256R1())
    encryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    private_path = directory / f"{name}_private.pem"
    public_path = directory / f"{name}_public.pem"
    private_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
    )
    public_path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return private_path, public_path


@dataclass
class KeySet:
    """The key files of a set: b0 signing key and reserve keys, MCUboot signing and reserve keys."""

    b0_signing: Path
    b0_reserves: list[Path]
    mcuboot_signing: Path
    mcuboot_verification: list[Path]

    def arguments(self) -> list[str]:
        """The key arguments of the check, as the sysbuild extension passes them."""
        return [
            "--b0-signing-key",
            str(self.b0_signing),
            "--b0-public-keys",
            ",".join(str(path) for path in self.b0_reserves),
            "--mcuboot-signing-key",
            str(self.mcuboot_signing),
            "--mcuboot-verification-keys",
            ",".join(str(path) for path in self.mcuboot_verification),
            "--mcuboot-key-revocation",
        ]


def write_key_set(directory: Path) -> KeySet:
    """A complete set of new keys in a directory, named as in keys/dev/."""
    b0_signing, _ = write_key_pair(directory, "b0_signing")
    b0_reserves = [write_key_pair(directory, f"b0_reserve_{index}")[1] for index in (1, 2)]
    mcuboot_signing, mcuboot_signing_public = write_key_pair(directory, "mcuboot_signing")
    mcuboot_reserves = [
        write_key_pair(directory, f"mcuboot_reserve_{index}")[1] for index in (1, 2)
    ]
    return KeySet(
        b0_signing, b0_reserves, mcuboot_signing, [mcuboot_signing_public, *mcuboot_reserves]
    )


@dataclass
class KeyWorld:
    """A repository with development keys, the default keys of the SDK, and production keys."""

    repository: Path
    development: KeySet
    sdk_directory: Path
    sdk_key: Path
    production: KeySet
    production_directory: Path

    def run(self, signing_keys, build_type: str, keys: KeySet, *extra: str) -> int:
        """Run the check on a set of keys; returns its exit status."""
        return signing_keys.main(
            [
                "--build-type",
                build_type,
                *keys.arguments(),
                "--development-keys",
                str(self.repository / "keys" / "dev"),
                "--sdk-keys",
                str(self.sdk_directory),
                "--repository",
                str(self.repository),
                *extra,
            ]
        )


@pytest.fixture
def key_world(tmp_path) -> KeyWorld:
    """New keys for each test: development keys in the repository, production keys outside it."""
    repository = tmp_path / "repository"
    development = write_key_set(repository / "keys" / "dev")
    sdk_directory = tmp_path / "mcuboot"
    sdk_key, _ = write_key_pair(sdk_directory, "sdk")
    sdk_key = sdk_key.rename(sdk_directory / "root-ec-p256.pem")
    production_directory = tmp_path / "offline"
    production = write_key_set(production_directory)
    return KeyWorld(
        repository, development, sdk_directory, sdk_key, production, production_directory
    )


@pytest.fixture
def new_key_pair():
    """The writer of key pairs (write_key_pair()), for the keys that a test makes itself."""
    return write_key_pair


@pytest.fixture
def rsa_private_key():
    """An RSA private key: a signing key of another type."""
    return rsa.generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT, key_size=RSA_KEY_SIZE)

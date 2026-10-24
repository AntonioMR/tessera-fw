# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the Kconfig configuration of the release b0 image (NSIB).

The release fragment of b0 (app/sysbuild/b0_release.conf) reaches b0 only through the build
type suffix, so a renamed fragment or a missing suffix would leave the debug configuration in
the release image without any build error.
"""

import pytest


@pytest.mark.parametrize(
    "symbol",
    [
        "CONFIG_LOG",
        "CONFIG_PRINTK",
        "CONFIG_SERIAL",
        "CONFIG_CONSOLE",
        "CONFIG_UART_CONSOLE",
        "CONFIG_BOOT_BANNER",
    ],
)
def test_release_bootloader_has_no_console_output_or_logging(bootloader_configuration, symbol):
    assert symbol not in bootloader_configuration, f"{symbol} is enabled in the release b0 image"


def test_bootloader_protects_its_flash(bootloader_configuration):
    assert bootloader_configuration.get("CONFIG_FPROTECT") == "y"


def test_bootloader_disables_the_flash_patch(bootloader_configuration):
    assert bootloader_configuration.get("CONFIG_DISABLE_FLASH_PATCH") == "y"


@pytest.mark.parametrize(
    "symbol", ["CONFIG_SB_CRYPTO_OBERON_ECDSA_SECP256R1", "CONFIG_SB_CRYPTO_OBERON_SHA256"]
)
def test_bootloader_verifies_with_the_software_backend(bootloader_configuration, symbol):
    # Renode does not model the CryptoCell: the software backend lets it run the same b0
    assert bootloader_configuration.get(symbol) == "y"

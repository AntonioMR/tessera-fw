# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/check_crypto_interface.py."""

import pytest


@pytest.fixture
def check(crypto_interface, tmp_path, monkeypatch):
    """Writes a C file with the given source into a repository in tmp_path and checks it."""
    monkeypatch.setattr(crypto_interface, "REPOSITORY_ROOT", tmp_path)

    def run(relative_path, source):
        path = tmp_path / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        return crypto_interface.main([str(path)])

    return run


@pytest.mark.parametrize(
    "call",
    [
        "psa_sign_hash(key, alg, hash, 32, signature, 64, &length)",
        "psa_generate_random (buffer, 16)",
        "psa_get_key_attributes(key, &attributes)",
        "psa_crypto_init()",
        "mbedtls_sha256(input, 3, output, 0)",
        "stsafe_a120_echo(device, message, echoed, 4)",
        "stse_ecc_generate_signature(handler, 1, type, hash, 32, signature)",
        "stsafea_generate_random(handler, buffer, 16)",
    ],
)
def test_call_below_the_interface_is_rejected(check, call, capsys):
    source = f"void token_sign(void)\n{{\n\t{call};\n}}\n"
    assert check("lib/services/token/token.c", source) == 1
    assert "lib/services/token/token.c:3:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "header",
    [
        "<mbedtls/sha256.h>",
        "<tessera/drivers/stsafe_a120.h>",
        "<tessera/drivers/stsafe_a120_emulator.h>",
        '"stse_conf.h"',
        "<core/stse_device.h>",
        "<services/stsafea/stsafea_echo.h>",
    ],
)
def test_include_below_the_interface_is_rejected(check, header, capsys):
    source = f"#include <stdint.h>\n#include {header}\n"
    assert check("app/src/application_module.c", source) == 1
    assert "app/src/application_module.c:2:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "source",
    [
        "#include <psa/crypto.h>\n#include <tessera/crypto_interface.h>\n",
        "psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;\n",
        "void token_set(psa_key_attributes_t *attributes)\n{\n"
        "\tpsa_set_key_type(attributes, PSA_KEY_TYPE_AES);\n"
        "\tpsa_set_key_algorithm(attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));\n"
        "\tpsa_reset_key_attributes(attributes);\n}\n",
        "size_t token_size = sizeof(psa_key_id_t);\n",
        "psa_status_t token_status = tessera_crypto_sign_hash(key, alg, h, 32, s, 64, &l);\n",
        "/* psa_sign_hash() is called by the crypto service */\n",
        'const char *token_name = "stsafe_a120_echo(";\n',
    ],
)
def test_interface_types_accessors_comments_and_strings_are_accepted(check, source):
    assert check("lib/services/token/token.c", source) == 0


@pytest.mark.parametrize(
    "relative_path",
    [
        "lib/services/crypto/crypto_interface.c",
        "drivers/crypto/stsafe_a120/stsafe_a120_platform.c",
        "tests/lib/services/crypto/unit/src/test_interface.c",
        "include/tessera/drivers/stsafe_a120.h",
        "lib/services/token/notes.txt",
    ],
)
def test_crypto_service_drivers_tests_and_other_files_are_ignored(check, relative_path):
    source = "#include <mbedtls/sha256.h>\nvoid f(void) { psa_crypto_init(); }\n"
    assert check(relative_path, source) == 0


def test_line_number_after_a_multiline_comment(check, capsys):
    source = "/*\n * comment\n */\nint token_value = psa_crypto_init();\n"
    assert check("lib/services/token/token.c", source) == 1
    assert "token.c:4:" in capsys.readouterr().err

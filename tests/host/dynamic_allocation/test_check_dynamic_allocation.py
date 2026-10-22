# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/check_dynamic_allocation.py."""

import pytest


@pytest.fixture
def check(dynamic_allocation, tmp_path, monkeypatch):
    """Writes a C file with the given source into a repository in tmp_path and checks it."""
    monkeypatch.setattr(dynamic_allocation, "REPOSITORY_ROOT", tmp_path)

    def run(relative_path, source):
        path = tmp_path / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        return dynamic_allocation.main([str(path)])

    return run


@pytest.mark.parametrize(
    "call",
    [
        "malloc(4)",
        "calloc(1, 4)",
        "realloc(buffer, 8)",
        "free (buffer)",
        "k_malloc(4)",
        "k_calloc(1, 4)",
        "k_free(buffer)",
        "k_aligned_alloc(4, 16)",
        "k_heap_alloc(&heap, 4, K_NO_WAIT)",
        "sys_heap_alloc(&heap, 4)",
    ],
)
def test_allocation_call_is_rejected(check, call, capsys):
    source = f"void power_start(void)\n{{\n\t{call};\n}}\n"
    assert check("lib/services/power/power.c", source) == 1
    assert "lib/services/power/power.c:3:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "source",
    [
        "/* k_malloc(4) is not used here */\n",
        "// free(buffer)\n",
        'const char *message = "malloc(4)";\n',
        "int power_free_slots(void);\n",
        "K_MEM_SLAB_DEFINE(power_slab, 16, 4, 4);\n",
        "static uint8_t power_buffer[64];\n",
    ],
)
def test_static_memory_comments_and_strings_are_accepted(check, source):
    assert check("lib/services/power/power.c", source) == 0


def test_line_number_after_a_multiline_comment(check, capsys):
    source = "/*\n * comment\n */\nvoid *power_buffer = k_malloc(4);\n"
    assert check("lib/services/power/power.c", source) == 1
    assert "power.c:4:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "relative_path",
    ["tests/lib/services/power/unit/src/main.c", "scripts/tool.c", "lib/services/power/notes.txt"],
)
def test_code_outside_the_product_is_ignored(check, relative_path):
    assert check(relative_path, "void *buffer = malloc(4);\n") == 0

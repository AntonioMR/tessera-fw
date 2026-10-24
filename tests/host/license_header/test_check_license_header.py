# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/check_license_header.py."""

import pytest

HEADER = "# Copyright (c) 2026 Antonio Morales\n#\n# SPDX-License-Identifier: Apache-2.0\n"


@pytest.fixture
def repository(license_header, tmp_path, monkeypatch):
    """A repository in tmp_path. Returns a function that writes a file and checks it."""
    root = tmp_path / "firmware"
    root.mkdir()
    monkeypatch.setattr(license_header, "REPOSITORY_ROOT", root)

    def check(relative_path, content):
        path = root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return license_header.main([str(path)])

    return check


@pytest.mark.parametrize(
    "relative_path, content",
    [
        (
            "lib/module.c",
            "/*\n * Copyright (c) 2026 Antonio Morales\n *\n"
            " * SPDX-License-Identifier: Apache-2.0\n */\n",
        ),
        ("scripts/tool.py", "#!/usr/bin/env python3\n" + HEADER),
        ("app/prj.conf", HEADER + "CONFIG_LOG=y\n"),
        ("renode/tessera.repl", "// SPDX-License-Identifier: Apache-2.0\n"),
        (
            ".clang-format",
            "# Copy of the Zephyr .clang-format\n#\n# SPDX-License-Identifier: Apache-2.0\n",
        ),
    ],
)
def test_file_with_an_spdx_line_is_accepted(repository, relative_path, content):
    assert repository(relative_path, content) == 0


def test_file_without_an_spdx_line_is_rejected(repository, capsys):
    assert repository("lib/module.c", "/* Module. */\nint value;\n") == 1
    assert "lib/module.c: no SPDX-License-Identifier: line" in capsys.readouterr().err


def test_spdx_line_after_the_header_lines_is_rejected(repository):
    content = "\n" * 10 + "# SPDX-License-Identifier: Apache-2.0\n"
    assert repository("app/prj.conf", content) == 1


@pytest.mark.parametrize(
    "relative_path", ["docs/guide.md", "LICENSE", "include/.gitkeep", "keys/dev/key.pem"]
)
def test_excluded_files_are_not_checked(repository, relative_path):
    assert repository(relative_path, "no header\n") == 0


def test_test_fixtures_are_not_checked(repository):
    repository("tests/host/tool/fixture_tree/.traceability-ignore", "")
    assert repository("tests/host/tool/fixture_tree/results/twister.json", "{}\n") == 0


def test_repository_passes(license_header):
    assert license_header.main([]) == 0

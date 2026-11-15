# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/generate_traceability_matrix.py."""

import json
import textwrap

import pytest

REQUIREMENTS = """\
| ID | Method | Requirement |
|----|--------|-------------|
| FR-01 | T | First requirement. |
| FR-02 | T | Withdrawn |
"""

UNIT_TESTCASE = """\
tests:
  tessera.example.unit:
    tags: unit
"""


def write_tree(root, files):
    """Write a minimal repository tree: {relative path: content}."""
    files = {"docs/requirements.md": REQUIREMENTS, **files}
    for relative_path, content in files.items():
        path = root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(content), encoding="utf-8")
    return root


def run_check(traceability, root, capsys):
    exit_status = traceability.main(["--root", str(root), "--check"])
    return exit_status, capsys.readouterr().err


def ztest_tree(root, source):
    return write_tree(
        root,
        {
            "tests/lib/example/unit/testcase.yaml": UNIT_TESTCASE,
            "tests/lib/example/unit/src/main.c": source,
        },
    )


# ---------------------------------------------------------------------------------------------
# Full run on the fixture tree
# ---------------------------------------------------------------------------------------------


@pytest.fixture
def fixture_matrix(traceability, fixture_tree, tmp_path):
    robot = pytest.importorskip("robot")
    robot_output = tmp_path / "output.xml"
    robot.run(
        str(fixture_tree / "tests" / "system"),
        output=str(robot_output),
        log=None,
        report=None,
        exclude=["disabled"],
        stdout=None,
        console="none",
    )
    results = fixture_tree / "results"
    exit_status = traceability.main(
        [
            "--root",
            str(fixture_tree),
            "--twister-report",
            str(results / "twister.json"),
            "--robot-output",
            f"renode={robot_output}",
            "--junit",
            str(results / "junit.xml"),
            "--revision",
            "abc1234",
            "--output-dir",
            str(tmp_path / "matrix"),
        ]
    )
    assert exit_status == 0
    matrix = json.loads((tmp_path / "matrix" / "traceability_matrix.json").read_text())
    markdown = (tmp_path / "matrix" / "traceability_matrix.md").read_text()
    return matrix, markdown


@pytest.mark.parametrize(
    "requirement, expected_status",
    [
        ("FR-01", "verified"),
        ("FR-02", "verified-virtual"),
        ("FR-03", "failed"),
        ("FR-04", "not-run"),
        ("FR-05", "verified"),
        ("FR-06", "no-test"),
        ("FR-07", "other-method"),
        ("FR-08", "not-run"),
        ("FR-09", "verified"),
    ],
)
def test_requirement_status(fixture_matrix, requirement, expected_status):
    matrix, _ = fixture_matrix
    statuses = {row["id"]: row["status"] for row in matrix["requirements"]}
    assert statuses[requirement] == expected_status


def test_withdrawn_requirement_is_not_in_the_matrix(fixture_matrix):
    matrix, markdown = fixture_matrix
    assert "FR-10" not in {row["id"] for row in matrix["requirements"]}
    assert "FR-10" not in markdown


def test_summary_counts_every_requirement(fixture_matrix):
    matrix, _ = fixture_matrix
    assert sum(matrix["summary"].values()) == 9
    assert matrix["summary"]["verified"] == 3


def test_only_tagged_tests_are_listed(fixture_matrix):
    matrix, _ = fixture_matrix
    identifiers = {test["id"] for test in matrix["tests"]}
    assert len(identifiers) == 9
    assert not any(
        "without_requirement" in identifier or "Without Requirement" in identifier
        for identifier in identifiers
    )


def test_levels_per_framework(fixture_matrix):
    matrix, _ = fixture_matrix
    levels = {test["id"]: test["levels"] for test in matrix["tests"]}
    assert levels["input_debounce.test_short_press_is_ignored"] == ["L1"]
    assert levels["st25dv_hardware.test_reads_uid"] == ["L4"]
    assert levels["tests/system/boot/boot.robot::Unsigned Application Is Not Started"] == [
        "L3",
        "L4",
    ]
    assert levels["tests/host/tool/test_tool.py::test_version_query"] == ["Host"]


def test_hardware_result_counts_as_level_4(fixture_matrix):
    matrix, _ = fixture_matrix
    test = next(test for test in matrix["tests"] if test["id"] == "st25dv_hardware.test_reads_uid")
    assert test["results"] == [
        {"level": "L4", "status": "passed", "source": "twister.json: tessera/nrf52840"}
    ]


def test_disabled_robot_test(fixture_matrix):
    matrix, _ = fixture_matrix
    test = next(
        test for test in matrix["tests"] if test["id"].endswith("Recovery Without Application")
    )
    assert test["disabled"] is True
    assert test["outcome"] == "disabled"


def test_class_marker_applies_to_methods(fixture_matrix):
    matrix, _ = fixture_matrix
    test = next(
        test
        for test in matrix["tests"]
        if test["id"] == "tests/host/tool/test_tool.py::TestUpload::test_upload_window"
    )
    assert test["requirements"] == ["FR-05"]
    assert test["outcome"] == "passed"


def test_markdown_rows(fixture_matrix):
    matrix, markdown = fixture_matrix
    assert "from revision `abc1234`" in markdown
    assert "| FR-03 | T | `failed` | 0 | 0 | 1 | 1 | 0 | 0 |" in markdown
    assert "| FR-06 | T | `no-test` | 0 | 0 | 0 | 0 | 0 | 0 | — |" in markdown


def test_without_results_every_tested_requirement_is_not_run(traceability, fixture_tree, tmp_path):
    assert traceability.main(["--root", str(fixture_tree), "--output-dir", str(tmp_path)]) == 0
    matrix = json.loads((tmp_path / "traceability_matrix.json").read_text())
    statuses = {row["id"]: row["status"] for row in matrix["requirements"]}
    assert statuses["FR-01"] == "not-run"
    assert statuses["FR-06"] == "no-test"


def test_check_mode_writes_nothing(traceability, fixture_tree, tmp_path):
    assert (
        traceability.main(
            ["--root", str(fixture_tree), "--check", "--output-dir", str(tmp_path / "matrix")]
        )
        == 0
    )
    assert not (tmp_path / "matrix").exists()


def test_tessera_fw_tags_are_valid(traceability, repository_root):
    """The real tree passes the check, so the fixture tree is ignored."""
    assert traceability.main(["--root", str(repository_root), "--check"]) == 0


# ---------------------------------------------------------------------------------------------
# Validation errors
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "source, message",
    [
        ("/** @verifies FR-99 */\nZTEST(example, test_a) {}\n", "unknown requirement ID 'FR-99'"),
        ("/** @verifies FR-02 */\nZTEST(example, test_a) {}\n", "requirement 'FR-02' is withdrawn"),
        ("/** @verifies fr-01 */\nZTEST(example, test_a) {}\n", "malformed requirement tag"),
        ("/** @verfies FR-01 */\nZTEST(example, test_a) {}\n", "malformed requirement tag"),
        ("/** @verifies FR-01 FR-02 */\nZTEST(example, test_a) {}\n", "malformed requirement tag"),
        ("/** @verifies FR-01, FR-01 */\nZTEST(example, test_a) {}\n", "tagged twice"),
        (
            "/**\n * @verifies FR-01\n * @verifies FR-01\n */\nZTEST(example, test_a) {}\n",
            "only one @verifies line",
        ),
        ("/** @verifies FR-01 */\nstatic void helper(void) {}\n", "not followed by a ZTEST macro"),
        ("// @verifies FR-01\nZTEST(example, test_a) {}\n", "Doxygen block comment"),
    ],
)
def test_ztest_tag_errors(traceability, tmp_path, capsys, source, message):
    exit_status, errors = run_check(traceability, ztest_tree(tmp_path, source), capsys)
    assert exit_status == 1
    assert message in errors
    # Tag errors point to the comment (line 1), reference errors to the ZTEST macro (line 2).
    assert "tests/lib/example/unit/src/main.c:" in errors


def test_ztest_without_testcase_yaml(traceability, tmp_path, capsys):
    root = write_tree(
        tmp_path,
        {
            "tests/lib/example/unit/src/main.c": (
                "/** @verifies FR-01 */\nZTEST(example, test_a) {}\n"
            ),
        },
    )
    exit_status, errors = run_check(traceability, root, capsys)
    assert exit_status == 1
    assert "no testcase.yaml found" in errors


def test_valid_ztest_tag(traceability, tmp_path, capsys):
    source = "/** @verifies FR-01 */\nZTEST_USER_F(example, test_a)\n{\n}\n"
    exit_status, errors = run_check(traceability, ztest_tree(tmp_path, source), capsys)
    assert exit_status == 0, errors


@pytest.mark.parametrize(
    "tags, message",
    [
        ("verifies:FR-99", "unknown requirement ID 'FR-99'"),
        ("verifies: FR-01", "malformed requirement tag"),
        ("verfies:FR-01", "malformed requirement tag"),
        ("verifies:FR-01    needs-hw    virtual-only", "both 'needs-hw' and 'virtual-only'"),
    ],
)
def test_robot_tag_errors(traceability, tmp_path, capsys, tags, message):
    pytest.importorskip("robot")
    root = write_tree(
        tmp_path,
        {
            "tests/system/example.robot": f"""\
        *** Test Cases ***
        Example
            [Tags]    {tags}
            No Operation
        """
        },
    )
    exit_status, errors = run_check(traceability, root, capsys)
    assert exit_status == 1
    assert message in errors


def test_robot_suite_tags_apply_to_tests(traceability, tmp_path):
    pytest.importorskip("robot")
    root = write_tree(
        tmp_path,
        {
            "tests/system/example.robot": """\
        *** Settings ***
        Test Tags    verifies:FR-01

        *** Test Cases ***
        Example
            No Operation
        """
        },
    )
    assert traceability.main(["--root", str(root), "--output-dir", str(tmp_path / "out")]) == 0
    matrix = json.loads((tmp_path / "out" / "traceability_matrix.json").read_text())
    assert matrix["tests"][0]["requirements"] == ["FR-01"]


@pytest.mark.parametrize(
    "source, message",
    [
        (
            "import pytest\n@pytest.mark.verifies('FR-99')\ndef test_a(): pass\n",
            "unknown requirement ID 'FR-99'",
        ),
        (
            "import pytest\nIDENTIFIER = 'FR-01'\n@pytest.mark.verifies(IDENTIFIER)\n"
            "def test_a(): pass\n",
            "must be requirement ID strings",
        ),
        (
            "import pytest\n@pytest.mark.verifies()\ndef test_a(): pass\n",
            "at least one requirement",
        ),
    ],
)
def test_pytest_marker_errors(traceability, tmp_path, capsys, source, message):
    root = write_tree(tmp_path, {"tests/host/example/test_example.py": source})
    exit_status, errors = run_check(traceability, root, capsys)
    assert exit_status == 1
    assert message in errors


@pytest.mark.parametrize(
    "path, level",
    [
        ("tests/host/example/test_example.py", "Host"),
        ("tests/build/test_example.py", "Build"),
        ("tests/usbip/test_example.py", "L2"),
    ],
)
def test_pytest_level_follows_the_directory(traceability, tmp_path, path, level):
    source = "import pytest\n@pytest.mark.verifies('FR-01')\ndef test_a(): pass\n"
    root = write_tree(tmp_path, {path: source})
    assert traceability.main(["--root", str(root), "--output-dir", str(tmp_path / "out")]) == 0
    matrix = json.loads((tmp_path / "out" / "traceability_matrix.json").read_text())
    assert matrix["tests"][0]["levels"] == [level]


@pytest.mark.parametrize(
    "row, message",
    [
        ("| FR-01 | T | Duplicate. |", "duplicate requirement ID 'FR-01'"),
        ("| FR-1 | T | Short number. |", "malformed requirement ID 'FR-1'"),
        ("| FR-03 | X | Unknown method. |", "invalid verification method 'X'"),
        ("| FR-03 | T, T | Repeated method. |", "invalid verification method 'T, T'"),
        ("| FR-03 | T |  |", "has no text"),
        ("| FR-03 | T |", "must have three cells"),
    ],
)
def test_requirements_list_errors(traceability, tmp_path, capsys, row, message):
    root = write_tree(tmp_path, {"docs/requirements.md": REQUIREMENTS + row + "\n"})
    exit_status, errors = run_check(traceability, root, capsys)
    assert exit_status == 1
    assert message in errors


def test_requirements_list_without_table(traceability, tmp_path, capsys):
    root = write_tree(tmp_path, {"docs/requirements.md": "# No table\n"})
    exit_status, errors = run_check(traceability, root, capsys)
    assert exit_status == 1
    assert "no table with the header" in errors


def test_ignore_marker_excludes_a_tree(traceability, tmp_path, capsys):
    root = ztest_tree(tmp_path, "ZTEST(example, test_a) {}\n")
    write_tree(
        root,
        {
            "tests/ignored/.traceability-ignore": "",
            "tests/ignored/unit/testcase.yaml": UNIT_TESTCASE,
            "tests/ignored/unit/src/main.c": "/** @verifies FR-99 */\nZTEST(example, test_b) {}\n",
        },
    )
    exit_status, errors = run_check(traceability, root, capsys)
    assert exit_status == 0, errors

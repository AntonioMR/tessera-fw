#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Generate the requirement -> test traceability matrix of tessera-fw.

The script reads the requirement IDs from docs/requirements.md and the requirement tags of the
test suites:

- Ztest: a Doxygen comment `/** @verifies SW-10, FR-09 */` right before the ZTEST macro.
- Robot Framework: one `verifies:<ID>` tag per requirement.
- pytest: `@pytest.mark.verifies("SW-10", "FR-09")`. The level follows the directory: Host for
  tests/host/, Build for tests/build/, L2 elsewhere (the pytest harness of a Twister scenario on
  native_sim, such as tests/usbip/).

With --check it only validates the requirements list and the tags. Otherwise it also links the
tags to the test results (Twister JSON, Robot Framework output.xml, pytest JUnit XML), all
optional, and writes traceability_matrix.md and traceability_matrix.json.

The exit status is 1 on a validation error. Failing tests do not change the exit status.
"""

from __future__ import annotations

import argparse
import ast
import datetime
import json
import re
import sys
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass, field
from pathlib import Path, PurePath

REQUIREMENT_ID_PATTERN = r"[A-Z]{2,4}-\d{2}"
REQUIREMENT_ID = re.compile(rf"^{REQUIREMENT_ID_PATTERN}$")
VERIFICATION_METHODS = ("T", "I", "A", "D")
WITHDRAWN = "Withdrawn"

# Directory marker that excludes a tree from the scan, such as the fixtures of the script tests.
IGNORE_MARKER = ".traceability-ignore"

LEVELS = ("L1", "L2", "L3", "L4", "Build", "Host")
HARDWARE_LEVEL = "L4"

# Requirement statuses, in order of precedence for the summary.
STATUSES = ("failed", "verified", "verified-virtual", "not-run", "no-test", "other-method")

# Test result statuses.
PASSED = "passed"
FAILED = "failed"
SKIPPED = "skipped"
NOT_RUN = "not-run"

ZTEST_MACRO = re.compile(
    r"\s*(?:ZTEST|ZTEST_F|ZTEST_USER|ZTEST_USER_F)\s*\(\s*(\w+)\s*,\s*(\w+)\s*\)"
)
BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
# Anything that looks like a requirement tag, misspellings included. The Doxygen commands
# @version, @verbatim and @verbinclude are not tags.
VERIFIES_TOKEN = re.compile(r"@ver(?!sion\b|batim\b|binclude\b)\w*", re.IGNORECASE)
LINE_COMMENT_TAG = re.compile(r"//.*" + VERIFIES_TOKEN.pattern, re.IGNORECASE)
ROBOT_TAG_PREFIXES = ("verif", "verf")
VERIFIES_LINE = re.compile(
    rf"^@verifies\s+({REQUIREMENT_ID_PATTERN}(?:\s*,\s*{REQUIREMENT_ID_PATTERN})*)\s*$"
)
ROBOT_VERIFIES_TAG = re.compile(rf"^verifies:({REQUIREMENT_ID_PATTERN})$")

# Top-level directories under tests/, used to locate a test file in a report path.
TEST_TREE_DIRECTORIES = ("lib", "drivers", "integration", "system", "build", "host")

TWISTER_STATUSES = {
    "passed": PASSED,
    "failed": FAILED,
    "error": FAILED,
    "blocked": FAILED,
    "skipped": SKIPPED,
}
ROBOT_STATUSES = {"PASS": PASSED, "FAIL": FAILED, "SKIP": SKIPPED, "NOT RUN": NOT_RUN}
ROBOT_BACKEND_LEVELS = {"renode": "L3", "hil": "L4"}


@dataclass
class Requirement:
    identifier: str
    methods: tuple[str, ...]
    text: str
    location: str

    @property
    def withdrawn(self) -> bool:
        return self.text == WITHDRAWN


@dataclass
class TestResult:
    level: str
    status: str
    source: str


@dataclass
class TestCase:
    identifier: str
    framework: str
    location: str
    requirements: list[str]
    levels: list[str]
    needs_hardware: bool = False
    disabled: bool = False
    # Framework-specific keys used to find the test in the result files.
    match_keys: dict[str, str] = field(default_factory=dict)
    results: list[TestResult] = field(default_factory=list)

    def outcome(self) -> str:
        if self.disabled:
            return "disabled"
        statuses = {result.status for result in self.results}
        if FAILED in statuses:
            return FAILED
        if PASSED in statuses:
            return PASSED
        if SKIPPED in statuses:
            return SKIPPED
        return NOT_RUN

    def passed_on_hardware(self) -> bool:
        return any(
            result.level == HARDWARE_LEVEL and result.status == PASSED for result in self.results
        )


class ValidationErrors:
    def __init__(self) -> None:
        self.messages: list[str] = []

    def add(self, location: str, message: str) -> None:
        self.messages.append(f"{location}: {message}")

    def __bool__(self) -> bool:
        return bool(self.messages)


def relative_location(path: Path, root: Path, line: int | None = None) -> str:
    try:
        text = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        text = path.as_posix()
    return f"{text}:{line}" if line is not None else text


def line_number(content: str, offset: int) -> int:
    return content.count("\n", 0, offset) + 1


# ---------------------------------------------------------------------------------------------
# Requirements list
# ---------------------------------------------------------------------------------------------


def split_table_row(line: str) -> list[str]:
    cells = re.split(r"(?<!\\)\|", line.strip())
    return [cell.strip() for cell in cells[1:-1]]


def parse_requirements(path: Path, root: Path, errors: ValidationErrors) -> dict[str, Requirement]:
    requirements: dict[str, Requirement] = {}
    if not path.is_file():
        errors.add(relative_location(path, root), "requirements list not found")
        return requirements

    lines = path.read_text(encoding="utf-8").splitlines()
    in_table = False
    tables_found = 0
    index = 0
    while index < len(lines):
        line = lines[index]
        location = relative_location(path, root, index + 1)
        if not in_table:
            if line.lstrip().startswith("|") and split_table_row(line) == [
                "ID",
                "Method",
                "Requirement",
            ]:
                in_table = True
                tables_found += 1
                index += 2  # header and separator
                continue
            index += 1
            continue

        if not line.lstrip().startswith("|"):
            in_table = False
            index += 1
            continue

        cells = split_table_row(line)
        if len(cells) != 3:
            errors.add(location, "requirement row must have three cells: ID, Method, Requirement")
        else:
            identifier, method_text, text = cells
            methods = tuple(method.strip() for method in method_text.split(","))
            if not REQUIREMENT_ID.match(identifier):
                errors.add(location, f"malformed requirement ID '{identifier}'")
            elif identifier in requirements:
                errors.add(location, f"duplicate requirement ID '{identifier}'")
            elif (
                not methods
                or any(method not in VERIFICATION_METHODS for method in methods)
                or len(set(methods)) != len(methods)
            ):
                errors.add(
                    location,
                    f"invalid verification method '{method_text}' "
                    f"(use {', '.join(VERIFICATION_METHODS)})",
                )
            elif not text:
                errors.add(location, f"requirement '{identifier}' has no text")
            else:
                requirements[identifier] = Requirement(identifier, methods, text, location)
        index += 1

    if tables_found == 0:
        errors.add(
            relative_location(path, root),
            "no table with the header '| ID | Method | Requirement |'",
        )
    return requirements


# ---------------------------------------------------------------------------------------------
# Test discovery
# ---------------------------------------------------------------------------------------------


def scanned_files(tests_directory: Path, patterns: tuple[str, ...]) -> list[Path]:
    ignored = [marker.parent for marker in tests_directory.rglob(IGNORE_MARKER)]
    files = set()
    for pattern in patterns:
        for path in tests_directory.rglob(pattern):
            if path.is_file() and not any(directory in path.parents for directory in ignored):
                files.add(path)
    return sorted(files)


def test_tree_path(path_text: str) -> str | None:
    """Return the part of a path that starts at the innermost tests/<top-level directory>/."""
    parts = PurePath(path_text.replace("\\", "/")).parts
    for index in reversed(range(len(parts) - 1)):
        if parts[index] == "tests" and parts[index + 1] in TEST_TREE_DIRECTORIES:
            return "/".join(parts[index:])
    return None


def load_yaml(path: Path):
    try:
        import yaml
    except ImportError as exception:
        raise SystemExit(
            "PyYAML is required to read testcase.yaml files "
            "(pip install -r scripts/requirements-traceability.txt)"
        ) from exception
    with path.open(encoding="utf-8") as stream:
        return yaml.safe_load(stream) or {}


def scenario_tags(value) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, str):
        return set(value.split())
    return {str(tag) for tag in value}


def twister_scenarios(test_file: Path, tests_directory: Path) -> tuple[Path | None, list[set[str]]]:
    """Find the testcase.yaml that owns a test file and return the tags of each scenario."""
    for directory in test_file.parents:
        for name in ("testcase.yaml", "sample.yaml"):
            candidate = directory / name
            if candidate.is_file():
                content = load_yaml(candidate)
                common_tags = scenario_tags((content.get("common") or {}).get("tags"))
                scenarios = content.get("tests") or {}
                return directory, [
                    common_tags | scenario_tags((scenario or {}).get("tags"))
                    for scenario in scenarios.values()
                ]
        if directory == tests_directory:
            break
    return None, []


def discover_ztest(tests_directory: Path, root: Path, errors: ValidationErrors) -> list[TestCase]:
    tests = []
    for path in scanned_files(tests_directory, ("*.c",)):
        content = path.read_text(encoding="utf-8", errors="replace")

        for match in LINE_COMMENT_TAG.finditer(content):
            errors.add(
                relative_location(path, root, line_number(content, match.start())),
                "requirement tags must be in a Doxygen block comment: /** @verifies ... */",
            )

        for comment in BLOCK_COMMENT.finditer(content):
            text = comment.group(0)
            if not VERIFIES_TOKEN.search(text):
                continue
            location = relative_location(path, root, line_number(content, comment.start()))
            inner = text[2:-2]
            identifiers: list[str] = []
            verifies_lines = 0
            malformed = False
            for raw_line in inner.splitlines():
                line = raw_line.strip().lstrip("*").strip()
                if not VERIFIES_TOKEN.search(line):
                    continue
                verifies_lines += 1
                line_match = VERIFIES_LINE.match(line)
                if not line_match:
                    errors.add(
                        location,
                        f"malformed requirement tag '{line}' "
                        "(expected '@verifies ID[, ID...]' at the start of a line)",
                    )
                    malformed = True
                    continue
                identifiers += [identifier.strip() for identifier in line_match.group(1).split(",")]
            if verifies_lines > 1:
                errors.add(location, "only one @verifies line is allowed per test")
                malformed = True

            macro = ZTEST_MACRO.match(content, comment.end())
            if not macro:
                errors.add(location, "@verifies comment is not followed by a ZTEST macro")
                continue
            if malformed:
                continue

            suite_name, test_name = macro.group(1), macro.group(2)
            directory, scenarios = twister_scenarios(path, tests_directory)
            if directory is None:
                errors.add(location, "no testcase.yaml found for this test")
                continue
            hardware_scenario = any("needs-hw" in tags for tags in scenarios)
            virtual_scenario = any("needs-hw" not in tags for tags in scenarios)
            relative_parts = path.relative_to(tests_directory).parts
            virtual_level = "L2" if "integration" in relative_parts else "L1"
            levels = ([virtual_level] if virtual_scenario else []) + (
                [HARDWARE_LEVEL] if hardware_scenario else []
            )
            leading_whitespace = len(macro.group(0)) - len(macro.group(0).lstrip())

            tests.append(
                TestCase(
                    identifier=f"{suite_name}.{test_name}",
                    framework="ztest",
                    location=relative_location(
                        path, root, line_number(content, macro.start() + leading_whitespace)
                    ),
                    requirements=identifiers,
                    levels=levels,
                    needs_hardware=hardware_scenario,
                    match_keys={
                        "twister_suffix": f".{suite_name}.{test_name.removeprefix('test_')}",
                        "directory": relative_location(directory, root),
                    },
                )
            )
    return tests


def discover_robot(tests_directory: Path, root: Path, errors: ValidationErrors) -> list[TestCase]:
    files = scanned_files(tests_directory, ("*.robot",))
    if not files:
        return []
    try:
        from robot.api import TestSuiteBuilder
        from robot.errors import DataError
    except ImportError as exception:
        raise SystemExit(
            "Robot Framework is required to read .robot files "
            "(pip install -r scripts/requirements-traceability.txt)"
        ) from exception

    tests = []
    builder = TestSuiteBuilder(allow_empty_suite=True)
    for path in files:
        try:
            suite = builder.build(str(path))
        except DataError as exception:
            errors.add(relative_location(path, root), f"cannot parse Robot suite: {exception}")
            continue
        for test in suite.all_tests:
            location = relative_location(path, root, test.lineno)
            identifiers = []
            tags = [str(tag) for tag in test.tags]
            lowercase_tags = {tag.lower() for tag in tags}
            for tag in tags:
                if not tag.lower().startswith(ROBOT_TAG_PREFIXES):
                    continue
                tag_match = ROBOT_VERIFIES_TAG.match(tag)
                if not tag_match:
                    errors.add(
                        location, f"malformed requirement tag '{tag}' (expected 'verifies:<ID>')"
                    )
                    continue
                identifiers.append(tag_match.group(1))
            if not identifiers:
                continue
            needs_hardware = "needs-hw" in lowercase_tags
            virtual_only = "virtual-only" in lowercase_tags
            if needs_hardware and virtual_only:
                errors.add(location, "a test cannot be both 'needs-hw' and 'virtual-only'")
                continue
            levels = ([] if needs_hardware else ["L3"]) + ([] if virtual_only else [HARDWARE_LEVEL])
            tree_path = test_tree_path(path.as_posix()) or relative_location(path, root)
            tests.append(
                TestCase(
                    identifier=f"{tree_path}::{test.name}",
                    framework="robot",
                    location=location,
                    requirements=identifiers,
                    levels=levels,
                    needs_hardware=needs_hardware,
                    disabled="disabled" in lowercase_tags,
                    match_keys={"robot": f"{tree_path}::{test.name}"},
                )
            )
    return tests


def verifies_marker_arguments(decorator: ast.expr) -> list[ast.expr] | None:
    """Return the arguments of a pytest.mark.verifies(...) decorator, or None."""
    if not isinstance(decorator, ast.Call):
        return None
    function = decorator.func
    if (
        isinstance(function, ast.Attribute)
        and function.attr == "verifies"
        and isinstance(function.value, ast.Attribute)
        and function.value.attr == "mark"
        and isinstance(function.value.value, ast.Name)
        and function.value.value.id == "pytest"
    ):
        return list(decorator.args)
    return None


def marker_identifiers(
    decorators: list[ast.expr], location: str, errors: ValidationErrors
) -> list[str]:
    identifiers = []
    for decorator in decorators:
        arguments = verifies_marker_arguments(decorator)
        if arguments is None:
            continue
        if not arguments:
            errors.add(location, "pytest.mark.verifies needs at least one requirement ID")
        for argument in arguments:
            if not (
                isinstance(argument, ast.Constant)
                and isinstance(argument.value, str)
                and REQUIREMENT_ID.match(argument.value)
            ):
                errors.add(
                    location,
                    "pytest.mark.verifies arguments must be requirement ID "
                    f"strings, found '{ast.unparse(argument)}'",
                )
                continue
            identifiers.append(argument.value)
    return identifiers


def discover_pytest(tests_directory: Path, root: Path, errors: ValidationErrors) -> list[TestCase]:
    tests = []
    for path in scanned_files(tests_directory, ("test_*.py", "*_test.py")):
        tests.extend(discover_pytest_file(path, root, errors))
    return tests


def discover_pytest_file(path: Path, root: Path, errors: ValidationErrors) -> list[TestCase]:
    try:
        module = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except SyntaxError as exception:
        errors.add(
            relative_location(path, root, exception.lineno),
            f"cannot parse Python file: {exception.msg}",
        )
        return []
    tests = []
    tree_path = test_tree_path(path.as_posix()) or relative_location(path, root)
    dotted_module = tree_path.removesuffix(".py").replace("/", ".")
    if tree_path.startswith("tests/build/"):
        level = "Build"
    elif tree_path.startswith("tests/host/"):
        level = "Host"
    else:
        # The pytest harness of a Twister scenario on native_sim, such as tests/usbip/.
        level = "L2"

    def add_test(function: ast.FunctionDef, class_name: str | None, inherited: list[str]) -> None:
        location = relative_location(path, root, function.lineno)
        identifiers = inherited + marker_identifiers(function.decorator_list, location, errors)
        if not function.name.startswith("test") or not identifiers:
            return
        qualified = f"{class_name}::{function.name}" if class_name else function.name
        dotted = ".".join(part for part in (dotted_module, class_name, function.name) if part)
        tests.append(
            TestCase(
                identifier=f"{tree_path}::{qualified}",
                framework="pytest",
                location=location,
                requirements=identifiers,
                levels=[level],
                match_keys={"junit": dotted},
            )
        )

    for node in module.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            add_test(node, None, [])
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            class_location = relative_location(path, root, node.lineno)
            inherited = marker_identifiers(node.decorator_list, class_location, errors)
            for member in node.body:
                if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    add_test(member, node.name, inherited)
    return tests


def validate_references(
    tests: list[TestCase], requirements: dict[str, Requirement], errors: ValidationErrors
) -> None:
    for test in tests:
        seen = set()
        for identifier in test.requirements:
            if identifier in seen:
                errors.add(test.location, f"requirement '{identifier}' is tagged twice")
            seen.add(identifier)
            requirement = requirements.get(identifier)
            if requirement is None:
                errors.add(
                    test.location,
                    f"unknown requirement ID '{identifier}' (not in docs/requirements.md)",
                )
            elif requirement.withdrawn:
                errors.add(test.location, f"requirement '{identifier}' is withdrawn")


# ---------------------------------------------------------------------------------------------
# Test results
# ---------------------------------------------------------------------------------------------


def attach_twister_results(path: Path, tests: list[TestCase]) -> None:
    report = json.loads(path.read_text(encoding="utf-8"))
    ztests = [test for test in tests if test.framework == "ztest"]
    for suite in report.get("testsuites", []):
        platform = str(suite.get("platform", ""))
        suite_path = str(suite.get("path", "")).replace("\\", "/").rstrip("/")
        on_hardware = not platform.startswith(("native_sim", "native_posix", "unit_testing"))
        for case in suite.get("testcases", []):
            identifier = str(case.get("identifier", ""))
            status = TWISTER_STATUSES.get(str(case.get("status")), NOT_RUN)
            for test in ztests:
                if not identifier.endswith(test.match_keys["twister_suffix"]):
                    continue
                if suite_path and not suite_path.endswith(test.match_keys["directory"]):
                    continue
                level = (
                    HARDWARE_LEVEL
                    if on_hardware
                    else next((level for level in test.levels if level != HARDWARE_LEVEL), "L1")
                )
                test.results.append(TestResult(level, status, f"{path.name}: {platform}"))


def attach_robot_results(backend: str, path: Path, tests: list[TestCase]) -> None:
    from robot.api import ExecutionResult

    level = ROBOT_BACKEND_LEVELS[backend]
    by_key = {test.match_keys["robot"]: test for test in tests if test.framework == "robot"}
    result = ExecutionResult(str(path))
    for executed in result.suite.all_tests:
        source = executed.parent.source if executed.parent is not None else None
        tree_path = test_tree_path(str(source)) if source else None
        test = by_key.get(f"{tree_path}::{executed.name}") if tree_path else None
        if test is not None:
            test.results.append(
                TestResult(
                    level, ROBOT_STATUSES.get(executed.status, NOT_RUN), f"{path.name}: {backend}"
                )
            )


def attach_junit_results(path: Path, tests: list[TestCase]) -> None:
    pytests = [test for test in tests if test.framework == "pytest"]
    for case in ElementTree.parse(path).getroot().iter("testcase"):
        name = re.sub(r"\[.*\]$", "", case.get("name", ""))
        reported = ".".join(part for part in (case.get("classname", ""), name) if part)
        if case.find("failure") is not None or case.find("error") is not None:
            status = FAILED
        elif case.find("skipped") is not None:
            status = SKIPPED
        else:
            status = PASSED
        for test in pytests:
            expected = test.match_keys["junit"]
            if (
                reported == expected
                or expected.endswith("." + reported)
                or reported.endswith("." + expected)
            ):
                test.results.append(TestResult(test.levels[0], status, path.name))


# ---------------------------------------------------------------------------------------------
# Matrix
# ---------------------------------------------------------------------------------------------


def requirement_status(requirement: Requirement, linked: list[TestCase]) -> str:
    if not linked:
        return "no-test" if "T" in requirement.methods else "other-method"
    active = [test for test in linked if not test.disabled]
    outcomes = [test.outcome() for test in active]
    if FAILED in outcomes:
        return "failed"
    if PASSED not in outcomes:
        return "not-run"
    if any(test.needs_hardware and not test.passed_on_hardware() for test in linked):
        return "verified-virtual"
    return "verified"


def build_matrix(
    requirements: dict[str, Requirement], tests: list[TestCase], revision: str | None
) -> dict:
    rows = []
    for requirement in requirements.values():
        if requirement.withdrawn:
            continue
        linked = [test for test in tests if requirement.identifier in test.requirements]
        rows.append(
            {
                "id": requirement.identifier,
                "method": ", ".join(requirement.methods),
                "requirement": requirement.text,
                "status": requirement_status(requirement, linked),
                "tests_per_level": {
                    level: sum(level in test.levels for test in linked) for level in LEVELS
                },
                "tests": [test.identifier for test in linked],
            }
        )
    summary = {status: sum(row["status"] == status for row in rows) for status in STATUSES}
    return {
        "generated": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        "revision": revision,
        "summary": summary,
        "requirements": rows,
        "tests": [
            {
                "id": test.identifier,
                "framework": test.framework,
                "location": test.location,
                "levels": test.levels,
                "needs_hardware": test.needs_hardware,
                "disabled": test.disabled,
                "outcome": test.outcome(),
                "requirements": test.requirements,
                "results": [result.__dict__ for result in test.results],
            }
            for test in tests
        ],
    }


def markdown_cell(text: str) -> str:
    return text.replace("|", "\\|")


def render_markdown(matrix: dict) -> str:
    outcomes = {test["id"]: test["outcome"] for test in matrix["tests"]}
    lines = ["# Traceability matrix", ""]
    generated = f"Generated {matrix['generated']}"
    if matrix["revision"]:
        generated += f" from revision `{matrix['revision']}`"
    lines += [
        generated + ".",
        "",
        "## Summary",
        "",
        "| Status | Requirements |",
        "|--------|--------------|",
    ]
    lines += [f"| `{status}` | {count} |" for status, count in matrix["summary"].items()]
    lines += [
        "",
        "## Requirements",
        "",
        "| ID | Method | Status | " + " | ".join(LEVELS) + " | Tests |",
        "|----|--------|--------|" + "|".join("---" for _ in LEVELS) + "|-------|",
    ]
    for row in matrix["requirements"]:
        tests = "<br>".join(f"`{markdown_cell(test)}` ({outcomes[test]})" for test in row["tests"])
        counts = " | ".join(str(row["tests_per_level"][level]) for level in LEVELS)
        lines.append(
            f"| {row['id']} | {row['method']} | `{row['status']}` | {counts} | {tests or '—'} |"
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------------


def robot_output_argument(value: str) -> tuple[str, Path]:
    backend, separator, path = value.partition("=")
    if not separator or backend not in ROBOT_BACKEND_LEVELS:
        raise argparse.ArgumentTypeError(
            f"expected BACKEND=PATH with BACKEND in {', '.join(ROBOT_BACKEND_LEVELS)}"
        )
    return backend, Path(path)


def parse_arguments(argv: list[str] | None) -> argparse.Namespace:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help="tessera-fw repository root (default: parent of scripts/)",
    )
    parser.add_argument(
        "--requirements", type=Path, help="requirements list (default: <root>/docs/requirements.md)"
    )
    parser.add_argument(
        "--check", action="store_true", help="only validate the requirements list and the tags"
    )
    parser.add_argument(
        "--twister-report",
        type=Path,
        action="append",
        default=[],
        metavar="PATH",
        help="Twister twister.json (repeatable)",
    )
    parser.add_argument(
        "--robot-output",
        type=robot_output_argument,
        action="append",
        default=[],
        metavar="BACKEND=PATH",
        help="Robot Framework output.xml, BACKEND is renode or hil (repeatable)",
    )
    parser.add_argument(
        "--junit",
        type=Path,
        action="append",
        default=[],
        metavar="PATH",
        help="pytest JUnit XML (repeatable)",
    )
    parser.add_argument("--revision", help="source revision recorded in the matrix")
    parser.add_argument(
        "--output-dir", type=Path, help="output directory (default: <root>/build/traceability)"
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    arguments = parse_arguments(argv)
    root = arguments.root
    tests_directory = root / "tests"
    errors = ValidationErrors()

    requirements = parse_requirements(
        arguments.requirements or root / "docs" / "requirements.md", root, errors
    )
    tests: list[TestCase] = []
    if tests_directory.is_dir():
        tests += discover_ztest(tests_directory, root, errors)
        tests += discover_robot(tests_directory, root, errors)
        tests += discover_pytest(tests_directory, root, errors)
    validate_references(tests, requirements, errors)

    if errors:
        for message in errors.messages:
            print(f"error: {message}", file=sys.stderr)
        print(f"{len(errors.messages)} traceability error(s)", file=sys.stderr)
        return 1

    print(f"{len(requirements)} requirements, {len(tests)} tagged tests: tags valid")
    if arguments.check:
        return 0

    for path in arguments.twister_report:
        attach_twister_results(path, tests)
    for backend, path in arguments.robot_output:
        attach_robot_results(backend, path, tests)
    for path in arguments.junit:
        attach_junit_results(path, tests)

    matrix = build_matrix(requirements, tests, arguments.revision)
    output_directory = arguments.output_dir or root / "build" / "traceability"
    output_directory.mkdir(parents=True, exist_ok=True)
    (output_directory / "traceability_matrix.json").write_text(
        json.dumps(matrix, indent=2) + "\n", encoding="utf-8"
    )
    (output_directory / "traceability_matrix.md").write_text(
        render_markdown(matrix), encoding="utf-8"
    )
    summary = ", ".join(f"{status} {count}" for status, count in matrix["summary"].items())
    print(f"matrix written to {output_directory}: {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

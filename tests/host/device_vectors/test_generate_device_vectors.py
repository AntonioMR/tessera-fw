# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/generate_device_vectors.py."""

import textwrap

import pytest

DEVICE = """
device: EXAMPLE
addresses:
  main: 0x20
  other: 0x21
lines:
  reset: reset input
timings:
  ready_us: 700
  cycle_us: 5000
setup:
  - line: {name: reset, active: false}
  - wait: ready_us
  - ready: {address: main, within: cycle_us}
"""

VECTORS = """
vectors:
  - name: read_back
    description: Write, then read back with a byte of any value.
    steps:
      - write: {address: main, data: "01 02 A0"}
      - probe: {address: other, acknowledged: false}
      - wait: cycle_us
      - write_read: {address: main, write: "01 02", read: "A0 ?? 0F"}
      - read: {address: 0x22, read: "55"}
  - name: refused_read
    description: A read that is not acknowledged.
    factory_state: true
    steps:
      - read: {address: main, length: 3, acknowledged: false}
      - line: {name: reset, active: true}
      - wait: 25
"""


@pytest.fixture
def vector_directory(tmp_path):
    """Writes a vector directory with the given device.yaml and vector files."""

    def write(device=DEVICE, **files):
        directory = tmp_path / "example"
        directory.mkdir(exist_ok=True)
        (directory / "device.yaml").write_text(textwrap.dedent(device), encoding="utf-8")
        for name, content in (files or {"vectors": VECTORS}).items():
            (directory / f"{name}.yaml").write_text(textwrap.dedent(content), encoding="utf-8")
        return directory

    return write


def error_of(generator, directory):
    """Message of the VectorError raised by the generation of a directory."""
    with pytest.raises(generator.VectorError) as error:
        generator.generate(directory, "example_vectors")
    return str(error.value)


def test_generates_one_test_per_vector_after_the_setup(generator, vector_directory):
    source = generator.generate(vector_directory(), "example_vectors")

    assert "ZTEST(example_vectors, test_read_back)" in source
    assert "ZTEST(example_vectors, test_refused_read)" in source
    assert source.count("device_vectors_run(&setup);") == 2
    assert "device_vectors_run(&vector_read_back);" in source
    assert "/* vectors.yaml: Write, then read back with a byte of any value. */" in source


def test_bytes_and_masks(generator, vector_directory):
    source = generator.generate(vector_directory(), "example_vectors")

    assert "vector_read_back_step_0_write[] = {\n\t0x01, 0x02, 0xa0,\n};" in source
    assert "vector_read_back_step_3_expected[] = {\n\t0xa0, 0x00, 0x0f,\n};" in source
    assert "vector_read_back_step_3_mask[] = {\n\t0xff, 0x00, 0xff,\n};" in source


def test_step_fields(generator, vector_directory):
    source = generator.generate(vector_directory(), "example_vectors")

    # Probe of a named address that must not be acknowledged
    assert (
        ".type = DEVICE_VECTOR_STEP_PROBE,\n\t\t.address = 0x21,\n\t\t.acknowledged = false,"
        in (source)
    )
    # Numeric address
    assert ".type = DEVICE_VECTOR_STEP_READ,\n\t\t.address = 0x22," in source
    # Timings by name and by number
    assert ".type = DEVICE_VECTOR_STEP_WAIT,\n\t\t.wait_us = 5000U," in source
    assert ".type = DEVICE_VECTOR_STEP_WAIT,\n\t\t.wait_us = 25U," in source
    assert ".type = DEVICE_VECTOR_STEP_READY,\n\t\t.address = 0x20,\n\t\t.wait_us = 5000U," in (
        source
    )
    assert '.line = "reset",\n\t\t.line_active = true,' in source


def test_refused_read_compares_nothing(generator, vector_directory):
    source = generator.generate(vector_directory(), "example_vectors")

    assert "vector_refused_read_step_0_mask[] = {\n\t0x00, 0x00, 0x00,\n};" in source
    assert ".requires_factory_state = true," in source


def test_device_without_setup(generator, vector_directory):
    directory = vector_directory(device="device: EXAMPLE\naddresses:\n  main: 0x20\n")
    (directory / "vectors.yaml").write_text(
        'vectors:\n  - name: probe\n    description: Probe.\n    steps:\n'
        '      - probe: {address: main}\n',
        encoding="utf-8",
    )

    source = generator.generate(directory, "example_vectors")

    assert ".steps = NULL,\n\t.step_count = 0," in source


def test_vector_files_in_name_order(generator, vector_directory):
    second = 'vectors:\n  - name: second\n    description: B.\n    steps:\n      - wait: 1\n'
    first = 'vectors:\n  - name: first\n    description: A.\n    steps:\n      - wait: 1\n'

    source = generator.generate(vector_directory(b=second, a=first), "example_vectors")

    assert source.index("test_first") < source.index("test_second")


@pytest.mark.parametrize(
    ("step", "message"),
    [
        ('erase: {address: main}', "unknown step type 'erase'"),
        ('write: {address: missing, data: "00"}', "unknown address 'missing'"),
        ('write: {address: 0x80, data: "00"}', "neither a name nor a 7-bit address"),
        ('write: {address: main, data: "00 ??"}', "'??' is not a byte"),
        ('write: {address: main, data: "0"}', "'0' is not a byte"),
        ('write: {address: main}', "missing key(s) data"),
        ('write: {address: main, data: "00", length: 1}', "unknown key(s) length"),
        ('read: {address: main}', "the bytes to read are missing"),
        ('read: {address: main, read: "00", length: 1}', "'read' and 'length' are alternatives"),
        ('probe: {address: main, acknowledged: maybe}', "true or false expected"),
        ('wait: forever', "unknown timing 'forever'"),
        ('wait: -1', "neither a timing name nor microseconds"),
        ('ready: {address: main}', "missing key(s) within"),
        ('line: {name: power, active: true}', "unknown line 'power'"),
    ],
)
def test_invalid_step(generator, vector_directory, step, message):
    vectors = f"vectors:\n  - name: bad\n    description: Bad.\n    steps:\n      - {step}\n"

    error = error_of(generator, vector_directory(vectors=vectors))

    assert "vectors.yaml, vector bad, step 0" in error
    assert message in error


@pytest.mark.parametrize(
    ("vectors", "message"),
    [
        ("vectors: []\n", "vectors is a non-empty list"),
        ("tests: []\n", "unknown key(s) tests"),
        (
            "vectors:\n  - name: Bad-Name\n    description: X.\n    steps:\n      - wait: 1\n",
            "name 'Bad-Name' must match",
        ),
        ("vectors:\n  - name: empty\n    description: X.\n    steps: []\n", "no step"),
        (
            "vectors:\n  - name: nameless\n    steps:\n      - wait: 1\n",
            "missing key(s) description",
        ),
    ],
)
def test_invalid_vector(generator, vector_directory, vectors, message):
    error = error_of(generator, vector_directory(vectors=vectors))

    assert message in error


def test_duplicate_vector_names(generator, vector_directory):
    vector = 'vectors:\n  - name: twice\n    description: X.\n    steps:\n      - wait: 1\n'

    error = error_of(generator, vector_directory(a=vector, b=vector))

    assert "vector twice defined twice" in error


@pytest.mark.parametrize(
    ("step", "message"),
    [
        ('write: {{address: main, data: "{}"}}', "write of 1025 bytes, at most 1024"),
        ('read: {{address: main, read: "{}"}}', "read of 1025 bytes, at most 1024"),
    ],
)
def test_transfer_size_limits(generator, vector_directory, step, message):
    data = " ".join(["00"] * 1025)
    vectors = (
        "vectors:\n  - name: long\n    description: Long.\n    steps:\n"
        f"      - {step.format(data)}\n"
    )

    error = error_of(generator, vector_directory(vectors=vectors))

    assert message in error


def test_device_file_required(generator, tmp_path):
    error = error_of(generator, tmp_path)

    assert "device.yaml missing" in error


def test_invalid_device_file(generator, vector_directory):
    error = error_of(generator, vector_directory(device="device: X\naddresses:\n  main: 0x99\n"))

    assert "main must be at most 0x7f" in error


def test_main_writes_the_file_or_reports_the_error(generator, vector_directory, tmp_path, capsys):
    directory = vector_directory()
    output = tmp_path / "out" / "example_vectors.c"

    assert (
        generator.main(["--suite", "example_vectors", "--output", str(output), str(directory)]) == 0
    )
    assert "test_read_back" in output.read_text(encoding="utf-8")

    (directory / "vectors.yaml").write_text("vectors: []\n", encoding="utf-8")
    assert (
        generator.main(["--suite", "example_vectors", "--output", str(output), str(directory)]) == 1
    )
    assert "vectors is a non-empty list" in capsys.readouterr().err


def test_vectors_of_the_repository_generate(generator, repository_root):
    directories = [
        path.parent for path in (repository_root / "tests" / "vectors").glob("*/device.yaml")
    ]

    assert directories
    for directory in directories:
        assert "ZTEST(" in generator.generate(directory, f"{directory.name}_vectors")

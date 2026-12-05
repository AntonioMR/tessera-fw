#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Generate the Ztest tests of the vectors of a device.

Reads tests/vectors/<device>/: device.yaml (addresses, control lines, timings, setup steps) and
the other *.yaml files (vectors). Writes one C file with one Ztest test per vector, in the given
suite: the test runs the setup steps, then the steps of the vector, with device_vectors_run()
(tests/common/device_vectors/). The format of the files is described in tests/vectors/README.md.

Called by the build (tests/common/device_vectors/device_vectors.cmake). Exit status 1 with a
message on an invalid vector file.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEVICE_FILE = "device.yaml"
NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")
HEX_BYTE_PATTERN = re.compile(r"^[0-9A-Fa-f]{2}$")
ANY_BYTE = "??"
# Same limits as DEVICE_VECTORS_READ_SIZE_MAX and DEVICE_VECTORS_WRITE_SIZE_MAX of device_vectors.h
READ_SIZE_MAX = 1024
WRITE_SIZE_MAX = 1024
STEP_TYPES = ("write", "read", "write_read", "probe", "ready", "wait", "line")


class VectorError(Exception):
    """Invalid content of a vector file."""


@dataclass
class Step:
    """One step of a vector, with the fields of struct device_vector_step that it uses."""

    type: str
    address: int = 0
    write_data: list[int] = field(default_factory=list)
    expected_data: list[int] = field(default_factory=list)
    expected_mask: list[int] = field(default_factory=list)
    read_length: int = 0
    acknowledged: bool = True
    wait_us: int = 0
    line: str = ""
    line_active: bool = False


@dataclass
class Vector:
    """A named sequence of steps, from one vector file."""

    name: str
    file_name: str
    description: str
    requires_factory_state: bool
    steps: list[Step]


@dataclass
class Device:
    """Addresses, lines, timings and setup steps of device.yaml."""

    part: str
    addresses: dict[str, int]
    lines: dict[str, str]
    timings: dict[str, int]
    setup: list[Step] = field(default_factory=list)


def load_yaml(path: Path) -> dict:
    """Load a YAML file that must hold a mapping."""
    try:
        content = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise VectorError(f"{path.name}: not valid YAML: {error}") from error
    if not isinstance(content, dict):
        raise VectorError(f"{path.name}: a mapping is expected at the top level")
    return content


def check_keys(mapping: dict, allowed: set[str], required: set[str], where: str) -> None:
    """Fail on a missing required key or on a key that is not allowed."""
    unknown = set(mapping) - allowed
    if unknown:
        raise VectorError(f"{where}: unknown key(s) {', '.join(sorted(unknown))}")
    missing = required - set(mapping)
    if missing:
        raise VectorError(f"{where}: missing key(s) {', '.join(sorted(missing))}")


def check_name(name: object, where: str) -> str:
    """Return a name made of lower-case letters, digits and underscores."""
    if not isinstance(name, str) or not NAME_PATTERN.match(name):
        raise VectorError(f"{where}: name {name!r} must match {NAME_PATTERN.pattern}")
    return name


def parse_bytes(text: object, where: str, allow_any: bool) -> tuple[list[int], list[int]]:
    """Parse hexadecimal bytes separated by spaces; '??' is any byte where allow_any is set.

    Returns the bytes and their masks (0xFF, or 0x00 for any byte).
    """
    if not isinstance(text, str) or not text.split():
        raise VectorError(f"{where}: bytes expected as hexadecimal pairs separated by spaces")
    data = []
    mask = []
    for token in text.split():
        if token == ANY_BYTE and allow_any:
            data.append(0)
            mask.append(0x00)
        elif HEX_BYTE_PATTERN.match(token):
            data.append(int(token, 16))
            mask.append(0xFF)
        else:
            raise VectorError(f"{where}: {token!r} is not a byte" + (" or ??" if allow_any else ""))
    return data, mask


def parse_boolean(value: object, where: str) -> bool:
    """Return a YAML boolean."""
    if not isinstance(value, bool):
        raise VectorError(f"{where}: true or false expected, not {value!r}")
    return value


def parse_address(value: object, device: Device, where: str) -> int:
    """Return an I2C address given by its name in device.yaml or as a number."""
    if isinstance(value, str):
        if value not in device.addresses:
            raise VectorError(f"{where}: unknown address {value!r}")
        return device.addresses[value]
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 0x7F:
        return value
    raise VectorError(f"{where}: address {value!r} is neither a name nor a 7-bit address")


def parse_wait(value: object, device: Device, where: str) -> int:
    """Return a wait in microseconds, given as a number or as a timing name of device.yaml."""
    if isinstance(value, str):
        if value not in device.timings:
            raise VectorError(f"{where}: unknown timing {value!r}")
        return device.timings[value]
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    raise VectorError(f"{where}: wait {value!r} is neither a timing name nor microseconds")


def parse_read(arguments: dict, step: Step, where: str) -> None:
    """Fill the expected bytes of a read: 'read' bytes, or 'length' for a refused transfer."""
    if "read" in arguments and "length" in arguments:
        raise VectorError(f"{where}: 'read' and 'length' are alternatives")
    if "read" in arguments:
        step.expected_data, step.expected_mask = parse_bytes(
            arguments["read"], where, allow_any=True
        )
        step.read_length = len(step.expected_data)
    elif step.acknowledged:
        raise VectorError(f"{where}: the bytes to read are missing")
    else:
        length = arguments.get("length")
        if not isinstance(length, int) or isinstance(length, bool) or length < 1:
            raise VectorError(f"{where}: 'read' bytes or a 'length' of at least 1 expected")
        step.read_length = length
        step.expected_data = [0] * length
        step.expected_mask = [0] * length
    if step.read_length > READ_SIZE_MAX:
        raise VectorError(f"{where}: read of {step.read_length} bytes, at most {READ_SIZE_MAX}")


def parse_step(entry: object, device: Device, where: str) -> Step:
    """Parse one step: a mapping with a single key, the type of the step."""
    if not isinstance(entry, dict) or len(entry) != 1:
        raise VectorError(f"{where}: a step is a mapping with one key: {', '.join(STEP_TYPES)}")
    step_type, arguments = next(iter(entry.items()))
    if step_type not in STEP_TYPES:
        raise VectorError(f"{where}: unknown step type {step_type!r}")
    step = Step(type=step_type)

    if step_type == "wait":
        step.wait_us = parse_wait(arguments, device, where)
        return step

    if not isinstance(arguments, dict):
        raise VectorError(f"{where}: the arguments of {step_type} are a mapping")

    if step_type == "ready":
        check_keys(arguments, {"address", "within"}, {"address", "within"}, where)
        step.address = parse_address(arguments["address"], device, where)
        step.wait_us = parse_wait(arguments["within"], device, where)
        return step

    if step_type == "line":
        check_keys(arguments, {"name", "active"}, {"name", "active"}, where)
        if arguments["name"] not in device.lines:
            raise VectorError(f"{where}: unknown line {arguments['name']!r}")
        step.line = arguments["name"]
        step.line_active = parse_boolean(arguments["active"], where)
        return step

    allowed = {
        "write": {"address", "data", "acknowledged"},
        "read": {"address", "read", "length", "acknowledged"},
        "write_read": {"address", "write", "read", "length", "acknowledged"},
        "probe": {"address", "acknowledged"},
    }[step_type]
    required = {
        "write": {"address", "data"},
        "read": {"address"},
        "write_read": {"address", "write"},
        "probe": {"address"},
    }[step_type]
    check_keys(arguments, allowed, required, where)
    step.address = parse_address(arguments["address"], device, where)
    step.acknowledged = parse_boolean(arguments.get("acknowledged", True), where)
    if step_type == "write":
        step.write_data, _ = parse_bytes(arguments["data"], where, allow_any=False)
    elif step_type == "write_read":
        step.write_data, _ = parse_bytes(arguments["write"], where, allow_any=False)
    if len(step.write_data) > WRITE_SIZE_MAX:
        raise VectorError(
            f"{where}: write of {len(step.write_data)} bytes, at most {WRITE_SIZE_MAX}"
        )
    if step_type in ("read", "write_read"):
        parse_read(arguments, step, where)
    return step


def parse_steps(entries: object, device: Device, where: str) -> list[Step]:
    """Parse a list of steps."""
    if not isinstance(entries, list):
        raise VectorError(f"{where}: a list of steps is expected")
    return [
        parse_step(entry, device, f"{where}, step {index}") for index, entry in enumerate(entries)
    ]


def parse_integer_mapping(mapping: object, where: str, maximum: int | None) -> dict[str, int]:
    """Parse a mapping of names to non-negative integers, at most maximum if given."""
    if not isinstance(mapping, dict):
        raise VectorError(f"{where}: a mapping of names to numbers is expected")
    result = {}
    for name, value in mapping.items():
        check_name(name, where)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise VectorError(f"{where}: {name} must be a non-negative number")
        if maximum is not None and value > maximum:
            raise VectorError(f"{where}: {name} must be at most {maximum:#x}")
        result[name] = value
    return result


def load_device(directory: Path) -> Device:
    """Load device.yaml of a vector directory."""
    path = directory / DEVICE_FILE
    if not path.is_file():
        raise VectorError(f"{DEVICE_FILE} missing in {directory}")
    content = load_yaml(path)
    check_keys(
        content,
        {"device", "description", "addresses", "lines", "timings", "setup"},
        {"device", "addresses"},
        DEVICE_FILE,
    )
    lines = content.get("lines") or {}
    if not isinstance(lines, dict):
        raise VectorError(f"{DEVICE_FILE}: lines is a mapping of names to descriptions")
    for name in lines:
        check_name(name, f"{DEVICE_FILE}, lines")
    device = Device(
        part=str(content["device"]),
        addresses=parse_integer_mapping(content["addresses"], f"{DEVICE_FILE}, addresses", 0x7F),
        lines={name: str(description) for name, description in lines.items()},
        timings=parse_integer_mapping(
            content.get("timings") or {}, f"{DEVICE_FILE}, timings", None
        ),
    )
    device.setup = parse_steps(content.get("setup") or [], device, f"{DEVICE_FILE}, setup")
    return device


def load_vectors(directory: Path, device: Device) -> list[Vector]:
    """Load the vectors of every other YAML file of a vector directory, files in name order."""
    vectors = []
    names = set()
    for path in sorted(directory.glob("*.yaml")):
        if path.name == DEVICE_FILE:
            continue
        content = load_yaml(path)
        check_keys(content, {"vectors"}, {"vectors"}, path.name)
        if not isinstance(content["vectors"], list) or not content["vectors"]:
            raise VectorError(f"{path.name}: vectors is a non-empty list")
        for index, entry in enumerate(content["vectors"]):
            where = f"{path.name}, vector {index}"
            if not isinstance(entry, dict):
                raise VectorError(f"{where}: a vector is a mapping")
            check_keys(
                entry,
                {"name", "description", "factory_state", "steps"},
                {"name", "description", "steps"},
                where,
            )
            name = check_name(entry["name"], where)
            if name in names:
                raise VectorError(f"{where}: vector {name} defined twice")
            names.add(name)
            where = f"{path.name}, vector {name}"
            steps = parse_steps(entry["steps"], device, where)
            if not steps:
                raise VectorError(f"{where}: no step")
            vectors.append(
                Vector(
                    name=name,
                    file_name=path.name,
                    description=str(entry["description"]).strip(),
                    requires_factory_state=parse_boolean(entry.get("factory_state", False), where),
                    steps=steps,
                )
            )
    if not vectors:
        raise VectorError(f"no vector file in {directory}")
    return vectors


def c_bytes(values: list[int]) -> str:
    """C initializer of a byte array, wrapped at 12 bytes per line."""
    lines = []
    for start in range(0, len(values), 12):
        lines.append(
            "\t" + ", ".join(f"0x{value:02x}" for value in values[start : start + 12]) + ","
        )
    return "\n".join(lines)


def c_comment(text: str) -> str:
    """Text made safe inside a C block comment."""
    return " ".join(text.replace("*/", "* /").split())


STEP_TYPE_ENUMERATORS = {
    "write": "DEVICE_VECTOR_STEP_WRITE",
    "read": "DEVICE_VECTOR_STEP_READ",
    "write_read": "DEVICE_VECTOR_STEP_WRITE_READ",
    "probe": "DEVICE_VECTOR_STEP_PROBE",
    "ready": "DEVICE_VECTOR_STEP_READY",
    "wait": "DEVICE_VECTOR_STEP_WAIT",
    "line": "DEVICE_VECTOR_STEP_LINE",
}


def emit_steps(prefix: str, steps: list[Step]) -> list[str]:
    """C definitions of the byte arrays and of the step array of a vector."""
    output = []
    initializers = []
    for index, step in enumerate(steps):
        fields = [f".type = {STEP_TYPE_ENUMERATORS[step.type]}"]
        if step.type in ("write", "read", "write_read", "probe", "ready"):
            fields.append(f".address = 0x{step.address:02x}")
        if step.type in ("write", "read", "write_read", "probe"):
            fields.append(f".acknowledged = {'true' if step.acknowledged else 'false'}")
        if step.write_data:
            array = f"{prefix}_step_{index}_write"
            output.append(f"static const uint8_t {array}[] = {{\n{c_bytes(step.write_data)}\n}};")
            fields.append(f".write_data = {array}")
            fields.append(f".write_length = sizeof({array})")
        if step.read_length:
            expected = f"{prefix}_step_{index}_expected"
            mask = f"{prefix}_step_{index}_mask"
            output.append(
                f"static const uint8_t {expected}[] = {{\n{c_bytes(step.expected_data)}\n}};"
            )
            output.append(f"static const uint8_t {mask}[] = {{\n{c_bytes(step.expected_mask)}\n}};")
            fields.append(f".expected_data = {expected}")
            fields.append(f".expected_mask = {mask}")
            fields.append(f".read_length = sizeof({expected})")
        if step.type in ("wait", "ready"):
            fields.append(f".wait_us = {step.wait_us}U")
        if step.type == "line":
            fields.append(f'.line = "{step.line}"')
            fields.append(f".line_active = {'true' if step.line_active else 'false'}")
        initializers.append("\t{\n" + "".join(f"\t\t{item},\n" for item in fields) + "\t},")
    if steps:
        output.append(
            f"static const struct device_vector_step {prefix}_steps[] = {{\n"
            + "\n".join(initializers)
            + "\n};"
        )
    return output


def emit_vector(prefix: str, name: str, steps: list[Step], factory_state: bool) -> list[str]:
    """C definition of a vector and of its steps."""
    output = emit_steps(prefix, steps)
    steps_field = f"{prefix}_steps" if steps else "NULL"
    count_field = f"ARRAY_SIZE({prefix}_steps)" if steps else "0"
    output.append(
        f"static const struct device_vector {prefix} = {{\n"
        f'\t.name = "{name}",\n'
        f"\t.requires_factory_state = {'true' if factory_state else 'false'},\n"
        f"\t.steps = {steps_field},\n"
        f"\t.step_count = {count_field},\n"
        "};"
    )
    return output


def generate(directory: Path, suite: str) -> str:
    """C file of the tests of the vectors of a directory, in the Ztest suite given."""
    device = load_device(directory)
    vectors = load_vectors(directory, device)
    blocks = [
        f"/*\n * Generated by scripts/generate_device_vectors.py from the vectors of the "
        f"{c_comment(device.part)}\n * ({directory.name}/): do not edit.\n */",
        "#include <zephyr/ztest.h>\n\n#include <device_vectors.h>",
    ]
    blocks.append("\n\n".join(emit_vector("setup", "setup", device.setup, False)))
    for vector in vectors:
        prefix = f"vector_{vector.name}"
        blocks.append(
            "\n\n".join(
                emit_vector(prefix, vector.name, vector.steps, vector.requires_factory_state)
            )
        )
        blocks.append(
            f"/* {vector.file_name}: {c_comment(vector.description)} */\n"
            f"ZTEST({suite}, test_{vector.name})\n{{\n"
            "\tdevice_vectors_run(&setup);\n"
            f"\tdevice_vectors_run(&{prefix});\n}}"
        )
    return "\n\n".join(blocks) + "\n"


def main(arguments: list[str] | None = None) -> int:
    """Command line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("directory", type=Path, help="vector directory, tests/vectors/<device>")
    parser.add_argument("--suite", required=True, help="Ztest suite of the generated tests")
    parser.add_argument("--output", required=True, type=Path, help="C file to write")
    options = parser.parse_args(arguments)

    try:
        check_name(options.suite, "--suite")
        source = generate(options.directory, options.suite)
    except VectorError as error:
        print(f"{options.directory}: {error}", file=sys.stderr)
        return 1

    options.output.parent.mkdir(parents=True, exist_ok=True)
    options.output.write_text(source, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Checks the zbus channel rules Z1 and Z2 (docs/coding_standard.md, P8).

Each zbus channel has exactly one publisher: the module that defines it. zbus does not enforce
it, since any file that sees the channel can publish on it, so this check does. In the product
code (app/, lib/, drivers/, boards/, include/):

- every ZBUS_CHAN_DEFINE() is in a .c file, and each channel is defined once;
- zbus_chan_pub(), zbus_chan_notify() and zbus_chan_claim() on a channel appear only in the
  module that defines it: app/, or lib/<layer>/<module>/ and drivers/<class>/<driver>/;
- the message type is a struct without pointer members, also in its nested structs;
- the file that defines the channel asserts the size of the message with
  BUILD_ASSERT(sizeof(struct <message>) <= ...).

Tests are not checked: they publish on any channel to inject messages. Publications through a
pointer to a channel cannot be attributed and are not checked.

The rules involve several files, so every product C file is always checked.

Usage:
  check_zbus_channels.py
"""

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

C_SUFFIXES = (".c", ".h")
PRODUCT_DIRECTORIES = ("app", "lib", "drivers", "boards", "include")
# Directories whose modules are two levels deep: lib/<layer>/<module>, drivers/<class>/<driver>.
NESTED_MODULE_DIRECTORIES = ("lib", "drivers")

# Comments and string or character literals, replaced by blanks of the same shape so that line
# numbers are kept.
COMMENT_OR_LITERAL = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.DOTALL
)
# Preprocessor definitions, with their continuation lines: macros that wrap the zbus API are not
# definitions or publications themselves.
MACRO_DEFINITION = re.compile(r"^[ \t]*#[ \t]*define\b(?:[^\n]*\\\n)*[^\n]*", re.MULTILINE)

CHANNEL_DEFINITION = re.compile(r"\bZBUS_CHAN_DEFINE\s*\(\s*(\w+)\s*,\s*([^,]+?)\s*,")
PUBLICATION = re.compile(r"\b(zbus_chan_pub|zbus_chan_notify|zbus_chan_claim)\s*\(\s*&\s*(\w+)\b")
STRUCT_DEFINITION = re.compile(r"\bstruct\s+(\w+)\s*\{")
STRUCT_TYPE = re.compile(r"^struct\s+(\w+)$")
NESTED_STRUCT_MEMBER = re.compile(r"\bstruct\s+(\w+)\s+\w+")


@dataclass
class SourceFile:
    """A product C file, with comments, literals and macro definitions blanked out."""

    path: Path
    relative_path: Path
    code: str

    def line_number(self, offset: int) -> int:
        return self.code.count("\n", 0, offset) + 1

    def location(self, offset: int) -> str:
        return f"{self.relative_path}:{self.line_number(offset)}"


@dataclass
class ChannelDefinition:
    name: str
    message_type: str
    source: SourceFile
    offset: int


def blank_out(match: re.Match) -> str:
    return re.sub(r"[^\n]", " ", match.group(0))


def read_source(path: Path) -> SourceFile:
    content = path.read_text(encoding="utf-8", errors="replace")
    code = COMMENT_OR_LITERAL.sub(blank_out, content)
    code = MACRO_DEFINITION.sub(blank_out, code)
    return SourceFile(path, path.relative_to(REPOSITORY_ROOT), code)


def product_c_files() -> list[Path]:
    files = []
    for directory in PRODUCT_DIRECTORIES:
        for path in sorted((REPOSITORY_ROOT / directory).rglob("*")):
            if path.suffix in C_SUFFIXES and path.is_file():
                files.append(path)
    return files


def module_directory(relative_path: Path) -> Path:
    """Directory of the module that owns a file: app/, lib/<layer>/<module>/,
    drivers/<class>/<driver>/, or the directory of the file elsewhere."""
    parts = relative_path.parts
    if parts[0] == "app":
        return Path("app")
    if parts[0] in NESTED_MODULE_DIRECTORIES and len(parts) >= 4:
        return Path(*parts[:3])
    return relative_path.parent


def struct_bodies(sources: list[SourceFile]) -> dict[str, tuple[SourceFile, int, str]]:
    """Body of every struct definition, by struct name: (file, offset, body)."""
    bodies = {}
    for source in sources:
        for match in STRUCT_DEFINITION.finditer(source.code):
            depth = 1
            index = match.end()
            while index < len(source.code) and depth > 0:
                if source.code[index] == "{":
                    depth += 1
                elif source.code[index] == "}":
                    depth -= 1
                index += 1
            bodies.setdefault(
                match.group(1), (source, match.start(), source.code[match.end() : index - 1])
            )
    return bodies


def check_message_type(
    definition: ChannelDefinition, bodies: dict[str, tuple[SourceFile, int, str]]
) -> list[str]:
    location = definition.source.location(definition.offset)
    type_match = STRUCT_TYPE.match(" ".join(definition.message_type.split()))
    if not type_match:
        return [
            f"{location}: message of '{definition.name}' is '{definition.message_type}', "
            "not a struct (rule Z2)"
        ]
    errors = []
    pending = [type_match.group(1)]
    checked = set()
    while pending:
        name = pending.pop()
        if name in checked:
            continue
        checked.add(name)
        if name not in bodies:
            if name == type_match.group(1):
                errors.append(
                    f"{location}: message struct '{name}' of '{definition.name}' not found in "
                    "the product code (rule Z2)"
                )
            continue
        struct_source, struct_offset, body = bodies[name]
        if "*" in body:
            errors.append(
                f"{struct_source.location(struct_offset)}: struct '{name}', message of "
                f"'{definition.name}', has a pointer member (rule Z2)"
            )
        pending += NESTED_STRUCT_MEMBER.findall(body)

    size_assertion = re.compile(
        rf"\bBUILD_ASSERT\s*\(\s*sizeof\s*\(\s*struct\s+{type_match.group(1)}\s*\)\s*<="
    )
    if not size_assertion.search(definition.source.code):
        errors.append(
            f"{location}: no BUILD_ASSERT(sizeof(struct {type_match.group(1)}) <= ...) next to "
            f"the definition of '{definition.name}' (rule Z2)"
        )
    return errors


def check(sources: list[SourceFile]) -> list[str]:
    errors = []
    definitions: dict[str, ChannelDefinition] = {}

    for source in sources:
        for match in CHANNEL_DEFINITION.finditer(source.code):
            definition = ChannelDefinition(match.group(1), match.group(2), source, match.start())
            location = source.location(match.start())
            if source.path.suffix != ".c":
                errors.append(
                    f"{location}: channel '{definition.name}' defined in a header (rule Z1)"
                )
            if definition.name in definitions:
                first = definitions[definition.name]
                errors.append(
                    f"{location}: channel '{definition.name}' already defined at "
                    f"{first.source.location(first.offset)} (rule Z1)"
                )
                continue
            definitions[definition.name] = definition

    bodies = struct_bodies(sources)
    for definition in definitions.values():
        errors += check_message_type(definition, bodies)

    for source in sources:
        for match in PUBLICATION.finditer(source.code):
            function, channel = match.groups()
            if channel not in definitions:
                continue
            owner = module_directory(definitions[channel].source.relative_path)
            if module_directory(source.relative_path) != owner:
                errors.append(
                    f"{source.location(match.start())}: {function}() on '{channel}', "
                    f"owned by {owner}/ (rule Z1: one publisher per channel)"
                )
    return errors


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.parse_args(arguments)

    sources = [read_source(path) for path in product_c_files()]
    errors = check(sources)
    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

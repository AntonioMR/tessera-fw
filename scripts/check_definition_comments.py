#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Checks that declarations and definitions have the same documentation comment (P11).

A function or zbus channel declared in a header and defined in a source file has the same
Doxygen comment in both, word for word (docs/coding_standard.md, P11). Doxygen merges two
identical comments, but reports a difference only in @param and @retval: a different brief,
description or @return would reach the documentation without a warning. In the product code
(include/, app/, lib/, drivers/), for every function or channel declared in a header and defined
in a source file:

- the declaration and the definition both have a documentation comment;
- the two comments are the same, line by line, once the implementation notes (from @internal to
  @endinternal) are left out. The layout of the comment (one line or several) does not matter.

Usage:
  check_definition_comments.py [FILE ...]         check the pairs with a declaration or a
                                                  definition in these files (default: every
                                                  product C file)
  check_definition_comments.py --fix [FILE ...]   also copy the comment of each declaration to
                                                  its definitions, keeping their implementation
                                                  notes
"""

import argparse
import difflib
import re
import sys
from dataclasses import dataclass
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

PRODUCT_DIRECTORIES = ("include", "app", "lib", "drivers")
HEADER_SUFFIX = ".h"
SOURCE_SUFFIX = ".c"

# Comments and string or character literals.
COMMENT_OR_LITERAL = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.DOTALL
)
# Preprocessor directives, with their continuation lines.
PREPROCESSOR_DIRECTIVE = re.compile(r"^[ \t]*#(?:[^\n]*\\\n)*[^\n]*", re.MULTILINE)
# Start of a declaration or definition: a name followed by its parameter list, with no
# initializer or body before it.
CALLABLE_HEAD = re.compile(r"^(?P<head>[^(={}]*?)\b(?P<name>[A-Za-z_]\w*)\s*\(")
MACRO_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
CHANNEL_DECLARATION_MACRO = "ZBUS_CHAN_DECLARE"
CHANNEL_DEFINITION_MACRO = "ZBUS_CHAN_DEFINE"
FIRST_ARGUMENT = re.compile(r"\(\s*(\w+)")
INTERNAL_START = re.compile(r"^[@\\]internal\b")
INTERNAL_END = re.compile(r"^[@\\]endinternal\b")


@dataclass
class Comment:
    """A comment of a file: its span in the file and whether it is a documentation comment."""

    start: int
    end: int
    is_documentation: bool


@dataclass
class Symbol:
    """A function or channel declared or defined at file scope."""

    name: str
    is_definition: bool
    relative_path: Path
    line: int
    # Start of the line of the symbol, where a missing comment is inserted.
    line_start: int
    comment: Comment | None
    # Start of the plain comments between the documentation comment and the symbol.
    plain_comments_start: int

    @property
    def location(self) -> str:
        return f"{self.relative_path}:{self.line}"


@dataclass
class SourceFile:
    path: Path
    relative_path: Path
    content: str
    symbols: list[Symbol]


def blank_out(match: re.Match) -> str:
    return re.sub(r"[^\n]", " ", match.group(0))


def file_comments(content: str) -> dict[int, Comment]:
    """Every comment of a file, by its end offset."""
    comments = {}
    for match in COMMENT_OR_LITERAL.finditer(content):
        text = match.group(0)
        if not text.startswith(("/*", "//")):
            continue
        is_documentation = text.startswith("/**") and not text.startswith("/**/")
        comments[match.end()] = Comment(match.start(), match.end(), is_documentation)
    return comments


def preceding_comments(
    content: str, comments: dict[int, Comment], line_start: int
) -> tuple[Comment | None, int]:
    """Documentation comment right before a symbol, skipping whitespace and plain comments.
    Returns the comment, or None, and the start of the plain comments that follow it."""
    position = line_start
    plain_comments_start = line_start
    while True:
        end = position
        while end > 0 and content[end - 1].isspace():
            end -= 1
        comment = comments.get(end)
        if comment is None:
            return None, plain_comments_start
        if comment.is_documentation:
            return comment, plain_comments_start
        position = comment.start
        plain_comments_start = content.rfind("\n", 0, comment.start) + 1


def classify(statement: str, terminator: str) -> tuple[str, bool] | None:
    """Name of a function or channel declared (';') or defined ('{', ';' for a channel) by a
    statement, and whether it is a definition. None for anything else."""
    text = " ".join(statement.split())
    if text.startswith("typedef "):
        return None
    match = CALLABLE_HEAD.match(text)
    if not match or "[" in match.group("head"):
        return None
    name = match.group("name")
    if MACRO_NAME.match(name):
        argument = FIRST_ARGUMENT.match(text, match.end() - 1)
        if not argument:
            return None
        if name == CHANNEL_DECLARATION_MACRO:
            return argument.group(1), False
        if name == CHANNEL_DEFINITION_MACRO:
            return argument.group(1), True
        return None
    if text[match.end() :].lstrip().startswith("*"):
        return None
    if terminator == "{":
        return (name, True) if text.endswith(")") else None
    return name, False


def parse_symbols(relative_path: Path, content: str) -> list[Symbol]:
    """Functions and channels declared or defined at file scope."""
    code = COMMENT_OR_LITERAL.sub(blank_out, content)
    code = PREPROCESSOR_DIRECTIVE.sub(blank_out, code)
    comments = file_comments(content)
    symbols = []

    def add(statement_start: int, statement_end: int, terminator: str) -> None:
        result = classify(code[statement_start:statement_end], terminator)
        if result is None:
            return
        name, is_definition = result
        line_start = content.rfind("\n", 0, statement_start) + 1
        comment, plain_comments_start = preceding_comments(content, comments, line_start)
        symbols.append(
            Symbol(
                name,
                is_definition,
                relative_path,
                content.count("\n", 0, statement_start) + 1,
                line_start,
                comment,
                plain_comments_start,
            )
        )

    depth = 0
    parenthesis_depth = 0
    statement_start = None
    in_function_body = False
    index = 0
    while index < len(code):
        character = code[index]
        if depth == 0 and statement_start is None and not character.isspace():
            if character in "};":
                index += 1
                continue
            statement_start = index
        if character == "(":
            parenthesis_depth += 1
        elif character == ")":
            parenthesis_depth -= 1
            # A macro called at file scope without a semicolon ends at its closing parenthesis.
            if depth == 0 and parenthesis_depth == 0 and statement_start is not None:
                statement = code[statement_start : index + 1].strip()
                rest = code[index + 1 :]
                next_text = rest.lstrip(" \t")
                if (
                    MACRO_NAME.match(statement.split("(")[0].strip())
                    and next_text.startswith("\n")
                    and not next_text.lstrip().startswith((";", "{"))
                ):
                    statement_start = None
        elif character == "{":
            if depth == 0:
                statement = code[statement_start:index] if statement_start is not None else ""
                if statement.strip() == "extern":
                    # extern "C" { ... } of a C++ guard: its content stays at file scope.
                    statement_start = None
                    index += 1
                    continue
                result = classify(statement, "{")
                in_function_body = result is not None and result[1]
                if in_function_body:
                    add(statement_start, index, "{")
            depth += 1
        elif character == "}":
            if depth == 0:
                # Closing brace of an extern "C" block.
                index += 1
                continue
            depth -= 1
            if depth == 0 and in_function_body:
                in_function_body = False
                statement_start = None
        elif character == ";" and depth == 0 and statement_start is not None:
            add(statement_start, index, ";")
            statement_start = None
        index += 1
    return symbols


def comment_lines(content: str, comment: Comment) -> list[str]:
    """Lines of a documentation comment, without the comment markers."""
    body = content[comment.start + 3 : comment.end - 2]
    lines = []
    for line in body.split("\n"):
        line = line.strip()
        if line.startswith("*"):
            line = line[1:]
            if line.startswith(" "):
                line = line[1:]
        lines.append(line.rstrip())
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return lines


def split_internal(lines: list[str]) -> tuple[list[str], list[str]]:
    """Documentation lines and implementation-note lines (from @internal to @endinternal)."""
    documentation = []
    internal = []
    inside = False
    for line in lines:
        if not inside and INTERNAL_START.match(line):
            inside = True
        if inside:
            internal.append(line)
            if INTERNAL_END.match(line):
                inside = False
        else:
            documentation.append(line)
    while documentation and not documentation[-1]:
        documentation.pop()
    return documentation, internal


def render_comment(lines: list[str]) -> str:
    rendered = ["/**"]
    rendered += [f" * {line}" if line else " *" for line in lines]
    rendered.append(" */")
    return "\n".join(rendered)


def read_sources() -> list[SourceFile]:
    sources = []
    for directory in PRODUCT_DIRECTORIES:
        for path in sorted((REPOSITORY_ROOT / directory).rglob("*")):
            if path.suffix not in (HEADER_SUFFIX, SOURCE_SUFFIX) or not path.is_file():
                continue
            relative_path = path.relative_to(REPOSITORY_ROOT)
            content = path.read_text(encoding="utf-8")
            sources.append(
                SourceFile(path, relative_path, content, parse_symbols(relative_path, content))
            )
    return sources


def check(sources: list[SourceFile], fix: bool, selected: set[Path] | None = None) -> list[str]:
    """Checks every declaration-definition pair, or the pairs with a file in selected."""
    errors = []
    contents = {source.relative_path: source.content for source in sources}
    declarations: dict[str, Symbol] = {}
    for source in sources:
        if source.path.suffix != HEADER_SUFFIX:
            continue
        for symbol in source.symbols:
            if not symbol.is_definition:
                declarations.setdefault(symbol.name, symbol)

    # Edits per file: (start, end, replacement).
    edits: dict[Path, list[tuple[int, int, str]]] = {}
    for source in sources:
        if source.path.suffix != SOURCE_SUFFIX:
            continue
        for definition in source.symbols:
            declaration = declarations.get(definition.name)
            if not definition.is_definition or declaration is None:
                continue
            if (
                selected is not None
                and not {
                    definition.relative_path,
                    declaration.relative_path,
                }
                & selected
            ):
                continue
            if declaration.comment is None:
                if definition.comment is not None:
                    errors.append(
                        f"{declaration.location}: declaration of '{declaration.name}' has no "
                        f"documentation comment, its definition at {definition.location} has "
                        "one (P11)"
                    )
                continue
            declaration_content = contents[declaration.relative_path]
            declaration_lines = comment_lines(declaration_content, declaration.comment)
            expected, _ = split_internal(declaration_lines)
            if definition.comment is None:
                errors.append(
                    f"{definition.location}: definition of '{definition.name}' has no "
                    f"documentation comment, its declaration at {declaration.location} has "
                    "one (P11)"
                )
                replacement = (
                    declaration_content[declaration.comment.start : declaration.comment.end] + "\n"
                )
                start = definition.plain_comments_start
                edits.setdefault(source.relative_path, []).append((start, start, replacement))
                continue
            documentation, internal = split_internal(
                comment_lines(source.content, definition.comment)
            )
            if documentation == expected:
                continue
            difference = difflib.unified_diff(
                expected,
                documentation,
                f"declaration {declaration.location}",
                f"definition {definition.location}",
                lineterm="",
            )
            errors.append(
                f"{definition.location}: comment of '{definition.name}' differs from its "
                f"declaration at {declaration.location} (P11)\n"
                + "\n".join(f"    {line}" for line in difference)
            )
            if internal:
                replacement = render_comment(expected + [""] + internal)
            else:
                replacement = declaration_content[
                    declaration.comment.start : declaration.comment.end
                ]
            edits.setdefault(source.relative_path, []).append(
                (definition.comment.start, definition.comment.end, replacement)
            )

    if fix:
        for relative_path, file_edits in edits.items():
            content = contents[relative_path]
            for start, end, replacement in sorted(file_edits, reverse=True):
                content = content[:start] + replacement + content[end:]
            (REPOSITORY_ROOT / relative_path).write_text(content, encoding="utf-8")
    return errors


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--fix",
        action="store_true",
        help="copy the comment of each declaration to its definitions",
    )
    parser.add_argument("files", nargs="*", type=Path, help="files to check (default: all)")
    options = parser.parse_args(arguments)

    selected = None
    if options.files:
        selected = {path.resolve().relative_to(REPOSITORY_ROOT) for path in options.files}
    errors = check(read_sources(), options.fix, selected)
    for error in errors:
        print(error, file=sys.stderr)
    if options.fix and errors:
        print(
            f"{len(errors)} problems found, definitions updated where the declaration has a "
            "comment",
            file=sys.stderr,
        )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

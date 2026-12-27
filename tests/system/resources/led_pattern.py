# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Robot Framework library of the system tests: the recorded edges of an LED against a pattern.

A pattern is a sequence of steps, each a level and its duration in milliseconds, with repeats:

    on 1000 off 1000
    2*(on 50 off 200) on 50
    10*(on 100 off 100) off 1000 5*(on 300 off 300) off 2000

Adjacent steps of the same level make one step: "off 100 off 1000" is "off 1100". A pattern starts
lit. Each step but the last is closed by the next edge; the last step is closed by the edge after
it, so a one-shot is written without its final off step.

The edges come from a file that the backend writes: one edge per line, "<time_us> <level>", the
time in microseconds and the new level, 1 when lit. A level that repeats is not an edge.
"""

import re
from dataclasses import dataclass

# Recorded steps listed in a failure message, at most.
FAILURE_STEPS_SHOWN = 60

# A token of a pattern: the start of a repeat "N*(", its end ")", or a step "on MS" or "off MS".
TOKEN = re.compile(
    r"\s*(?:(?P<repeats>\d+)\s*\*\s*\(|(?P<close>\))|(?P<level>on|off)\s+(?P<ms>\d+))"
)


@dataclass(frozen=True)
class Step:
    """A step of a pattern: a level held for a duration."""

    lit: bool
    duration_ms: int


@dataclass(frozen=True)
class Edge:
    """An edge of an LED: the time of the change and the new level."""

    time_us: float
    lit: bool


def parse_pattern(text):
    """Return the steps of a pattern, adjacent steps of the same level merged."""
    steps, position = _parse_sequence(text, 0, nested=False)
    if not steps:
        raise ValueError(f"pattern {text!r}: no step")
    steps = merge_steps(steps)
    if not steps[0].lit:
        raise ValueError(f"pattern {text!r}: does not start lit")
    return steps


def _parse_sequence(text, position, nested):
    """Parse steps up to the end of the text, or up to the closing parenthesis of a repeat."""
    steps = []
    while True:
        while position < len(text) and text[position].isspace():
            position += 1
        if position == len(text):
            if nested:
                raise ValueError(f"pattern {text!r}: unclosed repeat")
            return steps, position
        match = TOKEN.match(text, position)
        if match is None:
            raise ValueError(f"pattern {text!r}: unexpected text at {text[position:]!r}")
        position = match.end()
        if match.group("repeats") is not None:
            repeated, position = _parse_sequence(text, position, nested=True)
            steps += repeated * int(match.group("repeats"))
        elif match.group("close") is not None:
            if not nested:
                raise ValueError(f"pattern {text!r}: ')' without a repeat")
            return steps, position
        else:
            steps.append(Step(match.group("level") == "on", int(match.group("ms"))))


def merge_steps(steps):
    """Return the steps with adjacent steps of the same level merged into one."""
    merged = []
    for step in steps:
        if merged and merged[-1].lit == step.lit:
            merged[-1] = Step(step.lit, merged[-1].duration_ms + step.duration_ms)
        else:
            merged.append(step)
    return merged


def read_edges(edge_file):
    """Return the edges of an edge file, without the lines that repeat a level."""
    edges = []
    with open(edge_file, encoding="utf-8") as source:
        for line in source:
            fields = line.split()
            if not fields:
                continue
            edge = Edge(float(fields[0]), fields[1] == "1")
            if not edges or edges[-1].lit != edge.lit:
                edges.append(edge)
    return edges


def describe_edges(edges):
    """Return the steps between the edges as text: "on 50.0 off 200.0 ...", in milliseconds."""
    steps = [
        f"{'on' if first.lit else 'off'} {(second.time_us - first.time_us) / 1000:.3f}"
        for first, second in zip(edges, edges[1:], strict=False)
    ]
    shown = " ".join(steps[:FAILURE_STEPS_SHOWN])
    return shown + (" ..." if len(steps) > FAILURE_STEPS_SHOWN else "")


def match_length(edges, start, steps, tolerance_us):
    """Return how many steps the edges match from an edge, and the largest error of a matched
    step in microseconds."""
    worst_us = 0.0
    for index, step in enumerate(steps):
        if start + index + 1 >= len(edges):
            return index, worst_us
        first = edges[start + index]
        error_us = (edges[start + index + 1].time_us - first.time_us) - step.duration_ms * 1000.0
        if first.lit != step.lit or abs(error_us) > tolerance_us:
            return index, worst_us
        worst_us = max(worst_us, abs(error_us))
    return len(steps), worst_us


def led_pattern_should_be_found(edge_file, pattern, cycles=1, tolerance_ms=2, alone=False):
    """Fail unless the edges of the file hold the pattern, repeated the given number of times in a
    row, each step within the tolerance in milliseconds. Alone, the pattern must start at the
    first edge and no edge may follow its end. Return a report of the match."""
    steps = merge_steps(parse_pattern(pattern) * int(cycles))
    edges = read_edges(edge_file)
    tolerance_us = float(tolerance_ms) * 1000.0
    if alone:
        length, worst_us = match_length(edges, 0, steps, tolerance_us)
        if length == len(steps) and len(edges) == len(steps) + 1:
            return (
                f"pattern alone from {edges[0].time_us / 1000:.3f} ms, {cycles} cycle(s), "
                f"largest step error {worst_us:.1f} us"
            )
        raise AssertionError(
            f"LED pattern {pattern!r} x {cycles} not alone within {tolerance_ms} ms per step: "
            f"{len(edges)} edges, expected {len(steps) + 1}. "
            f"Recorded steps (ms): {describe_edges(edges) or 'none'}"
        )
    best_length = 0
    best_start = None
    for start in range(len(edges)):
        length, worst_us = match_length(edges, start, steps, tolerance_us)
        if length == len(steps):
            return (
                f"pattern found at {edges[start].time_us / 1000:.3f} ms, {cycles} cycle(s), "
                f"largest step error {worst_us:.1f} us"
            )
        if length > best_length:
            best_length, best_start = length, start
    best = (
        f", at most {best_length} of {len(steps)} steps from {edges[best_start].time_us / 1000:.3f}"
        " ms"
        if best_start is not None
        else ""
    )
    raise AssertionError(
        f"LED pattern {pattern!r} x {cycles} not found within {tolerance_ms} ms per step{best}. "
        f"Recorded steps (ms): {describe_edges(edges) or 'none'}"
    )


def led_should_not_have_changed(edge_file):
    """Fail if the edge file holds an edge."""
    edges = read_edges(edge_file)
    if edges:
        raise AssertionError(
            f"the LED changed {len(edges)} time(s), first at {edges[0].time_us / 1000:.3f} ms"
        )

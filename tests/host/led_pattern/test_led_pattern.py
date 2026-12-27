# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of tests/system/resources/led_pattern.py."""

import pytest


def write_edges(path, edges):
    """Write an edge file: (time in ms, level) pairs."""
    path.write_text("".join(f"{time_ms * 1000:.3f} {level}\n" for time_ms, level in edges))
    return str(path)


def edges_of(steps, start_ms=0.0):
    """Edges of a sequence of (level, duration in ms) steps, closed by an edge after the last."""
    edges = []
    time_ms = start_ms
    for level, duration_ms in steps:
        edges.append((time_ms, level))
        time_ms += duration_ms
    edges.append((time_ms, 1 - steps[-1][0]))
    return edges


def test_pattern_with_repeats_is_expanded_and_merged(led_pattern):
    steps = led_pattern.parse_pattern("2*(on 100 off 100) off 1000 2*(on 300 off 300) off 2000")

    assert [(step.lit, step.duration_ms) for step in steps] == [
        (True, 100),
        (False, 100),
        (True, 100),
        (False, 1100),
        (True, 300),
        (False, 300),
        (True, 300),
        (False, 2300),
    ]


def test_nested_repeats(led_pattern):
    steps = led_pattern.parse_pattern("2*(2*(on 10 off 10) off 20)")

    assert [step.duration_ms for step in steps] == [10, 10, 10, 30, 10, 10, 10, 30]


@pytest.mark.parametrize(
    "text",
    ["", "off 100 on 100", "on 100 2*(off 100", "on 100)", "on fast", "blink 100"],
)
def test_invalid_patterns_are_rejected(led_pattern, text):
    with pytest.raises(ValueError):
        led_pattern.parse_pattern(text)


def test_one_shot_is_found_after_other_edges(led_pattern, tmp_path):
    edges = edges_of([(1, 500), (0, 700)]) + edges_of(
        [(1, 50), (0, 200), (1, 50), (0, 200), (1, 50)], start_ms=1200
    )
    edge_file = write_edges(tmp_path / "edges.txt", edges)

    report = led_pattern.led_pattern_should_be_found(edge_file, "2*(on 50 off 200) on 50")

    assert "found at 1200.000 ms" in report


def test_cycles_are_found_after_a_merged_first_step(led_pattern, tmp_path):
    # Solid on, then a 500/500 pattern whose first on step continues the solid on.
    edges = [(0, 1), (2500, 0), (3000, 1), (3500, 0), (4000, 1), (4500, 0), (5000, 1)]
    edge_file = write_edges(tmp_path / "edges.txt", edges)

    report = led_pattern.led_pattern_should_be_found(edge_file, "on 500 off 500", cycles=2)

    assert "found at 3000.000 ms" in report


def test_pattern_alone_is_found(led_pattern, tmp_path):
    edges = edges_of([(1, 50), (0, 50), (1, 50)], start_ms=300)
    edge_file = write_edges(tmp_path / "edges.txt", edges)

    report = led_pattern.led_pattern_should_be_found(edge_file, "on 50 off 50 on 50", alone=True)

    assert "alone from 300.000 ms" in report


def test_pattern_alone_fails_with_an_edge_after_it(led_pattern, tmp_path):
    edges = edges_of([(1, 50), (0, 50), (1, 50)]) + edges_of([(1, 50)], start_ms=1000)
    edge_file = write_edges(tmp_path / "edges.txt", edges)

    with pytest.raises(AssertionError, match="not alone.*6 edges, expected 4"):
        led_pattern.led_pattern_should_be_found(edge_file, "on 50 off 50 on 50", alone=True)


def test_pattern_alone_fails_with_an_edge_before_it(led_pattern, tmp_path):
    edges = edges_of([(1, 500)]) + edges_of([(1, 50), (0, 50), (1, 50)], start_ms=1000)
    edge_file = write_edges(tmp_path / "edges.txt", edges)

    with pytest.raises(AssertionError, match="not alone"):
        led_pattern.led_pattern_should_be_found(edge_file, "on 50 off 50 on 50", alone=True)


def test_steps_within_the_tolerance_match(led_pattern, tmp_path):
    edge_file = write_edges(tmp_path / "edges.txt", [(0, 1), (1001.9, 0), (2000.5, 1)])

    led_pattern.led_pattern_should_be_found(edge_file, "on 1000 off 1000", tolerance_ms=2)


def test_step_beyond_the_tolerance_fails_with_the_recorded_steps(led_pattern, tmp_path):
    edge_file = write_edges(tmp_path / "edges.txt", [(0, 1), (1003, 0), (2003, 1)])

    with pytest.raises(AssertionError, match=r"on 1003\.000 off 1000\.000"):
        led_pattern.led_pattern_should_be_found(edge_file, "on 1000 off 1000", tolerance_ms=2)


def test_missing_closing_edge_fails(led_pattern, tmp_path):
    edge_file = write_edges(tmp_path / "edges.txt", [(0, 1), (500, 0)])

    with pytest.raises(AssertionError, match="at most 1 of 2 steps"):
        led_pattern.led_pattern_should_be_found(edge_file, "on 500 off 500")


def test_repeated_levels_are_not_edges(led_pattern, tmp_path):
    edge_file = write_edges(tmp_path / "edges.txt", [(0, 1), (10, 1), (500, 0), (600, 0)])

    assert len(led_pattern.read_edges(edge_file)) == 2


def test_unchanged_led(led_pattern, tmp_path):
    led_pattern.led_should_not_have_changed(write_edges(tmp_path / "none.txt", []))

    with pytest.raises(AssertionError, match="changed 1 time"):
        led_pattern.led_should_not_have_changed(write_edges(tmp_path / "one.txt", [(5, 1)]))

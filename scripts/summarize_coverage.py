#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Summarize the test coverage of tessera-fw per layer and compare two summaries.

Input: the gcovr JSON summary written by Twister (coverage_summary.json), from a run with
`--coverage --coverage-tool gcovr --coverage-basedir <tessera-fw root>`, so that file names
are relative to the repository root. gcovr has already removed the excluded lines and
branches (LOG_* and __ASSERT macros, test code).

Commands:

- summarize: assigns every counted file (app/, lib/, drivers/) to a layer of
  scripts/coverage_layers.yaml and writes coverage_by_layer.md and coverage_by_layer.json.
  Files that match an excluded path pattern (test support such as device emulators) are not
  counted.
  With --enforce-targets it fails when a layer with code is below its targets.
- compare: compares two coverage_by_layer.json files (baseline, current) and fails when a
  layer drops by more than max_drop_points, in lines or in branches.

The exit status is 1 on an input or configuration error, a file outside every layer, a
missed target (--enforce-targets) or a drop beyond the tolerance.
"""

from __future__ import annotations

import argparse
import datetime
import fnmatch
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LAYERS_FILE = REPOSITORY_ROOT / "scripts" / "coverage_layers.yaml"
METRICS = ("lines", "branches")
MARKDOWN_FILE = "coverage_by_layer.md"
JSON_FILE = "coverage_by_layer.json"

# Tolerance for floating-point rounding when comparing percentages.
EPSILON = 1e-9


class CoverageError(Exception):
    """Invalid input or configuration."""


@dataclass
class Counter:
    covered: int = 0
    total: int = 0

    def add(self, covered: int, total: int) -> None:
        self.covered += covered
        self.total += total

    @property
    def percent(self) -> float | None:
        return None if self.total == 0 else 100.0 * self.covered / self.total

    def to_json(self) -> dict:
        percent = self.percent
        return {
            "covered": self.covered,
            "total": self.total,
            "percent": None if percent is None else round(percent, 2),
        }


@dataclass
class Layer:
    name: str
    paths: list[str]
    targets: dict[str, float]
    counters: dict[str, Counter] = field(
        default_factory=lambda: {metric: Counter() for metric in METRICS}
    )
    files: list[str] = field(default_factory=list)

    def below_targets(self) -> list[str]:
        """Metrics below their target. A layer without code has nothing to measure."""
        return [
            metric
            for metric in METRICS
            if self.counters[metric].percent is not None
            and self.counters[metric].percent + EPSILON < self.targets[metric]
        ]


@dataclass
class Configuration:
    counted_paths: list[str]
    max_drop_points: float
    layers: list[Layer]
    excluded_paths: list[str] = field(default_factory=list)

    def counts(self, file_name: str) -> bool:
        """Whether the file is under a counted path and matches no excluded path pattern."""
        return file_name.startswith(tuple(self.counted_paths)) and not any(
            fnmatch.fnmatchcase(file_name, pattern) for pattern in self.excluded_paths
        )


# ── Configuration ────────────────────────────────────────────────────────────────────────────


def load_configuration(path: Path) -> Configuration:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise CoverageError(f"cannot read {path}: {error}") from error

    if not isinstance(data, dict):
        raise CoverageError(f"{path}: expected a mapping")
    for key in ("counted_paths", "max_drop_points", "layers"):
        if key not in data:
            raise CoverageError(f"{path}: missing '{key}'")

    layers = []
    names = set()
    prefixes = set()
    for entry in data["layers"]:
        name = entry.get("name")
        paths = entry.get("paths") or []
        targets = entry.get("targets") or {}
        if not name or not paths:
            raise CoverageError(f"{path}: every layer needs a name and paths")
        if name in names:
            raise CoverageError(f"{path}: duplicate layer '{name}'")
        missing_targets = [metric for metric in METRICS if metric not in targets]
        if missing_targets:
            raise CoverageError(
                f"{path}: layer '{name}' has no target for {', '.join(missing_targets)}"
            )
        for prefix in paths:
            if prefix in prefixes:
                raise CoverageError(f"{path}: path '{prefix}' is in more than one layer")
            prefixes.add(prefix)
        names.add(name)
        layers.append(
            Layer(
                name=name,
                paths=list(paths),
                targets={metric: float(targets[metric]) for metric in METRICS},
            )
        )

    return Configuration(
        counted_paths=list(data["counted_paths"]),
        max_drop_points=float(data["max_drop_points"]),
        layers=layers,
        excluded_paths=list(data.get("excluded_paths") or []),
    )


# ── summarize ────────────────────────────────────────────────────────────────────────────────


def layer_for(file_name: str, layers: list[Layer]) -> Layer | None:
    """The layer with the longest path prefix matching the file."""
    best, best_length = None, -1
    for layer in layers:
        for prefix in layer.paths:
            if file_name.startswith(prefix) and len(prefix) > best_length:
                best, best_length = layer, len(prefix)
    return best


def summarize(gcovr_summary: dict, configuration: Configuration) -> tuple[list[Layer], list[str]]:
    """Fill the layers from the gcovr summary. Returns the layers and the ignored files."""
    if "files" not in gcovr_summary:
        raise CoverageError("not a gcovr JSON summary: no 'files'")

    ignored, unassigned = [], []
    for entry in gcovr_summary["files"]:
        file_name = entry["filename"].replace("\\", "/")
        if file_name.startswith(("../", "/")):
            raise CoverageError(
                f"file '{file_name}' is outside the repository: run Twister with "
                "--coverage-basedir set to the tessera-fw root"
            )
        if not configuration.counts(file_name):
            ignored.append(file_name)
            continue
        layer = layer_for(file_name, configuration.layers)
        if layer is None:
            unassigned.append(file_name)
            continue
        layer.files.append(file_name)
        layer.counters["lines"].add(entry["line_covered"], entry["line_total"])
        layer.counters["branches"].add(entry["branch_covered"], entry["branch_total"])

    if unassigned:
        raise CoverageError(
            "files outside every coverage layer (add their path to "
            "scripts/coverage_layers.yaml): " + ", ".join(sorted(unassigned))
        )
    return configuration.layers, sorted(ignored)


def format_percent(counter: Counter) -> str:
    percent = counter.percent
    if percent is None:
        return "—"
    return f"{percent:.1f} % ({counter.covered}/{counter.total})"


def target_status(layer: Layer) -> str:
    if all(layer.counters[metric].percent is None for metric in METRICS):
        return "no code"
    return "below" if layer.below_targets() else "met"


def summary_markdown(layers: list[Layer], revision: str | None) -> str:
    title = "## Coverage by layer"
    if revision:
        title += f" ({revision})"
    rows = [
        title,
        "",
        "| Layer | Lines | Branches | Target lines / branches | Target | Files |",
        "|-------|-------|----------|-------------------------|--------|-------|",
    ]
    for layer in layers:
        targets = " / ".join(f"{layer.targets[metric]:g} %" for metric in METRICS)
        rows.append(
            f"| {layer.name} | {format_percent(layer.counters['lines'])} | "
            f"{format_percent(layer.counters['branches'])} | {targets} | "
            f"{target_status(layer)} | {len(layer.files)} |"
        )
    return "\n".join(rows) + "\n"


def summary_json(layers: list[Layer], ignored: list[str], revision: str | None) -> dict:
    return {
        "generated": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        "revision": revision,
        "layers": [
            {
                "name": layer.name,
                "paths": layer.paths,
                "targets": layer.targets,
                **{metric: layer.counters[metric].to_json() for metric in METRICS},
                "files": sorted(layer.files),
            }
            for layer in layers
        ],
        "ignored_files": ignored,
    }


def run_summarize(arguments: argparse.Namespace) -> int:
    configuration = load_configuration(arguments.layers)
    gcovr_summary = read_json(arguments.summary)
    layers, ignored = summarize(gcovr_summary, configuration)

    arguments.output_dir.mkdir(parents=True, exist_ok=True)
    markdown = summary_markdown(layers, arguments.revision)
    (arguments.output_dir / MARKDOWN_FILE).write_text(markdown, encoding="utf-8")
    (arguments.output_dir / JSON_FILE).write_text(
        json.dumps(summary_json(layers, ignored, arguments.revision), indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"coverage summary written to {arguments.output_dir}")

    if arguments.enforce_targets:
        missed = [
            f"{layer.name} ({', '.join(layer.below_targets())})"
            for layer in layers
            if layer.below_targets()
        ]
        if missed:
            print("error: coverage below target: " + "; ".join(missed), file=sys.stderr)
            return 1
    return 0


# ── compare ──────────────────────────────────────────────────────────────────────────────────


@dataclass
class Difference:
    layer: str
    metric: str
    baseline: float | None
    current: float | None

    @property
    def change(self) -> float | None:
        if self.baseline is None or self.current is None:
            return None
        return self.current - self.baseline

    def exceeds(self, max_drop_points: float) -> bool:
        change = self.change
        return change is not None and -change > max_drop_points + EPSILON


def layer_percentages(summary: dict) -> dict[str, dict[str, float | None]]:
    if "layers" not in summary:
        raise CoverageError("not a coverage_by_layer.json file: no 'layers'")
    return {
        layer["name"]: {metric: layer[metric]["percent"] for metric in METRICS}
        for layer in summary["layers"]
    }


def compare(baseline: dict, current: dict) -> list[Difference]:
    """Differences per layer and metric. A layer missing on one side has no change."""
    baseline_layers = layer_percentages(baseline)
    current_layers = layer_percentages(current)
    names = list(current_layers) + [name for name in baseline_layers if name not in current_layers]
    return [
        Difference(
            layer=name,
            metric=metric,
            baseline=baseline_layers.get(name, {}).get(metric),
            current=current_layers.get(name, {}).get(metric),
        )
        for name in names
        for metric in METRICS
    ]


def comparison_markdown(differences: list[Difference], max_drop_points: float) -> str:
    def percent(value: float | None) -> str:
        return "—" if value is None else f"{value:.1f} %"

    def change(difference: Difference) -> str:
        value = difference.change
        return "—" if value is None else f"{value:+.1f}"

    rows = [
        f"## Coverage change against the baseline (maximum drop {max_drop_points:g} points)",
        "",
        "| Layer | Metric | Baseline | Current | Change | Result |",
        "|-------|--------|----------|---------|--------|--------|",
    ]
    for difference in differences:
        result = "drop" if difference.exceeds(max_drop_points) else "ok"
        rows.append(
            f"| {difference.layer} | {difference.metric} | "
            f"{percent(difference.baseline)} | {percent(difference.current)} | "
            f"{change(difference)} | {result} |"
        )
    return "\n".join(rows) + "\n"


def run_compare(arguments: argparse.Namespace) -> int:
    configuration = load_configuration(arguments.layers)
    max_drop_points = (
        configuration.max_drop_points
        if arguments.max_drop_points is None
        else arguments.max_drop_points
    )
    differences = compare(read_json(arguments.baseline), read_json(arguments.current))

    markdown = comparison_markdown(differences, max_drop_points)
    if arguments.output:
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(markdown, encoding="utf-8")
    print(markdown, end="")

    drops = [
        f"{difference.layer} {difference.metric} {difference.change:+.2f}"
        for difference in differences
        if difference.exceeds(max_drop_points)
    ]
    if drops:
        print(
            f"error: coverage dropped by more than {max_drop_points:g} points: " + "; ".join(drops),
            file=sys.stderr,
        )
        return 1
    return 0


# ── Command line ─────────────────────────────────────────────────────────────────────────────


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise CoverageError(f"cannot read {path}: {error}") from error


def parse_arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--layers",
        type=Path,
        default=DEFAULT_LAYERS_FILE,
        metavar="PATH",
        help="coverage layer configuration (default: %(default)s)",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    summarize_parser = commands.add_parser("summarize", help="coverage per layer")
    summarize_parser.add_argument(
        "summary", type=Path, help="gcovr JSON summary (Twister coverage_summary.json)"
    )
    summarize_parser.add_argument("--output-dir", type=Path, required=True, metavar="PATH")
    summarize_parser.add_argument("--revision", help="revision shown in the outputs")
    summarize_parser.add_argument(
        "--enforce-targets", action="store_true", help="fail when a layer is below its targets"
    )

    compare_parser = commands.add_parser("compare", help="compare two layer summaries")
    compare_parser.add_argument("baseline", type=Path, help="coverage_by_layer.json of master")
    compare_parser.add_argument("current", type=Path, help="coverage_by_layer.json to check")
    compare_parser.add_argument(
        "--max-drop-points",
        type=float,
        default=None,
        help="override max_drop_points of the configuration",
    )
    compare_parser.add_argument(
        "--output", type=Path, metavar="PATH", help="also write the comparison as Markdown"
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    arguments = parse_arguments(argv)
    try:
        if arguments.command == "summarize":
            return run_summarize(arguments)
        return run_compare(arguments)
    except CoverageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

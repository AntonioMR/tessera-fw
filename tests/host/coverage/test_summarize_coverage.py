# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/summarize_coverage.py."""

import json

import pytest

LAYERS = """\
counted_paths: [app/, lib/, drivers/]
max_drop_points: 0.5
layers:
  - name: Application
    paths: [app/]
    targets: {lines: 90, branches: 80}
  - name: Services
    paths: [lib/services/]
    targets: {lines: 85, branches: 75}
  - name: Crypto
    paths: [lib/services/crypto/]
    targets: {lines: 90, branches: 80}
  - name: Drivers
    paths: [drivers/]
    targets: {lines: 85, branches: 75}
"""


def gcovr_file(name, line_covered, line_total, branch_covered=0, branch_total=0):
    return {
        "filename": name,
        "line_covered": line_covered,
        "line_total": line_total,
        "branch_covered": branch_covered,
        "branch_total": branch_total,
    }


def write_file(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


@pytest.fixture
def layers_file(tmp_path):
    return write_file(tmp_path / "layers.yaml", LAYERS)


def run_summarize(coverage, tmp_path, layers_file, files, *options):
    summary = write_file(tmp_path / "coverage_summary.json", {"files": files})
    output_dir = tmp_path / "out"
    exit_status = coverage.main(
        [
            "--layers",
            str(layers_file),
            "summarize",
            str(summary),
            "--output-dir",
            str(output_dir),
            *options,
        ]
    )
    return exit_status, output_dir


def layer_summary(layers):
    """A coverage_by_layer.json content: {name: (line percent, branch percent)}."""

    def counter(percent):
        return {"covered": 0, "total": 0 if percent is None else 100, "percent": percent}

    return {
        "layers": [
            {"name": name, "lines": counter(lines), "branches": counter(branches)}
            for name, (lines, branches) in layers.items()
        ]
    }


def run_compare(coverage, tmp_path, layers_file, baseline, current, *options):
    baseline_path = write_file(tmp_path / "baseline.json", layer_summary(baseline))
    current_path = write_file(tmp_path / "current.json", layer_summary(current))
    return coverage.main(
        ["--layers", str(layers_file), "compare", str(baseline_path), str(current_path), *options]
    )


# ── summarize ────────────────────────────────────────────────────────────────────────────────


def test_files_are_summed_per_layer(coverage, tmp_path, layers_file):
    exit_status, output_dir = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("app/src/main.c", 9, 10, 4, 5),
            gcovr_file("app/src/state_machine.c", 9, 10, 4, 5),
            gcovr_file("drivers/nfc/st25dv/st25dv.c", 1, 4, 0, 2),
        ],
    )

    assert exit_status == 0
    layers = {
        layer["name"]: layer
        for layer in json.loads((output_dir / "coverage_by_layer.json").read_text())["layers"]
    }
    assert layers["Application"]["lines"] == {"covered": 18, "total": 20, "percent": 90.0}
    assert layers["Application"]["branches"] == {"covered": 8, "total": 10, "percent": 80.0}
    assert layers["Drivers"]["lines"]["percent"] == 25.0
    assert layers["Application"]["files"] == ["app/src/main.c", "app/src/state_machine.c"]


def test_longest_path_prefix_selects_the_layer(coverage, tmp_path, layers_file):
    exit_status, output_dir = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("lib/services/crypto/crypto.c", 1, 1),
            gcovr_file("lib/services/led/led.c", 1, 1),
        ],
    )

    assert exit_status == 0
    layers = {
        layer["name"]: layer["files"]
        for layer in json.loads((output_dir / "coverage_by_layer.json").read_text())["layers"]
    }
    assert layers["Crypto"] == ["lib/services/crypto/crypto.c"]
    assert layers["Services"] == ["lib/services/led/led.c"]


def test_files_outside_the_counted_paths_are_ignored(coverage, tmp_path, layers_file):
    exit_status, output_dir = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("include/tessera/version.h", 1, 2),
            gcovr_file("app/src/main.c", 1, 1),
        ],
    )

    assert exit_status == 0
    summary = json.loads((output_dir / "coverage_by_layer.json").read_text())
    assert summary["ignored_files"] == ["include/tessera/version.h"]
    assert all("include/tessera/version.h" not in layer["files"] for layer in summary["layers"])


def test_files_matching_an_excluded_path_are_ignored(coverage, tmp_path):
    layers_file = write_file(
        tmp_path / "layers.yaml", LAYERS + "excluded_paths: [drivers/*/*/emulator/*]\n"
    )

    exit_status, output_dir = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("drivers/nfc/st25dv/st25dv.c", 1, 2),
            gcovr_file("drivers/nfc/st25dv/emulator/st25dv_emulator.c", 2, 2),
        ],
    )

    assert exit_status == 0
    summary = json.loads((output_dir / "coverage_by_layer.json").read_text())
    assert summary["ignored_files"] == ["drivers/nfc/st25dv/emulator/st25dv_emulator.c"]
    drivers = next(layer for layer in summary["layers"] if layer["name"] == "Drivers")
    assert drivers["files"] == ["drivers/nfc/st25dv/st25dv.c"]
    assert drivers["lines"]["total"] == 2


def test_counted_file_outside_every_layer_is_an_error(coverage, tmp_path, capsys):
    layers_file = write_file(
        tmp_path / "layers.yaml",
        LAYERS.replace(
            "  - name: Drivers\n    paths: [drivers/]\n",
            "  - name: Drivers\n    paths: [drivers/nfc/]\n",
        ),
    )

    exit_status, _ = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("drivers/crypto/stsafe_a120/stsafe_a120.c", 1, 1),
        ],
    )

    assert exit_status == 1
    assert "drivers/crypto/stsafe_a120/stsafe_a120.c" in capsys.readouterr().err


def test_file_outside_the_repository_asks_for_the_coverage_basedir(
    coverage, tmp_path, layers_file, capsys
):
    exit_status, _ = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("../deps/zephyr/kernel/sched.c", 1, 1),
        ],
    )

    assert exit_status == 1
    assert "--coverage-basedir" in capsys.readouterr().err


def test_markdown_shows_percentages_targets_and_layers_without_code(
    coverage, tmp_path, layers_file
):
    exit_status, output_dir = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("app/src/main.c", 24, 25, 11, 12),
        ],
        "--revision",
        "abc1234",
    )

    markdown = (output_dir / "coverage_by_layer.md").read_text()
    assert exit_status == 0
    assert "## Coverage by layer (abc1234)" in markdown
    assert "| Application | 96.0 % (24/25) | 91.7 % (11/12) | 90 % / 80 % | met | 1 |" in markdown
    assert "| Drivers | — | — | 85 % / 75 % | no code | 0 |" in markdown


def test_targets_are_not_enforced_by_default(coverage, tmp_path, layers_file):
    exit_status, output_dir = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("app/src/main.c", 1, 10),
        ],
    )

    assert exit_status == 0
    assert "| below |" in (output_dir / "coverage_by_layer.md").read_text()


def test_enforced_targets_fail_on_a_layer_below_target(coverage, tmp_path, layers_file, capsys):
    exit_status, _ = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("app/src/main.c", 10, 10, 7, 10),
        ],
        "--enforce-targets",
    )

    assert exit_status == 1
    assert "Application (branches)" in capsys.readouterr().err


def test_enforced_targets_pass_when_met_and_ignore_layers_without_code(
    coverage, tmp_path, layers_file
):
    exit_status, _ = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("app/src/main.c", 9, 10, 8, 10),
        ],
        "--enforce-targets",
    )

    assert exit_status == 0


def test_layer_without_branches_meets_its_branch_target(coverage, tmp_path, layers_file):
    exit_status, _ = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("app/src/main.c", 10, 10, 0, 0),
        ],
        "--enforce-targets",
    )

    assert exit_status == 0


def test_input_that_is_not_a_gcovr_summary_is_an_error(coverage, tmp_path, layers_file, capsys):
    summary = write_file(tmp_path / "coverage_summary.json", {"tests": []})

    exit_status = coverage.main(
        [
            "--layers",
            str(layers_file),
            "summarize",
            str(summary),
            "--output-dir",
            str(tmp_path / "out"),
        ]
    )

    assert exit_status == 1
    assert "gcovr" in capsys.readouterr().err


# ── Configuration ────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "change, message",
    [
        (("max_drop_points: 0.5\n", ""), "missing 'max_drop_points'"),
        (("paths: [drivers/]", "paths: [app/]"), "more than one layer"),
        (
            (
                "    targets: {lines: 85, branches: 75}\n  - name: Crypto",
                "    targets: {lines: 85}\n  - name: Crypto",
            ),
            "no target for branches",
        ),
        (("name: Crypto", "name: Services"), "duplicate layer"),
    ],
)
def test_invalid_configuration_is_an_error(coverage, tmp_path, capsys, change, message):
    old, new = change
    assert old in LAYERS
    layers_file = write_file(tmp_path / "layers.yaml", LAYERS.replace(old, new))

    exit_status, _ = run_summarize(coverage, tmp_path, layers_file, [])

    assert exit_status == 1
    assert message in capsys.readouterr().err


def test_every_firmware_source_file_belongs_to_a_layer(coverage, repository_root):
    configuration = coverage.load_configuration(coverage.DEFAULT_LAYERS_FILE)
    sources = [
        path.relative_to(repository_root).as_posix()
        for counted in configuration.counted_paths
        for path in (repository_root / counted).rglob("*.c")
    ]

    unassigned = [
        source for source in sources if coverage.layer_for(source, configuration.layers) is None
    ]

    assert sources, "no source file found"
    assert unassigned == []


def test_repository_configuration_does_not_count_the_device_emulators(coverage):
    configuration = coverage.load_configuration(coverage.DEFAULT_LAYERS_FILE)

    assert not configuration.counts("drivers/nfc/st25dv/emulator/st25dv_emulator.c")
    assert configuration.counts("drivers/nfc/st25dv/st25dv.c")


def test_repository_configuration_assigns_the_version_module_to_platform(coverage):
    configuration = coverage.load_configuration(coverage.DEFAULT_LAYERS_FILE)

    layer = coverage.layer_for("lib/platform/version/hardware_revision.c", configuration.layers)

    assert layer.name == "Platform services"


# ── compare ──────────────────────────────────────────────────────────────────────────────────


def test_unchanged_coverage_passes(coverage, tmp_path, layers_file):
    layers = {"Application": (90.0, 80.0)}

    assert run_compare(coverage, tmp_path, layers_file, layers, layers) == 0


def test_drop_of_exactly_the_tolerance_passes(coverage, tmp_path, layers_file):
    assert (
        run_compare(
            coverage,
            tmp_path,
            layers_file,
            {"Application": (90.0, 80.0)},
            {"Application": (89.5, 79.5)},
        )
        == 0
    )


def test_line_drop_beyond_the_tolerance_fails(coverage, tmp_path, layers_file, capsys):
    exit_status = run_compare(
        coverage,
        tmp_path,
        layers_file,
        {"Application": (90.0, 80.0)},
        {"Application": (89.4, 80.0)},
    )

    assert exit_status == 1
    assert "Application lines -0.60" in capsys.readouterr().err


def test_branch_drop_beyond_the_tolerance_fails(coverage, tmp_path, layers_file):
    assert (
        run_compare(
            coverage,
            tmp_path,
            layers_file,
            {"Application": (90.0, 80.0)},
            {"Application": (95.0, 79.0)},
        )
        == 1
    )


def test_increase_passes(coverage, tmp_path, layers_file):
    assert (
        run_compare(
            coverage,
            tmp_path,
            layers_file,
            {"Application": (60.0, 50.0)},
            {"Application": (70.0, 55.0)},
        )
        == 0
    )


def test_new_layer_or_first_code_in_a_layer_passes(coverage, tmp_path, layers_file):
    assert (
        run_compare(
            coverage,
            tmp_path,
            layers_file,
            {"Application": (None, None)},
            {"Application": (10.0, 5.0), "Drivers": (20.0, 10.0)},
        )
        == 0
    )


def test_layer_whose_code_is_removed_passes(coverage, tmp_path, layers_file):
    assert (
        run_compare(
            coverage,
            tmp_path,
            layers_file,
            {"Application": (90.0, 80.0)},
            {"Application": (None, None)},
        )
        == 0
    )


def test_tolerance_can_be_overridden(coverage, tmp_path, layers_file):
    assert (
        run_compare(
            coverage,
            tmp_path,
            layers_file,
            {"Application": (90.0, 80.0)},
            {"Application": (89.0, 80.0)},
            "--max-drop-points",
            "2",
        )
        == 0
    )


def test_comparison_is_written_as_markdown(coverage, tmp_path, layers_file):
    output = tmp_path / "comparison.md"

    run_compare(
        coverage,
        tmp_path,
        layers_file,
        {"Application": (90.0, 80.0)},
        {"Application": (89.0, 80.0)},
        "--output",
        str(output),
    )

    markdown = output.read_text()
    assert "maximum drop 0.5 points" in markdown
    assert "| Application | lines | 90.0 % | 89.0 % | -1.0 | drop |" in markdown
    assert "| Application | branches | 80.0 % | 80.0 % | +0.0 | ok |" in markdown


def test_summary_without_layers_is_an_error(coverage, tmp_path, layers_file, capsys):
    baseline = write_file(tmp_path / "baseline.json", {"files": []})

    exit_status = coverage.main(
        ["--layers", str(layers_file), "compare", str(baseline), str(baseline)]
    )

    assert exit_status == 1
    assert "coverage_by_layer.json" in capsys.readouterr().err


def test_summarize_output_can_be_compared(coverage, tmp_path, layers_file):
    _, output_dir = run_summarize(
        coverage,
        tmp_path,
        layers_file,
        [
            gcovr_file("app/src/main.c", 3, 4, 1, 2),
        ],
    )
    summary = str(output_dir / "coverage_by_layer.json")

    assert coverage.main(["--layers", str(layers_file), "compare", summary, summary]) == 0

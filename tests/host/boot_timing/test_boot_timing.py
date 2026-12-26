# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of tests/system/resources/boot_timing.py."""

import pytest

PERFORMANCE_IN_MIPS = 100
# Milestones of a boot to the application in these tests
MILESTONES = ["b0.z_arm_reset", "mcuboot.z_arm_reset", "app.main", "LED-2=1"]


def write_records(path, records, performance_in_mips=PERFORMANCE_IN_MIPS):
    """Write a record file: (time in us, instructions, name, value) tuples."""
    lines = [f"performance_in_mips {performance_in_mips}"]
    lines += [
        f"{time_us:.3f} {instructions} {name} {value}"
        for time_us, instructions, name, value in records
    ]
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def boot_records():
    """Records of a boot as Renode writes them: several hits of the reset entry before the CPU
    executes, an LED edge of the previous boot, then the milestones."""
    return [
        (0.0, 0, "b0.z_arm_reset", 0),
        (100.0, 0, "b0.z_arm_reset", 0),
        (40_000.0, 4_000_000, "mcuboot.z_arm_reset", 0),
        (150_000.0, 14_000_000, "app.main", 0),
        (156_000.0, 14_500_000, "LED-2", 1),
        (206_000.0, 14_600_000, "LED-2", 0),
    ]


def test_record_file_is_read_with_the_performance_of_the_cpu(boot_timing, tmp_path):
    performance, records = boot_timing.read_records(
        write_records(tmp_path / "boot.txt", boot_records())
    )

    assert performance == PERFORMANCE_IN_MIPS
    assert records[2] == boot_timing.Record(40_000.0, 4_000_000, "mcuboot.z_arm_reset", 0)
    assert len(records) == len(boot_records())


def test_record_file_without_the_performance_line_is_refused(boot_timing, tmp_path):
    path = tmp_path / "boot.txt"
    path.write_text("0.000 0 b0.z_arm_reset 0\n")

    with pytest.raises(ValueError, match="performance_in_mips"):
        boot_timing.read_records(str(path))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("app.main", ("app.main", None)),
        ("LED-2=1", ("LED-2", 1)),
        ("mcuboot.mcuboot_status_change=0x2", ("mcuboot.mcuboot_status_change", 2)),
    ],
)
def test_milestone_names_a_record_and_may_require_its_value(boot_timing, text, expected):
    assert boot_timing.parse_milestone(text) == expected


@pytest.mark.parametrize("text", ["", "=1", "LED-2=", "LED-2=on"])
def test_malformed_milestone_is_refused(boot_timing, text):
    with pytest.raises(ValueError):
        boot_timing.parse_milestone(text)


def test_milestones_are_the_first_matching_records_in_order(boot_timing, tmp_path):
    _, records = boot_timing.read_records(write_records(tmp_path / "boot.txt", boot_records()))

    found = boot_timing.find_milestones(records, MILESTONES)

    assert [record.time_us for record in found] == [0.0, 40_000.0, 150_000.0, 156_000.0]


def test_milestone_before_the_previous_one_is_not_taken(boot_timing, tmp_path):
    records = [
        (0.0, 0, "LED-2", 1),
        (10.0, 1_000, "b0.z_arm_reset", 0),
        (20.0, 2_000, "mcuboot.z_arm_reset", 0),
        (30.0, 3_000, "app.main", 0),
        (40.0, 4_000, "LED-2", 1),
    ]
    _, parsed = boot_timing.read_records(write_records(tmp_path / "boot.txt", records))

    found = boot_timing.find_milestones(parsed, MILESTONES)

    assert found[-1].time_us == 40.0


def test_milestone_with_a_value_skips_the_records_of_other_values(boot_timing, tmp_path):
    records = [
        (0.0, 0, "mcuboot.mcuboot_status_change", 0),
        (10.0, 1_000, "mcuboot.mcuboot_status_change", 1),
        (20.0, 2_000, "mcuboot.mcuboot_status_change", 2),
    ]
    _, parsed = boot_timing.read_records(write_records(tmp_path / "boot.txt", records))

    found = boot_timing.find_milestones(parsed, ["mcuboot.mcuboot_status_change=2"])

    assert found[0].time_us == 20.0


def test_missing_milestone_fails_with_the_previous_one_and_the_recorded_names(
    boot_timing, tmp_path
):
    records = boot_records()[:3]
    _, parsed = boot_timing.read_records(write_records(tmp_path / "boot.txt", records))

    with pytest.raises(
        AssertionError, match="app.main not reached after mcuboot.z_arm_reset"
    ) as error:
        boot_timing.find_milestones(parsed, MILESTONES)

    assert "b0.z_arm_reset mcuboot.z_arm_reset" in str(error.value)


def test_segment_time_is_the_instructions_at_the_hardware_speed_plus_the_waits(
    boot_timing, tmp_path
):
    # 1 ms of virtual time, 64 000 instructions: 0.64 ms executing at 100 MIPS, 0.36 ms of waits;
    # on the hardware 64 000 x 1.5 cycles at 64 MHz = 1.5 ms
    records = [(0.0, 0, "b0.z_arm_reset", 0), (1_000.0, 64_000, "app.main", 0)]
    performance, parsed = boot_timing.read_records(write_records(tmp_path / "boot.txt", records))

    (segment,) = boot_timing.measure_segments(performance, ["b0.z_arm_reset", "app.main"], parsed)

    assert segment.virtual_ms == pytest.approx(1.0)
    assert segment.instructions == 64_000
    assert segment.waits_ms == pytest.approx(0.36)
    assert segment.hardware_ms == pytest.approx(1.86)


def test_waits_are_never_negative(boot_timing, tmp_path):
    records = [(0.0, 0, "b0.z_arm_reset", 0), (100.0, 20_000, "app.main", 0)]
    performance, parsed = boot_timing.read_records(write_records(tmp_path / "boot.txt", records))

    (segment,) = boot_timing.measure_segments(performance, ["b0.z_arm_reset", "app.main"], parsed)

    assert segment.waits_ms == 0.0


def test_reset_between_two_milestones_fails(boot_timing, tmp_path):
    records = [(0.0, 5_000, "b0.z_arm_reset", 0), (100.0, 0, "app.main", 0)]
    performance, parsed = boot_timing.read_records(write_records(tmp_path / "boot.txt", records))

    with pytest.raises(AssertionError, match="reset"):
        boot_timing.measure_segments(performance, ["b0.z_arm_reset", "app.main"], parsed)


def test_estimate_adds_the_lfxo_start_up_once(boot_timing, tmp_path):
    performance, parsed = boot_timing.read_records(
        write_records(tmp_path / "boot.txt", boot_records())
    )
    segments = boot_timing.measure_segments(performance, MILESTONES, parsed)

    estimate = boot_timing.estimate_ms(segments)

    assert estimate == pytest.approx(sum(segment.hardware_ms for segment in segments) + 250.0)


@pytest.mark.parametrize(
    ("estimate", "figure"),
    [(781.0, 1000), (760.0, 950), (800.0, 1000), (0.1, 50)],
)
def test_figure_is_the_estimate_with_the_reserve_rounded_up_to_50_ms(boot_timing, estimate, figure):
    assert boot_timing.proposed_figure_ms(estimate) == figure


def test_report_is_written_and_the_estimate_returned(boot_timing, tmp_path):
    record_file = write_records(tmp_path / "boot.txt", boot_records())
    report_file = tmp_path / "boot.md"

    estimate = boot_timing.boot_time_report(record_file, MILESTONES, str(report_file), "a boot")

    report = report_file.read_text()
    performance, parsed = boot_timing.read_records(record_file)
    expected = boot_timing.estimate_ms(
        boot_timing.measure_segments(performance, MILESTONES, parsed)
    )
    assert estimate == pytest.approx(expected, abs=0.001)
    assert report.startswith("# Boot time: a boot")
    assert "| b0.z_arm_reset → mcuboot.z_arm_reset |" in report
    assert "| app.main → LED-2=1 |" in report
    assert "| Total | 156.000 | 14500000 |" in report
    assert f": {boot_timing.proposed_figure_ms(expected)} ms" in report

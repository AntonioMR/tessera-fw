# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Robot Framework library of the system tests: the boot time of the hardware, estimated from the
milestones of a boot recorded on Renode (renode/boot_timing.py).

The record file starts with the line "performance_in_mips <MIPS>", then holds one record per line,
in the order of the events: "<time_us> <instructions> <name> <value>".

A milestone names a record: "<name>", or "<name>=<value>" when the value must match too, e.g.
"app.main", "mcuboot.mcuboot_status_change=2" or "LED-2=1". The milestones of a boot are found in
order: each is the first record that matches it after the previous milestone. The boot starts at
the first milestone, and each segment goes from a milestone to the next.

Renode executes the instructions at a fixed speed, performance_in_mips, and gives no time to the
flash, the buses or the clocks; while the processor sleeps, the virtual time runs to its next
event. Each segment is estimated for the hardware as:

    hardware time = instructions x CYCLES_PER_INSTRUCTION / CPU_CLOCK_HZ + waits
    waits = virtual time - instructions / performance_in_mips

The waits are the virtual time in which the processor executed nothing: sleeps, timeouts and the
devices modelled with their timing (the secure element, the buses). The boot then adds the start-up
of the low-frequency crystal, LFXO_START_MS, which Renode does not model: MCUboot and the
application wait for it (CONFIG_SYSTEM_CLOCK_WAIT_FOR_STABILITY).

The proposed figure of NFR-05 is the estimate with a reserve of RESERVE_FACTOR, rounded up to a
multiple of FIGURE_STEP_MS.
"""

import math
from dataclasses import dataclass
from pathlib import Path

# Clock of the Cortex-M4 of the nRF52840
CPU_CLOCK_HZ = 64_000_000
# Average cycles per instruction of the boot: the flash wait states and the cache of the nRF52840
# make it higher than 1 (docs/boot_latency.md)
CYCLES_PER_INSTRUCTION = 1.5
# Typical start-up of the 32.768 kHz crystal (nRF52840 product specification, LFXO)
LFXO_START_MS = 250.0
# Reserve of the NFR-05 figure over the estimate, for what it leaves out: the reads of a unit paired
# with its secure element, and the start of BLE, which the application does not do yet
RESERVE_FACTOR = 1.15
# The NFR-05 figure is a multiple of this step
FIGURE_STEP_MS = 50
# First line of a record file
PERFORMANCE_KEY = "performance_in_mips"
# Microseconds per millisecond, and milliseconds per second
MICROSECONDS_PER_MS = 1000.0
MILLISECONDS_PER_SECOND = 1000.0


@dataclass(frozen=True)
class Record:
    """A recorded event: virtual time, instructions executed since the last reset, name, value."""

    time_us: float
    instructions: int
    name: str
    value: int


@dataclass(frozen=True)
class Segment:
    """The part of a boot between two milestones, measured on Renode and estimated for the
    hardware."""

    start: str
    end: str
    virtual_ms: float
    instructions: int
    waits_ms: float
    hardware_ms: float


def read_records(record_file):
    """Return the performance of the CPU in MIPS and the records of a record file."""
    lines = Path(record_file).read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].split()[:1] != [PERFORMANCE_KEY]:
        raise ValueError(f"{record_file}: no {PERFORMANCE_KEY} line at the start")
    performance_in_mips = float(lines[0].split()[1])
    records = []
    for line in lines[1:]:
        fields = line.split()
        if fields:
            records.append(Record(float(fields[0]), int(fields[1]), fields[2], int(fields[3])))
    return performance_in_mips, records


def parse_milestone(text):
    """Return the name of a milestone and the value it requires, or None for any value."""
    name, separator, value = text.partition("=")
    if not name or (separator and not value):
        raise ValueError(f"milestone {text!r}: expected <name> or <name>=<value>")
    return name, int(value, 0) if separator else None


def find_milestones(records, milestones):
    """Return the record of each milestone, found in order (see the module documentation)."""
    found = []
    position = 0
    for milestone in milestones:
        name, value = parse_milestone(milestone)
        for index in range(position, len(records)):
            record = records[index]
            if record.name == name and value in (None, record.value):
                found.append(record)
                position = index + 1
                break
        else:
            after = f" after {milestones[len(found) - 1]}" if found else ""
            names = " ".join(sorted({record.name for record in records})) or "none"
            raise AssertionError(f"milestone {milestone} not reached{after}. Recorded: {names}")
    return found


def hardware_time_ms(instructions, waits_ms):
    """Return the estimated time of the hardware for the instructions and the waits."""
    executing_s = instructions * CYCLES_PER_INSTRUCTION / CPU_CLOCK_HZ
    return executing_s * MILLISECONDS_PER_SECOND + waits_ms


def measure_segments(performance_in_mips, milestones, records):
    """Return the segments between the milestones, found in the records."""
    found = find_milestones(records, milestones)
    segments = []
    for start, end, first, second in zip(
        milestones, milestones[1:], found, found[1:], strict=False
    ):
        instructions = second.instructions - first.instructions
        if instructions < 0:
            raise AssertionError(
                f"the instruction count went back between {start} and {end}: a reset in the boot"
            )
        virtual_ms = (second.time_us - first.time_us) / MICROSECONDS_PER_MS
        executing_ms = instructions / performance_in_mips / MICROSECONDS_PER_MS
        waits_ms = max(0.0, virtual_ms - executing_ms)
        segments.append(
            Segment(
                start,
                end,
                virtual_ms,
                instructions,
                waits_ms,
                hardware_time_ms(instructions, waits_ms),
            )
        )
    return segments


def estimate_ms(segments):
    """Return the estimated boot time of the hardware: the segments and the LFXO start-up."""
    return sum(segment.hardware_ms for segment in segments) + LFXO_START_MS


def proposed_figure_ms(estimate):
    """Return the NFR-05 figure for an estimate: with the reserve, rounded up to the step."""
    return math.ceil(estimate * RESERVE_FACTOR / FIGURE_STEP_MS) * FIGURE_STEP_MS


def format_report(title, performance_in_mips, segments):
    """Return the report of a boot as Markdown: one row per segment, the LFXO and the total."""
    estimate = estimate_ms(segments)
    rows = [
        f"| {segment.start} → {segment.end} | {segment.virtual_ms:.3f} | "
        f"{segment.instructions} | {segment.waits_ms:.3f} | {segment.hardware_ms:.3f} |"
        for segment in segments
    ]
    total_virtual_ms = sum(segment.virtual_ms for segment in segments)
    total_instructions = sum(segment.instructions for segment in segments)
    total_waits_ms = sum(segment.waits_ms for segment in segments)
    return "\n".join(
        [
            f"# Boot time: {title}",
            "",
            f"Hardware estimate: instructions x {CYCLES_PER_INSTRUCTION} cycles at "
            f"{CPU_CLOCK_HZ / 1e6:.0f} MHz, plus the waits (virtual time not spent executing at "
            f"{performance_in_mips:g} MIPS), plus the LFXO start-up (hardware only).",
            "",
            "| Segment | Virtual (ms) | Instructions | Waits (ms) | Hardware estimate (ms) |",
            "|---|---:|---:|---:|---:|",
            *rows,
            f"| LFXO start-up (typical, hardware only) | | | | {LFXO_START_MS:.3f} |",
            f"| Total | {total_virtual_ms:.3f} | {total_instructions} | {total_waits_ms:.3f} | "
            f"{estimate:.3f} |",
            "",
            f"NFR-05 figure for this boot (estimate x {RESERVE_FACTOR}, rounded up to "
            f"{FIGURE_STEP_MS} ms): {proposed_figure_ms(estimate)} ms",
            "",
        ]
    )


def boot_time_report(record_file, milestones, report_file, title):
    """Write the report of the boot recorded in the file (format_report()) and return the
    estimated boot time of the hardware in milliseconds."""
    performance_in_mips, records = read_records(record_file)
    segments = measure_segments(performance_in_mips, list(milestones), records)
    Path(report_file).write_text(
        format_report(title, performance_in_mips, segments), encoding="utf-8"
    )
    return round(estimate_ms(segments), 3)

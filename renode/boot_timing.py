# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Renode monitor commands that record the milestones of a boot: the virtual time and the number of
# executed instructions at the entry of functions of the images, and at the edges of an LED
# (IronPython 2.7). The system tests estimate the boot time of the hardware from them
# (tests/system/resources/boot_timing.py).
#
#   boot_timing_watch "<led>" "<name>"     forget the earlier records, and record the edges of the
#                                          LED under the name from now on, e.g.
#                                          boot_timing_watch "sysbus.gpio0.sys_led" "LED-2"
#   boot_timing_mark "<name>" <address>    record each entry of the CPU at the address under the
#                                          name, from now on, e.g.
#                                          boot_timing_mark "app.main" 0x3a1c4
#   boot_timing_save "<file>"              write the records since boot_timing_watch
#
# The file starts with the line "performance_in_mips <MIPS>", the speed at which Renode executes the
# instructions, then holds one record per line, in the order of the events:
# "<time_us> <instructions> <name> <value>": the virtual time of the machine in microseconds, the
# instructions executed by the CPU since its last reset, the name, and the value: R0 at the entry of
# a function (its first argument), or the new level of the LED, 1 when lit.
#
# A CPU hook acts at the address of an instruction: give the address of a function without its
# Thumb bit. The hooks and the LED handler stay until the machine is removed, across its resets; on
# the same machine, boot_timing_watch only forgets the records and boot_timing_mark adds no second
# hook at an address, so a test may watch again before a reset. Save the records with the machine
# paused. Quote the names and the file, as for board_input.
#
# Loaded with `include @boot_timing.py`. Every function named mc_<name> becomes the monitor command
# <name>.

from System import UInt64

# Records since the last boot_timing_watch: (time_us, instructions, name, value)
boot_timing_records = []
# The machine watched, its LEDs with a handler and its addresses with a hook
boot_timing_watched = {"machine": None, "leds": set(), "addresses": set()}


def boot_timing_record(machine, cpu, name, value):
    """Append a record of the event now: virtual time, executed instructions, name and value."""
    boot_timing_records.append(
        (
            machine.ElapsedVirtualTime.TimeElapsed.TotalMicroseconds,
            cpu.ExecutedInstructions,
            name,
            value,
        )
    )


def boot_timing_machine():
    """Return the current machine, forgetting the LEDs and addresses watched on a previous one."""
    machine = self.Machine
    if boot_timing_watched["machine"] is not machine:
        boot_timing_watched["machine"] = machine
        boot_timing_watched["leds"] = set()
        boot_timing_watched["addresses"] = set()
    return machine


def mc_boot_timing_watch(path, name):
    machine = boot_timing_machine()
    cpu = machine["sysbus.cpu"]
    label = str(name)
    del boot_timing_records[:]
    if (str(path), label) in boot_timing_watched["leds"]:
        return
    boot_timing_watched["leds"].add((str(path), label))

    def on_state_changed(source, state):
        boot_timing_record(machine, cpu, label, 1 if state else 0)

    machine[str(path)].StateChanged += on_state_changed


def mc_boot_timing_mark(name, address):
    machine = boot_timing_machine()
    cpu = machine["sysbus.cpu"]
    label = str(name)
    hook_address = int(str(address), 0)
    if hook_address in boot_timing_watched["addresses"]:
        return
    boot_timing_watched["addresses"].add(hook_address)

    def on_entry(hook_cpu, pc):
        boot_timing_record(machine, cpu, label, cpu.GetRegisterUnsafe(0).RawValue)

    cpu.AddHook(UInt64(hook_address), on_entry)


def mc_boot_timing_save(file_name):
    cpu = self.Machine["sysbus.cpu"]
    with open(str(file_name), "w") as output:
        output.write("performance_in_mips %d\n" % cpu.PerformanceInMips)
        for time_us, instructions, name, value in boot_timing_records:
            output.write("%.3f %d %s %d\n" % (time_us, instructions, name, value))

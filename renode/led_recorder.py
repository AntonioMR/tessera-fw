# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Renode monitor commands that record the edges of an LED with their virtual time (IronPython 2.7).
#
#   led_watch "<led>"            record the edges of the LED from now on, forgetting the earlier
#                                ones, e.g. led_watch "sysbus.gpio0.sys_led"
#   led_save "<led>" "<file>"    write the edges recorded since led_watch, one per line:
#                                "<time_us> <level>", the virtual time of the machine in
#                                microseconds and the new level, 1 when lit
#
# The LED model reports changes only: a write of the level the LED already has is no edge. The time
# is that of the machine, so the edges keep their spacing when the time skips ahead while the
# processor sleeps (Skip The Time While The Badge Sleeps). Save the edges with the machine paused.
# Quote both arguments, as for board_input.
#
# Loaded with `include @led_recorder.py`. Every function named mc_<name> becomes the monitor
# command <name>.

# Recorder of each LED path, for the machine of its last led_watch.
led_recorders = {}


def led_recorder_create(machine, led):
    """Return a recorder of the edges of an LED: its LED and its list of edges."""
    recorder = {"led": led, "edges": []}

    def on_state_changed(source, state):
        time_us = machine.ElapsedVirtualTime.TimeElapsed.TotalMicroseconds
        recorder["edges"].append((time_us, 1 if state else 0))

    led.StateChanged += on_state_changed
    return recorder


def led_recorder_get(path):
    """Return the recorder of an LED of the current machine, created at the first use. Each test
    creates a new machine, whose LED needs a recorder of its own."""
    machine = self.Machine
    led = machine[path]
    recorder = led_recorders.get(path)
    if recorder is None or recorder["led"] is not led:
        recorder = led_recorder_create(machine, led)
        led_recorders[path] = recorder
    return recorder


def mc_led_watch(path):
    led_recorder_get(str(path))["edges"] = []


def mc_led_save(path, file_name):
    recorder = led_recorder_get(str(path))
    with open(str(file_name), "w") as output:
        for time_us, level in recorder["edges"]:
            output.write("%.3f %d\n" % (time_us, level))

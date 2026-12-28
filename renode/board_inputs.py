# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Renode monitor commands for the external inputs of the Tessera board (IronPython 2.7).
#
#   board_input "<input>" "<asserted|released>"   set an input and remember its level
#   board_inputs_restore                          apply the remembered levels again
#
# Quote both arguments: the monitor reads a bare peripheral name (boot_button) as the
# peripheral itself.
#
# On the board these inputs are driven from outside the SoC, so a reset does not change them:
# a button can be held through a reset and the charger keeps its outputs. In Renode a reset of the
# machine releases every Button model, so the reset macro of tessera_platform.resc calls
# board_inputs_restore while the machine is still paused.
#
# Inputs:
#   boot_button                 BOOT microswitch, asserted = pressed
#   user_button                 USER microswitch, asserted = pressed
#   charger_status              BQ25170 CHG_STAT, asserted = charging
#   charger_power_good          BQ25170 CHG_PG, asserted = input power good
#   hardware_version_0..2       HW_VER straps, asserted = reads 1
#   vbus                        USB VBUS (POWER model), asserted = connected
#
# Loaded with `include @board_inputs.py`. Every function named mc_<name> becomes the monitor
# command <name>.

BUTTON_INPUTS = (
    "boot_button",
    "user_button",
    "charger_status",
    "charger_power_good",
    "hardware_version_0",
    "hardware_version_1",
    "hardware_version_2",
)
VBUS_INPUT = "vbus"
POWER_CONTROL_VBUS = 0

LEVELS = {"asserted": True, "released": False}

# Remembered level of each input, per machine name
board_input_levels = {}


def apply_board_input(machine, name, asserted):
    if name == VBUS_INPUT:
        machine["sysbus.power"].ControlWrite(POWER_CONTROL_VBUS, 1 if asserted else 0)
    elif asserted:
        machine["sysbus.gpio0." + name].Press()
    else:
        machine["sysbus.gpio0." + name].Release()


def mc_board_input(name, level):
    name = str(name)
    level = str(level)
    if name not in BUTTON_INPUTS and name != VBUS_INPUT:
        raise Exception("Unknown board input %s, expected one of: %s" %
                        (name, ", ".join(BUTTON_INPUTS + (VBUS_INPUT,))))
    if level not in LEVELS:
        raise Exception("Unknown level %s, expected asserted or released" % level)
    machine = self.Machine
    board_input_levels.setdefault(machine.ToString(), {})[name] = LEVELS[level]
    apply_board_input(machine, name, LEVELS[level])


def mc_board_inputs_restore():
    machine = self.Machine
    for name, asserted in board_input_levels.get(machine.ToString(), {}).items():
        apply_board_input(machine, name, asserted)

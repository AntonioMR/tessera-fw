# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# nRF52840 POWER peripheral model for Renode (Python peripheral, IronPython 2.7).
#
# Renode 1.17 has no POWER model: its NRF_CLOCK model owns the shared POWER/CLOCK page at
# 0x40000000 and ignores the POWER registers. tessera.repl moves the clock model to a free
# address and registers this script on the page. POWER registers are handled here, every other
# offset is forwarded to the clock model.
#
# Modelled:
# - USBREGSTATUS.VBUSDETECT/OUTPUTRDY and the USBDETECTED, USBREMOVED and USBPWRRDY events,
#   driven from the monitor (see the control commands below). As on the SoC, a reset with VBUS
#   connected raises USBDETECTED and USBPWRRDY again: the firmware sees the cable that was
#   already plugged in.
# - The POWER_CLOCK interrupt for those events, pended on the NVIC when enabled in INTENSET.
# - GPREGRET and GPREGRET2, retained across a soft reset as on the SoC, and cleared by a
#   watchdog, pin or power-on reset.
# - RESETREAS: DOG after a reset by the watchdog model (sysbus.watchdog, models/nrf52840_wdt/),
#   RESETPIN after a pin reset, 0 after a power-on reset. The reasons accumulate until the
#   firmware clears them by writing 1.
# - Every other POWER register is plain storage, so the firmware reads back what it wrote. So are
#   the APPROTECT registers of the same page (FORCEPROTECT, DISABLE), which the start-up code of
#   the chip revision 3 writes: the debug access is never locked.
#
# Not modelled: brown-out (POFWARN), sleep events, the SREQ, LOCKUP and OFF reset reasons (a soft
# reset reads 0), System OFF and RAM retention. USBPWRRDY and OUTPUTRDY follow VBUS immediately:
# the USB regulator is not modelled.
#
# Control commands (sysbus.power ControlWrite <command> <value>; ControlRead is not supported,
# the state is visible in the registers):
#   0  VBUS: 1 connected, 0 removed
#   1  The next reset of the machine is a pin reset (value ignored): RESETREAS.RESETPIN, the
#      retained registers cleared, the watchdog stopped
#   2  The next reset of the machine is a power-on reset (value ignored): RESETREAS 0, the
#      retained registers cleared, the watchdog stopped. The RAM is not cleared here: the caller
#      clears it, as the chip loses its content

# NVIC SetPendingIRQ takes the exception number: external interrupt n is exception 16 + n
POWER_CLOCK_EXCEPTION = 16 + 0

INTENSET = 0x304
INTENCLR = 0x308
RESETREAS = 0x400
USBREGSTATUS = 0x438

# Event register offset and its INTEN bit
EVENT_USBDETECTED = 0x11C
EVENT_USBREMOVED = 0x120
EVENT_USBPWRRDY = 0x124
EVENT_INTEN_BITS = {
    0x108: 2,               # POFWARN
    0x114: 5,               # SLEEPENTER
    0x118: 6,               # SLEEPEXIT
    EVENT_USBDETECTED: 7,
    EVENT_USBREMOVED: 8,
    EVENT_USBPWRRDY: 9,
}
POWER_INTEN_MASK = sum(1 << bit for bit in EVENT_INTEN_BITS.values())

POWER_TASKS = (0x078, 0x07C)                       # CONSTLAT, LOWPWR
POWER_STORAGE = (0x428, 0x500, 0x510, 0x51C, 0x520, 0x578, 0x640,
                 0x550, 0x558)                     # APPROTECT.FORCEPROTECT, APPROTECT.DISABLE
POWER_RAM_FIRST = 0x900                            # RAM[0..8].POWER/POWERSET/POWERCLR
POWER_RAM_LAST = 0x98C
RETAINED_REGISTERS = (0x51C, 0x520)                # GPREGRET, GPREGRET2

CONTROL_VBUS = 0
CONTROL_PIN_RESET = 1
CONTROL_POWER_ON_RESET = 2

RESETREAS_RESETPIN = 1 << 0
RESETREAS_DOG = 1 << 1

# Watchdog model, which counts its resets of the machine
WATCHDOG = "sysbus.watchdog"


def is_power_offset(offset):
    return (offset in POWER_TASKS or offset in EVENT_INTEN_BITS or offset in POWER_STORAGE
            or offset in (RESETREAS, USBREGSTATUS) or POWER_RAM_FIRST <= offset <= POWER_RAM_LAST)


def raise_event(offset):
    events[offset] = 1
    if interrupt_enable & (1 << EVENT_INTEN_BITS[offset]):
        nvic.SetPendingIRQ(POWER_CLOCK_EXCEPTION)


def pend_enabled_events():
    for offset, bit in EVENT_INTEN_BITS.items():
        if events[offset] and interrupt_enable & (1 << bit):
            nvic.SetPendingIRQ(POWER_CLOCK_EXCEPTION)
            return


def set_vbus(connected):
    global vbus_connected
    if connected == vbus_connected:
        return
    vbus_connected = connected
    if connected:
        raise_event(EVENT_USBDETECTED)
        raise_event(EVENT_USBPWRRDY)
    else:
        raise_event(EVENT_USBREMOVED)
    self.InfoLog("VBUS %s" % ("connected" if connected else "removed"))


def read(offset):
    if offset == USBREGSTATUS:
        return 0x3 if vbus_connected else 0x0
    if offset in EVENT_INTEN_BITS:
        return events[offset]
    if offset == INTENSET or offset == INTENCLR:
        return (clock.ReadDoubleWord(offset) & ~POWER_INTEN_MASK) | interrupt_enable
    if offset == RESETREAS:
        return reset_reason
    if offset in POWER_TASKS:
        return 0
    if is_power_offset(offset):
        return storage.get(offset, 0)
    return clock.ReadDoubleWord(offset)


def write(offset, value):
    global interrupt_enable, reset_reason
    if offset == RESETREAS:
        # Write 1 to clear
        reset_reason &= ~value
    elif offset in EVENT_INTEN_BITS:
        events[offset] = value & 0x1
    elif offset == INTENSET:
        interrupt_enable |= value & POWER_INTEN_MASK
        clock.WriteDoubleWord(offset, value & ~POWER_INTEN_MASK)
        pend_enabled_events()
    elif offset == INTENCLR:
        interrupt_enable &= ~(value & POWER_INTEN_MASK)
        clock.WriteDoubleWord(offset, value & ~POWER_INTEN_MASK)
    elif offset in POWER_TASKS or offset == USBREGSTATUS:
        # Tasks have no effect; USBREGSTATUS is read-only
        pass
    elif is_power_offset(offset):
        storage[offset] = value
    else:
        clock.WriteDoubleWord(offset, value)


def note_reset_reason():
    # Sets RESETREAS for the reset of the machine under way, and tells whether the retained
    # registers are cleared: by a watchdog, pin or power-on reset, not by a soft reset.
    global reset_reason, watchdog_resets_seen, pending_reset
    clear_retained = False
    watchdog_resets = machine[WATCHDOG].WatchdogResets
    if watchdog_resets != watchdog_resets_seen:
        watchdog_resets_seen = watchdog_resets
        reset_reason |= RESETREAS_DOG
        clear_retained = True
    if pending_reset == CONTROL_PIN_RESET:
        reset_reason |= RESETREAS_RESETPIN
        clear_retained = True
    elif pending_reset == CONTROL_POWER_ON_RESET:
        reset_reason = 0
        clear_retained = True
    pending_reset = None
    return clear_retained


def prepare_reset(command):
    # Control commands 1 and 2: the next reset of the machine is a pin or power-on reset, which
    # also stops the watchdog.
    global pending_reset
    pending_reset = command
    machine[WATCHDOG].PrepareFullReset()


if request.IsInit:
    # Also run on every machine reset. VBUS (an external input), the reset reasons and, after a
    # soft reset, the retained registers keep their value; the rest of the state returns to its
    # reset value.
    machine = self.GetMachine()
    try:
        retained = dict((offset, storage.get(offset, 0)) for offset in RETAINED_REGISTERS)
    except NameError:
        # Creation of the machine: a power-on reset
        retained = {}
        vbus_connected = False
        reset_reason = 0
        watchdog_resets_seen = machine[WATCHDOG].WatchdogResets
        pending_reset = None
    if note_reset_reason():
        retained = {}
    clock = machine["sysbus.clock"]
    nvic = machine["sysbus.nvic"]
    interrupt_enable = 0
    events = dict((offset, 0) for offset in EVENT_INTEN_BITS)
    # The SoC raises USBDETECTED when the cable is already plugged in during a reset, then
    # USBPWRRDY. Renode also resets the machine when the emulation starts.
    if vbus_connected:
        events[EVENT_USBDETECTED] = 1
        events[EVENT_USBPWRRDY] = 1
    storage = retained
elif request.IsUser:
    if request.Offset == CONTROL_VBUS:
        set_vbus(request.Value != 0)
    elif request.Offset in (CONTROL_PIN_RESET, CONTROL_POWER_ON_RESET):
        prepare_reset(request.Offset)
    else:
        self.WarningLog("Unknown control command %d" % request.Offset)
elif request.IsRead:
    request.Value = read(request.Offset)
else:
    write(request.Offset, request.Value)

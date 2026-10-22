# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# nRF52840 NVMC peripheral model for Renode (Python peripheral, IronPython 2.7).
#
# Renode 1.17 maps the flash and UICR as plain memory and has no NVMC model: page erase requests
# are ignored, so flash settings and MCUboot swaps cannot work. This model erases the flash and
# UICR memories when the firmware asks for it.
#
# Modelled:
# - READY and READYNEXT always read 1: writes and erases complete immediately.
# - CONFIG (REN, WEN, EEN). Erase requests are ignored, with a warning, unless CONFIG is EEN.
# - ERASEPAGE (and its ERASEPCR1 alias), ERASEPCR0, ERASEPAGEPARTIAL: erase the 4 KB page that
#   holds the written address. A partial erase completes on its first request.
# - ERASEALL: erases the flash and the UICR. ERASEUICR: erases the UICR.
# - Every other register (ICACHECNF, ERASEPAGEPARTIALCFG, ACL) is plain storage.
#
# Not modelled: flash writes are plain memory writes. They are accepted whatever CONFIG is and
# they can set bits to 1, which the real flash cannot do without an erase. The ACL protection is
# not enforced.

FLASH_SIZE = 0x100000
PAGE_SIZE = 0x1000
UICR_ADDRESS = 0x10001000
UICR_SIZE = 0x1000
ERASED_BYTE = 0xFF

READY = 0x400
READYNEXT = 0x408
CONFIG = 0x504
ERASEPAGE = 0x508
ERASEALL = 0x50C
ERASEPCR0 = 0x510
ERASEUICR = 0x514
ERASEPAGEPARTIAL = 0x518

CONFIG_EEN = 0x2

PAGE_ERASE_REGISTERS = (ERASEPAGE, ERASEPCR0, ERASEPAGEPARTIAL)


def erase_enabled(register_name):
    if storage.get(CONFIG, 0) & 0x3 == CONFIG_EEN:
        return True
    self.WarningLog("%s ignored: CONFIG is not EEN" % register_name)
    return False


def erase_page(address):
    if address >= FLASH_SIZE:
        self.WarningLog("Page erase ignored: 0x%X is outside the flash" % address)
        return
    page = address - address % PAGE_SIZE
    flash.SetRange(page, PAGE_SIZE, ERASED_BYTE)
    self.DebugLog("Erased flash page 0x%05X" % page)


def write(offset, value):
    if offset in PAGE_ERASE_REGISTERS:
        if erase_enabled("Page erase"):
            erase_page(value)
    elif offset == ERASEALL:
        if value & 0x1 and erase_enabled("ERASEALL"):
            flash.SetRange(0, FLASH_SIZE, ERASED_BYTE)
            uicr.SetRange(0, UICR_SIZE, ERASED_BYTE)
            self.InfoLog("Erased the flash and the UICR")
    elif offset == ERASEUICR:
        if value & 0x1 and erase_enabled("ERASEUICR"):
            uicr.SetRange(0, UICR_SIZE, ERASED_BYTE)
            self.InfoLog("Erased the UICR")
    elif offset not in (READY, READYNEXT):
        storage[offset] = value


if request.IsInit:
    machine = self.GetMachine()
    flash = machine["sysbus.flash"]
    uicr = machine["sysbus.uicr"]
    storage = {}
elif request.IsRead:
    if request.Offset in (READY, READYNEXT):
        request.Value = 1
    else:
        request.Value = storage.get(request.Offset, 0)
elif request.IsWrite:
    write(request.Offset, request.Value)

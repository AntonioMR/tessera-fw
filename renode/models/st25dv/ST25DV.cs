//
// Copyright (c) 2026 Antonio Morales
//
// SPDX-License-Identifier: Apache-2.0
//
// ST25DV04KC, ST25DV16KC and ST25DV64KC dynamic NFC tag (datasheet DS13519), I2C side, on the
// TWIM model (../nrf52840_twim/NRF52840_TWIM.cs, included before this file). It behaves as the
// native_sim emulator of the driver (drivers/nfc/st25dv/emulator/), and the device vectors of
// tests/vectors/st25dv/ check both. Behaviour, sources and deviations: README.md next to this
// file.
//
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

using Antmicro.Renode.Core;
using Antmicro.Renode.Exceptions;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals.GPIOPort;
using Antmicro.Renode.Time;

namespace Antmicro.Renode.Peripherals.I2C
{
    public class ST25DV : II2CPeripheralWithAcknowledge, IGPIOReceiver
    {
        // Creates a factory-new tag. variant: ST25DV04KC, ST25DV16KC or ST25DV64KC. gpio and
        // lowPowerDownPin: the GPIO port and pin of the LPD line, read to know whether the pin
        // drives it; without them the line reads low (internal pull-down of the tag).
        public ST25DV(IMachine machine, NRF52840_GPIO gpio = null, int lowPowerDownPin = -1,
            string variant = "ST25DV64KC")
        {
            this.machine = machine;
            this.gpio = gpio;
            this.lowPowerDownPin = lowPowerDownPin;
            GPO = new GPIO();
            SetFactoryState(variant);
            // Powered with the board: the tag boots at once unless the LPD line is driven high
            UpdatePower();
        }

        // Reset of the nRF52840: the tag keeps its supply, its EEPROM and its GPO. The pins of the
        // nRF52840 are released, so the LPD line goes to the level of its pull-down.
        public void Reset()
        {
            EndTransaction();
            UpdatePower();
        }

        // GPO output of the tag (CMOS, active high), to the GPIO input of the board
        public GPIO GPO { get; }

        // A GPIO line connected to the tag changed: the LPD line, at index 0. The level is read
        // from the GPIO port in a scheduled action, at the exact virtual time.
        public void OnGPIO(int number, bool value)
        {
            machine.ScheduleAction(TimeInterval.Empty, _ => UpdatePower());
        }

        // Address byte of a start or repeated start. The tag acknowledges the user memory
        // (E2 = 0) and the system area (E2 = 1) device selects while it is powered by VCC, booted,
        // out of a write cycle and not busy on its RF side.
        public bool AcknowledgesAddress(int address, bool read)
        {
            UpdatePower();
            if(!transactionStarted)
            {
                transactionStarted = true;
                if(transfersToRefuse > 0)
                {
                    transfersToRefuse--;
                    return RefuseAddress("injected refusal");
                }
            }
            if(lowPowerDown)
            {
                return RefuseAddress("low power down");
            }
            if(rfBusy)
            {
                return RefuseAddress("RF busy");
            }
            if(Now < readyAt)
            {
                return RefuseAddress("write cycle or boot");
            }

            systemArea = (address & SystemAreaSelect) != 0;
            return true;
        }

        // Data bytes of a write: the 2-byte address, then data. Returns how many bytes the tag
        // acknowledges: it refuses the first byte it cannot take. The command runs at the stop
        // condition, and only if every byte was acknowledged.
        public int WriteAcknowledged(byte[] data)
        {
            pendingCommand = null;
            if(data.Length < AddressSize)
            {
                // Incomplete address: acknowledged, nothing happens
                return data.Length;
            }

            addressCounter = (ushort)((data[0] << 8) | data[1]);
            var payload = data.Skip(AddressSize).ToArray();
            if(payload.Length == 0)
            {
                return data.Length;
            }

            int accepted;
            if(systemArea)
            {
                accepted = addressCounter == PasswordAddress
                    ? AcceptPasswordCommand(payload)
                    : AcceptStaticRegisterWrite(addressCounter, payload);
            }
            else if(addressCounter >= DynamicRegistersStart)
            {
                accepted = AcceptDynamicRegisterWrite(addressCounter, payload);
            }
            else
            {
                accepted = AcceptUserMemoryWrite(addressCounter, payload);
            }

            if(accepted < payload.Length)
            {
                this.Log(LogLevel.Debug, "Write at 0x{0:X4}: byte {1} not acknowledged",
                    addressCounter, accepted);
                pendingCommand = null;
                RefusedTransfers++;
            }
            return AddressSize + accepted;
        }

        // Write without acknowledgment information (II2CPeripheral)
        public void Write(byte[] data)
        {
            WriteAcknowledged(data);
        }

        // Sequential read from the address counter: bytes until an address that cannot be read,
        // then 0xFF (the tag releases SDA).
        public byte[] Read(int count = 1)
        {
            var result = new byte[count];
            var readable = true;
            for(var index = 0; index < count; index++)
            {
                byte value = UnreadableValue;
                if(readable)
                {
                    readable = TryReadByte(addressCounter, out value);
                }
                result[index] = readable ? value : UnreadableValue;
                addressCounter++;
            }
            return result;
        }

        // Stop condition: the accepted write or command runs, and an EEPROM write starts its
        // write cycle.
        public void FinishTransmission()
        {
            var command = pendingCommand;
            EndTransaction();
            command?.Invoke();
        }

        // An RF reader field appears or disappears. The field powers the tag, also in low power
        // down. FIELD_RISING is reported, and FIELD_FALLING while VCC powers the tag, if GPO1
        // enables FIELD_CHANGE.
        public void SetRfField(bool present)
        {
            UpdatePower();
            if(present == rfField)
            {
                return;
            }
            var vcc = !lowPowerDown;
            ChangePower(lowPowerDown, present);
            if(present)
            {
                ReportRfEvent(Gpo1FieldChangeEnable, InterruptFieldRising);
            }
            else if(vcc)
            {
                ReportRfEvent(Gpo1FieldChangeEnable, InterruptFieldFalling);
            }
        }

        // An RF reader writes one to four 4-byte blocks (Write Single or Multiple Blocks): data in
        // hexadecimal. Returns false when the tag refuses the write: RF disabled, asleep or off,
        // fast transfer mode enabled, blocks across an area border, area protected for RF, or
        // block locked by LOCK_CCFILE. Reports RF_WRITE if GPO1 enables it.
        public bool WriteOverRf(int offset, string data)
        {
            var bytes = ParseHexadecimal(data);
            if(!rfField)
            {
                throw new RecoverableException("No RF field: an RF write needs the field");
            }
            if(offset < 0 || (offset % RfBlockSize) != 0 || bytes.Length == 0
                || (bytes.Length % RfBlockSize) != 0 || bytes.Length > RfWriteMaximum
                || offset + bytes.Length > memorySize)
            {
                throw new RecoverableException(
                    "An RF write is one to four 4-byte blocks of the user memory");
            }
            if(!RfWriteAllowed(offset, bytes.Length))
            {
                this.Log(LogLevel.Info, "RF write at 0x{0:X4} refused", offset);
                return false;
            }
            Array.Copy(bytes, 0, userMemory, offset, bytes.Length);
            ReportRfEvent(Gpo1RfWriteEnable, InterruptRfWrite);
            return true;
        }

        // While busy, the RF interface keeps the I2C side from answering.
        public void SetRfBusy(bool busy)
        {
            rfBusy = busy;
        }

        // The user memory as an RF reader reads it without protection: length bytes from offset,
        // in hexadecimal.
        public string ReadMemory(int offset, int length)
        {
            if(offset < 0 || length < 0 || offset + length > memorySize)
            {
                throw new RecoverableException("Range outside the user memory");
            }
            return string.Join(" ",
                userMemory.Skip(offset).Take(length).Select(x => x.ToString("X2")));
        }

        // Sets the I2C password, 8 bytes in hexadecimal, as a provisioned unit has it.
        public void SetPassword(string data)
        {
            var bytes = ParseHexadecimal(data);
            if(bytes.Length != PasswordSize)
            {
                throw new RecoverableException("The I2C password is 8 bytes");
            }
            password = bytes;
        }

        // Sets a static register (0x00 to 0x23) without access checks or write cycle.
        public void SetStaticRegister(int address, int value)
        {
            if(address < 0 || address >= StaticRegisterCount || value < 0 || value > 0xFF)
            {
                throw new RecoverableException("Static registers are bytes at 0x00 to 0x23");
            }
            staticRegisters[address] = (byte)value;
        }

        // The next count transactions are not acknowledged, as after a bus fault.
        public void RefuseNextTransfers(int count)
        {
            transfersToRefuse = Math.Max(0, count);
        }

        // Statistics, read from the monitor
        public int GpoPulses { get; private set; }
        public int RefusedTransfers { get; private set; }
        public int ProgrammedRows { get; private set; }
        public bool SessionOpen => sessionOpen;
        // Low power down now: the line is read again first, since a pin that only changes its
        // direction sends no GPIO event
        public bool LowPowerDown
        {
            get
            {
                UpdatePower();
                return lowPowerDown;
            }
        }

        public bool RfField => rfField;

        // Sets the factory state of a variant: registers at their datasheet values, user memory
        // and I2C password 0x00, session closed, unpowered until the first power update.
        private void SetFactoryState(string variant)
        {
            byte icReference;
            byte productCode;
            switch(variant)
            {
            case "ST25DV04KC":
                memorySize = 512;
                icReference = 0x50;
                productCode = 0x52;
                break;
            case "ST25DV16KC":
                memorySize = 2048;
                icReference = 0x51;
                productCode = 0x53;
                break;
            case "ST25DV64KC":
                memorySize = 8192;
                icReference = 0x51;
                productCode = 0x53;
                break;
            default:
                throw new ConstructionException(
                    $"Unknown variant {variant}: ST25DV04KC, ST25DV16KC or ST25DV64KC");
            }

            userMemory = new byte[memorySize];
            password = new byte[PasswordSize];
            staticRegisters = new byte[StaticRegisterCount];
            var areaEnd = (byte)(memorySize / AreaGranularity - 1);
            staticRegisters[RegisterGpo1] = 0x11;
            staticRegisters[RegisterGpo2] = 0x0C;
            staticRegisters[RegisterEnergyHarvestingMode] = 0x01;
            staticRegisters[RegisterAreaEnd1] = areaEnd;
            staticRegisters[RegisterAreaEnd2] = areaEnd;
            staticRegisters[RegisterAreaEnd3] = areaEnd;
            staticRegisters[RegisterI2CConfiguration] = 0x1A;
            var blocks = memorySize / RfBlockSize - 1;
            staticRegisters[RegisterMemorySize] = (byte)(blocks & 0xFF);
            staticRegisters[RegisterMemorySize + 1] = (byte)(blocks >> 8);
            staticRegisters[RegisterBlockSize] = RfBlockSize - 1;
            staticRegisters[RegisterIcReference] = icReference;
            Array.Copy(SerialNumber, 0, staticRegisters, RegisterUid, SerialNumber.Length);
            staticRegisters[RegisterUid + 5] = productCode;
            staticRegisters[RegisterUid + 6] = ManufacturerCode;
            staticRegisters[RegisterUid + 7] = AllocationClass;
            staticRegisters[RegisterIcRevision] = IcRevision;

            dynamicRegisters = new byte[DynamicRegisterCount];
            lowPowerDown = true;
            rfField = false;
            sessionOpen = false;
        }

        private TimeInterval Now => machine.ElapsedVirtualTime.TimeElapsed;

        // Refuses an address byte and ends the transaction: no stop condition reaches a device
        // that did not acknowledge its address. Returns false.
        private bool RefuseAddress(string reason)
        {
            this.Log(LogLevel.Debug, "Address not acknowledged: {0}", reason);
            RefusedTransfers++;
            EndTransaction();
            return false;
        }

        // Forgets the transfer in progress.
        private void EndTransaction()
        {
            transactionStarted = false;
            pendingCommand = null;
        }

        // Makes the tag unavailable until delay has elapsed from now.
        private void BusyFor(TimeInterval delay)
        {
            var end = Now + delay;
            if(end > readyAt)
            {
                readyAt = end;
            }
        }

        // Reads the LPD line: high only while the pin is an output driven high.
        private bool LowPowerDownLineHigh()
        {
            if(gpio == null || lowPowerDownPin < 0)
            {
                return false;
            }
            var pin = gpio.Pins[lowPowerDownPin];
            return pin.Direction == NRF52840_GPIO.PinDirection.Output && pin.OutputValue;
        }

        // Follows the LPD line.
        private void UpdatePower()
        {
            ChangePower(LowPowerDownLineHigh(), rfField);
        }

        // Changes the power sources: VCC (LPD low) and the RF field. The tag boots when the first
        // source appears: its dynamic registers are loaded, and after LPD falls it needs its boot
        // time before I2C answers, unless the field had already booted it. The I2C security
        // session needs VCC.
        private void ChangePower(bool newLowPowerDown, bool newRfField)
        {
            var wasPowered = !lowPowerDown || rfField;
            var powered = !newLowPowerDown || newRfField;
            if(!wasPowered && powered)
            {
                LoadDynamicRegisters();
            }
            if(lowPowerDown != newLowPowerDown)
            {
                sessionOpen = false;
                if(!newLowPowerDown && !wasPowered)
                {
                    BusyFor(TimeInterval.FromMicroseconds(BootTimeMaximumMicroseconds));
                }
            }
            lowPowerDown = newLowPowerDown;
            rfField = newRfField;
        }

        // Loads the dynamic registers from their static images, as at boot.
        private void LoadDynamicRegisters()
        {
            Array.Clear(dynamicRegisters, 0, dynamicRegisters.Length);
            SetDynamic(DynamicGpoControl, (byte)(staticRegisters[RegisterGpo1] & Gpo1GpoEnable));
            SetDynamic(DynamicRfManagement,
                (byte)(staticRegisters[RegisterRfManagement] & (RfDisable | RfSleep)));
            if((staticRegisters[RegisterEnergyHarvestingMode] & EnergyHarvestingOnDemand) == 0)
            {
                SetDynamic(DynamicEnergyHarvestingControl,
                    EnergyHarvestingEnable | EnergyHarvestingOn);
            }
        }

        private byte GetDynamic(int address)
        {
            return dynamicRegisters[address - DynamicRegistersStart];
        }

        private void SetDynamic(int address, byte value)
        {
            dynamicRegisters[address - DynamicRegistersStart] = value;
        }

        // Reports an RF event enabled in GPO1: interrupt status, and a pulse on the GPO while
        // GPO_CTRL_Dyn enables it. RF off reports nothing; RF sleep sets the status only.
        private void ReportRfEvent(byte enable, byte status)
        {
            var rfManagement = GetDynamic(DynamicRfManagement);
            if((staticRegisters[RegisterGpo1] & enable) == 0 || (rfManagement & RfOff) != 0)
            {
                return;
            }
            SetDynamic(DynamicInterruptStatus, (byte)(GetDynamic(DynamicInterruptStatus) | status));
            if((rfManagement & RfSleep) == 0 && (GetDynamic(DynamicGpoControl) & GpoEnable) != 0)
            {
                PulseGpo();
            }
        }

        // Emits one pulse on the GPO, of the IT_TIME duration of GPO2:
        // 301 µs - IT_TIME x 37.65 µs (DS13519, GPO2).
        private void PulseGpo()
        {
            GpoPulses++;
            var interruptTime = (staticRegisters[RegisterGpo2] >> 2) & 0x7;
            var duration = PulseDurationBase - interruptTime * PulseDurationStep;
            var pulse = ++pulseGeneration;
            GPO.Set(true);
            machine.ScheduleAction(TimeInterval.FromMicroseconds((ulong)Math.Round(duration)), _ =>
            {
                if(pulse == pulseGeneration)
                {
                    GPO.Set(false);
                }
            });
        }

        // Area (1 to 4) of a user memory address.
        private int AreaOf(int address)
        {
            for(var area = 1; area < 4; area++)
            {
                var end = staticRegisters[RegisterAreaEnd1 + (area - 1) * AreaRegisterStep];
                if(address <= end * AreaGranularity + AreaGranularity - 1)
                {
                    return area;
                }
            }
            return 4;
        }

        // I2C protection bits of an area (bit 0 write, bit 1 read), applied while the session is
        // closed.
        private int AreaProtection(int area)
        {
            if(sessionOpen)
            {
                return 0;
            }
            return (staticRegisters[RegisterI2CSecurity] >> (2 * (area - 1))) & I2CProtectionMask;
        }

        // Area 1 is always readable; other areas need the session if their read protection is set.
        private bool MemoryReadable(int address)
        {
            var area = AreaOf(address);
            return area == 1 || (AreaProtection(area) & I2CReadProtection) == 0;
        }

        // Bytes 0 to 3 (block 0) and 4 to 7 (block 1) can be locked by LOCK_CCFILE.
        private bool BlockLocked(int address)
        {
            var locks = staticRegisters[RegisterLockCapabilityContainer];
            var block = address / RfBlockSize;
            return (block == 0 && (locks & LockBlock0) != 0)
                || (block == 1 && (locks & LockBlock1) != 0);
        }

        private bool MemoryWritable(int address)
        {
            return !BlockLocked(address)
                && (AreaProtection(AreaOf(address)) & I2CWriteProtection) == 0;
        }

        // Reads one byte at the address counter, in the area of the current device select.
        private bool TryReadByte(int address, out byte value)
        {
            value = UnreadableValue;
            if(systemArea)
            {
                if(address < StaticRegisterCount)
                {
                    value = staticRegisters[address];
                    return true;
                }
                if(sessionOpen && address >= PasswordAddress
                    && address < PasswordAddress + PasswordSize)
                {
                    value = password[address - PasswordAddress];
                    return true;
                }
                return false;
            }

            if(address < memorySize)
            {
                if(!MemoryReadable(address))
                {
                    return false;
                }
                value = userMemory[address];
                return true;
            }
            if(address >= DynamicRegistersStart
                && address < DynamicRegistersStart + DynamicRegisterCount)
            {
                value = ReadDynamicRegister(address);
                return true;
            }
            return false;
        }

        // Reads a dynamic register: I2C_SSO_Dyn follows the session, EH_CTRL_Dyn shows FIELD_ON and
        // VCC_ON, IT_STS_Dyn is cleared by its read.
        private byte ReadDynamicRegister(int address)
        {
            var value = GetDynamic(address);
            switch(address)
            {
            case DynamicI2CSecuritySessionStatus:
                value = sessionOpen ? (byte)0x1 : (byte)0x0;
                break;
            case DynamicEnergyHarvestingControl:
                if(rfField)
                {
                    value |= FieldOn;
                }
                if(!lowPowerDown)
                {
                    value |= VccOn;
                }
                break;
            case DynamicInterruptStatus:
                SetDynamic(DynamicInterruptStatus, 0);
                break;
            }
            return value;
        }

        // Password command, after its address: password, validation code, password again.
        // Present opens the session with the right password and closes it otherwise; Write needs
        // the session and changes the password in one write cycle. Copies that differ do
        // nothing. An unknown validation code, or Write without the session, is not
        // acknowledged. Returns the number of acknowledged bytes.
        private int AcceptPasswordCommand(byte[] payload)
        {
            if(payload.Length > PasswordSize)
            {
                var code = payload[PasswordSize];
                if(code != PasswordPresentCode && code != PasswordWriteCode)
                {
                    return PasswordSize;
                }
                if(code == PasswordWriteCode && !sessionOpen)
                {
                    return PasswordSize;
                }
            }
            if(payload.Length > PasswordCommandLength)
            {
                return PasswordCommandLength;
            }
            if(payload.Length < PasswordCommandLength)
            {
                // Incomplete command: acknowledged, ignored at the stop condition
                return payload.Length;
            }

            var given = payload.Take(PasswordSize).ToArray();
            var copy = payload.Skip(PasswordSize + 1).ToArray();
            var write = payload[PasswordSize] == PasswordWriteCode;
            pendingCommand = () =>
            {
                if(!given.SequenceEqual(copy))
                {
                    return;
                }
                if(write)
                {
                    password = given;
                    ProgrammedRows++;
                    BusyFor(TimeInterval.FromMicroseconds(WriteTimeMicroseconds));
                }
                else
                {
                    sessionOpen = given.SequenceEqual(password);
                }
            };
            return payload.Length;
        }

        // Static register write: one byte, with the session, GPO1 to LOCK_CFG only, area ends that
        // follow the programming rules. One write cycle.
        private int AcceptStaticRegisterWrite(int address, byte[] payload)
        {
            if(!sessionOpen || address > RegisterLockConfiguration
                || !AreaEndAccepted(address, payload[0]))
            {
                return 0;
            }
            if(payload.Length > 1)
            {
                return 1;
            }
            var value = payload[0];
            pendingCommand = () =>
            {
                staticRegisters[address] = value;
                ApplyStaticRegister(address, value);
                ProgrammedRows++;
                BusyFor(TimeInterval.FromMicroseconds(WriteTimeMicroseconds));
            };
            return 1;
        }

        // ENDA1 needs ENDA2 and ENDA3 at the end of memory, ENDA2 needs ENDA3 there, and each end
        // must be after the previous one.
        private bool AreaEndAccepted(int address, byte value)
        {
            var lastEnd = (byte)((memorySize - 1) / AreaGranularity);
            var end1 = staticRegisters[RegisterAreaEnd1];
            var end2 = staticRegisters[RegisterAreaEnd2];
            var end3 = staticRegisters[RegisterAreaEnd3];
            switch(address)
            {
            case RegisterAreaEnd1:
                return value <= end2 && end2 == lastEnd && end3 == lastEnd;
            case RegisterAreaEnd2:
                return end1 < value && value <= end3 && end3 == lastEnd;
            case RegisterAreaEnd3:
                return end2 < value && value <= lastEnd;
            default:
                return true;
            }
        }

        // Updates the dynamic image of a static register that has just been written.
        private void ApplyStaticRegister(int address, byte value)
        {
            switch(address)
            {
            case RegisterGpo1:
                SetDynamic(DynamicGpoControl, (byte)(value & Gpo1GpoEnable));
                break;
            case RegisterRfManagement:
                SetDynamic(DynamicRfManagement, (byte)((GetDynamic(DynamicRfManagement) & RfOff)
                    | (value & (RfDisable | RfSleep))));
                break;
            case RegisterEnergyHarvestingMode:
                if((value & EnergyHarvestingOnDemand) == 0)
                {
                    SetDynamic(DynamicEnergyHarvestingControl,
                        EnergyHarvestingEnable | EnergyHarvestingOn);
                }
                break;
            case RegisterFastTransferMode:
                if((value & FastTransferModeAuthorised) == 0)
                {
                    SetDynamic(DynamicMailboxControl, 0);
                }
                break;
            }
        }

        // Dynamic register write: one byte, no session, takes effect at the stop condition with no
        // write cycle. GPO_CTRL_Dyn, EH_CTRL_Dyn and RF_MNGT_Dyn, and MB_CTRL_Dyn when the fast
        // transfer mode is authorised; the others and the mailbox are refused.
        private int AcceptDynamicRegisterWrite(int address, byte[] payload)
        {
            var value = payload[0];
            Action apply;
            switch(address)
            {
            case DynamicGpoControl:
                apply = () => SetDynamic(DynamicGpoControl, (byte)(value & GpoEnable));
                break;
            case DynamicEnergyHarvestingControl:
                apply = () => SetDynamic(DynamicEnergyHarvestingControl,
                    (value & EnergyHarvestingEnable) != 0
                        ? (byte)(EnergyHarvestingEnable | EnergyHarvestingOn) : (byte)0);
                break;
            case DynamicRfManagement:
                apply = () => SetDynamic(DynamicRfManagement,
                    (byte)((GetDynamic(DynamicRfManagement) & RfOff)
                        | (value & (RfDisable | RfSleep))));
                break;
            case DynamicMailboxControl:
                if((staticRegisters[RegisterFastTransferMode] & FastTransferModeAuthorised) == 0)
                {
                    return 0;
                }
                apply = () => SetDynamic(DynamicMailboxControl,
                    (byte)((GetDynamic(DynamicMailboxControl) & ~MailboxEnable)
                        | (value & MailboxEnable)));
                break;
            default:
                return 0;
            }
            if(payload.Length > 1)
            {
                return 1;
            }
            pendingCommand = apply;
            return 1;
        }

        // User memory write: up to 256 bytes, inside the memory and one area, every byte writable,
        // fast transfer mode disabled. The first byte that breaks a rule is not acknowledged. One
        // write cycle per EEPROM row of 16 bytes touched.
        private int AcceptUserMemoryWrite(int start, byte[] payload)
        {
            if((GetDynamic(DynamicMailboxControl) & MailboxEnable) != 0)
            {
                return 0;
            }
            var startArea = start < memorySize ? AreaOf(start) : 0;
            for(var index = 0; index < payload.Length; index++)
            {
                var address = start + index;
                if(index >= SequentialWriteMaximum || address >= memorySize
                    || AreaOf(address) != startArea || !MemoryWritable(address))
                {
                    return index;
                }
            }

            var bytes = payload;
            pendingCommand = () =>
            {
                Array.Copy(bytes, 0, userMemory, start, bytes.Length);
                var end = start + bytes.Length;
                var rows = (end - 1) / RowSize - start / RowSize + 1;
                ProgrammedRows += rows;
                BusyFor(TimeInterval.FromMicroseconds((ulong)rows * WriteTimeMicroseconds));
            };
            return payload.Length;
        }

        // An RF reader may write: RF enabled, fast transfer mode off, one area, no RF protection
        // of the area (the RF user session is not modelled), no locked block.
        private bool RfWriteAllowed(int offset, int length)
        {
            var last = offset + length - 1;
            var area = AreaOf(offset);
            if(GetDynamic(DynamicRfManagement) != 0
                || (GetDynamic(DynamicMailboxControl) & MailboxEnable) != 0
                || area != AreaOf(last))
            {
                return false;
            }
            var protection =
                staticRegisters[RegisterRfArea1Security + (area - 1) * AreaRegisterStep];
            if((protection & RfAreaProtectionMask) != 0)
            {
                return false;
            }
            return !BlockLocked(offset) && !BlockLocked(last);
        }

        // Parses bytes in hexadecimal, separated by spaces or not.
        private static byte[] ParseHexadecimal(string text)
        {
            var digits = new string((text ?? "").Where(c => !char.IsWhiteSpace(c)).ToArray());
            if(digits.Length % 2 != 0)
            {
                throw new RecoverableException($"Not whole bytes in hexadecimal: {text}");
            }
            var bytes = new byte[digits.Length / 2];
            for(var index = 0; index < bytes.Length; index++)
            {
                if(!byte.TryParse(digits.Substring(2 * index, 2), NumberStyles.HexNumber,
                    CultureInfo.InvariantCulture, out bytes[index]))
                {
                    throw new RecoverableException($"Not bytes in hexadecimal: {text}");
                }
            }
            return bytes;
        }

        // Device select bit E2: system configuration area
        private const int SystemAreaSelect = 0x04;
        private const int AddressSize = 2;
        private const byte UnreadableValue = 0xFF;
        private const int RowSize = 16;
        private const int SequentialWriteMaximum = 256;
        private const int RfBlockSize = 4;
        private const int RfWriteMaximum = 16;
        private const int AreaGranularity = 32;
        private const int AreaRegisterStep = 2;
        // tW, maximum write time of one EEPROM row, up to 85 °C
        private const ulong WriteTimeMicroseconds = 5000;
        // tboot_LPD, maximum boot time after LPD goes low
        private const ulong BootTimeMaximumMicroseconds = 600;
        // GPO pulse duration (GPO2 IT_TIME), in microseconds
        private const double PulseDurationBase = 301;
        private const double PulseDurationStep = 37.65;

        private const int PasswordAddress = 0x0900;
        private const int PasswordSize = 8;
        private const int PasswordCommandLength = 2 * PasswordSize + 1;
        private const byte PasswordPresentCode = 0x09;
        private const byte PasswordWriteCode = 0x07;

        // Static registers
        private const int StaticRegisterCount = 0x24;
        private const int RegisterGpo1 = 0x00;
        private const int RegisterGpo2 = 0x01;
        private const int RegisterEnergyHarvestingMode = 0x02;
        private const int RegisterRfManagement = 0x03;
        private const int RegisterRfArea1Security = 0x04;
        private const int RegisterAreaEnd1 = 0x05;
        private const int RegisterAreaEnd2 = 0x07;
        private const int RegisterAreaEnd3 = 0x09;
        private const int RegisterI2CSecurity = 0x0B;
        private const int RegisterLockCapabilityContainer = 0x0C;
        private const int RegisterFastTransferMode = 0x0D;
        private const int RegisterI2CConfiguration = 0x0E;
        private const int RegisterLockConfiguration = 0x0F;
        private const int RegisterMemorySize = 0x14;
        private const int RegisterBlockSize = 0x16;
        private const int RegisterIcReference = 0x17;
        private const int RegisterUid = 0x18;
        private const int RegisterIcRevision = 0x20;

        // Dynamic registers
        private const int DynamicRegistersStart = 0x2000;
        private const int DynamicRegisterCount = 8;
        private const int DynamicGpoControl = 0x2000;
        private const int DynamicEnergyHarvestingControl = 0x2002;
        private const int DynamicRfManagement = 0x2003;
        private const int DynamicI2CSecuritySessionStatus = 0x2004;
        private const int DynamicInterruptStatus = 0x2005;
        private const int DynamicMailboxControl = 0x2006;

        // Register bits
        private const byte Gpo1GpoEnable = 0x01;
        private const byte Gpo1FieldChangeEnable = 0x10;
        private const byte Gpo1RfWriteEnable = 0x80;
        private const byte GpoEnable = 0x01;
        private const byte EnergyHarvestingOnDemand = 0x01;
        private const byte EnergyHarvestingEnable = 0x01;
        private const byte EnergyHarvestingOn = 0x02;
        private const byte FieldOn = 0x04;
        private const byte VccOn = 0x08;
        private const byte RfDisable = 0x01;
        private const byte RfSleep = 0x02;
        private const byte RfOff = 0x04;
        private const byte RfAreaProtectionMask = 0x0C;
        // I2CSS: two bits per area, write protection and read protection
        private const int I2CProtectionMask = 0x3;
        private const int I2CWriteProtection = 0x1;
        private const int I2CReadProtection = 0x2;
        // LOCK_CCFILE: write lock of block 0 (bytes 0 to 3) and of block 1 (bytes 4 to 7)
        private const byte LockBlock0 = 0x01;
        private const byte LockBlock1 = 0x02;
        private const byte FastTransferModeAuthorised = 0x01;
        private const byte MailboxEnable = 0x01;
        private const byte InterruptFieldFalling = 0x08;
        private const byte InterruptFieldRising = 0x10;
        private const byte InterruptRfWrite = 0x80;

        // UID: serial number (bytes 0 to 4, any value), ST manufacturer code, ISO/IEC 15693
        // allocation class; IC revision: any value, the datasheet gives none
        private static readonly byte[] SerialNumber = { 0x10, 0x32, 0x54, 0x76, 0x98 };
        private const byte ManufacturerCode = 0x02;
        private const byte AllocationClass = 0xE0;
        private const byte IcRevision = 0x12;

        private readonly IMachine machine;
        private readonly NRF52840_GPIO gpio;
        private readonly int lowPowerDownPin;

        // EEPROM: kept across resets of the nRF52840
        private int memorySize;
        private byte[] userMemory;
        private byte[] staticRegisters;
        private byte[] password;

        // Volatile state
        private byte[] dynamicRegisters;
        private bool sessionOpen;
        private bool lowPowerDown;
        private bool rfField;
        private bool rfBusy;
        private TimeInterval readyAt;
        private ushort addressCounter;
        private int transfersToRefuse;
        private ulong pulseGeneration;

        // Transfer in progress
        private bool transactionStarted;
        private bool systemArea;
        private Action pendingCommand;
    }
}

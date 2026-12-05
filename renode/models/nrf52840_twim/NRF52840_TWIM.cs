//
// Copyright (c) 2026 Antonio Morales
//
// SPDX-License-Identifier: Apache-2.0
//
// TWIM of the nRF52840: I2C master with EasyDMA, as the Zephyr driver (nrfx_twim) uses it.
// Renode 1.17 models only the legacy TWI (I2C.NRF52840_I2C, without EasyDMA), which that driver
// cannot use. Behaviour, sources and deviations: README.md next to this file.
//
using System;
using System.Collections.Generic;
using System.Linq;

using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Time;

namespace Antmicro.Renode.Peripherals.I2C
{
    // I2C device that answers the acknowledge bits of the bus. Renode's II2CPeripheral cannot
    // refuse a transfer; the TWIM model asks a device that implements this interface instead,
    // and treats any other device as one that acknowledges everything. The TWIM calls the
    // methods at the end of the bus phase they belong to, in virtual time.
    public interface II2CPeripheralWithAcknowledge : II2CPeripheral
    {
        // Address byte of a start or repeated start: the 7-bit address, which tells a device
        // registered at several addresses which one is selected until the next start, and the
        // R/W bit. Returns false to leave the address unacknowledged (NACK).
        bool AcknowledgesAddress(int address, bool read);

        // Data bytes of a write. Returns how many the device acknowledged: when fewer than
        // data.Length, the byte at that index was not acknowledged and the master sends no more.
        int WriteAcknowledged(byte[] data);
    }

    public class NRF52840_TWIM : SimpleContainer<II2CPeripheral>, IDoubleWordPeripheral, IKnownSize,
        IProvidesRegisterCollection<DoubleWordRegisterCollection>
    {
        // Creates the TWIM with its registers at their reset values.
        public NRF52840_TWIM(IMachine machine) : base(machine)
        {
            IRQ = new GPIO();
            transactionDevices = new List<II2CPeripheral>();
            RegistersCollection = new DoubleWordRegisterCollection(this);
            DefineRegisters();
        }

        // Puts the TWIM back to its reset state. A bus phase still scheduled is dropped.
        public override void Reset()
        {
            generation++;
            phaseRunning = false;
            stopRequested = false;
            suspendRequested = false;
            transactionDevices.Clear();
            interruptEnable = 0;
            RegistersCollection.Reset();
            UpdateInterrupt();
        }

        // Reads a register.
        public uint ReadDoubleWord(long offset)
        {
            return RegistersCollection.Read(offset);
        }

        // Writes a register.
        public void WriteDoubleWord(long offset, uint value)
        {
            RegistersCollection.Write(offset, value);
        }

        public DoubleWordRegisterCollection RegistersCollection { get; }

        // Interrupt line, to the NVIC
        public GPIO IRQ { get; }

        public long Size => 0x1000;

        // Defines the registers of the TWIM. The offsets and bits are those of the nRF52840
        // product specification (MDK nrf52840.h and nrf52840_bitfields.h).
        private void DefineRegisters()
        {
            Registers.TaskStartReceive.Define(this)
                .WithFlag(0, FieldMode.Write, name: "TASKS_STARTRX",
                    writeCallback: (_, value) => { if(value) StartReceive(); })
                .WithReservedBits(1, 31);

            Registers.TaskStartTransmit.Define(this)
                .WithFlag(0, FieldMode.Write, name: "TASKS_STARTTX",
                    writeCallback: (_, value) => { if(value) StartTransmit(); })
                .WithReservedBits(1, 31);

            Registers.TaskStop.Define(this)
                .WithFlag(0, FieldMode.Write, name: "TASKS_STOP",
                    writeCallback: (_, value) => { if(value) RequestStop(); })
                .WithReservedBits(1, 31);

            Registers.TaskSuspend.Define(this)
                .WithFlag(0, FieldMode.Write, name: "TASKS_SUSPEND",
                    writeCallback: (_, value) => { if(value) RequestSuspend(); })
                .WithReservedBits(1, 31);

            Registers.TaskResume.Define(this)
                .WithFlag(0, FieldMode.Write, name: "TASKS_RESUME",
                    writeCallback: (_, value) => { if(value) Resume(); })
                .WithReservedBits(1, 31);

            stoppedEvent = DefineEvent(Registers.EventStopped, "EVENTS_STOPPED");
            errorEvent = DefineEvent(Registers.EventError, "EVENTS_ERROR");
            suspendedEvent = DefineEvent(Registers.EventSuspended, "EVENTS_SUSPENDED");
            receiveStartedEvent = DefineEvent(Registers.EventReceiveStarted, "EVENTS_RXSTARTED");
            transmitStartedEvent = DefineEvent(Registers.EventTransmitStarted, "EVENTS_TXSTARTED");
            lastReceiveEvent = DefineEvent(Registers.EventLastReceive, "EVENTS_LASTRX");
            lastTransmitEvent = DefineEvent(Registers.EventLastTransmit, "EVENTS_LASTTX");

            Registers.Shortcuts.Define(this)
                .WithReservedBits(0, 7)
                .WithFlag(7, out lastTransmitStartReceiveShortcut, name: "LASTTX_STARTRX")
                .WithFlag(8, out lastTransmitSuspendShortcut, name: "LASTTX_SUSPEND")
                .WithFlag(9, out lastTransmitStopShortcut, name: "LASTTX_STOP")
                .WithFlag(10, out lastReceiveStartTransmitShortcut, name: "LASTRX_STARTTX")
                .WithFlag(11, out lastReceiveSuspendShortcut, name: "LASTRX_SUSPEND")
                .WithFlag(12, out lastReceiveStopShortcut, name: "LASTRX_STOP")
                .WithReservedBits(13, 19);

            Registers.InterruptEnable.Define(this)
                .WithValueField(0, 32, name: "INTEN",
                    valueProviderCallback: _ => interruptEnable,
                    writeCallback: (_, value) => SetInterruptEnable((uint)value));

            Registers.InterruptEnableSet.Define(this)
                .WithValueField(0, 32, name: "INTENSET",
                    valueProviderCallback: _ => interruptEnable,
                    writeCallback: (_, value) => SetInterruptEnable(interruptEnable | (uint)value));

            Registers.InterruptEnableClear.Define(this)
                .WithValueField(0, 32, name: "INTENCLR",
                    valueProviderCallback: _ => interruptEnable,
                    writeCallback: (_, value) =>
                        SetInterruptEnable(interruptEnable & ~(uint)value));

            Registers.ErrorSource.Define(this)
                .WithFlag(0, out overrunError, ErrorSourceMode, name: "OVERRUN")
                .WithFlag(1, out addressNackError, ErrorSourceMode, name: "ANACK")
                .WithFlag(2, out dataNackError, ErrorSourceMode, name: "DNACK")
                .WithReservedBits(3, 29);

            Registers.Enable.Define(this)
                .WithValueField(0, 4, out enable, name: "ENABLE",
                    writeCallback: (_, value) => { if(value != EnableValue) Abort(); })
                .WithReservedBits(4, 28);

            Registers.PinSelectClock.Define(this, PinDisconnected)
                .WithValueField(0, 32, name: "PSEL.SCL");

            Registers.PinSelectData.Define(this, PinDisconnected)
                .WithValueField(0, 32, name: "PSEL.SDA");

            Registers.Frequency.Define(this, FrequencyResetValue)
                .WithValueField(0, 32, out frequency, name: "FREQUENCY");

            Registers.ReceivePointer.Define(this)
                .WithValueField(0, 32, out receivePointer, name: "RXD.PTR");

            Registers.ReceiveMaximumCount.Define(this)
                .WithValueField(0, 16, out receiveMaximumCount, name: "RXD.MAXCNT")
                .WithReservedBits(16, 16);

            Registers.ReceiveAmount.Define(this)
                .WithValueField(0, 16, out receiveAmount, FieldMode.Read, name: "RXD.AMOUNT")
                .WithReservedBits(16, 16);

            Registers.ReceiveList.Define(this)
                .WithValueField(0, 3, name: "RXD.LIST")
                .WithReservedBits(3, 29);

            Registers.TransmitPointer.Define(this)
                .WithValueField(0, 32, out transmitPointer, name: "TXD.PTR");

            Registers.TransmitMaximumCount.Define(this)
                .WithValueField(0, 16, out transmitMaximumCount, name: "TXD.MAXCNT")
                .WithReservedBits(16, 16);

            Registers.TransmitAmount.Define(this)
                .WithValueField(0, 16, out transmitAmount, FieldMode.Read, name: "TXD.AMOUNT")
                .WithReservedBits(16, 16);

            Registers.TransmitList.Define(this)
                .WithValueField(0, 3, name: "TXD.LIST")
                .WithReservedBits(3, 29);

            Registers.Address.Define(this)
                .WithValueField(0, 7, out address, name: "ADDRESS")
                .WithReservedBits(7, 25);
        }

        // Defines an event register: written 0 by the firmware to clear the event.
        private IFlagRegisterField DefineEvent(Registers register, string name)
        {
            IFlagRegisterField field;
            register.Define(this)
                .WithFlag(0, out field, name: name)
                .WithReservedBits(1, 31)
                .WithWriteCallback((_, __) => UpdateInterrupt());
            return field;
        }

        // Sets the interrupt enable mask, kept to the bits of the events.
        private void SetInterruptEnable(uint value)
        {
            interruptEnable = value & InterruptMask;
            UpdateInterrupt();
        }

        // Raises the interrupt line while an enabled event is set.
        private void UpdateInterrupt()
        {
            var pending = (stoppedEvent.Value && IsInterruptEnabled(InterruptStopped))
                || (errorEvent.Value && IsInterruptEnabled(InterruptError))
                || (suspendedEvent.Value && IsInterruptEnabled(InterruptSuspended))
                || (receiveStartedEvent.Value && IsInterruptEnabled(InterruptReceiveStarted))
                || (transmitStartedEvent.Value && IsInterruptEnabled(InterruptTransmitStarted))
                || (lastReceiveEvent.Value && IsInterruptEnabled(InterruptLastReceive))
                || (lastTransmitEvent.Value && IsInterruptEnabled(InterruptLastTransmit));
            IRQ.Set(pending);
        }

        // Tells whether the interrupt of an event, given by its bit, is enabled.
        private bool IsInterruptEnabled(int bit)
        {
            return (interruptEnable & (1u << bit)) != 0;
        }

        // Sets an event and updates the interrupt line.
        private void RaiseEvent(IFlagRegisterField eventField)
        {
            eventField.Value = true;
            UpdateInterrupt();
        }

        private bool IsEnabled => enable.Value == EnableValue;

        // TASKS_STARTTX: start or repeated start, address with the write bit, then the TXD.MAXCNT
        // bytes at TXD.PTR. With TXD.MAXCNT 0 only the address is sent.
        private void StartTransmit()
        {
            if(!CanStart("STARTTX"))
            {
                return;
            }

            var target = (int)address.Value;
            var pointer = transmitPointer.Value;
            var length = (int)transmitMaximumCount.Value;
            transmitAmount.Value = 0;
            RaiseEvent(transmitStartedEvent);

            RunAddressPhase(target, false, device =>
            {
                if(length == 0)
                {
                    return;
                }

                RunBusPhase(length, () =>
                {
                    var data = machine.GetSystemBus(this).ReadBytes(pointer, length);
                    var acknowledged = WriteToDevice(device, data);
                    this.Log(LogLevel.Debug, "Write to 0x{0:X2}: {1} of {2} bytes acknowledged",
                        target, acknowledged, length);
                    if(acknowledged < length)
                    {
                        // The byte that was not acknowledged was sent too
                        transmitAmount.Value = (ulong)(acknowledged + 1);
                        ReportError(dataNackError);
                        return;
                    }

                    transmitAmount.Value = (ulong)length;
                    RaiseEvent(lastTransmitEvent);
                    ContinueAfterLastByte(lastTransmitStartReceiveShortcut.Value, false,
                        lastTransmitSuspendShortcut.Value, lastTransmitStopShortcut.Value);
                });
            });
        }

        // TASKS_STARTRX: start or repeated start, address with the read bit, then RXD.MAXCNT
        // bytes to RXD.PTR.
        private void StartReceive()
        {
            if(!CanStart("STARTRX"))
            {
                return;
            }

            var target = (int)address.Value;
            var pointer = receivePointer.Value;
            var length = (int)receiveMaximumCount.Value;
            receiveAmount.Value = 0;
            RaiseEvent(receiveStartedEvent);

            RunAddressPhase(target, true, device =>
            {
                if(length == 0)
                {
                    return;
                }

                RunBusPhase(length, () =>
                {
                    var data = ReadFromDevice(device, length);
                    machine.GetSystemBus(this).WriteBytes(data, pointer);
                    this.Log(LogLevel.Debug, "Read from 0x{0:X2}: {1} bytes", target, length);
                    receiveAmount.Value = (ulong)length;
                    RaiseEvent(lastReceiveEvent);
                    ContinueAfterLastByte(false, lastReceiveStartTransmitShortcut.Value,
                        lastReceiveSuspendShortcut.Value, lastReceiveStopShortcut.Value);
                });
            });
        }

        // Tells whether a start task can begin a transfer: the TWIM must be enabled and no bus
        // phase may be running. The name of the task is for the log.
        private bool CanStart(string task)
        {
            if(!IsEnabled)
            {
                this.Log(LogLevel.Warning, "{0} ignored: TWIM not enabled", task);
                return false;
            }
            if(phaseRunning)
            {
                this.Log(LogLevel.Warning, "{0} ignored: a transfer is in progress", task);
                return false;
            }
            return true;
        }

        // Sends the address byte, one byte time, then asks the device at the address whether it
        // acknowledges it. On acknowledgment the device joins the transaction and the action
        // continues the transfer; otherwise ANACK is reported.
        private void RunAddressPhase(int target, bool read, Action<II2CPeripheral> onAcknowledged)
        {
            RunBusPhase(1, () =>
            {
                if(!TryGetByAddress(target, out var device)
                    || !AddressAcknowledged(device, target, read))
                {
                    this.Log(LogLevel.Debug, "Address 0x{0:X2} ({1}) not acknowledged", target,
                        read ? "read" : "write");
                    ReportError(addressNackError);
                    return;
                }

                if(!transactionDevices.Contains(device))
                {
                    transactionDevices.Add(device);
                }
                onAcknowledged(device);
            });
        }

        // Runs an action at the end of a bus phase of byteCount bytes of 9 bits each (8 bits and
        // the acknowledge bit) at the bit rate of FREQUENCY. A STOP or SUSPEND task triggered
        // during the phase takes effect when the phase ends and no next phase has begun.
        private void RunBusPhase(int byteCount, Action action)
        {
            phaseRunning = true;
            var phaseGeneration = generation;
            machine.ScheduleAction(ByteDuration(byteCount), _ =>
            {
                if(phaseGeneration != generation)
                {
                    return;
                }

                phaseRunning = false;
                action();
                if(!phaseRunning)
                {
                    ApplyPendingRequest();
                }
            });
        }

        // After the last byte of a transfer: a pending STOP task wins, then the shortcuts. With
        // none of them the bus is held for a repeated start.
        private void ContinueAfterLastByte(bool startReceive, bool startTransmit, bool suspend,
            bool stop)
        {
            if(stopRequested)
            {
                PerformStop();
            }
            else if(startReceive)
            {
                StartReceive();
            }
            else if(startTransmit)
            {
                StartTransmit();
            }
            else if(suspend)
            {
                PerformSuspend();
            }
            else if(stop)
            {
                PerformStop();
            }
        }

        // Applies a STOP or SUSPEND task that arrived while a bus phase was running.
        private void ApplyPendingRequest()
        {
            if(stopRequested)
            {
                PerformStop();
            }
            else if(suspendRequested)
            {
                PerformSuspend();
            }
        }

        // Reports an address or data NACK: ERRORSRC and EVENTS_ERROR. The bus stays held until
        // the firmware triggers STOP, as on the chip.
        private void ReportError(IFlagRegisterField errorSource)
        {
            errorSource.Value = true;
            RaiseEvent(errorEvent);
        }

        // TASKS_STOP: ends the transaction with a stop condition, at once or at the end of the
        // running bus phase.
        private void RequestStop()
        {
            if(phaseRunning)
            {
                stopRequested = true;
                return;
            }
            PerformStop();
        }

        // Sends the stop condition: every device of the transaction sees the end of it, and
        // EVENTS_STOPPED is raised.
        private void PerformStop()
        {
            stopRequested = false;
            suspendRequested = false;
            foreach(var device in transactionDevices)
            {
                device.FinishTransmission();
            }
            transactionDevices.Clear();
            RaiseEvent(stoppedEvent);
        }

        // TASKS_SUSPEND: holds the bus after the running bus phase.
        private void RequestSuspend()
        {
            if(phaseRunning)
            {
                suspendRequested = true;
                return;
            }
            PerformSuspend();
        }

        // Holds the bus and raises EVENTS_SUSPENDED.
        private void PerformSuspend()
        {
            suspendRequested = false;
            RaiseEvent(suspendedEvent);
        }

        // TASKS_RESUME: the transfers of the model end whole, so a resume only lets the next start
        // or stop task run, which the model allows anyway.
        private void Resume()
        {
            suspendRequested = false;
        }

        // ENABLE set to another value than enabled: the running transfer is abandoned and the
        // devices of the transaction see its end.
        private void Abort()
        {
            if(!phaseRunning && transactionDevices.Count == 0)
            {
                return;
            }

            this.Log(LogLevel.Warning, "TWIM disabled during a transfer");
            generation++;
            phaseRunning = false;
            stopRequested = false;
            suspendRequested = false;
            foreach(var device in transactionDevices)
            {
                device.FinishTransmission();
            }
            transactionDevices.Clear();
        }

        // Asks a device whether it acknowledges the address it is registered at. A device without
        // II2CPeripheralWithAcknowledge always does.
        private static bool AddressAcknowledged(II2CPeripheral device, int address, bool read)
        {
            var acknowledging = device as II2CPeripheralWithAcknowledge;
            return acknowledging == null || acknowledging.AcknowledgesAddress(address, read);
        }

        // Writes data to a device. Returns the number of acknowledged bytes: all of them for a
        // device without II2CPeripheralWithAcknowledge.
        private static int WriteToDevice(II2CPeripheral device, byte[] data)
        {
            var acknowledging = device as II2CPeripheralWithAcknowledge;
            if(acknowledging == null)
            {
                device.Write(data);
                return data.Length;
            }
            return Math.Max(0, Math.Min(data.Length, acknowledging.WriteAcknowledged(data)));
        }

        // Reads length bytes from a device. Bytes the device does not provide read as 0xFF, the
        // level of an idle bus.
        private static byte[] ReadFromDevice(II2CPeripheral device, int length)
        {
            var data = device.Read(length) ?? new byte[0];
            return data.Concat(Enumerable.Repeat(IdleBusByte, Math.Max(0, length - data.Length)))
                .Take(length).ToArray();
        }

        // Time of byteCount bytes of 9 bits at the bit rate of FREQUENCY.
        private TimeInterval ByteDuration(int byteCount)
        {
            var microseconds = byteCount * BitsPerByte * 1e6 / BitRate();
            return TimeInterval.FromMicroseconds((ulong)Math.Ceiling(microseconds));
        }

        // Bit rate of the FREQUENCY value: the documented values, and an estimate for the others.
        private double BitRate()
        {
            var value = (uint)frequency.Value;
            if(DocumentedBitRates.TryGetValue(value, out var bitRate))
            {
                return bitRate;
            }
            if(value == 0)
            {
                this.Log(LogLevel.Warning, "FREQUENCY is 0: timing as 100 kbps");
                return DefaultBitRate;
            }
            // The register is a fraction of 2^32 of the 16 MHz clock
            return value * 16e6 / 4294967296.0;
        }

        private const uint EnableValue = 6;
        private const uint PinDisconnected = 0xFFFFFFFF;
        private const uint FrequencyResetValue = 0x04000000;
        private const int BitsPerByte = 9;
        private const double DefaultBitRate = 100000;
        private const byte IdleBusByte = 0xFF;
        // ERRORSRC bits: read, cleared by writing 1
        private const FieldMode ErrorSourceMode = FieldMode.Read | FieldMode.WriteOneToClear;

        // Interrupt enable bits
        private const int InterruptStopped = 1;
        private const int InterruptError = 9;
        private const int InterruptSuspended = 18;
        private const int InterruptReceiveStarted = 19;
        private const int InterruptTransmitStarted = 20;
        private const int InterruptLastReceive = 23;
        private const int InterruptLastTransmit = 24;
        private const uint InterruptMask = (1u << InterruptStopped) | (1u << InterruptError)
            | (1u << InterruptSuspended) | (1u << InterruptReceiveStarted)
            | (1u << InterruptTransmitStarted) | (1u << InterruptLastReceive)
            | (1u << InterruptLastTransmit);

        // FREQUENCY values of the product specification, and the 390 kbps value that nrfx uses
        // for 400 kbps (erratum 219)
        private static readonly Dictionary<uint, double> DocumentedBitRates =
            new Dictionary<uint, double>
        {
            { 0x01980000, 100000 },
            { 0x04000000, 250000 },
            { 0x06200000, 390000 },
            { 0x06400000, 400000 },
        };

        // Devices that acknowledged their address since the last stop condition
        private readonly List<II2CPeripheral> transactionDevices;

        // Incremented when the TWIM resets or aborts, to drop the bus phases still scheduled
        private ulong generation;
        private bool phaseRunning;
        private bool stopRequested;
        private bool suspendRequested;
        private uint interruptEnable;

        private IFlagRegisterField stoppedEvent;
        private IFlagRegisterField errorEvent;
        private IFlagRegisterField suspendedEvent;
        private IFlagRegisterField receiveStartedEvent;
        private IFlagRegisterField transmitStartedEvent;
        private IFlagRegisterField lastReceiveEvent;
        private IFlagRegisterField lastTransmitEvent;
        private IFlagRegisterField lastTransmitStartReceiveShortcut;
        private IFlagRegisterField lastTransmitSuspendShortcut;
        private IFlagRegisterField lastTransmitStopShortcut;
        private IFlagRegisterField lastReceiveStartTransmitShortcut;
        private IFlagRegisterField lastReceiveSuspendShortcut;
        private IFlagRegisterField lastReceiveStopShortcut;
        private IFlagRegisterField overrunError;
        private IFlagRegisterField addressNackError;
        private IFlagRegisterField dataNackError;
        private IValueRegisterField enable;
        private IValueRegisterField frequency;
        private IValueRegisterField receivePointer;
        private IValueRegisterField receiveMaximumCount;
        private IValueRegisterField receiveAmount;
        private IValueRegisterField transmitPointer;
        private IValueRegisterField transmitMaximumCount;
        private IValueRegisterField transmitAmount;
        private IValueRegisterField address;

        private enum Registers
        {
            TaskStartReceive = 0x000,
            TaskStartTransmit = 0x008,
            TaskStop = 0x014,
            TaskSuspend = 0x01C,
            TaskResume = 0x020,
            EventStopped = 0x104,
            EventError = 0x124,
            EventSuspended = 0x148,
            EventReceiveStarted = 0x14C,
            EventTransmitStarted = 0x150,
            EventLastReceive = 0x15C,
            EventLastTransmit = 0x160,
            Shortcuts = 0x200,
            InterruptEnable = 0x300,
            InterruptEnableSet = 0x304,
            InterruptEnableClear = 0x308,
            ErrorSource = 0x4C4,
            Enable = 0x500,
            PinSelectClock = 0x508,
            PinSelectData = 0x50C,
            Frequency = 0x524,
            ReceivePointer = 0x534,
            ReceiveMaximumCount = 0x538,
            ReceiveAmount = 0x53C,
            ReceiveList = 0x540,
            TransmitPointer = 0x544,
            TransmitMaximumCount = 0x548,
            TransmitAmount = 0x54C,
            TransmitList = 0x550,
            Address = 0x588,
        }
    }
}

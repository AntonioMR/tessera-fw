//
// Copyright (c) 2026 Antonio Morales
//
// SPDX-License-Identifier: Apache-2.0
//
// Watchdog timer (WDT) of the nRF52840. Unlike Renode's NRF52840_Watchdog, it keeps counting
// across a soft reset, with its configuration, as on the chip: only its own reset, or a pin or
// power-on reset announced by the POWER model, stops it. It counts its resets for the POWER
// model, which reports them in RESETREAS.DOG. Behaviour, sources and deviations: README.md next
// to this file.
//
using Antmicro.Renode.Core;
using Antmicro.Renode.Core.Structure.Registers;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals.Bus;
using Antmicro.Renode.Time;

namespace Antmicro.Renode.Peripherals.Timers
{
    public class NRF52840_WDT : IDoubleWordPeripheral, IKnownSize,
        IProvidesRegisterCollection<DoubleWordRegisterCollection>
    {
        // Creates the watchdog stopped, with its registers at their reset values.
        public NRF52840_WDT(IMachine machine)
        {
            this.machine = machine;
            IRQ = new GPIO();
            RegistersCollection = new DoubleWordRegisterCollection(this);
            DefineRegisters();
            StopAndClear();
        }

        // Called on every reset of the machine. A soft reset leaves the watchdog running with its
        // configuration; after a watchdog, pin or power-on reset it is stopped and cleared.
        public void Reset()
        {
            if(fullResetPending)
            {
                fullResetPending = false;
                StopAndClear();
                return;
            }
            UpdateInterrupt();
        }

        // Called by the POWER model: the next reset of the machine is a pin or power-on reset,
        // which stops the watchdog.
        public void PrepareFullReset()
        {
            fullResetPending = true;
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

        // Read from the monitor and by the POWER model: resets of the machine by the watchdog,
        // since the machine was created.
        public int WatchdogResets { get; private set; }

        // Read from the monitor: reloads, each one a write of the reload value to every enabled
        // reload request register, since the machine was created.
        public int Reloads { get; private set; }

        // Read from the monitor: the watchdog counts (RUNSTATUS).
        public bool Running => running;

        public DoubleWordRegisterCollection RegistersCollection { get; }

        // Interrupt line, to the NVIC
        public GPIO IRQ { get; }

        public long Size => 0x1000;

        // Defines the registers of the WDT. The offsets and bits are those of the nRF52840
        // product specification (MDK nrf52840.h and nrf52840_bitfields.h). CRV, RREN and CONFIG
        // keep their value in fields of the model: a write while the watchdog runs is ignored.
        private void DefineRegisters()
        {
            Registers.TaskStart.Define(this)
                .WithFlag(0, FieldMode.Write, name: "TASKS_START",
                    writeCallback: (_, value) => { if(value) Start(); })
                .WithReservedBits(1, 31);

            Registers.EventTimeout.Define(this)
                .WithFlag(0, out timeoutEvent, name: "EVENTS_TIMEOUT",
                    writeCallback: (_, __) => UpdateInterrupt())
                .WithReservedBits(1, 31);

            Registers.InterruptEnableSet.Define(this)
                .WithFlag(0, name: "TIMEOUT",
                    valueProviderCallback: _ => interruptEnabled,
                    writeCallback: (_, value) => { if(value) SetInterruptEnabled(true); })
                .WithReservedBits(1, 31);

            Registers.InterruptEnableClear.Define(this)
                .WithFlag(0, name: "TIMEOUT",
                    valueProviderCallback: _ => interruptEnabled,
                    writeCallback: (_, value) => { if(value) SetInterruptEnabled(false); })
                .WithReservedBits(1, 31);

            Registers.RunStatus.Define(this)
                .WithFlag(0, FieldMode.Read, name: "RUNSTATUS",
                    valueProviderCallback: _ => running)
                .WithReservedBits(1, 31);

            Registers.RequestStatus.Define(this)
                .WithValueField(0, ReloadRequestCount, FieldMode.Read, name: "RR",
                    valueProviderCallback: _ => reloadEnable & ~reloadWritten & ReloadRequestMask)
                .WithReservedBits(ReloadRequestCount, 32 - ReloadRequestCount);

            Registers.CounterReloadValue.Define(this)
                .WithValueField(0, 32, name: "CRV",
                    valueProviderCallback: _ => counterReloadValue,
                    writeCallback: (_, value) => WriteCounterReloadValue((uint)value));

            Registers.ReloadRequestEnable.Define(this)
                .WithValueField(0, ReloadRequestCount, name: "RR",
                    valueProviderCallback: _ => reloadEnable,
                    writeCallback: (_, value) =>
                    {
                        if(WritableWhileStopped("RREN"))
                        {
                            reloadEnable = (uint)value & ReloadRequestMask;
                        }
                    })
                .WithReservedBits(ReloadRequestCount, 32 - ReloadRequestCount);

            Registers.Configuration.Define(this)
                .WithValueField(0, 32, name: "CONFIG",
                    valueProviderCallback: _ => configuration,
                    writeCallback: (_, value) =>
                    {
                        if(WritableWhileStopped("CONFIG"))
                        {
                            configuration = (uint)value & ConfigurationMask;
                        }
                    });

            var reloadRequests = new[]
            {
                Registers.ReloadRequest0, Registers.ReloadRequest1, Registers.ReloadRequest2,
                Registers.ReloadRequest3, Registers.ReloadRequest4, Registers.ReloadRequest5,
                Registers.ReloadRequest6, Registers.ReloadRequest7,
            };
            for(var index = 0; index < reloadRequests.Length; index++)
            {
                var channel = index;
                reloadRequests[index].Define(this)
                    .WithValueField(0, 32, FieldMode.Write, name: "RR",
                        writeCallback: (_, value) => Reload(channel, (uint)value));
            }
        }

        // Tells whether a configuration register may be written: not while the watchdog runs, as
        // on the chip. nrfx writes them again when it takes over a running watchdog after a soft
        // reset, so an ignored write is logged at debug level only.
        private bool WritableWhileStopped(string register)
        {
            if(running)
            {
                this.Log(LogLevel.Debug, "{0} write ignored: the watchdog runs", register);
                return false;
            }
            return true;
        }

        // CRV write: at least 15 cycles, and not while the watchdog runs.
        private void WriteCounterReloadValue(uint value)
        {
            if(!WritableWhileStopped("CRV"))
            {
                return;
            }
            if(value < MinimumCounterReloadValue)
            {
                this.Log(LogLevel.Warning, "CRV 0x{0:X} below the minimum: ignored", value);
                return;
            }
            counterReloadValue = value;
        }

        // INTENSET and INTENCLR: the enable of the TIMEOUT interrupt.
        private void SetInterruptEnabled(bool enabled)
        {
            interruptEnabled = enabled;
            UpdateInterrupt();
        }

        // TASKS_START: the counter starts from CRV. Ignored while the watchdog runs.
        private void Start()
        {
            if(running)
            {
                return;
            }
            running = true;
            reloadWritten = 0;
            this.Log(LogLevel.Info, "Started: CRV 0x{0:X}, RREN 0x{1:X}, CONFIG 0x{2:X}",
                counterReloadValue, reloadEnable, configuration);
            ScheduleTimeout();
        }

        // A write to the reload request register of the channel: the counter restarts from CRV
        // once every enabled register has received the reload value. After the timeout it no
        // longer does: the reset is coming.
        private void Reload(int channel, uint value)
        {
            if(value != ReloadValue || ((reloadEnable >> channel) & 1u) == 0u)
            {
                return;
            }
            reloadWritten |= 1u << channel;
            if(running && !timedOut && (reloadWritten & reloadEnable) == reloadEnable)
            {
                reloadWritten = 0;
                Reloads++;
                ScheduleTimeout();
            }
        }

        // Schedules the timeout, (CRV + 1) cycles of the 32.768 kHz clock from now. A later call,
        // or a stop, cancels it.
        private void ScheduleTimeout()
        {
            var timeoutGeneration = ++generation;
            var microseconds = ((ulong)counterReloadValue + 1UL) * MicrosecondsPerSecond
                / ClockFrequency;
            machine.ScheduleAction(TimeInterval.FromMicroseconds(microseconds), _ =>
            {
                if(timeoutGeneration == generation)
                {
                    Timeout();
                }
            });
        }

        // The counter reached 0: TIMEOUT event, then the reset of the machine, two clock cycles
        // later when the interrupt is enabled, so that its handler runs.
        private void Timeout()
        {
            timedOut = true;
            timeoutEvent.Value = true;
            UpdateInterrupt();
            this.Log(LogLevel.Info, "Timeout");
            if(!interruptEnabled)
            {
                ResetMachine();
                return;
            }
            var resetGeneration = ++generation;
            machine.ScheduleAction(TimeInterval.FromMicroseconds(InterruptGraceMicroseconds), _ =>
            {
                if(resetGeneration == generation)
                {
                    ResetMachine();
                }
            });
        }

        // Watchdog reset: counted for the POWER model, and the watchdog stops with the reset.
        private void ResetMachine()
        {
            WatchdogResets++;
            fullResetPending = true;
            this.Log(LogLevel.Info, "Watchdog reset {0}", WatchdogResets);
            machine.RequestReset();
        }

        // Stops the counter and returns every register to its reset value. A scheduled timeout
        // or reset is dropped.
        private void StopAndClear()
        {
            generation++;
            running = false;
            timedOut = false;
            interruptEnabled = false;
            counterReloadValue = CounterReloadResetValue;
            reloadEnable = ReloadRequestEnableResetValue;
            configuration = ConfigurationResetValue;
            reloadWritten = 0;
            RegistersCollection.Reset();
            UpdateInterrupt();
        }

        // The interrupt line follows the TIMEOUT event and its enable.
        private void UpdateInterrupt()
        {
            IRQ.Set(timeoutEvent.Value && interruptEnabled);
        }

        private readonly IMachine machine;
        private IFlagRegisterField timeoutEvent;
        // Increased by every schedule and stop: a scheduled action of an older generation does
        // nothing.
        private ulong generation;
        private bool fullResetPending;
        private bool running;
        private bool timedOut;
        private bool interruptEnabled;
        private uint counterReloadValue;
        private uint reloadEnable;
        private uint configuration;
        // Enabled reload request registers written with the reload value since the last reload
        private uint reloadWritten;

        private const int ReloadRequestCount = 8;
        private const uint ReloadRequestMask = 0xFF;
        private const ulong ClockFrequency = 32768;
        private const ulong MicrosecondsPerSecond = 1000000;
        // Two cycles of the 32.768 kHz clock: the reset follows the TIMEOUT interrupt this late
        private const ulong InterruptGraceMicroseconds = 62;
        private const uint ReloadValue = 0x6E524635;
        private const uint MinimumCounterReloadValue = 0xF;
        private const uint CounterReloadResetValue = 0xFFFFFFFF;
        private const uint ReloadRequestEnableResetValue = 0x1;
        // SLEEP (bit 0, keep running while the CPU sleeps) set, HALT (bit 3) clear
        private const uint ConfigurationResetValue = 0x1;
        private const uint ConfigurationMask = 0x9;

        private enum Registers
        {
            TaskStart = 0x000,
            EventTimeout = 0x100,
            InterruptEnableSet = 0x304,
            InterruptEnableClear = 0x308,
            RunStatus = 0x400,
            RequestStatus = 0x404,
            CounterReloadValue = 0x504,
            ReloadRequestEnable = 0x508,
            Configuration = 0x50C,
            ReloadRequest0 = 0x600,
            ReloadRequest1 = 0x604,
            ReloadRequest2 = 0x608,
            ReloadRequest3 = 0x60C,
            ReloadRequest4 = 0x610,
            ReloadRequest5 = 0x614,
            ReloadRequest6 = 0x618,
            ReloadRequest7 = 0x61C,
        }
    }
}

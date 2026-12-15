//
// Copyright (c) 2026 Antonio Morales
//
// SPDX-License-Identifier: Apache-2.0
//
// UARTE of the nRF52840: Renode's NRF52840_UART, with the bytes that arrive while the EasyDMA
// receive buffer is full kept in the receive FIFO until the next STARTRX, as on the chip.
// Renode 1.17 writes such a byte past the end of the buffer, and the next STARTRX loses it.
// Behaviour, sources and deviations: README.md next to this file.
//
using Antmicro.Renode.Core;
using Antmicro.Renode.Logging;

namespace Antmicro.Renode.Peripherals.UART
{
    public class NRF52840_UARTE : NRF52840_UART
    {
        // Creates the UART with its registers at their reset values. easyDMA selects the UARTE
        // registers, as for NRF52840_UART.
        public NRF52840_UARTE(IMachine machine, bool easyDMA = false) : base(machine, easyDMA)
        {
            this.easyDMA = easyDMA;
        }

        // Statistics, read from the monitor: bytes that arrived with the receive buffer full and
        // ENDRX already cleared, which Renode's model writes past the buffer. Counted since the
        // machine was created.
        public int BytesKeptBeforeStartRx { get; private set; }

        // Handles the oldest byte of the receive FIFO, when a byte arrives from outside or when
        // STARTRX finds bytes waiting. While the receive buffer is full the byte stays in the
        // FIFO: STARTRX moves it into the next buffer. Otherwise Renode's model handles it.
        protected override void CharWritten()
        {
            if(ReceiveBufferFull())
            {
                if(ReadDoubleWord((long)Registers.EndReceiveEvent) == 0)
                {
                    BytesKeptBeforeStartRx++;
                }
                this.Log(LogLevel.Noisy, "Receive buffer full: byte kept until the next STARTRX");
                return;
            }
            base.CharWritten();
        }

        // Returns true while the enabled UARTE has filled its receive buffer: RXD.AMOUNT has
        // reached a non-zero RXD.MAXCNT. Always false without EasyDMA, which has no buffer.
        private bool ReceiveBufferFull()
        {
            if(!easyDMA || (ReadDoubleWord((long)Registers.Enable) == EnableDisabled))
            {
                return false;
            }
            var maximumCount = ReadDoubleWord((long)Registers.ReceiveMaximumCount);
            return (maximumCount != 0)
                && (ReadDoubleWord((long)Registers.ReceiveAmount) >= maximumCount);
        }

        private readonly bool easyDMA;

        // ENABLE value of a disabled UART
        private const uint EnableDisabled = 0;

        // Registers read by this model; Renode's model defines all of them
        private enum Registers : long
        {
            EndReceiveEvent = 0x110,
            Enable = 0x500,
            ReceiveMaximumCount = 0x538,
            ReceiveAmount = 0x53C,
        }
    }
}

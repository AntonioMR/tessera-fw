//
// Copyright (c) 2026 Antonio Morales
//
// SPDX-License-Identifier: Apache-2.0
//
// STSAFE-A120 secure element (datasheet DS14609, SPL05 profile of AN6053) on its switched supply,
// on the TWIM model (../nrf52840_twim/NRF52840_TWIM.cs, included before this file). A subset of
// the native_sim emulator of the driver (drivers/crypto/stsafe_a120/emulator/): power sequence,
// frames, Echo, Reset, Generate Random, Read, Update and Query of the product data, data
// partition, private key table, command authorization and host key slot. The device vectors of
// tests/vectors/stsafe_a120/ check both. Behaviour, sources and deviations: README.md next to
// this file.
//
using System;
using System.Collections.Generic;
using System.Linq;

using Antmicro.Renode.Core;
using Antmicro.Renode.Exceptions;
using Antmicro.Renode.Logging;
using Antmicro.Renode.Peripherals.GPIOPort;
using Antmicro.Renode.Time;

namespace Antmicro.Renode.Peripherals.I2C
{
    public class STSAFE_A120 : II2CPeripheralWithAcknowledge, IGPIOReceiver
    {
        // Creates a new device on its supply. gpio, supplyControlPin and resetPin: the GPIO port
        // and the pins of the supply switch control (active low) and of RESET, read to know
        // whether the pins drive them; an undriven control switches the supply off (gate pull-up)
        // and an undriven RESET holds the device in reset (pull-down). dischargeMicroseconds: time
        // for VCC to fall to 0.3 V after the supply is switched off.
        public STSAFE_A120(IMachine machine, NRF52840_GPIO gpio = null, int supplyControlPin = -1,
            int resetPin = -1, ulong dischargeMicroseconds = 50000)
        {
            this.machine = machine;
            this.gpio = gpio;
            this.supplyControlPin = supplyControlPin;
            this.resetPin = resetPin;
            this.dischargeTime = TimeInterval.FromMicroseconds(dischargeMicroseconds);
            zones = ZoneSizes.Select(size => new byte[size]).ToArray();
            Array.Copy(CertificateStart, zones[CertificateZone], CertificateStart.Length);
            zoneReadAccess = new byte[ZoneCount];
            zoneUpdateAccess = Enumerable.Range(0, ZoneCount)
                .Select(zone => zone == CertificateZone ? AccessNever : AccessAlways).ToArray();
            zoneReadChangeRight = Enumerable.Range(0, ZoneCount)
                .Select(zone => zone != CertificateZone).ToArray();
            zoneUpdateChangeRight = (bool[])zoneReadChangeRight.Clone();
            response = new byte[0];
            commandFrame = new List<byte>();
            randomState = RandomSeed;
            MaskNumber = DefaultMaskNumber;
            resetLow = true;
            UpdatePower();
        }

        // Reset of the nRF52840: its pins are released, so the supply switches off and RESET is
        // held low by the pulls of the board. The data zones are kept.
        public void Reset()
        {
            commandFrame.Clear();
            UpdatePower();
        }

        // A line connected to the device changed: supply switch control (0) or RESET (1). Both
        // levels are read from the GPIO port in a scheduled action, at the exact virtual time.
        public void OnGPIO(int number, bool value)
        {
            machine.ScheduleAction(TimeInterval.Empty, _ => UpdatePower());
        }

        // Address byte: the device acknowledges it while powered, out of reset, past tI2C_READY,
        // awake, done with the processing of the last command, and, for a read, with a response
        // to return.
        public bool AcknowledgesAddress(int address, bool read)
        {
            UpdatePower();
            var now = Now;
            if(!supplyOn || resetLow || now < readyAt)
            {
                return Refuse("not powered, in reset or before tI2C_READY");
            }
            if(transfersToRefuse > 0)
            {
                transfersToRefuse--;
                return Refuse("injected refusal");
            }
            if(WakesUp(now))
            {
                return Refuse("waking up from standby");
            }
            if(now < processingUntil)
            {
                return Refuse("processing a command");
            }
            if(read && response.Length == 0)
            {
                return Refuse("no response to read");
            }
            lastActivity = now;
            return true;
        }

        // Bytes of a command frame: all acknowledged, processed at the stop condition.
        public int WriteAcknowledged(byte[] data)
        {
            commandFrame.AddRange(data);
            return data.Length;
        }

        // Write without acknowledgment information (II2CPeripheral)
        public void Write(byte[] data)
        {
            WriteAcknowledged(data);
        }

        // Each read returns the response from its first byte; bytes beyond its end are 0x00.
        public byte[] Read(int count = 1)
        {
            return response.Concat(Enumerable.Repeat((byte)0, Math.Max(0, count - response.Length)))
                .Take(count).ToArray();
        }

        // Stop condition: a command frame written in the transfer is processed. A write without
        // data (address only) is no command.
        public void FinishTransmission()
        {
            if(commandFrame.Count > 0)
            {
                Process(commandFrame.ToArray());
                commandFrame.Clear();
            }
            lastActivity = Now;
        }

        // Enables the standby mode (LOW POWER MODE attribute), with the idle bus time to standby,
        // or disables it.
        public void SetStandby(bool enabled, int idleMilliseconds = 50)
        {
            standbyEnabled = enabled;
            idleTimeToStandby = TimeInterval.FromMilliseconds((ulong)Math.Max(0, idleMilliseconds));
            awakeAt = TimeInterval.Empty;
        }

        // The next count transfers are not acknowledged, as after a bus fault.
        public void RefuseNextTransfers(int count)
        {
            transfersToRefuse = Math.Max(0, count);
        }

        // The next response gets a wrong CRC.
        public void CorruptNextResponse()
        {
            corruptNextResponse = true;
        }

        // Mask number in the product data: 0x6000 and above is an STSAFE-A120 for STSELib.
        public int MaskNumber { get; set; }

        // Statistics, read from the monitor
        public int PowerUps { get; private set; }
        public int Commands { get; private set; }
        public int InvalidFrames { get; private set; }
        public int RefusedTransfers { get; private set; }
        public int SupplyOnWithResetReleased { get; private set; }
        public int SupplyOnBeforeDischarge { get; private set; }
        public int SupplyOffWithResetReleased { get; private set; }
        public int ResetReleasedWithoutSupply { get; private set; }
        public int Violations => SupplyOnWithResetReleased + SupplyOnBeforeDischarge
            + SupplyOffWithResetReleased + ResetReleasedWithoutSupply;
        // Supply and RESET now: the lines are read again first, since a pin that only changes
        // its direction sends no GPIO event
        public bool Powered
        {
            get
            {
                UpdatePower();
                return supplyOn;
            }
        }

        public bool InReset
        {
            get
            {
                UpdatePower();
                return resetLow;
            }
        }

        private TimeInterval Now => machine.ElapsedVirtualTime.TimeElapsed;

        // Refuses an address byte and forgets the frame in progress. Returns false.
        private bool Refuse(string reason)
        {
            this.Log(LogLevel.Debug, "Address not acknowledged: {0}", reason);
            RefusedTransfers++;
            commandFrame.Clear();
            return false;
        }

        // Level of a line: the output of its pin, or the pull of the board when the pin is not an
        // output.
        private bool LineHigh(int pin, bool pulledHigh)
        {
            if(gpio == null || pin < 0)
            {
                return pulledHigh;
            }
            var line = gpio.Pins[pin];
            return line.Direction == NRF52840_GPIO.PinDirection.Output
                ? line.OutputValue : pulledHigh;
        }

        // Follows the supply switch control and RESET, and checks the power sequence (DS14609
        // section 7.2). The volatile state starts again each time the device leaves reset.
        private void UpdatePower()
        {
            var newSupplyOn = !LineHigh(supplyControlPin, true);
            var newResetLow = !LineHigh(resetPin, false);
            var now = Now;

            if(newSupplyOn && !supplyOn)
            {
                PowerUps++;
                if(!newResetLow)
                {
                    SupplyOnWithResetReleased++;
                }
                if(now < dischargedAt)
                {
                    SupplyOnBeforeDischarge++;
                }
            }
            if(!newSupplyOn && supplyOn)
            {
                if(!newResetLow)
                {
                    SupplyOffWithResetReleased++;
                }
                dischargedAt = now + dischargeTime;
            }
            if(!newSupplyOn && !newResetLow && (supplyOn || resetLow))
            {
                ResetReleasedWithoutSupply++;
            }
            if(newSupplyOn && !newResetLow && (!supplyOn || resetLow))
            {
                readyAt = now + TimeInterval.FromMilliseconds(ReadyTimeMilliseconds);
                processingUntil = TimeInterval.Empty;
                lastActivity = readyAt;
                awakeAt = TimeInterval.Empty;
                response = new byte[0];
            }
            supplyOn = newSupplyOn;
            resetLow = newResetLow;
        }

        // The device enters standby when the bus has been idle for the idle time, counted from the
        // end of the processing of the last command. The first transfer in standby wakes it up,
        // and it acknowledges nothing until it is awake. Returns true while it is not awake.
        private bool WakesUp(TimeInterval now)
        {
            if(!standbyEnabled)
            {
                return false;
            }
            if(now < awakeAt)
            {
                return true;
            }
            var idleSince = lastActivity > processingUntil ? lastActivity : processingUntil;
            if(now < idleSince + idleTimeToStandby)
            {
                return false;
            }
            awakeAt = now + TimeInterval.FromMicroseconds(WakeTimeMicroseconds);
            lastActivity = awakeAt;
            return true;
        }

        // Processes a command frame: checks it, executes it and prepares the response. The device
        // then acknowledges nothing for the processing time of the command.
        private void Process(byte[] frame)
        {
            Commands++;
            byte command = 0;
            byte extendedCommand = 0;
            byte status;
            var data = new byte[0];
            if(FrameValid(frame))
            {
                status = Handle(frame.Take(frame.Length - CrcSize).ToArray(), out command,
                    out extendedCommand, out data);
            }
            else
            {
                InvalidFrames++;
                status = StatusCommunicationError;
            }
            Respond(status, status == StatusOk ? data : new byte[0]);
            processingUntil = Now + TimeInterval.FromMilliseconds(
                ProcessingTimeMilliseconds(command, extendedCommand));
        }

        // A frame holds a command code and a correct CRC, and is not longer than the longest
        // frame.
        private static bool FrameValid(byte[] frame)
        {
            if(frame.Length < 1 + CrcSize || frame.Length > FrameSizeMaximum + CrcSize)
            {
                return false;
            }
            var crc = Crc(frame, 0, frame.Length - CrcSize);
            return frame[frame.Length - 2] == (byte)(crc >> 8)
                && frame[frame.Length - 1] == (byte)crc;
        }

        // Builds the response frame: status, length of the data and CRC, data, CRC of the status
        // and the data.
        private void Respond(byte status, byte[] data)
        {
            var frame = new byte[ResponseDataOffset + data.Length + CrcSize];
            frame[0] = status;
            frame[1] = (byte)((data.Length + CrcSize) >> 8);
            frame[2] = (byte)(data.Length + CrcSize);
            Array.Copy(data, 0, frame, ResponseDataOffset, data.Length);
            var crc = Crc(new[] { status }.Concat(data).ToArray(), 0, data.Length + 1);
            if(corruptNextResponse)
            {
                corruptNextResponse = false;
                crc = (ushort)~crc;
            }
            frame[frame.Length - 2] = (byte)(crc >> 8);
            frame[frame.Length - 1] = (byte)crc;
            response = frame;
        }

        // Handles a frame with a valid CRC, without its CRC. Protected frames need the host
        // session, which is not modelled: with the host key slot empty, a C-MAC finds no key.
        private byte Handle(byte[] frame, out byte command, out byte extendedCommand,
            out byte[] responseData)
        {
            responseData = new byte[0];
            command = (byte)(frame[0] & CommandMask);
            extendedCommand = 0;
            var headerLength = 1;
            if(command == CommandExtended)
            {
                if(frame.Length < 2)
                {
                    return StatusInconsistentCommandData;
                }
                extendedCommand = frame[1];
                headerLength = 2;
            }
            var protection = frame[0] & ~CommandMask;
            var code = command;
            var extendedCode = extendedCommand;
            if(!Authorizations.Any(record => record.Item1 == code
                && (code != CommandExtended || record.Item2 == extendedCode))
                || (protection != 0 && protection != ProtectionAll))
            {
                return StatusCommandCodeNotSupported;
            }
            var data = frame.Skip(headerLength).ToArray();
            if(protection != 0)
            {
                return data.Length < MacSize ? StatusInconsistentCommandData : StatusKeyNotFound;
            }

            switch(command)
            {
            case CommandEcho:
                responseData = data;
                return StatusOk;
            case CommandReset:
                return data.Length == 0 ? StatusOk : StatusInconsistentCommandData;
            case CommandGenerateRandom:
                return GenerateRandom(data, out responseData);
            case CommandRead:
                return ReadZone(data, out responseData);
            case CommandUpdate:
                return UpdateZone(data);
            case CommandQuery:
                return Query(data, out responseData);
            default:
                // In the command authorization table, not modelled by this model
                return StatusCommandCodeNotSupported;
            }
        }

        // Generate Random: subject 0x00 and a number of bytes, 1 to 255.
        private byte GenerateRandom(byte[] data, out byte[] responseData)
        {
            responseData = new byte[0];
            if(data.Length != 2 || data[1] == 0)
            {
                return StatusInconsistentCommandData;
            }
            if(data[0] != 0x00)
            {
                return StatusCommandCodeNotSupported;
            }
            responseData = Enumerable.Range(0, data[1]).Select(_ => RandomByte()).ToArray();
            return StatusOk;
        }

        // Next byte of a 32-bit xorshift sequence, the one of the emulator.
        private byte RandomByte()
        {
            var state = randomState;
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            randomState = state;
            return (byte)state;
        }

        // Read: option, zone, offset and length, most significant byte first. The option may
        // change the access condition of Read to a stricter one.
        private byte ReadZone(byte[] data, out byte[] responseData)
        {
            responseData = new byte[0];
            if(data.Length != ReadDataLength)
            {
                return StatusInconsistentCommandData;
            }
            var zone = data[1];
            if(zone >= ZoneCount)
            {
                return StatusEntryNotFound;
            }
            var status = CheckAccessChange(data[0], zoneReadAccess[zone],
                zoneReadChangeRight[zone]);
            if(status != StatusOk)
            {
                return status;
            }
            var offset = (data[2] << 8) | data[3];
            var length = (data[4] << 8) | data[5];
            if(length == 0)
            {
                return StatusInconsistentCommandData;
            }
            if(length > FrameSizeMaximum - 1)
            {
                return StatusBufferLengthExceeded;
            }
            if(zoneReadAccess[zone] != AccessAlways)
            {
                return StatusAccessConditionNotSatisfied;
            }
            if(offset + length > zones[zone].Length)
            {
                return StatusBoundaryExceeded;
            }
            responseData = zones[zone].Skip(offset).Take(length).ToArray();
            ApplyAccessChange(data[0], ref zoneReadAccess[zone], ref zoneReadChangeRight[zone]);
            return StatusOk;
        }

        // Update: option, zone, offset, then the bytes, written atomically. Counter zones are
        // written by Decrement only. The option may change the access condition of Update.
        private byte UpdateZone(byte[] data)
        {
            if(data.Length <= UpdateHeaderLength)
            {
                return StatusInconsistentCommandData;
            }
            var zone = data[1];
            if(zone >= ZoneCount)
            {
                return StatusEntryNotFound;
            }
            if(IsCounterZone(zone))
            {
                return StatusWrongZoneType;
            }
            var status = CheckAccessChange(data[0], zoneUpdateAccess[zone],
                zoneUpdateChangeRight[zone]);
            if(status != StatusOk)
            {
                return status;
            }
            var offset = (data[2] << 8) | data[3];
            var length = data.Length - UpdateHeaderLength;
            if(zoneUpdateAccess[zone] != AccessAlways)
            {
                return StatusAccessConditionNotSatisfied;
            }
            if(offset + length > zones[zone].Length)
            {
                return StatusBoundaryExceeded;
            }
            Array.Copy(data, UpdateHeaderLength, zones[zone], offset, length);
            ApplyAccessChange(data[0], ref zoneUpdateAccess[zone], ref zoneUpdateChangeRight[zone]);
            return StatusOk;
        }

        // A change of access condition (bit 4 of the option) needs the change right and a known
        // access condition at least as strict as the current one.
        private static byte CheckAccessChange(byte option, byte access, bool changeRight)
        {
            if((option & OptionChange) == 0)
            {
                return StatusOk;
            }
            if(!changeRight)
            {
                return StatusAccessConditionNotSatisfied;
            }
            var newAccess = option & OptionAccessMask;
            if((newAccess != AccessAlways && newAccess != AccessHost
                && newAccess != AccessAuthenticationAndHost && newAccess != AccessNever)
                || newAccess < access)
            {
                return StatusInconsistentCommandData;
            }
            return StatusOk;
        }

        // Applies the change of access condition after the command; the change right is kept
        // only if it was held and asked for (bit 3 of the option).
        private static void ApplyAccessChange(byte option, ref byte access, ref bool changeRight)
        {
            if((option & OptionChange) != 0)
            {
                access = (byte)(option & OptionAccessMask);
                changeRight = changeRight && (option & OptionChangeRight) != 0;
            }
        }

        // Query: one subject tag.
        private byte Query(byte[] data, out byte[] responseData)
        {
            responseData = new byte[0];
            if(data.Length != 1)
            {
                return data.Length > 0 && data[0] == QuerySymmetricKeyProvisioning
                    ? StatusCommandCodeNotSupported : StatusInconsistentCommandData;
            }
            switch(data[0])
            {
            case QueryProductData:
                responseData = (byte[])ProductData.Clone();
                responseData[MaskNumberOffset] = (byte)(MaskNumber >> 8);
                responseData[MaskNumberOffset + 1] = (byte)MaskNumber;
                return StatusOk;
            case QueryDataPartition:
                responseData = DataPartition();
                return StatusOk;
            case QueryPrivateKeyTable:
                responseData = PrivateKeyTable();
                return StatusOk;
            case QueryCommandAuthorization:
                responseData = CommandAuthorization();
                return StatusOk;
            case QueryHostKeySlot:
                // Empty host key slot: presence, key type and MAC sequence counter all zero
                responseData = new byte[6];
                return StatusOk;
            default:
                return StatusCommandCodeNotSupported;
            }
        }

        // Number of zones, then per zone: index, type (0x00 data, 0x01 counter), access
        // conditions with their change rights, size, and the counter of a counter zone.
        private byte[] DataPartition()
        {
            var records = new List<byte> { ZoneCount };
            for(var zone = 0; zone < ZoneCount; zone++)
            {
                records.Add((byte)zone);
                records.Add(IsCounterZone(zone) ? (byte)0x01 : (byte)0x00);
                records.Add((byte)((zoneReadChangeRight[zone] ? ReadChangeRight : 0)
                    | (zoneUpdateChangeRight[zone] ? UpdateChangeRight : 0)
                    | (zoneReadAccess[zone] << 4) | zoneUpdateAccess[zone]));
                records.Add((byte)(zones[zone].Length >> 8));
                records.Add((byte)zones[zone].Length);
                if(IsCounterZone(zone))
                {
                    records.AddRange(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF });
                }
            }
            return records.ToArray();
        }

        // Number of slots, filler, global usage limit, then per slot: number, presence, two bytes
        // of authorization flags and, for the device key of slot 0, its curve identifier (P-256).
        private static byte[] PrivateKeyTable()
        {
            var table = new List<byte> { (byte)PrivateKeySlots.Length, 0x00, 0xFF, 0xFF };
            foreach(var slot in PrivateKeySlots)
            {
                var present = slot.Item1 == DeviceKeySlot;
                table.Add(slot.Item1);
                table.Add(present ? (byte)1 : (byte)0);
                table.Add(slot.Item2);
                table.Add(slot.Item3);
                if(present)
                {
                    table.Add(0x00);
                    table.Add((byte)NistP256Oid.Length);
                    table.AddRange(NistP256Oid);
                }
            }
            return table.ToArray();
        }

        // No change right, number of records, then per command its code, the extended code of an
        // extended command, its access condition (free) and its host encryption flags (none).
        private static byte[] CommandAuthorization()
        {
            var table = new List<byte> { 0x00, (byte)Authorizations.Length };
            foreach(var record in Authorizations)
            {
                table.Add(record.Item1);
                if(record.Item1 == CommandExtended)
                {
                    table.Add(record.Item2);
                }
                table.Add(AccessFree);
                table.Add(0x00);
            }
            return table.ToArray();
        }

        private static bool IsCounterZone(int zone)
        {
            return zone >= FirstCounterZone && zone < FirstCounterZone + CounterZoneCount;
        }

        // Processing times that STSELib waits for on the STSAFE-A120, as in the emulator.
        private static ulong ProcessingTimeMilliseconds(byte command, byte extendedCommand)
        {
            switch(command)
            {
            case CommandGenerateRandom:
                return 4;
            case CommandRead:
            case CommandGenerateMac:
            case CommandVerifyMac:
            case CommandEncrypt:
            case CommandDecrypt:
                return 23;
            case CommandUpdate:
            case CommandPutAttribute:
                return 22;
            case CommandGenerateKey:
                return 32;
            case CommandQuery:
                return 5;
            case CommandGenerateSignature:
                return 37;
            case CommandExtended:
                switch(extendedCommand)
                {
                case ExtendedWriteHostKeyPlaintext:
                case ExtendedWriteSymmetricKeyPlaintext:
                case ExtendedEraseSymmetricKey:
                    return 22;
                case ExtendedDeriveKeys:
                    return 23;
                default:
                    return 2;
                }
            default:
                return 2;
            }
        }

        // CRC-16/X-25 (polynomial 0x1021 reflected, seed and final XOR 0xFFFF) of length bytes.
        private static ushort Crc(byte[] bytes, int start, int length)
        {
            var crc = 0xFFFF;
            for(var index = start; index < start + length; index++)
            {
                crc ^= bytes[index];
                for(var bit = 0; bit < 8; bit++)
                {
                    crc = (crc & 1) != 0 ? (crc >> 1) ^ CrcPolynomialReflected : crc >> 1;
                }
            }
            return (ushort)(crc ^ 0xFFFF);
        }

        // tI2C_READY, maximum; tWAKE-STDBY, typical
        private const ulong ReadyTimeMilliseconds = 20;
        private const ulong WakeTimeMicroseconds = 60;

        // Frames
        private const int FrameSizeMaximum = 752;
        private const int CrcSize = 2;
        private const int ResponseDataOffset = 3;
        private const int CrcPolynomialReflected = 0x8408;

        // Command codes: low five bits of the first byte; the three high bits ask for the host
        // session (C-MAC, R-MAC, host)
        private const int CommandMask = 0x1F;
        private const int ProtectionAll = 0xE0;
        // C-MAC after the data of a protected command
        private const int MacSize = 4;
        private const byte CommandEcho = 0x00;
        private const byte CommandReset = 0x01;
        private const byte CommandGenerateRandom = 0x02;
        private const byte CommandRead = 0x05;
        private const byte CommandUpdate = 0x06;
        private const byte CommandGenerateMac = 0x09;
        private const byte CommandVerifyMac = 0x0A;
        private const byte CommandPutAttribute = 0x10;
        private const byte CommandGenerateKey = 0x11;
        private const byte CommandQuery = 0x14;
        private const byte CommandGenerateSignature = 0x16;
        private const byte CommandEncrypt = 0x1B;
        private const byte CommandDecrypt = 0x1C;
        private const byte CommandExtended = 0x1F;
        private const byte ExtendedWriteHostKeyPlaintext = 0x07;
        private const byte ExtendedDeriveKeys = 0x10;
        private const byte ExtendedWriteSymmetricKeyPlaintext = 0x17;
        private const byte ExtendedEraseSymmetricKey = 0x19;

        // Query tags
        private const byte QueryProductData = 0x11;
        private const byte QueryDataPartition = 0x12;
        private const byte QueryPrivateKeyTable = 0x14;
        private const byte QueryCommandAuthorization = 0x24;
        private const byte QueryHostKeySlot = 0x47;
        private const byte QuerySymmetricKeyProvisioning = 0x4B;

        // Statuses
        private const byte StatusOk = 0x00;
        private const byte StatusCommunicationError = 0x01;
        private const byte StatusInconsistentCommandData = 0x02;
        private const byte StatusCommandCodeNotSupported = 0x04;
        private const byte StatusBufferLengthExceeded = 0x06;
        private const byte StatusKeyNotFound = 0x0A;
        private const byte StatusEntryNotFound = 0x10;
        private const byte StatusAccessConditionNotSatisfied = 0x11;
        private const byte StatusWrongZoneType = 0x12;
        private const byte StatusBoundaryExceeded = 0x14;

        // Data partition of the SPL05 profile (AN6053 table 4): certificate zone 0, data zones 1
        // to 4, counter zones 5 to 8, data zones 9 to 11
        private const int ZoneCount = 12;
        private const int CertificateZone = 0;
        private const int FirstCounterZone = 5;
        private const int CounterZoneCount = 4;
        private static readonly int[] ZoneSizes =
            { 1000, 1000, 1000, 1000, 1000, 64, 64, 64, 64, 5120, 3072, 2944 };
        private const int ReadDataLength = 6;
        private const int UpdateHeaderLength = 4;

        // Access conditions, option bits of Read and Update, change rights of a partition record
        private const byte AccessAlways = 0;
        private const byte AccessHost = 1;
        private const byte AccessAuthenticationAndHost = 6;
        private const byte AccessNever = 7;
        private const int OptionAccessMask = 0x07;
        private const int OptionChangeRight = 0x08;
        private const int OptionChange = 0x10;
        private const int ReadChangeRight = 0x80;
        private const int UpdateChangeRight = 0x08;
        // Access condition of a command authorization record: free
        private const byte AccessFree = 1;

        // Start of the device certificate in zone 0: an X.509 certificate up to its serial
        // number, the 11 bytes at offset 15 that STSELib reads as the device identifier
        private static readonly byte[] CertificateStart =
        {
            0x30, 0x82, 0x01, 0xF0, 0x30, 0x82, 0x01, 0x96, 0xA0, 0x03, 0x02, 0x01, 0x02,
            0x02, 0x0B, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
        };

        // Product data: the mask identification entry, the mask number in its last two bytes,
        // then a further entry that a host must skip
        private static readonly byte[] ProductData =
            { 0x01, 0x03, 0x00, 0x00, 0x00, 0x02, 0x02, 0x5A, 0xA5 };
        private const int MaskNumberOffset = 3;
        private const int DefaultMaskNumber = 0x6010;

        // Private key slots of the SPL05 profile: number, first and second byte of the
        // authorization flags (change right in bit 7; key establishment in bit 0, signature in
        // bit 2, access condition of key generation in bits 5 and 4: 0 never, 1 free)
        private const byte DeviceKeySlot = 0;
        private static readonly Tuple<byte, byte, byte>[] PrivateKeySlots =
        {
            Tuple.Create((byte)0, (byte)0x00, (byte)0x04),
            Tuple.Create((byte)1, (byte)0x80, (byte)0x14),
            Tuple.Create((byte)2, (byte)0x80, (byte)0x14),
            Tuple.Create((byte)3, (byte)0x80, (byte)0x14),
            Tuple.Create((byte)4, (byte)0x80, (byte)0x14),
            Tuple.Create((byte)255, (byte)0x80, (byte)0x11),
        };
        private static readonly byte[] NistP256Oid =
            { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };

        // Command authorization records of the emulator, free and without encryption (AN6053):
        // command code and extended command code
        private static readonly Tuple<byte, byte>[] Authorizations =
        {
            Tuple.Create(CommandEcho, (byte)0),
            Tuple.Create(CommandReset, (byte)0),
            Tuple.Create(CommandGenerateRandom, (byte)0),
            Tuple.Create(CommandRead, (byte)0),
            Tuple.Create(CommandUpdate, (byte)0),
            Tuple.Create(CommandGenerateMac, (byte)0),
            Tuple.Create(CommandVerifyMac, (byte)0),
            Tuple.Create(CommandPutAttribute, (byte)0),
            Tuple.Create(CommandGenerateKey, (byte)0),
            Tuple.Create(CommandQuery, (byte)0),
            Tuple.Create(CommandGenerateSignature, (byte)0),
            Tuple.Create(CommandEncrypt, (byte)0),
            Tuple.Create(CommandDecrypt, (byte)0),
            Tuple.Create(CommandExtended, ExtendedWriteHostKeyPlaintext),
            Tuple.Create(CommandExtended, ExtendedDeriveKeys),
            Tuple.Create(CommandExtended, ExtendedWriteSymmetricKeyPlaintext),
            Tuple.Create(CommandExtended, ExtendedEraseSymmetricKey),
        };

        // Seed of the random bytes: a fixed sequence
        private const uint RandomSeed = 0x2545F491;

        private readonly IMachine machine;
        private readonly NRF52840_GPIO gpio;
        private readonly int supplyControlPin;
        private readonly int resetPin;
        private readonly TimeInterval dischargeTime;

        // Non-volatile: data zones and their access conditions
        private readonly byte[][] zones;
        private readonly byte[] zoneReadAccess;
        private readonly byte[] zoneUpdateAccess;
        private readonly bool[] zoneReadChangeRight;
        private readonly bool[] zoneUpdateChangeRight;

        // Supply, reset and timing
        private bool supplyOn;
        private bool resetLow;
        private TimeInterval readyAt;
        private TimeInterval dischargedAt;
        private TimeInterval processingUntil;
        private TimeInterval lastActivity;
        private TimeInterval awakeAt;
        private bool standbyEnabled;
        private TimeInterval idleTimeToStandby;

        // Frames
        private readonly List<byte> commandFrame;
        private byte[] response;
        private uint randomState;
        private int transfersToRefuse;
        private bool corruptNextResponse;
    }
}

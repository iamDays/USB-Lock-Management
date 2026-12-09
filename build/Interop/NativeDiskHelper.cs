// Interop/NativeDiskHelper.cs - USB Disk Read-Only IOCTL Kernel Control
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Daysproject.USBLock
{
    // ========================================================================
    // DISK IOCTL HELPER (IMMEDIATE READ-ONLY & HOST DRIVE DETECTION)
    // ========================================================================

    internal static class NativeDiskHelper
    {
        private static readonly IntPtr INVALID_HANDLE = new IntPtr(-1);

        public static int GetVolumeDiskNumber(string rootDir)
        {
            if (string.IsNullOrEmpty(rootDir) || rootDir.Length < 2 || rootDir[1] != ':') return -1;
            string volPath = @"\\.\" + char.ToUpperInvariant(rootDir[0]) + ":";
            IntPtr hVol = NativeWin32.CreateFileW(
                volPath, 0, NativeWin32.FILE_SHARE_READ | NativeWin32.FILE_SHARE_WRITE,
                IntPtr.Zero, NativeWin32.OPEN_EXISTING, 0, IntPtr.Zero);
            if (hVol == INVALID_HANDLE || hVol == IntPtr.Zero) return -1;

            int size = Marshal.SizeOf(typeof(NativeWin32.STORAGE_DEVICE_NUMBER));
            IntPtr outBuf = Marshal.AllocHGlobal(size);
            try
            {
                uint bytesRet;
                if (NativeWin32.DeviceIoControl(hVol, NativeWin32.IOCTL_STORAGE_GET_DEVICE_NUMBER, IntPtr.Zero, 0, outBuf, (uint)size, out bytesRet, IntPtr.Zero))
                {
                    NativeWin32.STORAGE_DEVICE_NUMBER sdn = (NativeWin32.STORAGE_DEVICE_NUMBER)Marshal.PtrToStructure(outBuf, typeof(NativeWin32.STORAGE_DEVICE_NUMBER));
                    return (int)sdn.DeviceNumber;
                }
            }
            catch { }
            finally
            {
                Marshal.FreeHGlobal(outBuf);
                NativeWin32.CloseHandle(hVol);
            }
            return -1;
        }

        public static bool QueryPhysicalDiskBusAndSerial(int diskNum, out byte busType, out string serial)
        {
            busType = 0;
            serial = string.Empty;
            string path = @"\\.\PhysicalDrive" + diskNum;
            IntPtr hDisk = NativeWin32.CreateFileW(
                path, 0, NativeWin32.FILE_SHARE_READ | NativeWin32.FILE_SHARE_WRITE,
                IntPtr.Zero, NativeWin32.OPEN_EXISTING, 0, IntPtr.Zero);
            if (hDisk == INVALID_HANDLE || hDisk == IntPtr.Zero) return false;

            NativeWin32.STORAGE_PROPERTY_QUERY q = new NativeWin32.STORAGE_PROPERTY_QUERY();
            q.PropertyId = 0; // StorageDeviceProperty
            q.QueryType = 0;  // PropertyStandardQuery

            int inSize = Marshal.SizeOf(typeof(NativeWin32.STORAGE_PROPERTY_QUERY));
            IntPtr inBuf = Marshal.AllocHGlobal(inSize);
            IntPtr outBuf = Marshal.AllocHGlobal(1024);
            try
            {
                Marshal.StructureToPtr(q, inBuf, false);
                uint bytesRet;
                if (NativeWin32.DeviceIoControl(hDisk, NativeWin32.IOCTL_STORAGE_QUERY_PROPERTY, inBuf, (uint)inSize, outBuf, 1024, out bytesRet, IntPtr.Zero) && bytesRet >= 32)
                {
                    busType = Marshal.ReadByte(outBuf, 28);
                    int serialOffset = Marshal.ReadInt32(outBuf, 24);
                    if (serialOffset > 0 && serialOffset < (int)bytesRet)
                    {
                        StringBuilder sb = new StringBuilder();
                        for (int i = serialOffset; i < (int)bytesRet; i++)
                        {
                            byte b = Marshal.ReadByte(outBuf, i);
                            if (b == 0) break;
                            if (b >= 32 && b < 127) sb.Append((char)b);
                        }
                        serial = sb.ToString().Trim();
                    }
                    return true;
                }
            }
            catch { }
            finally
            {
                Marshal.FreeHGlobal(inBuf);
                Marshal.FreeHGlobal(outBuf);
                NativeWin32.CloseHandle(hDisk);
            }
            return false;
        }

        public static bool SetPhysicalDiskReadOnly(int diskNum, bool readOnly)
        {
            string path = @"\\.\PhysicalDrive" + diskNum;
            IntPtr hDisk = NativeWin32.CreateFileW(
                path, NativeWin32.GENERIC_READ | NativeWin32.GENERIC_WRITE,
                NativeWin32.FILE_SHARE_READ | NativeWin32.FILE_SHARE_WRITE,
                IntPtr.Zero, NativeWin32.OPEN_EXISTING, 0, IntPtr.Zero);
            if (hDisk == INVALID_HANDLE || hDisk == IntPtr.Zero) return false;

            NativeWin32.SET_DISK_ATTRIBUTES attr = new NativeWin32.SET_DISK_ATTRIBUTES();
            int sz = Marshal.SizeOf(typeof(NativeWin32.SET_DISK_ATTRIBUTES));
            attr.Version = (uint)sz;
            // V16-M4: Volatile Persist=0 when locking Read-Only avoids permanently mutating flash drive GPT/partmgr across unlocks;
            // Persist=1 when clearing Read-Only scrubs any legacy persisted Read-Only bit cleanly.
            attr.Persist = (byte)(readOnly ? 0 : 1);
            attr.AttributesMask = NativeWin32.DISK_ATTRIBUTE_READ_ONLY;
            attr.Attributes = readOnly ? NativeWin32.DISK_ATTRIBUTE_READ_ONLY : 0UL;

            IntPtr inBuf = Marshal.AllocHGlobal(sz);
            try
            {
                Marshal.StructureToPtr(attr, inBuf, false);
                uint bytesRet;
                bool ok = NativeWin32.DeviceIoControl(hDisk, NativeWin32.IOCTL_DISK_SET_DISK_ATTRIBUTES, inBuf, (uint)sz, IntPtr.Zero, 0, out bytesRet, IntPtr.Zero);
                if (!ok && !readOnly)
                {
                    // V17-L4: Removable/superfloppy USB media may reject Persist=1 (ERROR_NOT_SUPPORTED); fall back once to volatile Persist=0
                    attr.Persist = 0;
                    Marshal.StructureToPtr(attr, inBuf, false);
                    ok = NativeWin32.DeviceIoControl(hDisk, NativeWin32.IOCTL_DISK_SET_DISK_ATTRIBUTES, inBuf, (uint)sz, IntPtr.Zero, 0, out bytesRet, IntPtr.Zero);
                }
                uint dummy;
                NativeWin32.DeviceIoControl(hDisk, NativeWin32.IOCTL_DISK_UPDATE_PROPERTIES, IntPtr.Zero, 0, IntPtr.Zero, 0, out dummy, IntPtr.Zero);
                return ok;
            }
            catch { return false; }
            finally
            {
                Marshal.FreeHGlobal(inBuf);
                NativeWin32.CloseHandle(hDisk);
            }
        }

        public static string NormalizeDiskSerialForMatch(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            string s = raw.Trim();
            int amp = s.IndexOf('&');
            if (amp > 0) s = s.Substring(0, amp).Trim();
            return s;
        }

        public static bool IsExactSerialInList(string diskSerial, IEnumerable<string> serialList)
        {
            string normDisk = NormalizeDiskSerialForMatch(diskSerial);
            if (normDisk.Length < 4 || serialList == null) return false;
            foreach (string raw in serialList)
            {
                string normItem = NormalizeDiskSerialForMatch(raw);
                if (normItem.Length < 4) continue;
                if (string.Equals(normItem, normDisk, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        public static void UpdateConnectedUsbDisksReadOnly(bool readOnly, int skipDiskNum, List<string> whitelistedSerials)
        {
            UpdateConnectedUsbDisksReadOnly(readOnly, skipDiskNum, whitelistedSerials, null);
        }

        public static void UpdateConnectedUsbDisksReadOnly(bool readOnly, int skipDiskNum, IEnumerable<string> whitelistedSerials, IEnumerable<string> blacklistedSerials)
        {
            for (int n = 0; n < 64; n++)
            {
                if (n == skipDiskNum) continue;
                byte bus;
                string serial;
                if (!QueryPhysicalDiskBusAndSerial(n, out bus, out serial)) continue;
                if (bus != NativeWin32.BusTypeUsb && bus != NativeWin32.BusTypeSd && bus != NativeWin32.BusTypeMmc) continue;

                bool isBl = IsExactSerialInList(serial, blacklistedSerials);
                if (isBl)
                {
                    SetPhysicalDiskReadOnly(n, true);
                    continue;
                }

                bool isWl = readOnly && IsExactSerialInList(serial, whitelistedSerials);
                SetPhysicalDiskReadOnly(n, isWl ? false : readOnly);
            }
        }
    }
}

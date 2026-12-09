// Engine/FastPnp.cs - In-Memory PnP Graph Node & Fast Win32 PnP Scanner
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace Daysproject.USBLock
{
    // ========================================================================
    // 1. IN-MEMORY PNP GRAPH NODE & FAST SCANNER (~15ms)
    // ========================================================================

    internal sealed class PnpNode
    {
        public uint DevInst;
        public string InstanceId = string.Empty;
        public string FriendlyName = string.Empty;
        public string DeviceDesc = string.Empty;
        public string ClassName = string.Empty;
        public string Service = string.Empty;
        public List<string> HardwareIds = new List<string>();
        public List<string> CompatibleIds = new List<string>();
        public string ParentId = string.Empty;
        public List<string> ChildrenIds = new List<string>();
        public bool Present;
        public bool IsStarted;
        public bool HasProblem;
        public uint ProblemCode;

        public string DisplayName
        {
            get { return !string.IsNullOrEmpty(FriendlyName) ? FriendlyName : (!string.IsNullOrEmpty(DeviceDesc) ? DeviceDesc : InstanceId); }
        }

        public bool IsDisabled
        {
            get { return ProblemCode == NativeWin32.CM_PROB_DISABLED || (HasProblem && !IsStarted); }
        }
    }

    internal static class FastPnp
    {
        private static string ReadStringProp(IntPtr set, ref NativeWin32.SP_DEVINFO_DATA data, uint prop, byte[] buf)
        {
            uint regType;
            uint req;
            byte[] activeBuf = buf;
            if (!NativeWin32.SetupDiGetDeviceRegistryPropertyW(set, ref data, prop, out regType, activeBuf, (uint)activeBuf.Length, out req))
            {
                // V18-L3: Retry once with exact required buffer (capped at 64 KB) on ERROR_INSUFFICIENT_BUFFER (122)
                if (Marshal.GetLastWin32Error() != 122 || req <= (uint)activeBuf.Length || req > 65536U) return string.Empty;
                activeBuf = new byte[req];
                if (!NativeWin32.SetupDiGetDeviceRegistryPropertyW(set, ref data, prop, out regType, activeBuf, (uint)activeBuf.Length, out req))
                {
                    return string.Empty;
                }
            }
            if (req <= 2) return string.Empty;
            int bytes = (int)Math.Min((uint)activeBuf.Length, req);
            string s = Encoding.Unicode.GetString(activeBuf, 0, bytes);
            int nul = s.IndexOf('\0');
            return nul >= 0 ? s.Substring(0, nul) : s;
        }

        private static List<string> ReadMultiSzProp(IntPtr set, ref NativeWin32.SP_DEVINFO_DATA data, uint prop, byte[] buf)
        {
            List<string> list = new List<string>();
            uint regType;
            uint req;
            byte[] activeBuf = buf;
            if (!NativeWin32.SetupDiGetDeviceRegistryPropertyW(set, ref data, prop, out regType, activeBuf, (uint)activeBuf.Length, out req))
            {
                // V18-L3: Retry once with exact required buffer (capped at 64 KB) on ERROR_INSUFFICIENT_BUFFER (122)
                if (Marshal.GetLastWin32Error() != 122 || req <= (uint)activeBuf.Length || req > 65536U) return list;
                activeBuf = new byte[req];
                if (!NativeWin32.SetupDiGetDeviceRegistryPropertyW(set, ref data, prop, out regType, activeBuf, (uint)activeBuf.Length, out req))
                {
                    return list;
                }
            }
            if (req <= 2) return list;
            int bytes = (int)Math.Min((uint)activeBuf.Length, req);
            string all = Encoding.Unicode.GetString(activeBuf, 0, bytes);
            string[] parts = all.Split(new char[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string p in parts)
            {
                if (!string.IsNullOrWhiteSpace(p)) list.Add(p.Trim());
            }
            return list;
        }

        public static Dictionary<string, PnpNode> ScanGraph(bool presentOnly)
        {
            Dictionary<string, PnpNode> map = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
            uint flags = NativeWin32.DIGCF_ALLCLASSES | (presentOnly ? NativeWin32.DIGCF_PRESENT : 0u);
            IntPtr set = NativeWin32.SetupDiGetClassDevsW(IntPtr.Zero, null, IntPtr.Zero, flags);
            if (set == new IntPtr(-1) || set == IntPtr.Zero) return map;

            try
            {
                NativeWin32.SP_DEVINFO_DATA data = new NativeWin32.SP_DEVINFO_DATA();
                data.cbSize = (uint)Marshal.SizeOf(typeof(NativeWin32.SP_DEVINFO_DATA));
                StringBuilder idBuf = new StringBuilder(512);
                byte[] propBuf = new byte[2048];

                for (uint i = 0; NativeWin32.SetupDiEnumDeviceInfo(set, i, ref data); i++)
                {
                    idBuf.Length = 0;
                    if (NativeWin32.CM_Get_Device_IDW(data.DevInst, idBuf, idBuf.Capacity, 0) != 0) continue;
                    string instId = idBuf.ToString();
                    if (string.IsNullOrEmpty(instId)) continue;

                    PnpNode node = new PnpNode();
                    node.DevInst = data.DevInst;
                    node.InstanceId = instId;
                    node.ClassName = ReadStringProp(set, ref data, NativeWin32.SPDRP_CLASS, propBuf);
                    node.FriendlyName = ReadStringProp(set, ref data, NativeWin32.SPDRP_FRIENDLYNAME, propBuf);
                    node.DeviceDesc = ReadStringProp(set, ref data, NativeWin32.SPDRP_DEVICEDESC, propBuf);
                    node.Service = ReadStringProp(set, ref data, NativeWin32.SPDRP_SERVICE, propBuf);
                    node.HardwareIds = ReadMultiSzProp(set, ref data, NativeWin32.SPDRP_HARDWAREID, propBuf);
                    node.CompatibleIds = ReadMultiSzProp(set, ref data, NativeWin32.SPDRP_COMPATIBLEIDS, propBuf);

                    uint status, problem;
                    if (NativeWin32.CM_Get_DevNode_Status(out status, out problem, data.DevInst, 0) == 0)
                    {
                        node.Present = true;
                        node.IsStarted = (status & NativeWin32.DN_STARTED) != 0;
                        node.HasProblem = (status & NativeWin32.DN_HAS_PROBLEM) != 0;
                        node.ProblemCode = problem;
                    }

                    uint parentInst;
                    if (NativeWin32.CM_Get_Parent(out parentInst, data.DevInst, 0) == 0)
                    {
                        idBuf.Length = 0;
                        if (NativeWin32.CM_Get_Device_IDW(parentInst, idBuf, idBuf.Capacity, 0) == 0)
                        {
                            string pid = idBuf.ToString();
                            if (!string.Equals(pid, @"HTREE\ROOT\0", StringComparison.OrdinalIgnoreCase))
                            {
                                node.ParentId = pid;
                            }
                        }
                    }

                    map[instId] = node;
                }

                foreach (PnpNode n in map.Values)
                {
                    if (!string.IsNullOrEmpty(n.ParentId))
                    {
                        PnpNode pNode;
                        if (map.TryGetValue(n.ParentId, out pNode))
                        {
                            pNode.ChildrenIds.Add(n.InstanceId);
                        }
                    }
                }
            }
            finally
            {
                NativeWin32.SetupDiDestroyDeviceInfoList(set);
            }

            return map;
        }

        public static bool SetDeviceState(string instanceId, bool enable)
        {
            if (string.IsNullOrWhiteSpace(instanceId)) return false;
            IntPtr set = NativeWin32.SetupDiCreateDeviceInfoList(IntPtr.Zero, IntPtr.Zero);
            if (set == new IntPtr(-1) || set == IntPtr.Zero) return false;

            try
            {
                NativeWin32.SP_DEVINFO_DATA data = new NativeWin32.SP_DEVINFO_DATA();
                data.cbSize = (uint)Marshal.SizeOf(typeof(NativeWin32.SP_DEVINFO_DATA));
                if (!NativeWin32.SetupDiOpenDeviceInfoW(set, instanceId, IntPtr.Zero, 0, ref data))
                {
                    return false;
                }

                NativeWin32.SP_PROPCHANGE_PARAMS pcp = new NativeWin32.SP_PROPCHANGE_PARAMS();
                pcp.ClassInstallHeader.cbSize = (uint)Marshal.SizeOf(typeof(NativeWin32.SP_CLASSINSTALL_HEADER));
                pcp.ClassInstallHeader.InstallFunction = NativeWin32.DIF_PROPERTYCHANGE;
                pcp.StateChange = enable ? NativeWin32.DICS_ENABLE : NativeWin32.DICS_DISABLE;
                pcp.Scope = NativeWin32.DICS_FLAG_GLOBAL;
                pcp.HwProfile = 0;

                if (!NativeWin32.SetupDiSetClassInstallParamsW(set, ref data, ref pcp, Marshal.SizeOf(typeof(NativeWin32.SP_PROPCHANGE_PARAMS))))
                {
                    return false;
                }

                return NativeWin32.SetupDiCallClassInstaller(NativeWin32.DIF_PROPERTYCHANGE, set, ref data);
            }
            finally
            {
                NativeWin32.SetupDiDestroyDeviceInfoList(set);
            }
        }

        public static bool RemoveDevice(string instanceId)
        {
            if (string.IsNullOrWhiteSpace(instanceId)) return false;
            IntPtr set = NativeWin32.SetupDiCreateDeviceInfoList(IntPtr.Zero, IntPtr.Zero);
            if (set == new IntPtr(-1) || set == IntPtr.Zero) return false;

            try
            {
                NativeWin32.SP_DEVINFO_DATA data = new NativeWin32.SP_DEVINFO_DATA();
                data.cbSize = (uint)Marshal.SizeOf(typeof(NativeWin32.SP_DEVINFO_DATA));
                if (!NativeWin32.SetupDiOpenDeviceInfoW(set, instanceId, IntPtr.Zero, 0, ref data))
                {
                    return false;
                }

                NativeWin32.SP_REMOVEDEVICE_PARAMS rdp = new NativeWin32.SP_REMOVEDEVICE_PARAMS();
                rdp.ClassInstallHeader.cbSize = (uint)Marshal.SizeOf(typeof(NativeWin32.SP_CLASSINSTALL_HEADER));
                rdp.ClassInstallHeader.InstallFunction = NativeWin32.DIF_REMOVE;
                rdp.Scope = NativeWin32.DI_REMOVEDEVICE_GLOBAL;
                rdp.HwProfile = 0;

                if (!NativeWin32.SetupDiSetClassInstallParamsW(set, ref data, ref rdp, Marshal.SizeOf(typeof(NativeWin32.SP_REMOVEDEVICE_PARAMS))))
                {
                    return false;
                }

                return NativeWin32.SetupDiCallClassInstaller(NativeWin32.DIF_REMOVE, set, ref data);
            }
            finally
            {
                NativeWin32.SetupDiDestroyDeviceInfoList(set);
            }
        }

        public static void RescanHardware()
        {
            RescanHardware(false);
        }

        public static void RescanHardware(bool retryInstallation)
        {
            RescanDevNode(null, retryInstallation);
        }

        public static void RescanDevNode(string instanceId, bool retryInstallation)
        {
            uint devInst;
            string target = string.IsNullOrWhiteSpace(instanceId) ? null : instanceId;
            if (NativeWin32.CM_Locate_DevNodeW(out devInst, target, 0) == 0)
            {
                uint flags = retryInstallation ? NativeWin32.CM_REENUMERATE_RETRY_INSTALLATION : 0U;
                NativeWin32.CM_Reenumerate_DevNode(devInst, flags);
            }
        }

        public static bool HasPresentCameraDevice()
        {
            try
            {
                Dictionary<string, PnpNode> map = ScanGraph(true);
                foreach (PnpNode n in map.Values)
                {
                    if (!n.Present || !n.IsStarted) continue;
                    if (UsbEngine.IsGenuineUvcCameraNode(n, map))
                    {
                        return true;
                    }
                }
            }
            catch { }
            return false;
        }
    }

}

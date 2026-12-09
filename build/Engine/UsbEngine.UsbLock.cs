// Engine/UsbEngine.UsbLock.cs - Core Hardware Lock/Unlock Operations, Presets, Modules & Timed Unlock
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
    internal sealed partial class UsbEngine
    {
        // ---------------- CORE HARDWARE LOCK / UNLOCK OPERATIONS ----------------

        private static bool HasStorageDescendant(string instanceId, Dictionary<string, PnpNode> graph)
        {
            if (graph == null || string.IsNullOrEmpty(instanceId)) return false;
            foreach (string desc in GetDescendants(instanceId, graph, 3))
            {
                PnpNode dn;
                if (!graph.TryGetValue(desc, out dn)) continue;
                if (string.Equals(dn.ClassName, "DiskDrive", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(dn.ClassName, "USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(dn.Service, "USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(dn.Service, "UASPStor", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(dn.Service, "sdstor", StringComparison.OrdinalIgnoreCase) ||
                    HasStorageHardwareIdToken(dn))
                {
                    return true;
                }
            }
            return false;
        }

        internal static bool HasStorageHardwareIdToken(IEnumerable<string> hwIds)
        {
            if (hwIds == null) return false;
            foreach (string raw in hwIds)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                string h = raw.Trim();
                if (h.StartsWith(@"USB\Class_08", StringComparison.OrdinalIgnoreCase) ||
                    (h.StartsWith(@"USB\COMPAT_VID_", StringComparison.OrdinalIgnoreCase) && h.IndexOf("&Class_08", StringComparison.OrdinalIgnoreCase) >= 0) ||
                    h.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase) ||
                    h.StartsWith(@"SD\Class_STORAGE", StringComparison.OrdinalIgnoreCase) ||
                    h.StartsWith(@"SCSI\Disk", StringComparison.OrdinalIgnoreCase) ||
                    h.StartsWith(@"SCSI\CdRom", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        internal static bool HasStorageHardwareIdToken(PnpNode n)
        {
            if (n == null) return false;
            return HasStorageHardwareIdToken(n.HardwareIds) || HasStorageHardwareIdToken(n.CompatibleIds);
        }

        internal static bool HasCompatibleOrHardwareIdPrefix(PnpNode n, string prefix)
        {
            if (n == null || string.IsNullOrEmpty(prefix)) return false;
            if (n.HardwareIds != null)
            {
                for (int i = 0; i < n.HardwareIds.Count; i++)
                {
                    if (!string.IsNullOrEmpty(n.HardwareIds[i]) && n.HardwareIds[i].StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return true;
                }
            }
            if (n.CompatibleIds != null)
            {
                for (int i = 0; i < n.CompatibleIds.Count; i++)
                {
                    if (!string.IsNullOrEmpty(n.CompatibleIds[i]) && n.CompatibleIds[i].StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return true;
                }
            }
            return false;
        }

        internal static bool IsGenuineUvcCameraNode(PnpNode n, Dictionary<string, PnpNode> graph)
        {
            return IsGenuineUvcCameraNode(n, graph, null);
        }

        internal static bool IsUsbHubNode(PnpNode n)
        {
            if (n == null || string.IsNullOrEmpty(n.InstanceId)) return false;
            if (n.InstanceId.StartsWith(@"USB\ROOT_HUB", StringComparison.OrdinalIgnoreCase) ||
                n.InstanceId.IndexOf(@"\ROOT_HUB", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (string.Equals(n.Service, "USBHUB3", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n.Service, "usbhub", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n.Service, "usbhub2", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n.Service, "iusb3hub", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n.Service, "asmthub3", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n.Service, "nusb3hub", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n.Service, "rusb3hub", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n.Service, "FLxHCIh", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n.Service, "EtronHub3", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n.Service, "VIAHub3", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return HasCompatibleOrHardwareIdPrefix(n, @"USB\Class_09");
        }

        internal static string ResolvePhysicalUsbRootInstanceId(PnpNode n, Dictionary<string, PnpNode> graph)
        {
            if (n == null || string.IsNullOrEmpty(n.InstanceId)) return string.Empty;
            if (n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) &&
                n.InstanceId.IndexOf("&MI_", StringComparison.OrdinalIgnoreCase) < 0 &&
                !IsUsbHubNode(n))
            {
                return n.InstanceId;
            }
            if (graph != null)
            {
                List<string> ancs = GetAncestors(n.InstanceId, graph);
                for (int i = 0; i < ancs.Count; i++)
                {
                    string anc = ancs[i];
                    PnpNode an;
                    if (graph.TryGetValue(anc, out an) && IsUsbHubNode(an)) break;
                    if (anc.StartsWith(@"USB\ROOT_HUB", StringComparison.OrdinalIgnoreCase)) break;
                    if (anc.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) &&
                        anc.IndexOf("&MI_", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        return anc;
                    }
                }
            }
            return string.Empty;
        }

        private static bool IsPurePhoneVid(string instId)
        {
            return !string.IsNullOrEmpty(instId) && RxPhoneVid.IsMatch(instId) && !RxPcOemSharedVid.IsMatch(instId);
        }

        internal static bool IsGenuineUvcCameraNode(PnpNode n, Dictionary<string, PnpNode> graph, List<Dictionary<string, object>> bl)
        {
            if (n == null || string.IsNullOrEmpty(n.InstanceId)) return false;
            bool isCamClass = string.Equals(n.ClassName, "Camera", StringComparison.OrdinalIgnoreCase);
            bool isImgClass = string.Equals(n.ClassName, "Image", StringComparison.OrdinalIgnoreCase);
            bool isUsbVideoSvc = string.Equals(n.Service, "usbvideo", StringComparison.OrdinalIgnoreCase);
            bool isUvcClassId = HasCompatibleOrHardwareIdPrefix(n, @"USB\Class_0E");
            if (!isCamClass && !(isImgClass && (isUsbVideoSvc || isUvcClassId)))
            {
                return false;
            }
            string disp = n.DisplayName ?? string.Empty;
            if (HasCompatibleOrHardwareIdPrefix(n, @"USB\Class_06") ||
                HasCompatibleOrHardwareIdPrefix(n, @"USB\MS_COMP_PTP") ||
                HasCompatibleOrHardwareIdPrefix(n, @"USB\MS_COMP_MTP") ||
                IsPurePhoneVid(n.InstanceId))
            {
                return false;
            }
            if (RxPcOemSharedVid.IsMatch(n.InstanceId) &&
                (!isCamClass || !isUsbVideoSvc || Regex.IsMatch(disp, @"Scanner|PTP|MTP|Android|iPhone|Phone|Mobile", RegexOptions.IgnoreCase)))
            {
                return false;
            }
            if (Regex.IsMatch(disp, @"Scanner|PTP|MTP|Android|iPhone|Phone", RegexOptions.IgnoreCase) && !isUsbVideoSvc)
            {
                return false;
            }
            if (bl != null && bl.Count > 0)
            {
                Dictionary<string, object> blHit;
                if (IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) return false;
            }
            if (IsUsbStorageParentNode(n, graph) || HasStorageDescendant(n.InstanceId, graph)) return false;
            if (graph != null)
            {
                foreach (string anc in GetAncestors(n.InstanceId, graph))
                {
                    PnpNode an;
                    bool hasAn = graph.TryGetValue(anc, out an);
                    // V17-C1: Stop immediately at USB hub / ROOT_HUB / PCI / ACPI so sibling USB drives or internal NVMe/SATA boot disks NEVER reject genuine UVC webcams!
                    if ((hasAn && IsUsbHubNode(an)) || !anc.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }
                    if (IsPurePhoneVid(anc)) return false;
                    if (RxPcOemSharedVid.IsMatch(anc) && (!isCamClass || !isUsbVideoSvc)) return false;
                    if (hasAn)
                    {
                        if (IsUsbStorageParentNode(an, graph)) return false;
                        if (HasCompatibleOrHardwareIdPrefix(an, @"USB\Class_06") ||
                            HasCompatibleOrHardwareIdPrefix(an, @"USB\MS_COMP_PTP") ||
                            HasCompatibleOrHardwareIdPrefix(an, @"USB\MS_COMP_MTP"))
                        {
                            return false;
                        }
                        // V18-M6: Reject ANY composite USB parent exposing MTP/PTP/ADB/WPD or USB tethering siblings alongside a camera interface
                        foreach (string sibId in GetDescendants(anc, graph, 2))
                        {
                            PnpNode sib;
                            if (!graph.TryGetValue(sibId, out sib)) continue;
                            if (sib.ClassName == "WPD" || sib.ClassName == "Portable Devices" || sib.ClassName == "AndroidUsbDeviceClass" ||
                                HasCompatibleOrHardwareIdPrefix(sib, @"USB\Class_06") ||
                                HasCompatibleOrHardwareIdPrefix(sib, @"USB\Class_FF&SubClass_42") ||
                                HasCompatibleOrHardwareIdPrefix(sib, @"USB\MS_COMP_MTP") ||
                                HasCompatibleOrHardwareIdPrefix(sib, @"USB\MS_COMP_PTP") ||
                                IsUsbTetheringNetworkNode(sib, graph))
                            {
                                return false;
                            }
                        }
                    }
                }
            }
            return true;
        }

        // V18-H15: Language-invariant Root Hub & USB Host Controller predicates (work on non-English Windows!)
        internal static bool IsUsbRootHubNode(PnpNode n)
        {
            if (n == null || string.IsNullOrEmpty(n.InstanceId)) return false;
            return n.InstanceId.StartsWith(@"USB\ROOT_HUB", StringComparison.OrdinalIgnoreCase) ||
                   n.InstanceId.IndexOf(@"\ROOT_HUB", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   (string.Equals(n.ClassName, "USB", StringComparison.OrdinalIgnoreCase) &&
                    n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) &&
                    n.DisplayName.IndexOf("Root Hub", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        internal static bool IsUsbHostControllerNode(PnpNode n)
        {
            if (n == null || string.IsNullOrEmpty(n.InstanceId)) return false;
            // V19-M8: Never match USB4/Thunderbolt Host Routers (PCI\CC_0C0340) or USB Device Controllers (0C03FE)!
            if (HasCompatibleOrHardwareIdPrefix(n, @"PCI\CC_0C0340") ||
                HasCompatibleOrHardwareIdPrefix(n, @"PCI\CC_0C03FE"))
            {
                return false;
            }
            bool isPciOrAcpi = n.InstanceId.StartsWith(@"PCI\", StringComparison.OrdinalIgnoreCase) ||
                               n.InstanceId.StartsWith(@"ACPI\", StringComparison.OrdinalIgnoreCase);
            if (!isPciOrAcpi) return false;
            string svc = n.Service ?? string.Empty;
            if (string.Equals(svc, "USBXHCI", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usbehci", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usbohci", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usbuhci", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "iusb3xhc", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "asmtxhci", StringComparison.OrdinalIgnoreCase) ||
                n.InstanceId.StartsWith(@"ACPI\PNP0D10", StringComparison.OrdinalIgnoreCase) ||
                n.InstanceId.StartsWith(@"ACPI\PNP0D15", StringComparison.OrdinalIgnoreCase) ||
                n.InstanceId.StartsWith(@"ACPI\PNP0D20", StringComparison.OrdinalIgnoreCase) ||
                HasCompatibleOrHardwareIdPrefix(n, @"PCI\CC_0C0300") ||
                HasCompatibleOrHardwareIdPrefix(n, @"PCI\CC_0C0310") ||
                HasCompatibleOrHardwareIdPrefix(n, @"PCI\CC_0C0320") ||
                HasCompatibleOrHardwareIdPrefix(n, @"PCI\CC_0C0330"))
            {
                return true;
            }
            return string.Equals(n.ClassName, "USB", StringComparison.OrdinalIgnoreCase) &&
                   n.DisplayName.IndexOf("Host Controller", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        // V18-H14: Built-in laptop PCIe SD card readers (Realtek RtsPer/RtsP2Stor, BayHub bhtsddr, O2Micro o2sd, JMicron JMCR)
        internal static bool IsPcieCardReaderService(string svc)
        {
            if (string.IsNullOrEmpty(svc)) return false;
            for (int i = 0; i < PcieSdReaderServices.Length; i++)
            {
                if (string.Equals(svc, PcieSdReaderServices[i], StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        internal static bool IsPcieCardReaderNode(PnpNode n, Dictionary<string, PnpNode> graph)
        {
            if (n == null || string.IsNullOrEmpty(n.InstanceId)) return false;
            if (string.Equals(n.ClassName, "MTD", StringComparison.OrdinalIgnoreCase) || IsPcieCardReaderService(n.Service)) return true;
            if (graph != null && (n.ClassName == "DiskDrive" || n.ClassName == "SCSIAdapter"))
            {
                foreach (string anc in GetAncestors(n.InstanceId, graph))
                {
                    PnpNode an;
                    if (graph.TryGetValue(anc, out an) &&
                        (string.Equals(an.ClassName, "MTD", StringComparison.OrdinalIgnoreCase) || IsPcieCardReaderService(an.Service)))
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        // V18-H13: Match ADB/Fastboot/PTP/MTP interfaces via language/VID-invariant CompatibleIds as well as ClassName/VID/Name
        internal static bool HasMtpOrAdbCompatibleId(PnpNode n)
        {
            if (n == null) return false;
            return HasCompatibleOrHardwareIdPrefix(n, @"USB\Class_FF&SubClass_42") ||
                   HasCompatibleOrHardwareIdPrefix(n, @"USB\Class_06") ||
                   HasCompatibleOrHardwareIdPrefix(n, @"USB\MS_COMP_MTP") ||
                   HasCompatibleOrHardwareIdPrefix(n, @"USB\MS_COMP_PTP");
        }

        internal static bool HasTetheringCompatibleId(PnpNode n)
        {
            return HasCompatibleOrHardwareIdPrefix(n, @"USB\MS_COMP_RNDIS") ||
                   HasCompatibleOrHardwareIdPrefix(n, @"USB\Class_E0&SubClass_01&Prot_03") ||
                   HasCompatibleOrHardwareIdPrefix(n, @"USB\Class_EF&SubClass_04&Prot_01") ||
                   HasCompatibleOrHardwareIdPrefix(n, @"USB\Class_02&SubClass_02&Prot_FF");
        }

        internal static bool IsBlockedUsbProblemCode(uint problemCode)
        {
            return problemCode == NativeWin32.CM_PROB_NOT_CONFIGURED ||
                   problemCode == NativeWin32.CM_PROB_REINSTALL ||
                   problemCode == NativeWin32.CM_PROB_DISABLED ||
                   problemCode == NativeWin32.CM_PROB_FAILED_INSTALL ||
                   problemCode == NativeWin32.CM_PROB_DISABLED_SERVICE ||
                   problemCode == NativeWin32.CM_PROB_BLOCKED_BY_POLICY;
        }

        internal static bool ShouldTriggerBlockedUsbAlertForNode(bool present, bool isStarted, bool hasProblem, uint problemCode, bool baselineSeeded, bool isAlreadyTrackedPresent)
        {
            if (!present) return false;
            if (isStarted) return true;
            if (!hasProblem || !IsBlockedUsbProblemCode(problemCode)) return false;
            if (!baselineSeeded) return false;
            return !isAlreadyTrackedPresent;
        }

        internal static bool IsSafeRemovableUsbNodeForReinstall(PnpNode n, Dictionary<string, PnpNode> graph)
        {
            if (n == null || !n.Present || n.IsStarted || !n.HasProblem || string.IsNullOrEmpty(n.InstanceId)) return false;
            if (IsUsbHubNode(n) || IsUsbRootHubNode(n) || IsUsbHostControllerNode(n)) return false;
            string id = n.InstanceId;
            if (id.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase)) return true;
            if (id.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase)) return true;
            if (id.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase)) return true;
            if (RxSafeStorageVolumeSpecific.IsMatch(id)) return true;
            if (RxSafeSwdWpdSpecific.IsMatch(id)) return true;
            if (HasUsbAncestor(id, graph) &&
                (id.StartsWith(@"SCSI\", StringComparison.OrdinalIgnoreCase) ||
                 id.StartsWith(@"WPD\", StringComparison.OrdinalIgnoreCase) ||
                 id.StartsWith(@"HID\", StringComparison.OrdinalIgnoreCase) ||
                 id.StartsWith(@"BTH\", StringComparison.OrdinalIgnoreCase) ||
                 id.StartsWith(@"BTHENUM\", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
            return false;
        }

        private static HashSet<string> CollectPresentWhitelistedStorageDiskIds(
            Dictionary<string, PnpNode> graph,
            List<Dictionary<string, object>> wl,
            List<Dictionary<string, object>> bl,
            Dictionary<string, object> cfg)
        {
            HashSet<string> disks = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (graph == null) return disks;
            foreach (PnpNode dn in graph.Values)
            {
                if (dn == null || !dn.Present || string.IsNullOrEmpty(dn.InstanceId)) continue;
                bool isUsbDisk = dn.InstanceId.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase) ||
                                 (dn.InstanceId.StartsWith(@"SCSI\", StringComparison.OrdinalIgnoreCase) && HasUsbAncestor(dn.InstanceId, graph));
                if (!isUsbDisk) continue;
                Dictionary<string, object> blHit;
                if (bl != null && IsBlacklistedInGraph(dn.InstanceId, bl, graph, out blHit)) continue;
                if ((wl != null && IsWhitelistedInGraph(dn.InstanceId, wl, graph)) ||
                    (cfg != null && IsNodeMatchingMasterKey(dn.InstanceId, graph, cfg)))
                {
                    disks.Add(dn.InstanceId);
                }
            }
            return disks;
        }

        internal static bool IsVolumeOrWpdMatchingPresentDisks(string instanceId, HashSet<string> presentDiskIds)
        {
            if (string.IsNullOrEmpty(instanceId) || presentDiskIds == null || presentDiskIds.Count == 0) return false;
            string normDisk = ExtractNormalizedStorageDiskIdFromVolumeOrWpd(instanceId);
            if (string.IsNullOrEmpty(normDisk)) return false;
            return presentDiskIds.Contains(normDisk);
        }

        private bool RecoverStuckUsbNode(PnpNode n, Dictionary<string, PnpNode> graph, bool forceRemoveOnDisabled, out string parentToRescan)
        {
            parentToRescan = (n != null && !string.IsNullOrEmpty(n.ParentId)) ? n.ParentId : string.Empty;
            if (_portable || n == null || !n.Present || n.IsStarted || !n.HasProblem) return false;
            if (IsHostAppUsbNode(n, graph)) return false;
            if (n.IsDisabled && !forceRemoveOnDisabled)
            {
                return FastPnp.SetDeviceState(n.InstanceId, true);
            }
            if (IsSafeRemovableUsbNodeForReinstall(n, graph) &&
                (IsBlockedUsbProblemCode(n.ProblemCode) || n.ProblemCode == NativeWin32.CM_PROB_FAILED_START))
            {
                return FastPnp.RemoveDevice(n.InstanceId);
            }
            return false;
        }

        private bool HarvestPresentWhitelistedDescendantsLocked(
            Dictionary<string, PnpNode> graph,
            List<Dictionary<string, object>> wl,
            List<Dictionary<string, object>> bl,
            Dictionary<string, object> cfg,
            HashSet<string> presentWlDiskInsts)
        {
            if (_portable || graph == null || wl == null || wl.Count == 0) return false;
            bool isAgent = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) == "Agent";
            bool hasSynced = !string.IsNullOrEmpty(GetStr(cfg, "HubPolicyAppliedHash", ""));
            bool wlChanged = false;
            foreach (PnpNode dn in graph.Values)
            {
                if (dn == null || !dn.Present || string.IsNullOrEmpty(dn.InstanceId)) continue;
                if (IsUsbHubNode(dn) || IsUsbRootHubNode(dn) || IsUsbHostControllerNode(dn)) continue;
                Dictionary<string, object> blHit;
                if (bl != null && IsBlacklistedInGraph(dn.InstanceId, bl, graph, out blHit)) continue;
                bool matchDirect = IsWhitelistedInGraph(dn.InstanceId, wl, graph);
                bool matchVol = !matchDirect && IsVolumeOrWpdMatchingPresentDisks(dn.InstanceId, presentWlDiskInsts);
                if (!matchDirect && !matchVol) continue;

                List<string> chain = new List<string>();
                chain.Add(dn.InstanceId);
                foreach (string anc in GetAncestors(dn.InstanceId, graph))
                {
                    PnpNode an;
                    if (graph.TryGetValue(anc, out an) && IsUsbHubNode(an)) break;
                    chain.Add(anc);
                }
                if (matchVol)
                {
                    string normDisk = ExtractNormalizedStorageDiskIdFromVolumeOrWpd(dn.InstanceId);
                    if (!string.IsNullOrEmpty(normDisk))
                    {
                        chain.Add(normDisk);
                        foreach (string ancD in GetAncestors(normDisk, graph))
                        {
                            PnpNode anD;
                            if (graph.TryGetValue(ancD, out anD) && IsUsbHubNode(anD)) break;
                            chain.Add(ancD);
                        }
                    }
                }

                for (int wi = 0; wi < wl.Count; wi++)
                {
                    Dictionary<string, object> entry = wl[wi];
                    if (entry == null) continue;
                    if (isAgent && IsPolicyEntryFromServer(entry, true, hasSynced)) continue;
                    if (!DoesWhitelistEntryMatchChain(chain, entry)) continue;

                    List<string> extras = new List<string>();
                    HashSet<string> exSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    if (entry.ContainsKey("ExtraHardwareIds") && entry["ExtraHardwareIds"] is IEnumerable && !(entry["ExtraHardwareIds"] is string))
                    {
                        foreach (object eh in (IEnumerable)entry["ExtraHardwareIds"])
                        {
                            string es = Convert.ToString(eh);
                            if (!string.IsNullOrEmpty(es) && exSet.Add(es)) extras.Add(es);
                        }
                    }
                    bool entryMutated = false;
                    if (IsSafeSpecificUsbPolicyId(dn.InstanceId) && exSet.Add(dn.InstanceId))
                    {
                        extras.Add(dn.InstanceId);
                        entryMutated = true;
                    }
                    string baseDn = ExtractBaseHardwareId(dn.InstanceId);
                    if (!string.IsNullOrEmpty(baseDn) && IsSafeSpecificUsbPolicyId(baseDn) && exSet.Add(baseDn))
                    {
                        extras.Add(baseDn);
                        entryMutated = true;
                    }
                    if (dn.HardwareIds != null)
                    {
                        for (int hi = 0; hi < dn.HardwareIds.Count; hi++)
                        {
                            string hh = dn.HardwareIds[hi];
                            if (!string.IsNullOrEmpty(hh) && IsSafeSpecificUsbPolicyId(hh) && exSet.Add(hh))
                            {
                                extras.Add(hh);
                                entryMutated = true;
                            }
                        }
                    }
                    bool childLooksStorage = dn.InstanceId.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase) ||
                                             dn.InstanceId.StartsWith(@"STORAGE\VOLUME\", StringComparison.OrdinalIgnoreCase) ||
                                             dn.ClassName == "DiskDrive" || dn.ClassName == "USBSTOR" || dn.ClassName == "Volume" ||
                                             HasStorageHardwareIdToken(dn);
                    if (childLooksStorage && !GetBool(entry, "IsStorage", false))
                    {
                        entry["IsStorage"] = true;
                        entryMutated = true;
                    }
                    if (entryMutated)
                    {
                        entry["ExtraHardwareIds"] = extras;
                        wlChanged = true;
                    }
                    break;
                }
            }
            if (wlChanged)
            {
                SaveWhitelistRaw(wl);
            }
            return wlChanged;
        }

        // v4.4.7: Automatically re-enable or uninstall+rescan (DIF_REMOVE + CM_REENUMERATE_RETRY_INSTALLATION) stuck GPO/driver-blocked
        // whitelisted USB devices across parent -> USBSTOR/child -> STORAGE\VOLUME/WPD layers so users never have to open Device Manager!
        private bool ActivateWhitelistedDevicesLocked(
            List<Dictionary<string, object>> wl,
            List<Dictionary<string, object>> bl,
            Dictionary<string, object> cfg,
            string extraTargetInstId)
        {
            if (_portable) return false;
            bool anyRecovered = false;
            HashSet<string> triedEnableIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrEmpty(extraTargetInstId))
            {
                _presentBlockedUsbRoots.Remove("BLKROOT|" + extraTargetInstId);
                _presentBlockedUsbRoots.Remove("BLROOT|" + extraTargetInstId);
            }

            for (int pass = 0; pass < 4; pass++)
            {
                Dictionary<string, PnpNode> g = FastPnp.ScanGraph(true);
                HashSet<string> presentWlDisks = CollectPresentWhitelistedStorageDiskIds(g, wl, bl, cfg);
                if (pass > 0)
                {
                    bool wlUpdated = HarvestPresentWhitelistedDescendantsLocked(g, wl, bl, cfg, presentWlDisks);
                    if (wlUpdated || presentWlDisks.Count > 0)
                    {
                        SyncWhitelistAndMasterKeyHardwarePolicyInternal(wl, cfg);
                    }
                }

                List<PnpNode> stuckNodes = new List<PnpNode>();
                foreach (PnpNode n in g.Values)
                {
                    if (n == null || !n.Present || n.IsStarted || !n.HasProblem) continue;
                    if (!IsBlockedUsbProblemCode(n.ProblemCode) && n.ProblemCode != NativeWin32.CM_PROB_FAILED_START) continue;
                    if (IsUsbHubNode(n) || IsUsbRootHubNode(n) || IsUsbHostControllerNode(n)) continue;
                    Dictionary<string, object> blHit;
                    if (bl != null && IsBlacklistedInGraph(n.InstanceId, bl, g, out blHit)) continue;

                    bool isAllowed = (!string.IsNullOrEmpty(extraTargetInstId) && string.Equals(n.InstanceId, extraTargetInstId, StringComparison.OrdinalIgnoreCase)) ||
                                     (wl != null && IsWhitelistedInGraph(n.InstanceId, wl, g)) ||
                                     (cfg != null && IsNodeMatchingMasterKey(n.InstanceId, g, cfg)) ||
                                     IsVolumeOrWpdMatchingPresentDisks(n.InstanceId, presentWlDisks);
                    if (isAllowed)
                    {
                        stuckNodes.Add(n);
                        string rt = ResolvePhysicalUsbRootInstanceId(n, g);
                        if (!string.IsNullOrEmpty(rt)) _presentBlockedUsbRoots.Remove("BLKROOT|" + rt);
                        _presentBlockedUsbRoots.Remove("BLKROOT|" + n.InstanceId);
                    }
                }

                if (stuckNodes.Count == 0) break;
                if (pass > 0)
                {
                    SyncWhitelistAndMasterKeyHardwarePolicyInternal(wl, cfg);
                }

                HashSet<string> parentsToRescan = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                bool actedThisPass = false;
                for (int si = 0; si < stuckNodes.Count; si++)
                {
                    PnpNode sn = stuckNodes[si];
                    bool forceRemove = sn.IsDisabled && triedEnableIds.Contains(sn.InstanceId);
                    if (sn.IsDisabled && !forceRemove) triedEnableIds.Add(sn.InstanceId);
                    string parentRescan;
                    if (RecoverStuckUsbNode(sn, g, forceRemove, out parentRescan))
                    {
                        actedThisPass = true;
                        anyRecovered = true;
                        if (!string.IsNullOrEmpty(parentRescan)) parentsToRescan.Add(parentRescan);
                    }
                }
                if (!actedThisPass) break;

                foreach (string pid in parentsToRescan)
                {
                    try { FastPnp.RescanDevNode(pid, true); } catch { }
                }
                try { FastPnp.RescanHardware(true); } catch { }
                if (pass < 3)
                {
                    try { Thread.Sleep(700); } catch { }
                }
            }
            return anyRecovered;
        }

        private void SeedPresentBlockedUsbBaselineLocked()
        {
            if (_portable) return;
            try
            {
                Dictionary<string, PnpNode> g = FastPnp.ScanGraph(true);
                foreach (PnpNode n in g.Values)
                {
                    if (n == null || !n.Present || n.IsStarted || !n.HasProblem) continue;
                    if (!IsBlockedUsbProblemCode(n.ProblemCode)) continue;
                    string root = ResolvePhysicalUsbRootInstanceId(n, g);
                    if (string.IsNullOrEmpty(root)) root = n.InstanceId;
                    _presentBlockedUsbRoots.Add("BLKROOT|" + root);
                    _presentBlockedUsbRoots.Add("BLKROOT|" + n.InstanceId);
                    _presentBlockedUsbRoots.Add("BLROOT|" + root);
                    _presentBlockedUsbRoots.Add("BLROOT|" + n.InstanceId);
                }
                _blockedUsbBaselineSeeded = true;
            }
            catch { }
        }

        internal static bool IsUsbStorageParentNode(PnpNode n, Dictionary<string, PnpNode> graph)
        {
            if (n == null || string.IsNullOrEmpty(n.InstanceId)) return false;
            if (!n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase)) return false;
            // V18-M7: Exclude ALL USB hubs (USBHUB3, usbhub, usbhub2, OEM iusb3hub/asmthub3, USB\Class_09)
            if (IsUsbHubNode(n)) return false;
            return string.Equals(n.Service, "USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n.Service, "UASPStor", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(n.Service, "sdstor", StringComparison.OrdinalIgnoreCase) ||
                   HasStorageDescendant(n.InstanceId, graph) ||
                   HasStorageHardwareIdToken(n);
        }

        internal static bool ShouldReEnableUsbNodeUnderPolicy(
            PnpNode n,
            Dictionary<string, PnpNode> graph,
            Dictionary<string, object> cfg,
            List<Dictionary<string, object>> wl,
            List<Dictionary<string, object>> bl,
            HashSet<string> protectedSet,
            bool ignorePortLock)
        {
            if (n == null || (!n.IsDisabled && !(n.Present && !n.IsStarted && n.HasProblem && IsBlockedUsbProblemCode(n.ProblemCode)))) return false;
            Dictionary<string, object> blHit;
            if (bl != null && IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) return false;
            if (IsWhitelistedInGraph(n.InstanceId, wl, graph) || IsNodeMatchingMasterKey(n.InstanceId, graph, cfg)) return true;

            string iStorage = GetStr(cfg, "IntendedStorage", "Open");
            string iMtp = GetStr(cfg, "IntendedMtp", "Open");
            string iTether = GetStr(cfg, "IntendedTether", "Open");
            string iWifi = GetStr(cfg, "IntendedWifiBt", "Open");
            string iCd = GetStr(cfg, "IntendedCdRom", "Open");
            string iPort = GetStr(cfg, "IntendedPortNew", "Open");

            if (!ignorePortLock && string.Equals(iPort, "Locked", StringComparison.OrdinalIgnoreCase) &&
                n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) &&
                !IsUsbHubNode(n))
            {
                if (protectedSet == null || !protectedSet.Contains(n.InstanceId)) return false;
            }
            // V21-M11: Also block USB CDROM, USB/SD Volume, and SD\* storage nodes from being re-enabled while Storage is Locked
            if (string.Equals(iStorage, "Locked", StringComparison.OrdinalIgnoreCase) &&
                (n.ClassName == "DiskDrive" || n.ClassName == "USBSTOR" || n.ClassName == "SCSIAdapter" ||
                 IsUsbStorageParentNode(n, graph) || IsPcieCardReaderNode(n, graph) ||
                 n.InstanceId.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase) ||
                 (n.ClassName == "CDROM" && HasUsbAncestor(n.InstanceId, graph)) ||
                 (n.ClassName == "Volume" && (HasUsbAncestor(n.InstanceId, graph) || n.InstanceId.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase)))))
            {
                return false;
            }
            // V20-M10: Built-in PCIe SD card readers ignore WriteProtect=1 & BusTypeUsb IOCTL -> keep disabled in ReadOnly mode too!
            if (string.Equals(iStorage, "ReadOnly", StringComparison.OrdinalIgnoreCase) && IsPcieCardReaderNode(n, graph))
            {
                return false;
            }
            if (string.Equals(iCd, "Locked", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(n.ClassName, "CDROM", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            if (string.Equals(iMtp, "Locked", StringComparison.OrdinalIgnoreCase))
            {
                if (n.ClassName == "WPD" || n.ClassName == "Portable Devices" || n.ClassName == "AndroidUsbDeviceClass") return false;
                if (n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(n.Service, "USBSTOR", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(n.Service, "UASPStor", StringComparison.OrdinalIgnoreCase) &&
                    !IsUsbHubNode(n) &&
                    !(string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase) && !IsUsbTetheringNetworkNode(n, graph)) &&
                    !HasWiredEthernetDescendant(n.InstanceId, graph) &&
                    (HasMtpOrAdbCompatibleId(n) || RxPhoneVid.IsMatch(n.InstanceId) || RxPhoneName.IsMatch(n.DisplayName)) &&
                    (string.Equals(iStorage, "Locked", StringComparison.OrdinalIgnoreCase) || !IsUsbStorageParentNode(n, graph)) &&
                    !IsSafePeripheral(n, graph, protectedSet ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase), wl))
                {
                    return false;
                }
            }
            if (string.Equals(iTether, "Locked", StringComparison.OrdinalIgnoreCase) && IsUsbTetheringNetworkNode(n, graph))
            {
                return false;
            }
            if (string.Equals(iWifi, "Locked", StringComparison.OrdinalIgnoreCase))
            {
                if (string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase) &&
                    HasUsbAncestor(n.InstanceId, graph) && RxWifiName.IsMatch(n.DisplayName))
                {
                    return false;
                }
                if (string.Equals(n.ClassName, "Bluetooth", StringComparison.OrdinalIgnoreCase) &&
                    n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) &&
                    (protectedSet == null || !protectedSet.Contains(n.InstanceId)))
                {
                    return false;
                }
            }
            return true;
        }

        internal static bool IsKnownWiredEthernetDockNode(PnpNode n, Dictionary<string, PnpNode> graph)
        {
            if (n == null || !string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase)) return false;
            string disp = n.DisplayName ?? string.Empty;
            string svc = n.Service ?? string.Empty;
            if (RxWifiName.IsMatch(disp)) return false;
            // V18-H13: Reject 4G/3G/MiFi/Hotspot/Gadget/iPad/CDC/NCM/ECM/SIM/QMI/MBIM labels & legacy/cellular RNDIS/NDIS drivers
            if (Regex.IsMatch(disp, @"RNDIS|Remote NDIS|Apple Mobile|Android|Tether|Mobile Broadband|Cellular|Phone|Modem|WWAN|\bLTE\b|(?<![\d\.])5G\b|(?<![\d\.])[34]G\b|MiFi|Hotspot|Gadget|iPad|\bCDC\b|\bECM\b|\bSIM\b|\bQMI\b|\bMBIM\b", RegexOptions.IgnoreCase)) return false;
            if (string.Equals(svc, "RNDISMP", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "RNDISMP6", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usbrndis6", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usb_rndisx", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usb8023", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usb80236", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "qcusbnet", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "qcwwan", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "ew_jucdcncm", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "zteusbnet", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "Netaapl", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "Netaapl64", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "wmbclass", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usb_cdc_eem", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "BthPan", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            bool looksWiredLabel = Regex.IsMatch(disp, @"GbE|Gigabit|Ethernet|Realtek USB|ASIX|DisplayLink|SMSC|LAN78|Surface Ethernet|ThinkPad|USB-C LAN|2\.5G|10G|RJ45|Dock|LAN Adapter", RegexOptions.IgnoreCase);
            bool looksWiredSvc = Regex.IsMatch(svc, @"^(rtux|rtu5|r8152|r8153|ax88|asix|lan78|smsc|e1d|dlcdc)", RegexOptions.IgnoreCase);
            if (looksWiredSvc) return true;

            // V17-H4 / V19-H14: Bound ancestor walk strictly to the device's own USB\VID_* composite parent (stop at USB hubs!)
            bool hasPurePhoneAnc = IsPurePhoneVid(n.InstanceId);
            bool hasPcOemAnc = RxPcOemSharedVid.IsMatch(n.InstanceId);
            bool hasAppleAnc = n.InstanceId.StartsWith(@"USB\VID_05AC", StringComparison.OrdinalIgnoreCase);
            bool hasMsVidAnc = n.InstanceId.StartsWith(@"USB\VID_045E", StringComparison.OrdinalIgnoreCase);
            bool hasPureWiredVid = RxPureWiredEthVid.IsMatch(n.InstanceId);
            bool hasDockAncVid = RxWiredEthDockVid.IsMatch(n.InstanceId);
            if (graph != null)
            {
                foreach (string anc in GetAncestors(n.InstanceId, graph))
                {
                    PnpNode an;
                    if ((graph.TryGetValue(anc, out an) && IsUsbHubNode(an)) || !anc.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }
                    if (IsPurePhoneVid(anc)) hasPurePhoneAnc = true;
                    if (RxPcOemSharedVid.IsMatch(anc)) hasPcOemAnc = true;
                    if (anc.StartsWith(@"USB\VID_05AC", StringComparison.OrdinalIgnoreCase)) hasAppleAnc = true;
                    if (anc.StartsWith(@"USB\VID_045E", StringComparison.OrdinalIgnoreCase)) hasMsVidAnc = true;
                    if (RxPureWiredEthVid.IsMatch(anc)) hasPureWiredVid = true;
                    if (RxWiredEthDockVid.IsMatch(anc)) hasDockAncVid = true;
                }
            }
            if (hasPurePhoneAnc || hasAppleAnc) return false;
            // V19-H14 / V20-L1: Evaluate inbox UsbNcm BEFORE hasDockAncVid; allow Microsoft Surface Ethernet (VID_045E + explicit label + no WPD/MTP/ADB siblings) while rejecting generic VID_045E USB Ethernet!
            if (string.Equals(svc, "UsbNcm", StringComparison.OrdinalIgnoreCase))
            {
                if (hasPureWiredVid && !hasPcOemAnc) return true;
                bool isSurfaceEthNcm = hasMsVidAnc && Regex.IsMatch(disp, @"Surface Ethernet", RegexOptions.IgnoreCase);
                if ((hasPcOemAnc || isSurfaceEthNcm) && !hasAppleAnc &&
                    Regex.IsMatch(disp, @"ThinkPad|Surface Ethernet|USB-C Dock|Thunderbolt Dock|Dell.*Dock|HP.*Dock|2\.5G|10G|GbE|Gigabit|RJ45", RegexOptions.IgnoreCase))
                {
                    // V21-H14: Composite &MI_xx interface nodes whose usbccgp parent is missing/unresolvable cannot be inspected for WPD/MTP/ADB siblings -> fail closed!
                    if (n.InstanceId.IndexOf("&MI_", StringComparison.OrdinalIgnoreCase) >= 0 &&
                        (graph == null || string.IsNullOrEmpty(n.ParentId) || !graph.ContainsKey(n.ParentId)))
                    {
                        return false;
                    }
                    if (graph != null && !string.IsNullOrEmpty(n.ParentId))
                    {
                        PnpNode par;
                        if (graph.TryGetValue(n.ParentId, out par) && par != null &&
                            string.Equals(par.Service, "usbccgp", StringComparison.OrdinalIgnoreCase))
                        {
                            foreach (string sibId in GetDescendants(par.InstanceId, graph, 2))
                            {
                                PnpNode sn;
                                if (!graph.TryGetValue(sibId, out sn) || sn == null) continue;
                                if (string.Equals(sn.ClassName, "WPD", StringComparison.OrdinalIgnoreCase) ||
                                    string.Equals(sn.Service, "WUDFRd", StringComparison.OrdinalIgnoreCase) ||
                                    HasMtpOrAdbCompatibleId(sn) ||
                                    Regex.IsMatch(sn.DisplayName ?? string.Empty, @"MTP|ADB|Android|Phone", RegexOptions.IgnoreCase))
                                {
                                    return false;
                                }
                            }
                        }
                    }
                    return true;
                }
                return false;
            }
            if (hasPureWiredVid && !hasPcOemAnc) return true;
            if (hasPcOemAnc) return false;
            // V19-H14: Fail-closed for unknown drivers unless VID is also a recognized wired-dock vendor
            return hasDockAncVid && looksWiredLabel;
        }

        internal static bool IsUsbTetheringNetworkNode(PnpNode n, Dictionary<string, PnpNode> graph)
        {
            if (n == null || !string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase)) return false;
            string disp = n.DisplayName ?? string.Empty;
            string svc = n.Service ?? string.Empty;

            if (n.InstanceId.StartsWith(@"BTH\", StringComparison.OrdinalIgnoreCase) ||
                disp.IndexOf("Personal Area", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
            if (!HasUsbAncestor(n.InstanceId, graph) || RxWifiName.IsMatch(disp)) return false;

            bool looksPhoneTether =
                Regex.IsMatch(disp, @"RNDIS|Remote NDIS|Apple Mobile|Android|Tether|Mobile Broadband|Cellular|Phone|Modem|WWAN|MiFi|Hotspot|Gadget|iPad", RegexOptions.IgnoreCase);

            // Check exclusive cellular/tethering drivers FIRST so an LTE/RNDIS modem named "Ethernet" cannot bypass lock
            if (string.Equals(svc, "RNDISMP", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "RNDISMP6", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usbrndis6", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usb_rndisx", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usb8023", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usb80236", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "qcusbnet", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "qcwwan", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "ew_jucdcncm", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "zteusbnet", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "Netaapl", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "Netaapl64", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "wmbclass", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "usb_cdc_eem", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(svc, "BthPan", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            // Protect recognized wired USB-C/USB-A Ethernet docks unless clearly phone tethering
            if (IsKnownWiredEthernetDockNode(n, graph))
            {
                return false;
            }
            if (string.Equals(svc, "UsbNcm", StringComparison.OrdinalIgnoreCase))
            {
                // V16-M7 / V18-H13: Fail-closed for unrecognized UsbNcm devices (phones/Linux gadgets/cellular modems)
                return true;
            }
            if (looksPhoneTether)
            {
                return true;
            }
            // Match phone vendor VIDs bounded at USB hubs
            if (graph != null)
            {
                foreach (string anc in GetAncestors(n.InstanceId, graph))
                {
                    PnpNode an;
                    if ((graph.TryGetValue(anc, out an) && IsUsbHubNode(an)) || !anc.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase)) break;
                    if (RxPhoneVid.IsMatch(anc) && RxPhoneName.IsMatch(disp)) return true;
                }
            }
            return RxPhoneVid.IsMatch(n.InstanceId) && RxPhoneName.IsMatch(disp);
        }

        internal static bool HasWiredEthernetDescendant(string instanceId, Dictionary<string, PnpNode> graph)
        {
            if (graph == null || string.IsNullOrEmpty(instanceId)) return false;
            foreach (string desc in GetDescendants(instanceId, graph, 3))
            {
                PnpNode dn;
                if (graph.TryGetValue(desc, out dn) &&
                    string.Equals(dn.ClassName, "Net", StringComparison.OrdinalIgnoreCase) &&
                    !RxWifiName.IsMatch(dn.DisplayName ?? string.Empty) &&
                    !IsUsbTetheringNetworkNode(dn, graph))
                {
                    return true;
                }
            }
            return false;
        }

        private void ApplyStorageCore(string targetState, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, string cdRomState)
        {
            ApplyStorageCore(targetState, graph, protectedSet, wl, cdRomState, false);
        }

        private void ApplyStorageCore(string targetState, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, string cdRomState, bool forceCycleFromWriteProtect)
        {
            ApplyStorageCore(targetState, graph, protectedSet, wl, cdRomState, forceCycleFromWriteProtect, false);
        }

        private bool ApplyStorageCore(string targetState, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, string cdRomState, bool forceCycleFromWriteProtect, bool ignoreBlacklistForUninstall)
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            List<Dictionary<string, object>> bl = ignoreBlacklistForUninstall ? new List<Dictionary<string, object>>() : LoadBlacklistRaw();
            List<string> wlSerials = ExtractWhitelistSerialsForReadOnly(wl, bl, cfg, graph);
            List<string> blSerials = ignoreBlacklistForUninstall ? null : ExtractBlacklistSerialsForReadOnly(bl, graph);

            if (targetState == "ReadOnly")
            {
                foreach (string drv in new string[] { "USBSTOR", "UASPStor", "sdstor" })
                {
                    if (ServiceExists(drv)) SetServiceStart(drv, 3);
                }
                // V19-H15: Built-in PCIe SD card readers (StorPort) ignore WriteProtect=1 & BusTypeUsb IOCTL -> disable them in ReadOnly mode so SD cards cannot bypass write protection!
                if (!_hostIsUsbStorage)
                {
                    for (int pi = 0; pi < PcieSdReaderServices.Length; pi++)
                    {
                        if (ServiceExists(PcieSdReaderServices[pi])) SetServiceStart(PcieSdReaderServices[pi], 4);
                    }
                }
                RemoveModuleDenyPolicies("storage");
                // V19-H11 / V21-M9: Keep kernel WriteProtect=1 unless a whitelisted storage drive / MasterKey with a matchable serial is ACTUALLY PRESENT; cycle WL parents when dropping 1->0!
                int prevWpRo = GetRegDword(RegStoragePolPath, "WriteProtect", 0);
                bool hasPresentWlStorRo = HasPresentWhitelistedStorageForReadOnly(wl, cfg, bl, graph);
                SetRegDword(RegStoragePolPath, "WriteProtect", hasPresentWlStorRo ? 0 : 1);
                if (prevWpRo == 1 && hasPresentWlStorRo)
                {
                    CyclePresentWhitelistedUsbStorParents(graph, wl, bl, cfg);
                }

                bool reEnabledStorParentRo = false;
                foreach (PnpNode n in graph.Values)
                {
                    if (!_hostIsUsbStorage && n.Present && n.IsStarted && IsPcieCardReaderNode(n, graph) && !protectedSet.Contains(n.InstanceId))
                    {
                        FastPnp.SetDeviceState(n.InstanceId, false);
                        continue;
                    }
                    bool isStuckProbRo = n.Present && !n.IsStarted && n.HasProblem && IsBlockedUsbProblemCode(n.ProblemCode);
                    if (!n.IsDisabled && !isStuckProbRo) continue;
                    bool isStorChild = (n.ClassName == "SCSIAdapter" || n.ClassName == "USBSTOR" || n.ClassName == "DiskDrive" || (n.ClassName == "CDROM" && cdRomState != "Locked")) &&
                                       (HasUsbAncestor(n.InstanceId, graph) || n.InstanceId.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase));
                    bool isStorParent = IsUsbStorageParentNode(n, graph);
                    if (isStorChild || isStorParent)
                    {
                        Dictionary<string, object> blHit;
                        if (IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) continue;
                        string pRescanRo;
                        bool okRo = n.IsDisabled ? FastPnp.SetDeviceState(n.InstanceId, true) : RecoverStuckUsbNode(n, graph, false, out pRescanRo);
                        if (okRo && (isStorParent || isStuckProbRo)) reEnabledStorParentRo = true;
                    }
                }
                if (reEnabledStorParentRo)
                {
                    FastPnp.RescanHardware(true);
                }
                // Immediate kernel disk Read-Only without unplugging (exact serial + Model/MasterKey + Blacklist aware)
                NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(true, _hostIsUsbStorage ? _hostDiskNumber : -1, wlSerials, blSerials);
                if (reEnabledStorParentRo)
                {
                    ScheduleDelayedEnforceUsbReadOnlyIfReadOnly();
                }
                return reEnabledStorParentRo;
            }
            else if (targetState == "Locked")
            {
                bool hasWlStor = HasWhitelistedStorage(wl, cfg, bl);
                int usbStVal = hasWlStor ? 3 : 4;
                SetServiceStart("USBSTOR", usbStVal);
                SetServiceStart("UASPStor", usbStVal);
                if (ServiceExists("sdstor") && !_hostIsUsbStorage) SetServiceStart("sdstor", usbStVal);
                // V19-H15: Lock built-in PCIe SD card reader services unconditionally in Locked mode (never unlocked by USB Whitelist!)
                if (!_hostIsUsbStorage)
                {
                    for (int pi = 0; pi < PcieSdReaderServices.Length; pi++)
                    {
                        if (ServiceExists(PcieSdReaderServices[pi])) SetServiceStart(PcieSdReaderServices[pi], 4);
                    }
                }
                SetRegDword(RegStoragePolPath, "WriteProtect", 0);

                if (hasWlStor)
                {
                    RemoveModuleDenyPolicies("storage");
                }
                else
                {
                    SetModuleDenyPolicies("storage", null, new string[] {
                        @"USB\Class_08", @"USB\Class_08&SubClass_06",
                        @"USB\Class_08&SubClass_06&Prot_50", @"USB\Class_08&SubClass_06&Prot_62",
                        @"USBSTOR\GenDisk", @"USBSTOR\GenCdRom", @"SD\Class_STORAGE"
                    });
                }

                foreach (PnpNode n in graph.Values)
                {
                    if (n.Present && n.IsStarted &&
                        (IsUsbStorageParentNode(n, graph) ||
                         IsPcieCardReaderNode(n, graph) ||
                         ((n.ClassName == "DiskDrive" || n.ClassName == "CDROM" || n.ClassName == "USBSTOR" || n.ClassName == "SCSIAdapter") &&
                          (HasUsbAncestor(n.InstanceId, graph) || n.InstanceId.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase)))))
                    {
                        Dictionary<string, object> blHit;
                        bool isBl = IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit);
                        if (isBl || (!protectedSet.Contains(n.InstanceId) && !IsWhitelistedInGraph(n.InstanceId, wl, graph)))
                        {
                            FastPnp.SetDeviceState(n.InstanceId, false);
                        }
                    }
                }
            }
            else // Open
            {
                bool wasGlobalWriteProtect = forceCycleFromWriteProtect ||
                                             string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase) ||
                                             (GetRegDword(RegStoragePolPath, "WriteProtect", 0) == 1);
                foreach (string drv in new string[] { "USBSTOR", "UASPStor", "sdstor" })
                {
                    if (ServiceExists(drv) && GetServiceStart(drv) == 4) SetServiceStart(drv, 3);
                }
                for (int pi = 0; pi < PcieSdReaderServices.Length; pi++)
                {
                    if (ServiceExists(PcieSdReaderServices[pi]) && GetServiceStart(PcieSdReaderServices[pi]) == 4) SetServiceStart(PcieSdReaderServices[pi], 3);
                }
                RemoveModuleDenyPolicies("storage");
                SetRegDword(RegStoragePolPath, "WriteProtect", 0);

                bool reEnabledStorParentOpen = false;
                bool reEnabledAnyStorOpen = false;
                foreach (PnpNode n in graph.Values)
                {
                    bool isStorChild = ((n.ClassName == "SCSIAdapter" || n.ClassName == "USBSTOR" || n.ClassName == "DiskDrive" || (n.ClassName == "CDROM" && cdRomState != "Locked") || n.ClassName == "Volume") &&
                                        (HasUsbAncestor(n.InstanceId, graph) || n.InstanceId.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase))) ||
                                       IsPcieCardReaderNode(n, graph);
                    bool isStorParent = IsUsbStorageParentNode(n, graph);
                    if (!isStorChild && !isStorParent) continue;
                    Dictionary<string, object> blHit;
                    if (IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) continue;
                    if (n.IsDisabled)
                    {
                        if (FastPnp.SetDeviceState(n.InstanceId, true))
                        {
                            reEnabledAnyStorOpen = true;
                            if (isStorParent) reEnabledStorParentOpen = true;
                        }
                    }
                    else if (n.Present && !n.IsStarted && n.HasProblem && IsBlockedUsbProblemCode(n.ProblemCode))
                    {
                        string pRescanOp;
                        if (RecoverStuckUsbNode(n, graph, false, out pRescanOp))
                        {
                            reEnabledAnyStorOpen = true;
                            reEnabledStorParentOpen = true;
                        }
                    }
                    else if (wasGlobalWriteProtect && n.Present && n.IsStarted && isStorParent && !ShouldSkipCompositeUsbParentCycle(n, graph) && !IsHostAppUsbNode(n, graph))
                    {
                        // V19-H12 / V20-H7 / V21-M9: Cycle USBSTOR/UASPStor parent (bypassCooldown=true on explicit Open, skipping usbccgp root when &MI_xx child exists) so USBSTOR.SYS drops cached WriteProtect=1!
                        if (CycleUsbStorParentWithRetry(n.InstanceId, true))
                        {
                            reEnabledAnyStorOpen = true;
                            reEnabledStorParentOpen = true;
                        }
                    }
                }
                if (reEnabledStorParentOpen)
                {
                    FastPnp.RescanHardware(true);
                }
                // Clear kernel disk Read-Only immediately (blacklisted drives stay Read-Only/disabled)
                NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(false, _hostIsUsbStorage ? _hostDiskNumber : -1, null, blSerials);
                if (reEnabledAnyStorOpen)
                {
                    ScheduleDelayedClearUsbReadOnlyIfOpen();
                }
                return reEnabledAnyStorOpen || reEnabledStorParentOpen;
            }
            return false;
        }

        // V21-H11: Re-assert kernel disk ReadOnly ~900ms after re-enabling disabled USB storage parents when switching Locked -> ReadOnly!
        private void ScheduleDelayedEnforceUsbReadOnlyIfReadOnly()
        {
            if (_portable || _uninstalled || _disposed) return;
            try
            {
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        Thread.Sleep(900);
                        if (_uninstalled || _disposed) return;
                        bool rErr;
                        Dictionary<string, object> curCfg = LoadSecurityConfig(out rErr);
                        if (rErr) return;
                        if (!string.Equals(GetStr(curCfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase) ||
                            GetBool(curCfg, "TimedUnlockActive", false) ||
                            GetBool(curCfg, "MasterKeyUnlockActive", false))
                        {
                            return;
                        }
                        List<Dictionary<string, object>> curWl = LoadWhitelistRaw(false);
                        List<Dictionary<string, object>> curBl = LoadBlacklistRaw();
                        Dictionary<string, PnpNode> curGraph = FastPnp.ScanGraph(true);
                        NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(
                            true,
                            _hostIsUsbStorage ? _hostDiskNumber : -1,
                            ExtractWhitelistSerialsForReadOnly(curWl, curBl, curCfg, curGraph),
                            ExtractBlacklistSerialsForReadOnly(curBl, curGraph));
                    }
                    catch { }
                });
            }
            catch { }
        }

        private void ScheduleDelayedClearUsbReadOnlyIfOpen()
        {
            if (_portable || _uninstalled || _disposed) return;
            try
            {
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        Thread.Sleep(900);
                        if (_uninstalled || _disposed) return;
                        bool curCfgReadErr;
                        Dictionary<string, object> curCfg = LoadSecurityConfig(out curCfgReadErr);
                        if (curCfgReadErr) return;
                        if (!string.Equals(GetStr(curCfg, "IntendedStorage", "Open"), "Open", StringComparison.OrdinalIgnoreCase)) return;
                        List<Dictionary<string, object>> curBl = LoadBlacklistRaw();
                        Dictionary<string, PnpNode> curGraph = FastPnp.ScanGraph(true);
                        List<string> blSer = ExtractBlacklistSerialsForReadOnly(curBl, curGraph);
                        NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(false, _hostIsUsbStorage ? _hostDiskNumber : -1, null, blSer);
                    }
                    catch { }
                });
            }
            catch { }
        }

        private void ApplyMtpCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl)
        {
            ApplyMtpCore(lockIt, graph, protectedSet, wl, "Locked");
        }

        private void ApplyMtpCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, string storageState)
        {
            ApplyMtpCore(lockIt, graph, protectedSet, wl, storageState, false);
        }

        // V19-L3: Safe per-process kill with guaranteed Dispose() so an AccessDenied on one process never aborts killing the rest
        private static void KillProcessesByNameSafe(string procName)
        {
            Process[] procs = null;
            try { procs = Process.GetProcessesByName(procName); } catch { return; }
            if (procs == null) return;
            for (int i = 0; i < procs.Length; i++)
            {
                Process p = procs[i];
                if (p == null) continue;
                try { p.Kill(); } catch { }
                finally { try { p.Dispose(); } catch { } }
            }
        }

        private void ApplyMtpCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, string storageState, bool unlockingAllModules)
        {
            ApplyMtpCore(lockIt, graph, protectedSet, wl, storageState, unlockingAllModules, false);
        }

        private void ApplyMtpCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, string storageState, bool unlockingAllModules, bool ignoreBlacklistForUninstall)
        {
            List<Dictionary<string, object>> bl = ignoreBlacklistForUninstall ? new List<Dictionary<string, object>>() : LoadBlacklistRaw();
            if (lockIt)
            {
                SetWin32ServiceMode("WPDBusEnum", true);
                if (ServiceExists("WpdUpFltr")) SetServiceStart("WpdUpFltr", 4);
                KillProcessesByNameSafe("adb");

                SetModuleDenyPolicies("mtp",
                    new string[] {
                        "{eec5ad98-8080-425f-922a-dabf3de3f69a}",
                        "{6bdd1fc6-810f-11d0-bec7-08002be2092f}",
                        "{3f966bd9-fa04-4ec5-991c-d326973b5128}",
                        "{f72fe0d4-cbcb-407d-8814-9ed673d0dd6b}"
                    },
                    new string[] {
                        @"WPDBUSENUMROOT\UMB", @"USB\MS_COMP_MTP", @"USB\MS_COMP_PTP",
                        @"USB\Class_06&SubClass_01&Prot_01", @"USB\Class_06&SubClass_01", @"USB\Class_06",
                        @"USB\Class_FF&SubClass_42&Prot_01", @"USB\Class_FF&SubClass_42"
                    });

                foreach (PnpNode n in graph.Values)
                {
                    if (!n.Present || !n.IsStarted) continue;
                    Dictionary<string, object> blMtpHit;
                    bool isBlMtp = IsBlacklistedInGraph(n.InstanceId, bl, graph, out blMtpHit);
                    if (n.ClassName == "WPD" || n.ClassName == "Portable Devices" || n.ClassName == "AndroidUsbDeviceClass")
                    {
                        if (isBlMtp || !IsWhitelistedInGraph(n.InstanceId, wl, graph)) FastPnp.SetDeviceState(n.InstanceId, false);
                        continue;
                    }
                    if (n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(n.Service, "USBSTOR", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(n.Service, "UASPStor", StringComparison.OrdinalIgnoreCase) &&
                        !IsUsbHubNode(n) &&
                        !(string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase) && !IsUsbTetheringNetworkNode(n, graph)) &&
                        !HasWiredEthernetDescendant(n.InstanceId, graph) &&
                        (HasMtpOrAdbCompatibleId(n) || RxPhoneVid.IsMatch(n.InstanceId) || RxPhoneName.IsMatch(n.DisplayName)))
                    {
                        if (!isBlMtp && !string.Equals(storageState, "Locked", StringComparison.OrdinalIgnoreCase) && IsUsbStorageParentNode(n, graph))
                        {
                            continue;
                        }
                        if (isBlMtp || !IsSafePeripheral(n, graph, protectedSet, wl))
                        {
                            FastPnp.SetDeviceState(n.InstanceId, false);
                        }
                    }
                }
            }
            else
            {
                SetWin32ServiceMode("WPDBusEnum", false);
                if (ServiceExists("WpdUpFltr") && GetServiceStart("WpdUpFltr") == 4) SetServiceStart("WpdUpFltr", 3);
                RemoveModuleDenyPolicies("mtp");

                Dictionary<string, object> mtpUnlockCfg = unlockingAllModules ? null : LoadSecurityConfig();
                bool lockTethMtp = !unlockingAllModules && string.Equals(GetStr(mtpUnlockCfg, "IntendedTether", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                bool lockWifiMtp = !unlockingAllModules && string.Equals(GetStr(mtpUnlockCfg, "IntendedWifiBt", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                bool lockPortMtp = !unlockingAllModules && string.Equals(GetStr(mtpUnlockCfg, "IntendedPortNew", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                foreach (PnpNode n in graph.Values)
                {
                    if (!n.IsDisabled) continue;
                    if (n.ClassName == "WPD" || n.ClassName == "Portable Devices" || n.ClassName == "AndroidUsbDeviceClass" ||
                        (n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) &&
                         (HasMtpOrAdbCompatibleId(n) || RxPhoneVid.IsMatch(n.InstanceId) || RxPhoneName.IsMatch(n.DisplayName))))
                    {
                        Dictionary<string, object> blHit;
                        if (IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) continue;
                        if (!IsWhitelistedInGraph(n.InstanceId, wl, graph))
                        {
                            if (lockPortMtp && n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) && !IsUsbHubNode(n) && !protectedSet.Contains(n.InstanceId)) continue;
                            if (string.Equals(storageState, "Locked", StringComparison.OrdinalIgnoreCase) && IsUsbStorageParentNode(n, graph)) continue;
                            if (lockTethMtp && IsUsbTetheringNetworkNode(n, graph)) continue;
                            if (lockWifiMtp &&
                                ((string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase) && HasUsbAncestor(n.InstanceId, graph) && RxWifiName.IsMatch(n.DisplayName)) ||
                                 (string.Equals(n.ClassName, "Bluetooth", StringComparison.OrdinalIgnoreCase) && n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase)))) continue;
                        }
                        FastPnp.SetDeviceState(n.InstanceId, true);
                    }
                }
            }
        }

        private void ApplyTetherCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl)
        {
            ApplyTetherCore(lockIt, graph, protectedSet, wl, false);
        }

        private void ApplyTetherCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, bool unlockingAllModules)
        {
            ApplyTetherCore(lockIt, graph, protectedSet, wl, unlockingAllModules, false);
        }

        private void ApplyTetherCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, bool unlockingAllModules, bool ignoreBlacklistForUninstall)
        {
            List<Dictionary<string, object>> bl = ignoreBlacklistForUninstall ? new List<Dictionary<string, object>>() : LoadBlacklistRaw();
            // V21-L5: Include cellular USB tether drivers (qcusbnet/qcwwan/ew_jucdcncm/zteusbnet) alongside inbox RNDIS/NCM
            string[] svcs = new string[] { "RNDISMP", "RNDISMP6", "UsbNcm", "usbrndis6", "usb_rndisx", "usb8023", "usb80236", "qcusbnet", "qcwwan", "ew_jucdcncm", "zteusbnet", "Netaapl", "Netaapl64", "wmbclass", "usb_cdc_eem", "BthPan" };
            if (lockIt)
            {
                // V19-H14 / V21-H14: Only exempt UsbNcm when a verified NON-BLACKLISTED wired Ethernet dock is currently PRESENT or explicitly Whitelisted!
                bool hasWiredNcmDock = false;
                foreach (PnpNode dn in graph.Values)
                {
                    if ((dn.Present || IsWhitelistedInGraph(dn.InstanceId, wl, graph)) &&
                        string.Equals(dn.ClassName, "Net", StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(dn.Service, "UsbNcm", StringComparison.OrdinalIgnoreCase) &&
                        IsKnownWiredEthernetDockNode(dn, graph))
                    {
                        Dictionary<string, object> blNcmHit;
                        if (!IsBlacklistedInGraph(dn.InstanceId, bl, graph, out blNcmHit))
                        {
                            hasWiredNcmDock = true;
                            break;
                        }
                    }
                }
                foreach (string s in svcs)
                {
                    if (hasWiredNcmDock && string.Equals(s, "UsbNcm", StringComparison.OrdinalIgnoreCase)) continue;
                    if (ServiceExists(s)) SetServiceStart(s, 4);
                }
                List<string> tetherDeny = new List<string>(new string[] {
                    @"USB\MS_COMP_RNDIS",
                    @"USB\Class_E0&SubClass_01&Prot_03", @"USB\Class_EF&SubClass_04&Prot_01",
                    @"USB\Class_02&SubClass_02&Prot_FF", @"USB\Class_02&SubClass_0E"
                });
                if (!hasWiredNcmDock)
                {
                    tetherDeny.Add(@"USB\MS_COMP_WINNCM");
                    tetherDeny.Add(@"USB\MS_COMP_USBNCM");
                    tetherDeny.Add(@"USB\Class_02&SubClass_06");
                    tetherDeny.Add(@"USB\Class_02&SubClass_0D");
                }
                SetModuleDenyPolicies("tether", null, tetherDeny.ToArray());

                foreach (PnpNode n in graph.Values)
                {
                    if (!n.Present || !n.IsStarted || !string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase)) continue;
                    Dictionary<string, object> blTethHit;
                    bool isBlTeth = IsBlacklistedInGraph(n.InstanceId, bl, graph, out blTethHit);
                    if (IsUsbTetheringNetworkNode(n, graph) && (isBlTeth || (!protectedSet.Contains(n.InstanceId) && !IsWhitelistedInGraph(n.InstanceId, wl, graph))))
                    {
                        FastPnp.SetDeviceState(n.InstanceId, false);
                    }
                }
            }
            else
            {
                foreach (string s in svcs) if (ServiceExists(s) && GetServiceStart(s) == 4) SetServiceStart(s, 3);
                RemoveModuleDenyPolicies("tether");

                Dictionary<string, object> tethCfg = unlockingAllModules ? null : LoadSecurityConfig();
                bool lockPortTeth = !unlockingAllModules && string.Equals(GetStr(tethCfg, "IntendedPortNew", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                foreach (PnpNode n in graph.Values)
                {
                    if (!n.IsDisabled || !string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase)) continue;
                    if (IsUsbTetheringNetworkNode(n, graph))
                    {
                        Dictionary<string, object> blHit;
                        if (IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) continue;
                        if (lockPortTeth && n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) && !IsUsbHubNode(n) && !protectedSet.Contains(n.InstanceId) && !IsWhitelistedInGraph(n.InstanceId, wl, graph)) continue;
                        FastPnp.SetDeviceState(n.InstanceId, true);
                    }
                }
            }
        }

        private void ApplyWifiBtCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl)
        {
            ApplyWifiBtCore(lockIt, graph, protectedSet, wl, false);
        }

        private void ApplyWifiBtCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, bool unlockingAllModules)
        {
            ApplyWifiBtCore(lockIt, graph, protectedSet, wl, unlockingAllModules, false);
        }

        private void ApplyWifiBtCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, bool unlockingAllModules, bool ignoreBlacklistForUninstall)
        {
            List<Dictionary<string, object>> bl = ignoreBlacklistForUninstall ? new List<Dictionary<string, object>>() : LoadBlacklistRaw();
            string[] wifiDrvs = new string[] { "rtwlanu", "RtlWlanu", "athurx", "netr28ux", "BthPan" };
            if (lockIt)
            {
                foreach (string d in wifiDrvs) if (ServiceExists(d)) SetServiceStart(d, 4);
                KillProcessesByNameSafe("fsquirt");

                foreach (PnpNode n in graph.Values)
                {
                    if (!n.Present || !n.IsStarted) continue;
                    if (string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase) &&
                        HasUsbAncestor(n.InstanceId, graph) && RxWifiName.IsMatch(n.DisplayName))
                    {
                        Dictionary<string, object> blWifiHit;
                        bool isBlWifi = IsBlacklistedInGraph(n.InstanceId, bl, graph, out blWifiHit);
                        if (isBlWifi || (!protectedSet.Contains(n.InstanceId) && !IsWhitelistedInGraph(n.InstanceId, wl, graph)))
                        {
                            FastPnp.SetDeviceState(n.InstanceId, false);
                        }
                    }
                    else if (string.Equals(n.ClassName, "Bluetooth", StringComparison.OrdinalIgnoreCase) &&
                             n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase))
                    {
                        // V18-M9: Check protectedSet (BT keyboard/mouse) + Whitelist (not broad IsSafePeripheral which exempts paired BT AudioEndpoint/MEDIA headsets!)
                        Dictionary<string, object> blBtHit;
                        bool isBlBt = IsBlacklistedInGraph(n.InstanceId, bl, graph, out blBtHit);
                        if (isBlBt || (!protectedSet.Contains(n.InstanceId) && !IsWhitelistedInGraph(n.InstanceId, wl, graph)))
                        {
                            FastPnp.SetDeviceState(n.InstanceId, false);
                        }
                    }
                }
            }
            else
            {
                foreach (string d in wifiDrvs) if (ServiceExists(d) && GetServiceStart(d) == 4) SetServiceStart(d, 3);
                Dictionary<string, object> wifiCfg = unlockingAllModules ? null : LoadSecurityConfig();
                bool lockPortWifi = !unlockingAllModules && string.Equals(GetStr(wifiCfg, "IntendedPortNew", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
                foreach (PnpNode n in graph.Values)
                {
                    if (!n.IsDisabled) continue;
                    if ((string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase) && HasUsbAncestor(n.InstanceId, graph) && RxWifiName.IsMatch(n.DisplayName)) ||
                        (string.Equals(n.ClassName, "Bluetooth", StringComparison.OrdinalIgnoreCase) && n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase)))
                    {
                        Dictionary<string, object> blHit;
                        if (IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) continue;
                        if (lockPortWifi && n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) && !IsUsbHubNode(n) && !protectedSet.Contains(n.InstanceId) && !IsWhitelistedInGraph(n.InstanceId, wl, graph)) continue;
                        FastPnp.SetDeviceState(n.InstanceId, true);
                    }
                }
            }
        }

        private void ApplyCdRomCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, string storageState)
        {
            ApplyCdRomCore(lockIt, graph, protectedSet, wl, storageState, false);
        }

        private void ApplyCdRomCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl, string storageState, bool ignoreBlacklistForUninstall)
        {
            List<Dictionary<string, object>> bl = ignoreBlacklistForUninstall ? new List<Dictionary<string, object>>() : LoadBlacklistRaw();
            if (lockIt)
            {
                if (ServiceExists("cdrom")) SetServiceStart("cdrom", 4);
                SetModuleDenyPolicies("cdrom",
                    new string[] { "{4d36e965-e325-11ce-bfc1-08002be10318}" },
                    new string[] { @"GenCdRom", @"USB\Class_08&SubClass_02", @"USB\Class_08&SubClass_05" });

                foreach (PnpNode n in graph.Values)
                {
                    if (n.Present && n.IsStarted && string.Equals(n.ClassName, "CDROM", StringComparison.OrdinalIgnoreCase))
                    {
                        Dictionary<string, object> blCdHit;
                        bool isBlCd = IsBlacklistedInGraph(n.InstanceId, bl, graph, out blCdHit);
                        if (isBlCd || (!protectedSet.Contains(n.InstanceId) && !IsWhitelistedInGraph(n.InstanceId, wl, graph)))
                        {
                            FastPnp.SetDeviceState(n.InstanceId, false);
                        }
                    }
                }
            }
            else
            {
                if (ServiceExists("cdrom") && GetServiceStart("cdrom") == 4) SetServiceStart("cdrom", 3);
                RemoveModuleDenyPolicies("cdrom");

                foreach (PnpNode n in graph.Values)
                {
                    if (n.IsDisabled && string.Equals(n.ClassName, "CDROM", StringComparison.OrdinalIgnoreCase))
                    {
                        Dictionary<string, object> blHit;
                        if (IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) continue;
                        if (storageState == "Locked" && HasUsbAncestor(n.InstanceId, graph) && !IsWhitelistedInGraph(n.InstanceId, wl, graph))
                        {
                            continue;
                        }
                        FastPnp.SetDeviceState(n.InstanceId, true);
                    }
                }
            }
        }

        private void ApplyPortNewCore(bool lockIt, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet)
        {
            if (lockIt)
            {
                SetRegDword(RegRestrictionsPath, "DenyUnspecified", 1);
                SetRegDword(RegRestrictionsPath, "DenyRemovableDevices", 1);

                // Keep Root Hubs & Host Controllers awake if MasterKeyEnabled so plugging the Admin USB Key into any port wakes immediately
                bool keepControllersAwakeForMasterKey = GetBool(LoadSecurityConfig(), "MasterKeyEnabled", false);
                if (!keepControllersAwakeForMasterKey)
                {
                    foreach (PnpNode n in graph.Values)
                    {
                        if (n.Present && n.IsStarted && IsUsbRootHubNode(n) && !protectedSet.Contains(n.InstanceId))
                        {
                            FastPnp.SetDeviceState(n.InstanceId, false);
                        }
                    }
                    foreach (PnpNode n in graph.Values)
                    {
                        if (n.Present && n.IsStarted && IsUsbHostControllerNode(n) && !protectedSet.Contains(n.InstanceId))
                        {
                            FastPnp.SetDeviceState(n.InstanceId, false);
                        }
                    }
                }
                // V18-M9: Immediately disable already-connected unauthorized USB\VID_* leaf devices (even on single-xHCI or MasterKeyEnabled PCs!)
                List<Dictionary<string, object>> portLockWl = LoadWhitelistRaw();
                List<Dictionary<string, object>> portLockBl = LoadBlacklistRaw();
                foreach (PnpNode n in graph.Values)
                {
                    if (!n.Present || !n.IsStarted) continue;
                    if (!n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase)) continue;
                    if (IsUsbHubNode(n)) continue;
                    Dictionary<string, object> blPortHit;
                    bool isBlPort = IsBlacklistedInGraph(n.InstanceId, portLockBl, graph, out blPortHit);
                    if (isBlPort || (!protectedSet.Contains(n.InstanceId) && !IsWhitelistedInGraph(n.InstanceId, portLockWl, graph)))
                    {
                        FastPnp.SetDeviceState(n.InstanceId, false);
                    }
                }
            }
            else
            {
                DeleteRegValue(RegRestrictionsPath, "DenyUnspecified");
                DeleteRegValue(RegRestrictionsPath, "DenyRemovableDevices");

                bool enabledCtrl = false;
                foreach (PnpNode n in graph.Values)
                {
                    if (n.IsDisabled && IsUsbHostControllerNode(n))
                    {
                        if (FastPnp.SetDeviceState(n.InstanceId, true)) enabledCtrl = true;
                    }
                }
                if (enabledCtrl)
                {
                    FastPnp.RescanHardware();
                    Thread.Sleep(500);
                    graph = FastPnp.ScanGraph(false);
                }

                bool enabledHub = false;
                foreach (PnpNode n in graph.Values)
                {
                    if (n.IsDisabled && (IsUsbRootHubNode(n) || IsUsbHubNode(n)))
                    {
                        if (FastPnp.SetDeviceState(n.InstanceId, true)) enabledHub = true;
                    }
                }
                if (enabledCtrl || enabledHub)
                {
                    FastPnp.RescanHardware();
                    Thread.Sleep(400);
                    graph = FastPnp.ScanGraph(false);
                }

                Dictionary<string, object> portCfg = LoadSecurityConfig();
                List<Dictionary<string, object>> portWl = LoadWhitelistRaw();
                List<Dictionary<string, object>> portBl = LoadBlacklistRaw();
                bool enabledDev = false;
                foreach (PnpNode n in graph.Values)
                {
                    bool isStuckPort = n.Present && !n.IsStarted && n.HasProblem && IsBlockedUsbProblemCode(n.ProblemCode);
                    if (!n.IsDisabled && !isStuckPort) continue;
                    if (!n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase)) continue;
                    if (IsUsbHubNode(n)) continue;
                    if (ShouldReEnableUsbNodeUnderPolicy(n, graph, portCfg, portWl, portBl, protectedSet, true))
                    {
                        string pRescanPort;
                        bool okPort = n.IsDisabled ? FastPnp.SetDeviceState(n.InstanceId, true) : RecoverStuckUsbNode(n, graph, false, out pRescanPort);
                        if (okPort) enabledDev = true;
                    }
                }
                if (enabledDev)
                {
                    FastPnp.RescanHardware(true);
                }
            }
        }

        private static void StoreIntendedStates(
            Dictionary<string, object> cfg,
            string stStorage, string stMtp, string stTether, string stWifiBt, string stCdRom, string stPort)
        {
            cfg["IntendedStorage"] = stStorage;
            cfg["IntendedMtp"] = stMtp;
            cfg["IntendedTether"] = stTether;
            cfg["IntendedWifiBt"] = stWifiBt;
            cfg["IntendedCdRom"] = stCdRom;
            cfg["IntendedPortNew"] = stPort;
        }

        // ---------------- PUBLIC PRESET, MODULE & TIMED UNLOCK ACTIONS ----------------

        public static string CanonicalizePresetMode(string mode)
        {
            string m = (mode ?? string.Empty).Trim();
            if (string.Equals(m, "Full", StringComparison.OrdinalIgnoreCase)) return "Full";
            if (string.Equals(m, "Safe", StringComparison.OrdinalIgnoreCase)) return "Safe";
            if (string.Equals(m, "ReadOnly", StringComparison.OrdinalIgnoreCase)) return "ReadOnly";
            return string.Empty;
        }

        private void ApplyPresetInternal(string mode, Dictionary<string, object> cfg)
        {
            string normMode = CanonicalizePresetMode(mode);
            if (string.IsNullOrEmpty(normMode))
            {
                throw new ArgumentException("Mode preset tidak valid: " + (mode ?? ""));
            }
            mode = normMode;

            List<Dictionary<string, object>> wl = LoadWhitelistRaw();
            Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(false);
            HashSet<string> protectedSet = BuildProtectedSet(graph, wl);

            string s1, s2, s3, s4, s5, s6, liveMode, liveLabel;
            ReadModuleStates(graph, cfg, wl, out s1, out s2, out s3, out s4, out s5, out s6, out liveMode, out liveLabel);

            BackupSystemState(liveMode);
            SyncAllowDeviceIdsPolicy();

            if (mode != "Full")
            {
                ApplyPortNewCore(false, graph, protectedSet);
                graph = FastPnp.ScanGraph(false);
                protectedSet = BuildProtectedSet(graph, wl);
            }

            string targetStorage = (mode == "ReadOnly") ? "ReadOnly" : "Locked";
            bool lockCd = (mode == "Full" || mode == "Safe");

            // V21-H11: Persist IntendedStorage="ReadOnly" BEFORE re-enabling disabled USB storage parents so Service ApplyFastReadOnlyOnDiskArrival locks newly mounted disks immediately!
            if (targetStorage == "ReadOnly" && !_portable && !_uninstalled)
            {
                cfg["IntendedStorage"] = "ReadOnly";
                cfg["TimedUnlockActive"] = false;
                cfg["MasterKeyUnlockActive"] = false;
                SaveSecurityConfig(cfg);
            }
            ApplyStorageCore(targetStorage, graph, protectedSet, wl, lockCd ? "Locked" : "Open");
            ApplyMtpCore(true, graph, protectedSet, wl, targetStorage);
            ApplyTetherCore(true, graph, protectedSet, wl);
            ApplyWifiBtCore(true, graph, protectedSet, wl);
            ApplyCdRomCore(lockCd, graph, protectedSet, wl, targetStorage);

            if (mode == "Full")
            {
                ApplyPortNewCore(true, graph, protectedSet);
            }

            cfg["WifiBtLocked"] = true;
            cfg["BlockBluetooth"] = true;
            cfg["CurrentMode"] = mode;
            cfg["TimedUnlockActive"] = false;
            cfg["TimedUnlockUntilTicks"] = "0";
            cfg["MasterKeyUnlockActive"] = false;
            cfg["MasterKeyArmedOnRemove"] = GetBool(cfg, "MasterKeyEnabled", false) && IsMasterKeyPluggedInInternal(cfg, null);
            StoreIntendedStates(cfg, targetStorage, "Locked", "Locked", "Locked", lockCd ? "Locked" : "Open", mode == "Full" ? "Locked" : "Open");
            SaveSecurityConfig(cfg);
            SeedPresentBlockedUsbBaselineLocked();
            InvalidateLiveModeCache();
        }

        private void InvalidateLiveModeCache()
        {
            _cachedLiveMode = string.Empty;
            _cachedLiveModeLabel = string.Empty;
        }

        private void UnlockUsbOnlyInternal(Dictionary<string, object> cfg)
        {
            UnlockUsbOnlyInternal(cfg, false);
        }

        private void UnlockUsbOnlyInternal(Dictionary<string, object> cfg, bool clearBlacklistForUninstall)
        {
            UnlockUsbOnlyInternal(cfg, clearBlacklistForUninstall, false);
        }

        private void UnlockUsbOnlyInternal(Dictionary<string, object> cfg, bool clearBlacklistForUninstall, bool forceCycleFromWriteProtect)
        {
            List<Dictionary<string, object>> wl = LoadWhitelistRaw();
            Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(false);
            HashSet<string> protectedSet = BuildProtectedSet(graph, wl);

            // V19-H12 / V20-C2 / V20-H7 / V21-H11 / V21-H13: Capture WriteProtect/ReadOnly state FIRST, then persist ALL Intended*=Open + CurrentMode=Open BEFORE restoring registry/drivers so live Windows Service never fights CLI Unlock!
            bool wasGlobalWpBeforeRestore = forceCycleFromWriteProtect ||
                                            (GetRegDword(RegStoragePolPath, "WriteProtect", 0) == 1) ||
                                            string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase);
            if (!_portable && !_uninstalled)
            {
                cfg["WifiBtLocked"] = false;
                cfg["BlockBluetooth"] = false;
                cfg["CurrentMode"] = "Open";
                cfg["TimedUnlockActive"] = false;
                cfg["TimedUnlockUntilTicks"] = "0";
                cfg["MasterKeyUnlockActive"] = false;
                StoreIntendedStates(cfg, "Open", "Open", "Open", "Open", "Open", "Open");
                SaveSecurityConfig(cfg);
            }
            ApplyPortNewCore(false, graph, protectedSet);
            RestoreSystemState();

            graph = FastPnp.ScanGraph(false);
            protectedSet = BuildProtectedSet(graph, wl);
            bool storCycledOrReEnabled = ApplyStorageCore("Open", graph, protectedSet, wl, "Open", wasGlobalWpBeforeRestore, clearBlacklistForUninstall);
            ApplyMtpCore(false, graph, protectedSet, wl, "Open", true, clearBlacklistForUninstall);
            ApplyTetherCore(false, graph, protectedSet, wl, true, clearBlacklistForUninstall);
            ApplyWifiBtCore(false, graph, protectedSet, wl, true, clearBlacklistForUninstall);
            ApplyCdRomCore(false, graph, protectedSet, wl, "Open", clearBlacklistForUninstall);

            if (!_portable)
            {
                List<Dictionary<string, object>> curBlUnlock = clearBlacklistForUninstall ? null : LoadBlacklistRaw();
                bool reEnabledAnyUsb = false;
                foreach (PnpNode n in graph.Values)
                {
                    bool isStuckUnlock = n.Present && !n.IsStarted && n.HasProblem && IsBlockedUsbProblemCode(n.ProblemCode);
                    if (!n.IsDisabled && !isStuckUnlock) continue;
                    bool isUsbOrSd = HasUsbAncestor(n.InstanceId, graph) ||
                                     n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) ||
                                     n.InstanceId.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase) ||
                                     (clearBlacklistForUninstall && (
                                         IsPcieCardReaderNode(n, graph) ||
                                         string.Equals(n.ClassName, "CDROM", StringComparison.OrdinalIgnoreCase) ||
                                         n.InstanceId.StartsWith(@"BTH\", StringComparison.OrdinalIgnoreCase) ||
                                         n.InstanceId.StartsWith(@"BTHENUM\", StringComparison.OrdinalIgnoreCase)));
                    if (!isUsbOrSd) continue;
                    if (!clearBlacklistForUninstall)
                    {
                        if (!n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) &&
                            !n.InstanceId.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase) &&
                            !RxSafeStorageVolumeSpecific.IsMatch(n.InstanceId) &&
                            !RxSafeSwdWpdSpecific.IsMatch(n.InstanceId)) continue;
                        Dictionary<string, object> blHitU;
                        if (IsBlacklistedInGraph(n.InstanceId, curBlUnlock, graph, out blHitU)) continue;
                    }
                    try
                    {
                        string pRescanU;
                        bool okU = n.IsDisabled ? FastPnp.SetDeviceState(n.InstanceId, true) : RecoverStuckUsbNode(n, graph, false, out pRescanU);
                        if (okU) reEnabledAnyUsb = true;
                    }
                    catch { }
                }
                if (reEnabledAnyUsb)
                {
                    try { FastPnp.RescanHardware(true); } catch { }
                }
                if (clearBlacklistForUninstall && (reEnabledAnyUsb || storCycledOrReEnabled || wasGlobalWpBeforeRestore))
                {
                    // V20-H10 / V21-H12: Always run synchronous ReadOnly clear during Uninstall (even from ReadOnly mode where reEnabledAnyUsb==false but USBSTOR parents cycled!)
                    try { Thread.Sleep(600); } catch { }
                    NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(false, _hostIsUsbStorage ? _hostDiskNumber : -1, null, null);
                }
                else if (reEnabledAnyUsb)
                {
                    ScheduleDelayedClearUsbReadOnlyIfOpen();
                }
            }

            cfg["WifiBtLocked"] = false;
            cfg["BlockBluetooth"] = false;
            cfg["CurrentMode"] = "Open";
            cfg["TimedUnlockActive"] = false;
            cfg["TimedUnlockUntilTicks"] = "0";
            StoreIntendedStates(cfg, "Open", "Open", "Open", "Open", "Open", "Open");
            if (!clearBlacklistForUninstall)
            {
                SyncBlacklistDenyPoliciesInternal(LoadBlacklistRaw());
            }
            InvalidateLiveModeCache();
        }

        private void UnlockAllForUninstallInternal()
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                UnlockUsbOnlyInternal(cfg, true);
                cfg["MasterKeyUnlockActive"] = false;
                cfg["MasterKeyArmedOnRemove"] = false;
                SaveSecurityConfig(cfg);
            }
            finally { _gate.Release(); }
        }

        public void ApplyPreset(string mode)
        {
            ThrowIfUninstalledInternal();
            if (_portable && IsSystemProtectionActiveOnHost())
            {
                throw new InvalidOperationException("Mode portable tidak diizinkan mengubah kunci USB pada PC yang terproteksi.");
            }
            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                Dictionary<string, object> cfg = LoadSecurityConfig();
                ApplyPresetInternal(mode, cfg);
                WriteLog("USB_LOCK", "Preset=" + mode);
            }
            finally { _gate.Release(); }
        }

        public void UnlockAll()
        {
            UnlockAllCore(false);
        }

        private void UnlockAllCore(bool forceCycleFromWriteProtect)
        {
            ThrowIfUninstalledInternal();
            if (_portable && IsSystemProtectionActiveOnHost())
            {
                throw new InvalidOperationException("Mode portable tidak diizinkan membuka kunci USB pada PC yang terproteksi.");
            }
            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                Dictionary<string, object> cfg = LoadSecurityConfig();
                UnlockUsbOnlyInternal(cfg, false, forceCycleFromWriteProtect);
                cfg["MasterKeyUnlockActive"] = false;
                cfg["MasterKeyArmedOnRemove"] = false;
                SaveSecurityConfig(cfg);
                WriteLog("USB_UNLOCK", "Semua kunci USB dibuka");
            }
            finally { _gate.Release(); }
        }

        public void SetModule(string module, string targetState)
        {
            SetModuleCore(module, targetState, false);
        }

        private void SetModuleCore(string module, string targetState, bool forceCycleFromWriteProtect)
        {
            ThrowIfUninstalledInternal();
            if (_portable && IsSystemProtectionActiveOnHost())
            {
                throw new InvalidOperationException("Mode portable tidak diizinkan mengubah modul USB pada PC yang terproteksi.");
            }
            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                Dictionary<string, object> cfg = LoadSecurityConfig();
                List<Dictionary<string, object>> wl = LoadWhitelistRaw();
                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(false);
                HashSet<string> protectedSet = BuildProtectedSet(graph, wl);

                string sStorage, sMtp, sTether, sWifi, sCdRom, sPort, liveMode, liveLabel;
                ReadModuleStates(graph, cfg, wl, out sStorage, out sMtp, out sTether, out sWifi, out sCdRom, out sPort, out liveMode, out liveLabel);

                if (targetState != "Open")
                {
                    BackupSystemState(liveMode);
                    SyncAllowDeviceIdsPolicy();
                }

                if (module == "Storage")
                {
                    bool wasRoOrWpMod = forceCycleFromWriteProtect ||
                                        string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase) ||
                                        (GetRegDword(RegStoragePolPath, "WriteProtect", 0) == 1);
                    // V21-H11: Persist IntendedStorage BEFORE ApplyStorageCore for BOTH Open (when leaving ReadOnly/WP) AND ReadOnly!
                    if (!_portable && !_uninstalled && ((targetState == "Open" && wasRoOrWpMod) || targetState == "ReadOnly"))
                    {
                        cfg["IntendedStorage"] = targetState;
                        cfg["TimedUnlockActive"] = false;
                        cfg["MasterKeyUnlockActive"] = false;
                        SaveSecurityConfig(cfg);
                    }
                    ApplyStorageCore(targetState, graph, protectedSet, wl, sCdRom, targetState == "Open" && wasRoOrWpMod, false);
                    cfg["IntendedStorage"] = targetState;
                    WriteLog("MANUAL_STORAGE", "Flashdisk/HDD/SD -> " + targetState.ToUpperInvariant());
                }
                else if (module == "Mtp")
                {
                    ApplyMtpCore(targetState == "Locked", graph, protectedSet, wl, sStorage);
                    WriteLog("MANUAL_MTP", "Kabel Data HP -> " + targetState.ToUpperInvariant());
                }
                else if (module == "Tether")
                {
                    ApplyTetherCore(targetState == "Locked", graph, protectedSet, wl);
                    if (targetState == "Open" && sWifi == "Locked") SetServiceStart("BthPan", 4);
                    WriteLog("MANUAL_TETHER", "Internet USB -> " + targetState.ToUpperInvariant());
                }
                else if (module == "WifiBt")
                {
                    ApplyWifiBtCore(targetState == "Locked", graph, protectedSet, wl);
                    if (targetState == "Open" && sTether == "Locked") SetServiceStart("BthPan", 4);
                    cfg["WifiBtLocked"] = (targetState == "Locked");
                    cfg["BlockBluetooth"] = (targetState == "Locked");
                    WriteLog("MANUAL_WIFIBT", "Dongle WiFi & BT USB -> " + targetState.ToUpperInvariant());
                }
                else if (module == "CdRom")
                {
                    ApplyCdRomCore(targetState == "Locked", graph, protectedSet, wl, sStorage);
                    WriteLog("MANUAL_CDROM", "Drive CD/DVD Optik -> " + targetState.ToUpperInvariant());
                }
                else if (module == "PortNew")
                {
                    ApplyPortNewCore(targetState == "Locked", graph, protectedSet);
                    WriteLog("MANUAL_PORT", "Port Kosong & Alat Baru -> " + targetState.ToUpperInvariant());
                }

                cfg["TimedUnlockActive"] = false;
                cfg["TimedUnlockUntilTicks"] = "0";
                cfg["MasterKeyUnlockActive"] = false;
                ReadModuleStates(FastPnp.ScanGraph(true), cfg, wl, out sStorage, out sMtp, out sTether, out sWifi, out sCdRom, out sPort, out liveMode, out liveLabel);
                if (liveMode == "Open")
                {
                    RestoreSystemState();
                    SyncBlacklistDenyPoliciesInternal(LoadBlacklistRaw());
                }
                cfg["CurrentMode"] = liveMode;
                cfg["TimedUnlockActive"] = false;
                cfg["TimedUnlockUntilTicks"] = "0";
                cfg["MasterKeyUnlockActive"] = false;
                cfg["MasterKeyArmedOnRemove"] = (liveMode != "Open") && GetBool(cfg, "MasterKeyEnabled", false) && IsMasterKeyPluggedInInternal(cfg, null);
                StoreIntendedStates(cfg, sStorage, sMtp, sTether, sWifi, sCdRom, sPort);
                SaveSecurityConfig(cfg);
                if (targetState == "Locked") SeedPresentBlockedUsbBaselineLocked();
            }
            finally { _gate.Release(); }
        }

        internal static void ResolveTimedUnlockRestoreFromConfig(
            Dictionary<string, object> cfg,
            string liveMode,
            string sStorage, string sMtp, string sTether, string sWifi, string sCdRom, string sPort,
            out string restoreModeOut)
        {
            restoreModeOut = GetStr(cfg, "TimedRestoreMode", "Safe");
            if (GetBool(cfg, "TimedUnlockActive", false)) return;
            if (GetBool(cfg, "MasterKeyUnlockActive", false))
            {
                // Preserve original pre-MasterKey restore mode & custom snapshot so TimedUnlock never downgrades Full/Custom -> Safe
                string mkRestore = GetStr(cfg, "MasterKeyRestoreMode", "Safe");
                restoreModeOut = !string.IsNullOrEmpty(mkRestore) ? mkRestore : "Safe";
                Dictionary<string, object> mkSnap = cfg.ContainsKey("MasterKeyCustomSnapshot") ? (cfg["MasterKeyCustomSnapshot"] as Dictionary<string, object>) : null;
                if (mkSnap != null && mkSnap.Count > 0)
                {
                    cfg["TimedCustomSnapshot"] = new Dictionary<string, object>(mkSnap);
                }
            }
            else if (liveMode != "Open")
            {
                restoreModeOut = liveMode;
                Dictionary<string, object> snap = new Dictionary<string, object>();
                snap["Storage"] = sStorage;
                snap["Mtp"] = sMtp;
                snap["Tether"] = sTether;
                snap["WifiBt"] = sWifi;
                snap["CdRom"] = sCdRom;
                snap["PortNew"] = sPort;
                cfg["TimedCustomSnapshot"] = snap;
            }
            else
            {
                restoreModeOut = "Safe";
            }
        }

        public void StartTimedUnlock(int minutes)
        {
            ThrowIfUninstalledInternal();
            if (_portable && IsSystemProtectionActiveOnHost())
            {
                throw new InvalidOperationException("Mode portable tidak diizinkan mengubah kunci USB pada PC yang terproteksi.");
            }
            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                Dictionary<string, object> cfg = LoadSecurityConfig();
                List<Dictionary<string, object>> wl = LoadWhitelistRaw();
                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(false);
                HashSet<string> protectedSet = BuildProtectedSet(graph, wl);

                string sStorage, sMtp, sTether, sWifi, sCdRom, sPort, liveMode, liveLabel;
                ReadModuleStates(graph, cfg, wl, out sStorage, out sMtp, out sTether, out sWifi, out sCdRom, out sPort, out liveMode, out liveLabel);

                string restoreMode;
                ResolveTimedUnlockRestoreFromConfig(cfg, liveMode, sStorage, sMtp, sTether, sWifi, sCdRom, sPort, out restoreMode);

                // V16-M8: Reuse UnlockUsbOnlyInternal so USB\VID_* re-enable loop and unlockingAllModules run identically to UnlockAll
                UnlockUsbOnlyInternal(cfg);

                DateTime untilUtc = DateTime.UtcNow.AddMinutes(Math.Max(1, minutes));
                cfg["TimedUnlockActive"] = true;
                cfg["TimedRestoreMode"] = restoreMode;
                cfg["TimedUnlockUntilTicks"] = untilUtc.Ticks.ToString();
                cfg["MasterKeyUnlockActive"] = false;
                cfg["MasterKeyArmedOnRemove"] = false;
                SaveSecurityConfig(cfg);
                InvalidateLiveModeCache();
                WriteLog("TIMED_UNLOCK", string.Format("Buka sementara {0} menit (akan kembali ke {1})", minutes, restoreMode));
            }
            finally { _gate.Release(); }
        }

        private void RestoreModeOrSnapshotInternal(string restoreMode, string snapshotKey, Dictionary<string, object> cfg)
        {
            if (restoreMode == "Open")
            {
                UnlockUsbOnlyInternal(cfg);
                SaveSecurityConfig(cfg);
            }
            else if (restoreMode == "Full" || restoreMode == "Safe" || restoreMode == "ReadOnly")
            {
                ApplyPresetInternal(restoreMode, cfg);
            }
            else
            {
                Dictionary<string, object> snap = (!string.IsNullOrEmpty(snapshotKey) && cfg.ContainsKey(snapshotKey))
                    ? (cfg[snapshotKey] as Dictionary<string, object>)
                    : null;
                if (snap == null || snap.Count == 0)
                {
                    ApplyPresetInternal("Safe", cfg);
                }
                else
                {
                    string tSt = GetStr(snap, "Storage", "Locked");
                    string tMtp = GetStr(snap, "Mtp", "Locked");
                    string tTet = GetStr(snap, "Tether", "Locked");
                    string tWifi = GetStr(snap, "WifiBt", "Locked");
                    string tCd = GetStr(snap, "CdRom", "Open");
                    string tPort = GetStr(snap, "PortNew", "Open");

                    // V9-M7: All-6-Open Custom snapshot must route through UnlockUsbOnlyInternal so RestoreSystemState cleans Allow*/backup
                    if (tSt == "Open" && tMtp == "Open" && tTet == "Open" && tWifi == "Open" && tCd == "Open" && tPort == "Open")
                    {
                        UnlockUsbOnlyInternal(cfg);
                        cfg["MasterKeyUnlockActive"] = false;
                        cfg["MasterKeyArmedOnRemove"] = false;
                        SaveSecurityConfig(cfg);
                        return;
                    }

                    List<Dictionary<string, object>> wl = LoadWhitelistRaw();
                    Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(false);
                    HashSet<string> protectedSet = BuildProtectedSet(graph, wl);
                    BackupSystemState("Open");
                    SyncAllowDeviceIdsPolicy();

                    if (tPort != "Locked")
                    {
                        ApplyPortNewCore(false, graph, protectedSet);
                        graph = FastPnp.ScanGraph(false);
                        protectedSet = BuildProtectedSet(graph, wl);
                    }
                    // V21-H11: Persist IntendedStorage BEFORE ApplyStorageCore for Custom snapshot transitions (ReadOnly or Open)
                    bool wasRoOrWpSnap = string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase) ||
                                         (GetRegDword(RegStoragePolPath, "WriteProtect", 0) == 1);
                    if (!_portable && !_uninstalled && (tSt == "ReadOnly" || (tSt == "Open" && wasRoOrWpSnap)))
                    {
                        cfg["IntendedStorage"] = tSt;
                        cfg["TimedUnlockActive"] = false;
                        cfg["MasterKeyUnlockActive"] = false;
                        SaveSecurityConfig(cfg);
                    }
                    ApplyStorageCore(tSt, graph, protectedSet, wl, tCd, tSt == "Open" && wasRoOrWpSnap, false);
                    ApplyMtpCore(tMtp == "Locked", graph, protectedSet, wl, tSt);
                    ApplyTetherCore(tTet == "Locked", graph, protectedSet, wl);
                    ApplyWifiBtCore(tWifi == "Locked", graph, protectedSet, wl);
                    if (tWifi == "Open" && tTet == "Locked") SetServiceStart("BthPan", 4);
                    ApplyCdRomCore(tCd == "Locked", graph, protectedSet, wl, tSt);
                    if (tPort == "Locked")
                    {
                        ApplyPortNewCore(true, graph, protectedSet);
                    }

                    cfg["WifiBtLocked"] = (tWifi == "Locked");
                    cfg["BlockBluetooth"] = (tWifi == "Locked");
                    cfg["CurrentMode"] = "Custom";
                    cfg["TimedUnlockActive"] = false;
                    cfg["TimedUnlockUntilTicks"] = "0";
                    cfg["MasterKeyUnlockActive"] = false;
                    cfg["MasterKeyArmedOnRemove"] = GetBool(cfg, "MasterKeyEnabled", false) && IsMasterKeyPluggedInInternal(cfg, null);
                    StoreIntendedStates(cfg, tSt, tMtp, tTet, tWifi, tCd, tPort);
                    SaveSecurityConfig(cfg);
                    SeedPresentBlockedUsbBaselineLocked();
                    InvalidateLiveModeCache();
                }
            }
        }

        public static string ResolveRelockModeWithSchedule(Dictionary<string, object> cfg, DateTime nowLocal, string fallbackMode, out bool fromSchedule)
        {
            fromSchedule = false;
            if (cfg != null && GetBool(cfg, "ScheduleEnabled", false))
            {
                string schedTarget;
                string slot = EvaluateScheduleSlot(cfg, nowLocal, out schedTarget);
                cfg["ScheduleLastSlot"] = slot;
                fromSchedule = true;
                return schedTarget;
            }
            return string.IsNullOrEmpty(fallbackMode) ? "Safe" : fallbackMode;
        }

        private void RelockFromTimedUnlockInternal(Dictionary<string, object> cfg, bool expired)
        {
            string savedRestore = GetStr(cfg, "TimedRestoreMode", "Safe");
            bool fromSchedule;
            string resolvedMode = ResolveRelockModeWithSchedule(cfg, DateTime.Now, savedRestore, out fromSchedule);
            cfg["TimedUnlockActive"] = false;
            cfg["TimedUnlockUntilTicks"] = "0";
            RestoreModeOrSnapshotInternal(resolvedMode, fromSchedule ? null : "TimedCustomSnapshot", cfg);

            string targetLabel = fromSchedule
                ? ("Jadwal Aktif (" + FormatModeDisplayName(resolvedMode) + ")")
                : FormatModeDisplayName(resolvedMode);
            WriteLog("TIMED_RELOCK", expired
                ? ("Waktu buka sementara habis -> otomatis kembali ke " + targetLabel)
                : ("Buka sementara diakhiri manual -> kembali ke " + targetLabel));
        }

        public static bool TryParseHmMinutes(string hm, out int totalMins)
        {
            totalMins = 0;
            if (string.IsNullOrWhiteSpace(hm)) return false;
            string[] parts = hm.Trim().Split(':');
            if (parts.Length != 2) return false;
            int h, m;
            if (!int.TryParse(parts[0], out h) || !int.TryParse(parts[1], out m)) return false;
            if (h < 0 || h > 23 || m < 0 || m > 59) return false;
            totalMins = h * 60 + m;
            return true;
        }

        public static string EvaluateScheduleSlot(Dictionary<string, object> cfg, DateTime nowLocal, out string targetMode)
        {
            string daysCsv = GetStr(cfg, "ScheduleDays", "1,2,3,4,5");
            string startStr = GetStr(cfg, "ScheduleStart", "08:00");
            string endStr = GetStr(cfg, "ScheduleEnd", "17:00");
            string inMode = GetStr(cfg, "ScheduleInsideMode", "Safe");
            string outMode = GetStr(cfg, "ScheduleOutsideMode", "Full");

            int isoDay = ((int)nowLocal.DayOfWeek == 0) ? 7 : (int)nowLocal.DayOfWeek; // 1=Mon .. 7=Sun
            int prevIsoDay = (isoDay == 1) ? 7 : (isoDay - 1);
            bool todayMatch = false;
            bool yesterdayMatch = false;
            foreach (string tok in daysCsv.Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = tok.Trim();
                if (t == isoDay.ToString()) todayMatch = true;
                if (t == prevIsoDay.ToString()) yesterdayMatch = true;
            }

            int startM, endM;
            if (!TryParseHmMinutes(startStr, out startM)) startM = 8 * 60;
            if (!TryParseHmMinutes(endStr, out endM)) endM = 17 * 60;
            int nowM = nowLocal.Hour * 60 + nowLocal.Minute;

            bool timeMatch = false;
            if (startM < endM)
            {
                timeMatch = todayMatch && (nowM >= startM && nowM < endM);
            }
            else if (startM > endM)
            {
                // Overnight shift (e.g. 22:00-06:00): post-midnight belongs to yesterday's active shift day
                timeMatch = (todayMatch && nowM >= startM) || (yesterdayMatch && nowM < endM);
            }

            targetMode = timeMatch ? inMode : outMode;
            return timeMatch ? "IN" : "OUT";
        }

        public static string NormalizePowerScheduleAction(string action)
        {
            string a = (action ?? string.Empty).Trim();
            if (string.Equals(a, "Restart", StringComparison.OrdinalIgnoreCase)) return "Restart";
            if (string.Equals(a, "Sleep", StringComparison.OrdinalIgnoreCase)) return "Sleep";
            return "Shutdown";
        }

        public static int NormalizePowerWarnSeconds(int sec)
        {
            if (sec <= 0) return 0;
            if (sec <= 30) return 30;
            if (sec <= 60) return 60;
            return 300;
        }

        public static bool EvaluatePowerScheduleDue(
            Dictionary<string, object> cfg,
            DateTime nowLocal,
            out string actionOut,
            out string runKeyOut,
            out int warnSecondsOut)
        {
            actionOut = "Shutdown";
            runKeyOut = string.Empty;
            warnSecondsOut = 60;
            if (cfg == null || !GetBool(cfg, "PowerScheduleEnabled", false)) return false;

            string daysCsv = GetStr(cfg, "PowerScheduleDays", "1,2,3,4,5");
            string timeStr = GetStr(cfg, "PowerScheduleTime", "17:30");
            int schedM;
            if (!TryParseHmMinutes(timeStr, out schedM)) return false;

            int effectiveSchedM = schedM;
            try
            {
                DateTime probeDt = new DateTime(nowLocal.Year, nowLocal.Month, nowLocal.Day, schedM / 60, schedM % 60, 0, DateTimeKind.Unspecified);
                if (TimeZoneInfo.Local.IsInvalidTime(probeDt))
                {
                    int step = 0;
                    while (step < 120 && TimeZoneInfo.Local.IsInvalidTime(probeDt))
                    {
                        probeDt = probeDt.AddMinutes(1);
                        step++;
                    }
                    effectiveSchedM = probeDt.Hour * 60 + probeDt.Minute;
                }
            }
            catch { }
            int nowM = nowLocal.Hour * 60 + nowLocal.Minute;
            int delta = nowM - effectiveSchedM;
            DateTime schedDate = nowLocal;
            if (delta < 0 && nowM < 2 && effectiveSchedM >= 1438)
            {
                // Midnight wraparound (e.g. scheduled 23:59, polled at 00:00..00:01)
                delta = (nowM + 1440) - effectiveSchedM;
                schedDate = nowLocal.AddDays(-1);
            }
            if (delta < 0 || delta > 2) return false;

            int isoDay = ((int)schedDate.DayOfWeek == 0) ? 7 : (int)schedDate.DayOfWeek; // 1=Mon..7=Sun
            bool dayMatch = false;
            foreach (string tok in daysCsv.Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (tok.Trim() == isoDay.ToString()) { dayMatch = true; break; }
            }
            if (!dayMatch) return false;

            string act = NormalizePowerScheduleAction(GetStr(cfg, "PowerScheduleAction", "Shutdown"));
            string runKey = string.Format("{0:yyyy-MM-dd}|{1:00}:{2:00}|{3}", schedDate, schedM / 60, schedM % 60, act);
            if (string.Equals(GetStr(cfg, "PowerScheduleLastRunKey", ""), runKey, StringComparison.Ordinal))
            {
                return false;
            }

            int warn = 60;
            int.TryParse(GetStr(cfg, "PowerScheduleWarnSeconds", "60"), out warn);
            actionOut = act;
            runKeyOut = runKey;
            warnSecondsOut = NormalizePowerWarnSeconds(warn);
            return true;
        }

        public static string NormalizeBroadcastMessage(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            string s = raw.Replace("\r\n", "\n").Replace("\r", "\n").Trim();
            if (s.Length > 300) s = s.Substring(0, 300).TrimEnd();
            return s;
        }

        public static bool TryNormalizeMsgScheduleTimesCsv(string raw, out string formattedCsvOut)
        {
            formattedCsvOut = string.Empty;
            if (string.IsNullOrWhiteSpace(raw)) return false;
            string[] tokens = raw.Split(new char[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length == 0) return false;
            List<int> minsList = new List<int>();
            for (int i = 0; i < tokens.Length; i++)
            {
                string tok = tokens[i].Trim();
                if (tok.Length == 0) continue;
                int m;
                if (!TryParseHmMinutes(tok, out m)) return false;
                if (!minsList.Contains(m)) minsList.Add(m);
            }
            if (minsList.Count == 0 || minsList.Count > 6) return false;
            minsList.Sort();
            List<string> fmt = new List<string>(minsList.Count);
            for (int i = 0; i < minsList.Count; i++)
            {
                fmt.Add(string.Format("{0:00}:{1:00}", minsList[i] / 60, minsList[i] % 60));
            }
            formattedCsvOut = string.Join(", ", fmt.ToArray());
            return true;
        }

        internal bool TryClaimScheduleRunKeyAtomic(string keyName, string runKey, bool appendCsv)
        {
            if (string.IsNullOrEmpty(keyName) || string.IsNullOrEmpty(runKey)) return false;
            lock (_jsonFileLock)
            {
                bool heldMtx;
                Mutex xMtx = AcquireJsonCrossProcessMutex(out heldMtx);
                try
                {
                    bool existed, readErr;
                    Dictionary<string, object> rawDiskCfg = ReadJsonFileWithBackupFallback<Dictionary<string, object>>(_securityFile, out existed, out readErr);
                    if (readErr || rawDiskCfg == null)
                    {
                        rawDiskCfg = existed ? null : LoadSecurityConfig();
                        if (rawDiskCfg == null) return false;
                    }
                    Dictionary<string, object> diskCfg = new Dictionary<string, object>(rawDiskCfg, StringComparer.OrdinalIgnoreCase);
                    string curVal = GetStr(diskCfg, keyName, "");
                    if (appendCsv)
                    {
                        if (!string.IsNullOrEmpty(curVal))
                        {
                            string[] parts = curVal.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
                            for (int i = 0; i < parts.Length; i++)
                            {
                                if (string.Equals(parts[i].Trim(), runKey, StringComparison.Ordinal)) return false;
                            }
                        }
                        diskCfg[keyName] = AppendMsgScheduleRunKey(curVal, runKey);
                    }
                    else
                    {
                        if (string.Equals(curVal, runKey, StringComparison.Ordinal)) return false;
                        diskCfg[keyName] = runKey;
                    }
                    return WriteFileAtomicWithBackupCore(_securityFile, _json.Serialize(diskCfg));
                }
                catch { return false; }
                finally
                {
                    if (xMtx != null)
                    {
                        if (heldMtx) { try { xMtx.ReleaseMutex(); } catch { } }
                        try { xMtx.Dispose(); } catch { }
                    }
                }
            }
        }

        internal static string AppendMsgScheduleRunKey(string existingKeys, string newKey)
        {
            if (string.IsNullOrEmpty(newKey)) return existingKeys ?? string.Empty;
            List<string> list = new List<string>();
            if (!string.IsNullOrEmpty(existingKeys))
            {
                string[] parts = existingKeys.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < parts.Length; i++)
                {
                    string p = parts[i].Trim();
                    if (p.Length > 0 && !list.Contains(p)) list.Add(p);
                }
            }
            if (!list.Contains(newKey)) list.Add(newKey);
            while (list.Count > 8) list.RemoveAt(0);
            return string.Join(";", list.ToArray());
        }

        public static bool EvaluateMsgScheduleDue(
            Dictionary<string, object> cfg,
            DateTime nowLocal,
            out string runKeyOut,
            out string msgTextOut,
            out string matchedTimeOut)
        {
            runKeyOut = string.Empty;
            msgTextOut = string.Empty;
            matchedTimeOut = string.Empty;
            if (cfg == null || !GetBool(cfg, "MsgScheduleEnabled", false)) return false;

            string msg = NormalizeBroadcastMessage(GetStr(cfg, "MsgScheduleText", ""));
            if (msg.Length == 0) return false;

            string daysCsv = GetStr(cfg, "MsgScheduleDays", "1,2,3,4,5");
            string timeCsv = GetStr(cfg, "MsgScheduleTime", "16:50");
            string normTimes;
            if (!TryNormalizeMsgScheduleTimesCsv(timeCsv, out normTimes)) return false;

            string existingKeys = GetStr(cfg, "MsgScheduleLastRunKey", "");
            HashSet<string> usedKeys = new HashSet<string>(StringComparer.Ordinal);
            if (!string.IsNullOrEmpty(existingKeys))
            {
                string[] parts = existingKeys.Split(new char[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < parts.Length; i++) usedKeys.Add(parts[i].Trim());
            }

            string[] timeTokens = normTimes.Split(new char[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
            int nowM = nowLocal.Hour * 60 + nowLocal.Minute;
            for (int ti = 0; ti < timeTokens.Length; ti++)
            {
                int schedM;
                if (!TryParseHmMinutes(timeTokens[ti].Trim(), out schedM)) continue;

                int effectiveSchedM = schedM;
                try
                {
                    DateTime probeDt = new DateTime(nowLocal.Year, nowLocal.Month, nowLocal.Day, schedM / 60, schedM % 60, 0, DateTimeKind.Unspecified);
                    if (TimeZoneInfo.Local.IsInvalidTime(probeDt))
                    {
                        int step = 0;
                        while (step < 120 && TimeZoneInfo.Local.IsInvalidTime(probeDt))
                        {
                            probeDt = probeDt.AddMinutes(1);
                            step++;
                        }
                        effectiveSchedM = probeDt.Hour * 60 + probeDt.Minute;
                    }
                }
                catch { }

                int delta = nowM - effectiveSchedM;
                DateTime schedDate = nowLocal;
                if (delta < 0 && nowM < 2 && effectiveSchedM >= 1438)
                {
                    delta = (nowM + 1440) - effectiveSchedM;
                    schedDate = nowLocal.AddDays(-1);
                }
                if (delta < 0 || delta > 2) continue;

                int isoDay = ((int)schedDate.DayOfWeek == 0) ? 7 : (int)schedDate.DayOfWeek;
                bool dayMatch = false;
                foreach (string tok in daysCsv.Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    if (tok.Trim() == isoDay.ToString()) { dayMatch = true; break; }
                }
                if (!dayMatch) continue;

                string slotHm = string.Format("{0:00}:{1:00}", schedM / 60, schedM % 60);
                string runKey = string.Format("{0:yyyy-MM-dd}|{1}|MSG", schedDate, slotHm);
                if (usedKeys.Contains(runKey)) continue;

                runKeyOut = runKey;
                msgTextOut = msg;
                matchedTimeOut = slotHm;
                return true;
            }
            return false;
        }

        public static bool EvaluateWakeScheduleDue(
            Dictionary<string, object> policySec,
            Dictionary<string, object> serverLocalCfg,
            DateTime nowLocal,
            out string runKeyOut)
        {
            return EvaluateWakeScheduleDueForKey(policySec, serverLocalCfg, "WakeScheduleLastRunKey", nowLocal, out runKeyOut);
        }

        public static bool EvaluateWakeScheduleDueForKey(
            Dictionary<string, object> policySec,
            Dictionary<string, object> serverLocalCfg,
            string lastRunKeyName,
            DateTime nowLocal,
            out string runKeyOut)
        {
            runKeyOut = string.Empty;
            if (policySec == null || !GetBool(policySec, "WakeScheduleEnabled", false)) return false;

            string daysCsv = GetStr(policySec, "WakeScheduleDays", "1,2,3,4,5");
            string timeStr = GetStr(policySec, "WakeScheduleTime", "07:30");
            int schedM;
            if (!TryParseHmMinutes(timeStr, out schedM)) return false;

            int effectiveSchedM = schedM;
            try
            {
                DateTime probeDt = new DateTime(nowLocal.Year, nowLocal.Month, nowLocal.Day, schedM / 60, schedM % 60, 0, DateTimeKind.Unspecified);
                if (TimeZoneInfo.Local.IsInvalidTime(probeDt))
                {
                    int step = 0;
                    while (step < 120 && TimeZoneInfo.Local.IsInvalidTime(probeDt))
                    {
                        probeDt = probeDt.AddMinutes(1);
                        step++;
                    }
                    effectiveSchedM = probeDt.Hour * 60 + probeDt.Minute;
                }
            }
            catch { }
            int nowM = nowLocal.Hour * 60 + nowLocal.Minute;
            int delta = nowM - effectiveSchedM;
            DateTime schedDate = nowLocal;
            if (delta < 0 && nowM < 2 && effectiveSchedM >= 1438)
            {
                delta = (nowM + 1440) - effectiveSchedM;
                schedDate = nowLocal.AddDays(-1);
            }
            if (delta < 0 || delta > 2) return false;

            int isoDay = ((int)schedDate.DayOfWeek == 0) ? 7 : (int)schedDate.DayOfWeek;
            bool dayMatch = false;
            foreach (string tok in daysCsv.Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (tok.Trim() == isoDay.ToString()) { dayMatch = true; break; }
            }
            if (!dayMatch) return false;

            string runKey = string.Format("{0:yyyy-MM-dd}|{1:00}:{2:00}|Wake", schedDate, schedM / 60, schedM % 60);
            string cfgKey = string.IsNullOrEmpty(lastRunKeyName) ? "WakeScheduleLastRunKey" : lastRunKeyName;
            if (serverLocalCfg != null && string.Equals(GetStr(serverLocalCfg, cfgKey, ""), runKey, StringComparison.Ordinal))
            {
                return false;
            }
            runKeyOut = runKey;
            return true;
        }

        private string GetCachedLanMacAddress()
        {
            if (string.IsNullOrEmpty(_cachedLanMac) || (DateTime.UtcNow - _cachedLanMacUtc).TotalMinutes >= 5.0)
            {
                string fresh = FleetCrypto.DetectPreferredLanMac();
                if (!string.IsNullOrEmpty(fresh)) _cachedLanMac = fresh;
                _cachedLanMacUtc = DateTime.UtcNow;
            }
            return _cachedLanMac ?? string.Empty;
        }

        private int _wolWinPrepBusy;
        private long _wolWinPrepNextRetryMonoMs;

        private void EnsureWindowsWolReadinessOnAgentOnce(Dictionary<string, object> cfg)
        {
            if (_portable || _wolWinPrepAttempted) return;
            if (NowMonoMs() < Interlocked.Read(ref _wolWinPrepNextRetryMonoMs)) return;
            if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) != "Agent") return;
            if (Interlocked.CompareExchange(ref _wolWinPrepBusy, 1, 0) != 0) return;
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    // Disable Windows Fast Startup (Hiberboot) on Client PC so S5 Wake-on-LAN works reliably
                    try
                    {
                        using (RegistryKey pk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Power", true))
                        {
                            if (pk != null)
                            {
                                object cur = pk.GetValue("HiberbootEnabled");
                                if (cur == null || Convert.ToInt32(cur) != 0)
                                {
                                    pk.SetValue("HiberbootEnabled", 0, RegistryValueKind.DWord);
                                }
                            }
                        }
                    }
                    catch { }

                    int configuredNics = 0;
                    try
                    {
                        // Ask Windows powercfg to allow active Ethernet adapters to wake the PC
                        string pcfgExe = Path.Combine(Environment.SystemDirectory, "powercfg.exe");
                        if (File.Exists(pcfgExe))
                        {
                            NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();
                            for (int i = 0; i < nics.Length; i++)
                            {
                                NetworkInterface nic = nics[i];
                                if (nic == null || nic.OperationalStatus != OperationalStatus.Up) continue;
                                if (nic.NetworkInterfaceType != NetworkInterfaceType.Ethernet &&
                                    nic.NetworkInterfaceType != NetworkInterfaceType.GigabitEthernet &&
                                    nic.NetworkInterfaceType != NetworkInterfaceType.FastEthernetT) continue;
                                string desc = (nic.Description ?? string.Empty).Replace("\"", "").Trim();
                                if (string.IsNullOrEmpty(desc)) continue;
                                if (Regex.IsMatch(desc, @"Hyper-V|vEthernet|VMware|VirtualBox|TAP-Windows|WireGuard|ZeroTier|Tailscale|Bluetooth|Loopback|Pseudo|WAN Miniport|Npcap|Docker|WSL|Virtual", RegexOptions.IgnoreCase))
                                {
                                    continue;
                                }
                                ProcessStartInfo psi = new ProcessStartInfo(pcfgExe, "-deviceenablewake \"" + desc + "\"")
                                {
                                    UseShellExecute = false,
                                    CreateNoWindow = true,
                                    WindowStyle = ProcessWindowStyle.Hidden
                                };
                                using (Process p = Process.Start(psi))
                                {
                                    if (p != null && p.WaitForExit(3000) && p.ExitCode == 0)
                                    {
                                        configuredNics++;
                                    }
                                }
                            }
                        }
                    }
                    catch { }

                    if (configuredNics > 0)
                    {
                        _wolWinPrepAttempted = true;
                    }
                    else
                    {
                        Interlocked.Exchange(ref _wolWinPrepNextRetryMonoMs, NowMonoMs() + 1800000L);
                    }
                }
                finally
                {
                    Interlocked.Exchange(ref _wolWinPrepBusy, 0);
                }
            });
        }

        public static string NormalizePowerMessage(string raw)
        {
            string s = (raw ?? string.Empty).Replace("\r\n", "\n").Replace("\r", "\n").Trim();
            if (s.Length > 220) s = s.Substring(0, 220).Trim();
            return s;
        }

        internal static string NormalizeBoundedTelegramAgentBody(string raw, int maxLines, int maxChars)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            string s = raw.Replace("\r\n", "\n").Replace("\r", "\n").Trim();
            string[] rawLines = s.Split('\n');
            List<string> kept = new List<string>();
            int consecutiveBlank = 0;
            for (int i = 0; i < rawLines.Length; i++)
            {
                string ln = rawLines[i].Trim();
                if (ln.Length == 0)
                {
                    if (kept.Count == 0 || consecutiveBlank >= 1) continue;
                    consecutiveBlank++;
                    kept.Add(string.Empty);
                }
                else
                {
                    consecutiveBlank = 0;
                    kept.Add(ln);
                }
                if (kept.Count >= maxLines) break;
            }
            while (kept.Count > 0 && kept[kept.Count - 1].Length == 0) kept.RemoveAt(kept.Count - 1);
            string joined = string.Join("\n", kept.ToArray());
            if (joined.Length > maxChars) joined = joined.Substring(0, maxChars).TrimEnd() + "...";
            return joined;
        }

        public static bool TryValidatePowerCancelReason(string raw, out string cleanReasonOut, out string errorOut)
        {
            cleanReasonOut = string.Empty;
            errorOut = string.Empty;
            string s = (raw ?? string.Empty).Replace("\r", " ").Replace("\n", " ").Trim();
            s = Regex.Replace(s, @"\s+", " ").Trim();
            if (s.Length > 200) s = s.Substring(0, 200).TrimEnd();
            if (s.Length < 5)
            {
                errorOut = "Alasan wajib diisi (min. 5 karakter).";
                return false;
            }
            int alnum = 0;
            HashSet<char> distinctChars = new HashSet<char>();
            for (int i = 0; i < s.Length; i++)
            {
                char ch = s[i];
                if (char.IsLetterOrDigit(ch))
                {
                    alnum++;
                    distinctChars.Add(char.ToLowerInvariant(ch));
                }
            }
            if (alnum < 3 || distinctChars.Count < 2)
            {
                errorOut = "Tulis alasan jelas (min. 5 karakter).";
                return false;
            }
            cleanReasonOut = s;
            return true;
        }

        public bool HandleUserCancelPowerSchedule(string powerAction, string reason, string detailNote)
        {
            return HandleUserCancelPowerSchedule(powerAction, reason, detailNote, -1);
        }

        public bool HandleUserCancelPowerSchedule(string powerAction, string reason, string detailNote, int expectedCancelSeq)
        {
            string cleanReason, vErr;
            if (!TryValidatePowerCancelReason(reason, out cleanReason, out vErr))
            {
                return false;
            }
            if (expectedCancelSeq >= 0 && IntrusionCaptureHelper.ReadPowerPopupCancelSeq() != expectedCancelSeq)
            {
                return false;
            }
            string actNorm = NormalizePowerScheduleAction(powerAction);
            string actLbl = actNorm == "Restart" ? "Restart PC" : (actNorm == "Sleep" ? "Tidur (Sleep)" : "Matikan PC");
            string noteSuffix = string.IsNullOrWhiteSpace(detailNote) ? string.Empty : (" (" + detailNote.Trim() + ")");
            string winUser = NativeWin32.GetActiveInteractiveUserName();
            if (string.IsNullOrEmpty(winUser)) winUser = Environment.UserName ?? "-";

            string cancelErr;
            bool aborted = ExecuteSystemPowerActionCore("Cancel", 0, "POWER_USER_CANCEL",
                string.Format("{0}{1} oleh {2} · Alasan: {3}", actLbl, noteSuffix, winUser, cleanReason),
                string.Empty, expectedCancelSeq, false, out cancelErr);
            if (!aborted) return false;

            Dictionary<string, object> cfg = LoadSecurityConfig();
            string role = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
            string pcDisp = GetLocalPcDisplayName();
            string devId = GetLocalDeviceUniqueId();
            string payloadBody = string.Format("Aksi: {0}{1}\nAlasan: \"{2}\"", actLbl, noteSuffix, cleanReason);

            if (role == "Agent")
            {
                string hubUrl = GetStr(cfg, "FleetHubUrl", "").Trim();
                string key = GetStr(cfg, "FleetSecretKey", "").Trim();
                if (!string.IsNullOrEmpty(hubUrl) && !string.IsNullOrEmpty(key))
                {
                    Action sendAgentEv = delegate
                    {
                        try
                        {
                            string sendErr;
                            FleetAgentClient.SendEventDetailed(
                                hubUrl, key, devId, "POWER_CANCEL",
                                "Jadwal Daya Dibatalkan Pengguna", payloadBody, string.Empty,
                                null, null, out sendErr);
                        }
                        catch { }
                    };
                    if (_portable) sendAgentEv();
                    else ThreadPool.QueueUserWorkItem(delegate { sendAgentEv(); });
                }
                return true;
            }

            try
            {
                FleetNodeRecord selfRec = BuildSelfFleetRecord(cfg);
                RaiseDesktopFleetAlert(
                    "POWER_CANCEL",
                    selfRec,
                    "Jadwal Daya Dibatalkan · " + pcDisp,
                    string.Format("{0} ({1}) membatalkan {2}{3} · Alasan: {4}", pcDisp, winUser, actLbl, noteSuffix, cleanReason),
                    true);
            }
            catch { }

            bool notifyOn = GetBool(cfg, "NotifyEnabled", false);
            bool standaloneRevoked = (role == "Standalone") && string.Equals(GetStr(cfg, "EnrollmentStatus", "Pending"), "Revoked", StringComparison.OrdinalIgnoreCase);
            string token = NormalizeTelegramBotToken(GetStr(cfg, "TelegramBotToken", ""));
            string chat = GetStr(cfg, "TelegramChatId", "").Trim();
            string admIds = GetStr(cfg, "TelegramAdminIds", "").Trim();
            List<string> targets = ResolveOutboundTelegramTargetChats(chat, admIds);
            if (notifyOn && !standaloneRevoked && !string.IsNullOrEmpty(token) && targets.Count > 0 && GetTelegramRateLimitRemainingMs() <= 0L)
            {
                string grp = NormalizePcGroupName(GetStr(cfg, "PcGroupName", ""));
                string grpSeg = string.IsNullOrEmpty(grp) ? "" : (" · " + ClampEscapedTelegramText(grp, 36));
                string html = string.Format(
                    "✋ <b>JADWAL DAYA DIBATALKAN PENGGUNA</b>\n" +
                    "<code>{0}</code> (<code>{1}</code>){2} · {3} · {4}\n" +
                    "────────────────────\n" +
                    "Aksi: <b>{5}</b>{6}\n" +
                    "Alasan: <i>\"{7}\"</i>",
                    ClampEscapedTelegramText(pcDisp, 64),
                    ClampEscapedTelegramText(devId, 32),
                    grpSeg,
                    ClampEscapedTelegramText(winUser, 48),
                    DateTime.Now.ToString("HH:mm"),
                    EscapeTelegramHtml(actLbl),
                    EscapeTelegramHtml(noteSuffix),
                    EscapeTelegramHtml(cleanReason));
                bool remOn = GetBool(cfg, "TelegramRemoteEnabled", true);
                string markup = null;
                if (remOn)
                {
                    if (role == "Coordinator")
                    {
                        markup = WrapInlineRows(new List<string> {
                            MakeInlineRow(MakeInlineBtn("💬 Kirim Pesan", "FM:MSG:D:" + devId), MakeInlineBtn("🎛 Kontrol PC", "FD:" + devId)),
                            MakeInlineRow(MakeInlineBtn("✖ Tutup", "CLOSE:1"))
                        });
                    }
                    else
                    {
                        markup = WrapInlineRows(new List<string> {
                            MakeInlineRow(MakeInlineBtn("💬 Kirim Pesan", "PM:" + devId + ":MSGASK"), MakeInlineBtn("✖ Tutup", "CLOSE:" + devId))
                        });
                    }
                }
                ThreadPool.QueueUserWorkItem(delegate
                {
                    for (int ti = 0; ti < targets.Count; ti++)
                    {
                        if (GetTelegramRateLimitRemainingMs() > 0L) break;
                        try { SendTelegramHtmlSimple(token, targets[ti], html, markup); } catch { }
                    }
                });
            }
            return true;
        }

        public bool ExecuteSystemPowerAction(string action, int delaySeconds, string sourceTag, string detailNote, out string errOut)
        {
            return ExecuteSystemPowerAction(action, delaySeconds, sourceTag, detailNote, string.Empty, out errOut);
        }

        public bool ExecuteSystemPowerAction(string action, int delaySeconds, string sourceTag, string detailNote, string customMessage, out string errOut)
        {
            return ExecuteSystemPowerActionCore(action, delaySeconds, sourceTag, detailNote, customMessage, -1, false, out errOut);
        }

        private bool ExecuteSystemPowerActionCore(
            string action,
            int delaySeconds,
            string sourceTag,
            string detailNote,
            string customMessage,
            int expectedCancelSeq,
            bool deferOfflineNotify,
            out string errOut)
        {
            errOut = string.Empty;
            string act = (action ?? string.Empty).Trim();
            bool isCancel = string.Equals(act, "Cancel", StringComparison.OrdinalIgnoreCase);
            bool isRestart = string.Equals(act, "Restart", StringComparison.OrdinalIgnoreCase);
            bool isSleep = string.Equals(act, "Sleep", StringComparison.OrdinalIgnoreCase);
            string normAct = isCancel ? "Cancel" : (isRestart ? "Restart" : (isSleep ? "Sleep" : "Shutdown"));
            int secs = isCancel ? 0 : (delaySeconds < 0 ? 0 : (delaySeconds > 300 ? 300 : delaySeconds));
            string tag = string.IsNullOrEmpty(sourceTag) ? "POWER_CMD" : sourceTag;
            string cleanMsg = isCancel ? string.Empty : NormalizePowerMessage(customMessage);

            if (isCancel && expectedCancelSeq >= 0 && IntrusionCaptureHelper.ReadPowerPopupCancelSeq() != expectedCancelSeq)
            {
                return false;
            }

            _lastPowerActionForTest = string.Format("{0}:{1}:{2}", normAct, secs, tag);
            _lastPowerMessageForTest = cleanMsg;
            string verbLog = isRestart ? "Restart" : (isSleep ? "Tidur (Sleep)" : "Matikan");
            string actionDesc = isCancel
                ? (string.IsNullOrEmpty(detailNote) ? "Jadwal daya PC dibatalkan" : ("Jadwal daya dibatalkan · " + detailNote))
                : string.Format("{0} PC ({1}){2}",
                    verbLog,
                    secs <= 0 ? "segera" : ("tunda " + secs + " detik"),
                    string.IsNullOrEmpty(detailNote) ? "" : (" · " + detailNote));

            if (_portable)
            {
                WriteLog(tag, actionDesc);
                if (!isSleep)
                {
                    Interlocked.Increment(ref _pendingSleepGen);
                    Interlocked.Exchange(ref _hasPendingSleep, 0);
                }
                return true;
            }

            // V16-H8: Serialize power transitions to eliminate Cancel/Sleep races and stale popup countdowns
            lock (_powerActionLock)
            {
                if (isCancel && expectedCancelSeq >= 0 && IntrusionCaptureHelper.ReadPowerPopupCancelSeq() != expectedCancelSeq)
                {
                    return false;
                }
                WriteLog(tag, actionDesc);
                bool hadPendingSleep = false;
                if (!isSleep)
                {
                    Interlocked.Increment(ref _pendingSleepGen);
                    hadPendingSleep = (Interlocked.Exchange(ref _hasPendingSleep, 0) == 1);
                }

                if (isSleep)
                {
                    // Run slow SyncWindowsLocalWakeTask BEFORE SignalCancelActivePowerPopups so concurrent Cancel is never missed
                    try
                    {
                        Dictionary<string, object> curW = LoadSecurityConfig();
                        if (GetBool(curW, "LocalWakeScheduleEnabled", false))
                        {
                            string wSyncErr;
                            NativeWin32.SyncWindowsLocalWakeTask(true, GetStr(curW, "LocalWakeScheduleDays", "1,2,3,4,5"), GetStr(curW, "LocalWakeScheduleTime", "07:25"), out wSyncErr);
                        }
                    }
                    catch { }

                    // V17-M8 / V18-M2: Abort any lingering shutdown.exe timer FIRST, THEN atomically allocate a unique cancelSeq so concurrent Cancel can never be adopted!
                    string cancelBeforeSleepErr;
                    try { NativeWin32.ExecuteWindowsPowerCommand("Cancel", 0, "", out cancelBeforeSleepErr); } catch { }
                    int sleepCancelSeq = 0;
                    try { sleepCancelSeq = IntrusionCaptureHelper.SignalCancelActivePowerPopupsAndReturnSeq(); } catch { }

                    if (secs >= 5)
                    {
                        int sleepGen = Interlocked.Increment(ref _pendingSleepGen);
                        Interlocked.Exchange(ref _hasPendingSleep, 1);
                        try { IntrusionCaptureHelper.SetPendingSleepDeadline(secs, sleepCancelSeq); } catch { }
                        int capSleepSeq = sleepCancelSeq;
                        Func<string, bool> sleepUserCancel = string.Equals(tag, "POWER_SCHED", StringComparison.OrdinalIgnoreCase)
                            ? (Func<string, bool>)delegate(string r) { return HandleUserCancelPowerSchedule("Sleep", r, detailNote, capSleepSeq); }
                            : null;
                        try { IntrusionCaptureHelper.ShowPowerWarningAsync(GetLocalPcDisplayName(), "Sleep", secs, cleanMsg, sleepCancelSeq, sleepUserCancel); } catch { }
                        ThreadPool.QueueUserWorkItem(delegate
                        {
                            try
                            {
                                for (int sWait = 0; sWait < secs; sWait++)
                                {
                                    if (Thread.VolatileRead(ref _pendingSleepGen) != sleepGen) return;
                                    if (IntrusionCaptureHelper.ReadPowerPopupCancelSeq() != sleepCancelSeq)
                                    {
                                        if (Thread.VolatileRead(ref _pendingSleepGen) == sleepGen)
                                        {
                                            Interlocked.Exchange(ref _hasPendingSleep, 0);
                                            try { IntrusionCaptureHelper.ClearPendingSleepDeadlineIfSeq(sleepCancelSeq); } catch { }
                                        }
                                        return;
                                    }
                                    Thread.Sleep(1000);
                                }
                                if (Thread.VolatileRead(ref _pendingSleepGen) != sleepGen) return;
                                if (IntrusionCaptureHelper.ReadPowerPopupCancelSeq() != sleepCancelSeq)
                                {
                                    if (Thread.VolatileRead(ref _pendingSleepGen) == sleepGen)
                                    {
                                        Interlocked.Exchange(ref _hasPendingSleep, 0);
                                        try { IntrusionCaptureHelper.ClearPendingSleepDeadlineIfSeq(sleepCancelSeq); } catch { }
                                    }
                                    return;
                                }
                                // V18-M2: Keep PendingSleepUntilUtcTicks set across NotifyServerGoingOffline so concurrent Cancel still sees active sleep & returns true!
                                try { NotifyServerGoingOffline("sleep"); } catch { }
                                if (Thread.VolatileRead(ref _pendingSleepGen) != sleepGen ||
                                    IntrusionCaptureHelper.ReadPowerPopupCancelSeq() != sleepCancelSeq)
                                {
                                    if (Thread.VolatileRead(ref _pendingSleepGen) == sleepGen)
                                    {
                                        Interlocked.Exchange(ref _hasPendingSleep, 0);
                                        try { IntrusionCaptureHelper.ClearPendingSleepDeadlineIfSeq(sleepCancelSeq); } catch { }
                                    }
                                    return;
                                }
                                Interlocked.Exchange(ref _hasPendingSleep, 0);
                                try { IntrusionCaptureHelper.ClearPendingSleepDeadlineIfSeq(sleepCancelSeq); } catch { }
                                string sErr;
                                if (!NativeWin32.ExecuteWindowsPowerCommand("Sleep", 0, "", out sErr) && !string.IsNullOrEmpty(sErr))
                                {
                                    WriteLog(tag, "Gagal masuk mode Tidur: " + sErr);
                                }
                            }
                            catch { }
                        });
                        return true;
                    }
                    // V18-M2: Offload immediate SetSuspendState outside _powerActionLock so caller UI/Service loop never freezes until resume!
                    int immSleepGen = Interlocked.Increment(ref _pendingSleepGen);
                    Interlocked.Exchange(ref _hasPendingSleep, 1);
                    try { IntrusionCaptureHelper.SetPendingSleepDeadline(5, sleepCancelSeq); } catch { }
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try
                        {
                            try { NotifyServerGoingOffline("sleep"); } catch { }
                            if (Thread.VolatileRead(ref _pendingSleepGen) != immSleepGen ||
                                IntrusionCaptureHelper.ReadPowerPopupCancelSeq() != sleepCancelSeq)
                            {
                                return;
                            }
                            Interlocked.Exchange(ref _hasPendingSleep, 0);
                            try { IntrusionCaptureHelper.ClearPendingSleepDeadlineIfSeq(sleepCancelSeq); } catch { }
                            string sErrImm;
                            if (!NativeWin32.ExecuteWindowsPowerCommand("Sleep", 0, "", out sErrImm) && !string.IsNullOrEmpty(sErrImm))
                            {
                                WriteLog(tag, "Gagal masuk mode Tidur: " + sErrImm);
                            }
                        }
                        catch { }
                        finally
                        {
                            if (Thread.VolatileRead(ref _pendingSleepGen) == immSleepGen)
                            {
                                Interlocked.Exchange(ref _hasPendingSleep, 0);
                                try { IntrusionCaptureHelper.ClearPendingSleepDeadlineIfSeq(sleepCancelSeq); } catch { }
                            }
                        }
                    });
                    return true;
                }

                // Dismiss any previous power warning countdown popup before starting Shutdown/Restart/Cancel and capture exact sequence
                int powerCancelSeq = 0;
                try { powerCancelSeq = IntrusionCaptureHelper.SignalCancelActivePowerPopupsAndReturnSeq(); } catch { }

                bool hadCrossProcSleep = false;
                if (!isCancel)
                {
                    try { IntrusionCaptureHelper.SetPendingSleepDeadline(0); } catch { }
                }
                else
                {
                    try { hadCrossProcSleep = IntrusionCaptureHelper.ClearAndCheckCrossProcessPendingSleep(); } catch { }
                }

                string comment = isCancel
                    ? string.Empty
                    : (!string.IsNullOrEmpty(cleanMsg)
                        ? ("USB Lock Management: " + cleanMsg)
                        : string.Format("USB Lock Management: PC akan {0} dalam {1} detik.", isRestart ? "di-restart" : "dimatikan", secs));
                bool ok = NativeWin32.ExecuteWindowsPowerCommand(normAct, secs, comment, out errOut);
                if (!isCancel && ok)
                {
                    try { RecordCleanShutdownAndClearGuardHeartbeat(); } catch { }
                    if (secs <= 4 && !deferOfflineNotify)
                    {
                        try { NotifyServerGoingOffline("shutdown"); } catch { }
                    }
                    if (secs >= 5)
                    {
                        int capPwrSeq = powerCancelSeq;
                        Func<string, bool> pwrUserCancel = string.Equals(tag, "POWER_SCHED", StringComparison.OrdinalIgnoreCase)
                            ? (Func<string, bool>)delegate(string r) { return HandleUserCancelPowerSchedule(normAct, r, detailNote, capPwrSeq); }
                            : null;
                        try { IntrusionCaptureHelper.ShowPowerWarningAsync(GetLocalPcDisplayName(), normAct, secs, cleanMsg, powerCancelSeq, pwrUserCancel); } catch { }
                    }
                }
                if (isCancel && !ok && (hadPendingSleep || hadCrossProcSleep))
                {
                    // Delayed Sleep (in-process or cross-process) was cancelled cleanly even though no shutdown.exe timer was active
                    errOut = string.Empty;
                    ok = true;
                }
                if (isCancel && ok)
                {
                    // V18-M2: Re-arm GUARD_REVIVE watchdog heartbeat ONLY when Guard/Service is installed (avoids false tamper on guard-less PCs)
                    if (IsGuardTaskInstalled()) { try { SetGuardHeartbeatState(true); } catch { } }
                    if (!string.Equals(tag, "POWER_USER_CANCEL", StringComparison.OrdinalIgnoreCase))
                    {
                        try { IntrusionCaptureHelper.ShowAdminBroadcastAsync(GetLocalPcDisplayName(), "Perintah matikan / restart / tidur PC dibatalkan oleh Administrator.", null, "INFO SISTEM"); } catch { }
                    }
                }
                if (!ok && !string.IsNullOrEmpty(errOut))
                {
                    WriteLog(tag, "Gagal menjalankan perintah daya: " + errOut);
                }
                return ok;
            }
        }

        private bool FinishTimedUnlockCoreLocked(Dictionary<string, object> cfg, bool dryRunNoHostMutation)
        {
            if (_uninstalled || cfg == null) return false;
            if (!GetBool(cfg, "TimedUnlockActive", false)) return false;
            if (!dryRunNoHostMutation)
            {
                RelockFromTimedUnlockInternal(cfg, false);
            }
            return true;
        }

        internal bool FinishTimedUnlockNowDryRunForTest()
        {
            _gate.Wait();
            try
            {
                return FinishTimedUnlockCoreLocked(LoadSecurityConfig(), true);
            }
            finally { _gate.Release(); }
        }

        public void FinishTimedUnlockNow()
        {
            ThrowIfUninstalledInternal();
            if (_portable && IsSystemProtectionActiveOnHost())
            {
                throw new InvalidOperationException("Mode portable tidak diizinkan mengubah kunci USB pada PC yang terproteksi.");
            }
            _gate.Wait();
            try
            {
                FinishTimedUnlockCoreLocked(LoadSecurityConfig(), false);
            }
            finally { _gate.Release(); }
        }

    }
}

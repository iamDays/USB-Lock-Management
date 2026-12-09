// Engine/UsbEngine.Policies.cs - Whitelist/Blacklist Matching, GPO Allow/Deny Sync, Protection Graph & Dashboard Data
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
        // ---------------- WHITELIST & GROUP POLICY MANAGER ----------------

        public static string ExtractUsbSerialToken(string instanceId)
        {
            if (string.IsNullOrEmpty(instanceId)) return string.Empty;
            string[] parts = instanceId.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 3) return string.Empty;
            bool isUsb = string.Equals(parts[0], "USB", StringComparison.OrdinalIgnoreCase);
            bool isUsbStor = string.Equals(parts[0], "USBSTOR", StringComparison.OrdinalIgnoreCase);
            bool isSd = string.Equals(parts[0], "SD", StringComparison.OrdinalIgnoreCase);
            if (!isUsb && !isUsbStor && !isSd)
            {
                return string.Empty;
            }
            string tail = parts[parts.Length - 1].Trim();
            // V21-M10: Reject Windows port-generated prefixes (e.g. 6&1A2B3C4D&0&3) on USB/USBSTOR/SD
            if (RxPnpAutoPortPrefix.IsMatch(tail)) return string.Empty;
            int ampIdx = tail.IndexOf('&');
            // Genuine USB/SD burned-in serials have no '&' (or in USBSTOR/SD end with "&0" after a >=4-char serial token).
            if ((isUsbStor || isSd) && ampIdx >= 4)
            {
                tail = tail.Substring(0, ampIdx);
                ampIdx = tail.IndexOf('&');
            }
            if (ampIdx >= 0 || tail.Length < 4) return string.Empty;
            return tail.ToUpperInvariant();
        }

        private static long ParseEntryExpireTicks(Dictionary<string, object> entry)
        {
            string s = GetStr(entry, "ExpiresAtTicks", "0");
            long t;
            return (long.TryParse(s, out t) && t > 0) ? t : 0L;
        }

        private static bool IsWhitelistEntryExpired(Dictionary<string, object> entry, long nowUtcTicks)
        {
            long exp = ParseEntryExpireTicks(entry);
            return exp > 0 && nowUtcTicks >= exp;
        }

        private static string FormatWhitelistExpiryLabel(Dictionary<string, object> entry, out bool isTemporary)
        {
            long exp = ParseEntryExpireTicks(entry);
            if (exp <= 0)
            {
                isTemporary = false;
                return "Permanen";
            }
            isTemporary = true;
            try
            {
                DateTime expUtc = new DateTime(exp, DateTimeKind.Utc);
                TimeSpan rem = expUtc - DateTime.UtcNow;
                if (rem.TotalSeconds <= 0) return "Kedaluwarsa";
                if (rem.TotalDays >= 1.0)
                {
                    int d = (int)rem.TotalDays;
                    int h = rem.Hours;
                    return string.Format("Sisa {0}h {1}j", d, h);
                }
                if (rem.TotalHours >= 1.0)
                {
                    return string.Format("Sisa {0}j {1}m", (int)rem.TotalHours, rem.Minutes);
                }
                return string.Format("Sisa {0}m", Math.Max(1, (int)Math.Ceiling(rem.TotalMinutes)));
            }
            catch
            {
                return "Sementara";
            }
        }

        private List<Dictionary<string, object>> LoadWhitelistRaw()
        {
            return LoadWhitelistRaw(true);
        }

        private List<Dictionary<string, object>> LoadWhitelistRaw(bool allowAutoPruneWrite)
        {
            List<Dictionary<string, object>> list = new List<Dictionary<string, object>>();
            bool existed, hadErr;
            object raw = ReadJsonFileWithBackupFallback<object>(_whitelistFile, out existed, out hadErr);
            if (!existed || raw == null) return list;
            bool purgedAny = false;
            long nowTicks = DateTime.UtcNow.Ticks;
            try
            {
                object[] arr = raw as object[];
                if (arr != null)
                {
                    foreach (object item in arr)
                    {
                        Dictionary<string, object> d = item as Dictionary<string, object>;
                        if (d == null) continue;
                        if (IsWhitelistEntryExpired(d, nowTicks))
                        {
                            purgedAny = true;
                            if (allowAutoPruneWrite) WriteLog("WHITELIST_EXPIRE", "Izin sementara berakhir: " + GetStr(d, "FriendlyName", "USB"));
                            continue;
                        }
                        list.Add(d);
                    }
                }
                else if (raw is Dictionary<string, object>)
                {
                    Dictionary<string, object> d0 = (Dictionary<string, object>)raw;
                    if (!IsWhitelistEntryExpired(d0, nowTicks)) list.Add(d0);
                    else purgedAny = true;
                }
            }
            catch { }

            if (purgedAny && allowAutoPruneWrite && !_uninstalled)
            {
                SaveWhitelistRaw(list);
                try { SyncWhitelistAndMasterKeyHardwarePolicyInternal(list, LoadSecurityConfig()); } catch { }
            }
            return list;
        }

        private void SaveWhitelistRaw(List<Dictionary<string, object>> list)
        {
            if (_uninstalled) return;
            EnsureDirs(false);
            WriteFileAtomicWithBackup(_whitelistFile, _json.Serialize(list));
            RefreshHubSharedPolicySnapshotIfActive();
        }

        private List<Dictionary<string, object>> LoadBlacklistRaw()
        {
            List<Dictionary<string, object>> list = new List<Dictionary<string, object>>();
            bool existed, hadErr;
            object raw = ReadJsonFileWithBackupFallback<object>(_blacklistFile, out existed, out hadErr);
            if (!existed || raw == null) return list;
            try
            {
                IEnumerable arr = raw as IEnumerable;
                if (arr != null && !(raw is string) && !(raw is IDictionary))
                {
                    foreach (object item in arr)
                    {
                        Dictionary<string, object> d = item as Dictionary<string, object>;
                        if (d != null) list.Add(d);
                    }
                }
            }
            catch { }
            return list;
        }

        private void SaveBlacklistRaw(List<Dictionary<string, object>> list)
        {
            if (_uninstalled) return;
            EnsureDirs(false);
            WriteFileAtomicWithBackup(_blacklistFile, _json.Serialize(list));
            RefreshHubSharedPolicySnapshotIfActive();
        }

        internal static bool DoesHardwareIdPrefixMatch(string node, string prefixHw)
        {
            if (string.IsNullOrEmpty(node) || string.IsNullOrEmpty(prefixHw)) return false;
            if (!node.StartsWith(prefixHw, StringComparison.OrdinalIgnoreCase)) return false;
            if (node.Length == prefixHw.Length) return true;
            char next = node[prefixHw.Length];
            return next == '\\' || next == '&' || next == '#';
        }

        internal static bool IsSerialBoundaryMatch(string node, string expectedSerial)
        {
            if (string.IsNullOrEmpty(node) || string.IsNullOrEmpty(expectedSerial)) return false;
            if (expectedSerial.Length < 4 || expectedSerial.IndexOf('&') >= 0 || expectedSerial.IndexOf('\\') >= 0 || expectedSerial.IndexOf('#') >= 0) return false;
            string nodeSer = ExtractUsbSerialToken(node);
            if (!string.IsNullOrEmpty(nodeSer) && string.Equals(nodeSer, expectedSerial, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            // V11-M4 / v4.4.7: Support #-delimited serial segments in SWD\WPDBUSENUM\_??_USBSTOR#... & STORAGE\VOLUME\_??_USBSTOR#...
            if (node.StartsWith("SWD\\WPDBUSENUM\\", StringComparison.OrdinalIgnoreCase) ||
                node.StartsWith("STORAGE\\VOLUME\\", StringComparison.OrdinalIgnoreCase))
            {
                string[] hashParts = node.Split('#');
                for (int hi = 2; hi < hashParts.Length; hi++)
                {
                    string seg = hashParts[hi];
                    if (string.IsNullOrEmpty(seg) || seg.StartsWith("{", StringComparison.Ordinal)) continue;
                    if (string.Equals(seg, expectedSerial, StringComparison.OrdinalIgnoreCase)) return true;
                    if (seg.StartsWith(expectedSerial + "&", StringComparison.OrdinalIgnoreCase)) return true;
                }
            }
            // V12-H7: Require at least 3 \-separated segments (BUS\DEVICE\INSTANCE) so 2-segment Hardware IDs never match as a serial
            int firstSlash = node.IndexOf('\\');
            int lastSlash = node.LastIndexOf('\\');
            if (firstSlash >= 0 && lastSlash > firstSlash && lastSlash + 1 < node.Length)
            {
                string tail = node.Substring(lastSlash + 1);
                if (string.Equals(tail, expectedSerial, StringComparison.OrdinalIgnoreCase)) return true;
                if (tail.StartsWith(expectedSerial + "&", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        internal static string ExtractNormalizedStorageDiskIdFromVolumeOrWpd(string node)
        {
            if (string.IsNullOrEmpty(node)) return string.Empty;
            string rest;
            if (node.StartsWith("SWD\\WPDBUSENUM\\", StringComparison.OrdinalIgnoreCase))
            {
                rest = node.Substring("SWD\\WPDBUSENUM\\".Length);
            }
            else if (node.StartsWith("STORAGE\\VOLUME\\", StringComparison.OrdinalIgnoreCase))
            {
                rest = node.Substring("STORAGE\\VOLUME\\".Length);
            }
            else
            {
                return string.Empty;
            }
            if (rest.StartsWith("_??_", StringComparison.Ordinal)) rest = rest.Substring(4);
            int guidIdx = rest.IndexOf("#{", StringComparison.Ordinal);
            string core = guidIdx > 0 ? rest.Substring(0, guidIdx) : rest;
            if (core.IndexOf('#') <= 0) return string.Empty;
            return core.Replace('#', '\\');
        }

        // V12-H8 / V13-M3 / v4.4.7: Normalize SWD\WPDBUSENUM\_??_USBSTOR#... and STORAGE\VOLUME\_??_USBSTOR#... (converting all # before {guid} to \)
        // so both 2-segment USBSTOR\ base HardwareIds and 3-segment USBSTOR\...\SN entries match cleanly!
        internal static bool DoesSwdWpdMatchUsbStorBase(string node, string eHw)
        {
            if (string.IsNullOrEmpty(node) || string.IsNullOrEmpty(eHw)) return false;
            if (!eHw.StartsWith("USBSTOR\\", StringComparison.OrdinalIgnoreCase)) return false;
            string normalized = ExtractNormalizedStorageDiskIdFromVolumeOrWpd(node);
            if (string.IsNullOrEmpty(normalized)) return false;
            return DoesHardwareIdPrefixMatch(normalized, eHw);
        }

        // V13-M3 / v4.4.7: For GUI-added flash drives (eHw = USB\VID_...), match their WPD & STORAGE\VOLUME nodes via validated USBSTOR\ ExtraHardwareIds
        private static bool DoesEntryExtraIdsMatchSwdWpd(Dictionary<string, object> entry, string node)
        {
            if (entry == null || string.IsNullOrEmpty(node)) return false;
            if (!node.StartsWith("SWD\\WPDBUSENUM\\", StringComparison.OrdinalIgnoreCase) &&
                !node.StartsWith("STORAGE\\VOLUME\\", StringComparison.OrdinalIgnoreCase)) return false;
            if (!entry.ContainsKey("ExtraHardwareIds") || !(entry["ExtraHardwareIds"] is IEnumerable) || (entry["ExtraHardwareIds"] is string)) return false;
            foreach (object eh in (IEnumerable)entry["ExtraHardwareIds"])
            {
                string es = Convert.ToString(eh);
                if (!string.IsNullOrEmpty(es) && DoesSwdWpdMatchUsbStorBase(node, es)) return true;
            }
            return false;
        }

        public static bool DoesBlacklistEntryMatchChain(List<string> nodeChain, Dictionary<string, object> entry)
        {
            if (nodeChain == null || entry == null) return false;
            string scope = GetStr(entry, "MatchScope", "Serial");
            string eInst = GetStr(entry, "InstanceId", "");
            string eHw = GetStr(entry, "HardwareId", "");
            string eSer = GetStr(entry, "SerialNumber", "");

            if (string.Equals(scope, "Serial", StringComparison.OrdinalIgnoreCase))
            {
                foreach (string node in nodeChain)
                {
                    if (!string.IsNullOrEmpty(eSer))
                    {
                        string nodeBaseHw = ExtractBaseHardwareId(node);
                        bool hwOk = string.IsNullOrEmpty(eHw) ||
                                    string.Equals(nodeBaseHw, eHw, StringComparison.OrdinalIgnoreCase) ||
                                    DoesHardwareIdPrefixMatch(node, eHw) ||
                                    DoesSwdWpdMatchUsbStorBase(node, eHw) ||
                                    DoesEntryExtraIdsMatchSwdWpd(entry, node);
                        bool serOk = IsSerialBoundaryMatch(node, eSer);
                        if (hwOk && serOk) return true;
                    }
                    else if (!string.IsNullOrEmpty(eInst) && string.Equals(node, eInst, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                return false;
            }

            foreach (string node in nodeChain)
            {
                string baseHw = ExtractBaseHardwareId(node);
                if (!string.IsNullOrEmpty(eInst) && string.Equals(node, eInst, StringComparison.OrdinalIgnoreCase)) return true;
                if (!string.IsNullOrEmpty(eHw) && (string.Equals(baseHw, eHw, StringComparison.OrdinalIgnoreCase) ||
                    DoesHardwareIdPrefixMatch(node, eHw) ||
                    DoesSwdWpdMatchUsbStorBase(node, eHw) ||
                    DoesEntryExtraIdsMatchSwdWpd(entry, node))) return true;
            }
            return false;
        }

        private static bool IsBlacklistedInGraph(string instanceId, List<Dictionary<string, object>> bl, Dictionary<string, PnpNode> graph, out Dictionary<string, object> matchedEntry)
        {
            matchedEntry = null;
            if (bl == null || bl.Count == 0) return false;
            List<string> chain = new List<string>();
            chain.Add(instanceId);
            if (graph != null) chain.AddRange(GetAncestors(instanceId, graph));

            foreach (Dictionary<string, object> entry in bl)
            {
                if (DoesBlacklistEntryMatchChain(chain, entry))
                {
                    matchedEntry = entry;
                    return true;
                }
            }
            return false;
        }

        internal static void BuildBlacklistDenyPolicyLists(List<Dictionary<string, object>> bl, out List<string> denyIdsOut, out List<string> denyInstIdsOut)
        {
            denyIdsOut = new List<string>();
            denyInstIdsOut = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seenInst = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (bl != null)
            {
                foreach (Dictionary<string, object> item in bl)
                {
                    string scope = GetStr(item, "MatchScope", "Serial");
                    string hw = GetStr(item, "HardwareId", "");
                    string inst = GetStr(item, "InstanceId", "");
                    if (string.Equals(scope, "Model", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!string.IsNullOrEmpty(hw) && IsSafeSpecificUsbPolicyId(hw) && seen.Add(hw)) denyIdsOut.Add(hw);
                    }
                    if (!string.IsNullOrEmpty(inst) && IsSafeSpecificUsbPolicyId(inst) && seenInst.Add(inst)) denyInstIdsOut.Add(inst);
                }
            }
        }

        private void SyncBlacklistDenyPoliciesInternal(List<Dictionary<string, object>> bl)
        {
            if (_portable) return;
            List<string> denyIds = new List<string>();
            List<string> denyInstanceIds = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seenInst = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (bl != null)
            {
                foreach (Dictionary<string, object> item in bl)
                {
                    string scope = GetStr(item, "MatchScope", "Serial");
                    string hw = GetStr(item, "HardwareId", "");
                    string inst = GetStr(item, "InstanceId", "");
                    // V12-H9: Never write broad/system IDs (PCI\, USB\ROOT_HUB, ACPI\, *) into GPO DenyDeviceIDs/DenyInstanceIDs
                    if (string.Equals(scope, "Model", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!string.IsNullOrEmpty(hw) && IsSafeSpecificUsbPolicyId(hw) && seen.Add(hw)) denyIds.Add(hw);
                    }
                    if (!string.IsNullOrEmpty(inst) && IsSafeSpecificUsbPolicyId(inst) && seenInst.Add(inst)) denyInstanceIds.Add(inst);
                }
            }
            if (denyIds.Count > 0)
            {
                SetModuleDenyPolicies("blacklist", null, denyIds.ToArray());
            }
            else
            {
                RemoveModuleDenyPolicies("blacklist");
            }

            // Official Windows DeviceInstallation.admx GPO names: DenyInstanceIDs / DenyInstanceIDsRetroactive
            // Also clean up legacy DenyDeviceInstanceIDs key if left over from older versions
            DeleteRegTree(RegRestrictionsPath + @"\DenyDeviceInstanceIDs");
            DeleteRegValue(RegRestrictionsPath, "DenyDeviceInstanceIDs");
            DeleteRegValue(RegRestrictionsPath, "DenyDeviceInstanceIDsRetroactive");

            string instKey = RegRestrictionsPath + @"\DenyInstanceIDs";
            DeleteRegTree(instKey);
            if (denyInstanceIds.Count > 0)
            {
                SetRegDword(RegRestrictionsPath, "DenyInstanceIDs", 1);
                SetRegDword(RegRestrictionsPath, "DenyInstanceIDsRetroactive", 1);
                using (RegistryKey k = CreateHklm64SubKey(instKey))
                {
                    if (k != null)
                    {
                        for (int i = 0; i < denyInstanceIds.Count; i++)
                        {
                            k.SetValue((i + 1).ToString(), denyInstanceIds[i], RegistryValueKind.String);
                        }
                    }
                }
            }
            else
            {
                DeleteRegValue(RegRestrictionsPath, "DenyInstanceIDs");
                DeleteRegValue(RegRestrictionsPath, "DenyInstanceIDsRetroactive");
            }
        }

        private static List<string> ExtractWhitelistIdentifiers(List<Dictionary<string, object>> wl)
        {
            return ExtractWhitelistSerialsForReadOnly(wl, null, null, null);
        }

        private static bool IsStorageWhitelistEntry(Dictionary<string, object> w)
        {
            if (w == null) return false;
            string wCls = GetStr(w, "Class", "");
            string wHw = GetStr(w, "HardwareId", "");
            return GetBool(w, "IsStorage", false) ||
                   wCls == "DiskDrive" || wCls == "USBSTOR" || wCls == "Volume" || wCls == "SCSIAdapter" ||
                   wHw.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase) ||
                   wHw.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsUsbOrSdStoragePnpNode(PnpNode n, Dictionary<string, PnpNode> graph)
        {
            if (n == null || string.IsNullOrEmpty(n.InstanceId)) return false;
            return IsUsbStorageParentNode(n, graph) ||
                   n.ClassName == "DiskDrive" || n.ClassName == "USBSTOR" || n.ClassName == "Volume" || n.ClassName == "SCSIAdapter" ||
                   n.InstanceId.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase) ||
                   n.InstanceId.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase);
        }

        internal static List<string> ExtractWhitelistSerialsForReadOnly(
            List<Dictionary<string, object>> wl,
            List<Dictionary<string, object>> bl,
            Dictionary<string, object> cfg,
            Dictionary<string, PnpNode> graph)
        {
            List<string> serials = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<Dictionary<string, object>> storageWl = new List<Dictionary<string, object>>();
            long nowTicks = DateTime.UtcNow.Ticks;
            if (wl != null)
            {
                foreach (Dictionary<string, object> w in wl)
                {
                    if (IsWhitelistEntryExpired(w, nowTicks)) continue;
                    // V18-H3 / V20-M10: Never let a non-storage or explicitly blacklisted Whitelist entry grant ReadOnly write-protect exemption!
                    if (!IsStorageWhitelistEntry(w)) continue;
                    if (bl != null && (IsPolicyEntryShadowedByBlacklist(w, bl) || IsInstanceIdExplicitlyBlacklisted(GetStr(w, "InstanceId", ""), bl))) continue;
                    storageWl.Add(w);
                    string ser = NativeDiskHelper.NormalizeDiskSerialForMatch(GetStr(w, "SerialNumber", ""));
                    if (ser.Length >= 4 && seen.Add(ser)) serials.Add(ser);
                }
            }
            if (cfg != null && GetBool(cfg, "MasterKeyEnabled", false))
            {
                List<MasterKeyItem> mks = ReadMasterKeysFromSec(cfg);
                for (int i = 0; i < mks.Count; i++)
                {
                    string mkSer = NativeDiskHelper.NormalizeDiskSerialForMatch(mks[i].Serial);
                    if (mkSer.Length >= 4 && seen.Add(mkSer)) serials.Add(mkSer);
                }
            }
            if (graph != null)
            {
                foreach (PnpNode n in graph.Values)
                {
                    if (!n.Present) continue;
                    if (!HasUsbAncestor(n.InstanceId, graph) && !n.InstanceId.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase)) continue;
                    // V19-H13: Restrict Loop-2 strictly to storage PnP nodes and filtered storageWl entries!
                    if (!IsUsbOrSdStoragePnpNode(n, graph)) continue;
                    Dictionary<string, object> blHit;
                    if (bl != null && IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) continue;
                    bool allowed = (storageWl.Count > 0 && IsWhitelistedInGraph(n.InstanceId, storageWl, graph))
                                || (cfg != null && IsNodeMatchingMasterKey(n.InstanceId, graph, cfg));
                    if (!allowed) continue;
                    string tok = NativeDiskHelper.NormalizeDiskSerialForMatch(ExtractUsbSerialToken(n.InstanceId));
                    if (tok.Length >= 4 && seen.Add(tok)) serials.Add(tok);
                    // V21-M10: For composite &MI_xx / USBSTOR\DISK children, also collect bounded non-hub USB root serial!
                    foreach (string anc in GetAncestors(n.InstanceId, graph))
                    {
                        PnpNode ancNode;
                        if ((graph.TryGetValue(anc, out ancNode) && IsUsbHubNode(ancNode)) ||
                            (!anc.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) && !anc.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase)))
                        {
                            break;
                        }
                        string aTok = NativeDiskHelper.NormalizeDiskSerialForMatch(ExtractUsbSerialToken(anc));
                        if (aTok.Length >= 4 && seen.Add(aTok)) serials.Add(aTok);
                    }
                }
            }
            return serials;
        }

        private static List<string> ExtractBlacklistSerialsForReadOnly(
            List<Dictionary<string, object>> bl,
            Dictionary<string, PnpNode> graph)
        {
            List<string> serials = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (bl != null)
            {
                foreach (Dictionary<string, object> b in bl)
                {
                    string ser = NativeDiskHelper.NormalizeDiskSerialForMatch(GetStr(b, "SerialNumber", ""));
                    if (ser.Length >= 4 && seen.Add(ser)) serials.Add(ser);
                }
            }
            if (graph != null && bl != null && bl.Count > 0)
            {
                foreach (PnpNode n in graph.Values)
                {
                    if (!n.Present) continue;
                    Dictionary<string, object> blHit;
                    if (!IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) continue;
                    string tok = NativeDiskHelper.NormalizeDiskSerialForMatch(ExtractUsbSerialToken(n.InstanceId));
                    if (tok.Length >= 4 && seen.Add(tok)) serials.Add(tok);
                }
            }
            return serials;
        }

        private static string ExtractBaseHardwareId(string instanceId)
        {
            Match m = Regex.Match(instanceId ?? "", @"(USB\\VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4})", RegexOptions.IgnoreCase);
            if (m.Success) return m.Groups[1].Value.ToUpperInvariant();
            Match m2 = Regex.Match(instanceId ?? "", @"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", RegexOptions.IgnoreCase);
            if (m2.Success) return ("USB\\VID_" + m2.Groups[1].Value + "&PID_" + m2.Groups[2].Value).ToUpperInvariant();
            string up = (instanceId ?? "").ToUpperInvariant();
            // V13-M3: Strip 3rd \<serial> segment on USBSTOR\ and SD\ InstanceIds to return true 2-segment base HardwareId
            if (up.StartsWith("USBSTOR\\", StringComparison.Ordinal) || up.StartsWith("SD\\", StringComparison.Ordinal))
            {
                int first = up.IndexOf('\\');
                int second = first >= 0 ? up.IndexOf('\\', first + 1) : -1;
                if (second > first + 1) return up.Substring(0, second);
            }
            return up;
        }

        private static List<string> GetAncestors(string instanceId, Dictionary<string, PnpNode> graph)
        {
            List<string> chain = new List<string>();
            string cur = instanceId;
            for (int i = 0; i < 12; i++)
            {
                PnpNode n;
                if (!graph.TryGetValue(cur, out n) || string.IsNullOrEmpty(n.ParentId)) break;
                chain.Add(n.ParentId);
                cur = n.ParentId;
            }
            return chain;
        }

        private static List<string> GetDescendants(string instanceId, Dictionary<string, PnpNode> graph, int maxDepth)
        {
            List<string> res = new List<string>();
            Queue<KeyValuePair<string, int>> q = new Queue<KeyValuePair<string, int>>();
            q.Enqueue(new KeyValuePair<string, int>(instanceId, 0));
            while (q.Count > 0)
            {
                KeyValuePair<string, int> cur = q.Dequeue();
                if (cur.Value >= maxDepth) continue;
                PnpNode n;
                if (graph.TryGetValue(cur.Key, out n))
                {
                    foreach (string cid in n.ChildrenIds)
                    {
                        res.Add(cid);
                        q.Enqueue(new KeyValuePair<string, int>(cid, cur.Value + 1));
                    }
                }
            }
            return res;
        }

        private static bool HasUsbAncestor(string instanceId, Dictionary<string, PnpNode> graph)
        {
            if (instanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) ||
                instanceId.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase)) return true;
            foreach (string anc in GetAncestors(instanceId, graph))
            {
                if (anc.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) ||
                    anc.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        public static bool DoesWhitelistEntryMatchChain(List<string> nodeChain, Dictionary<string, object> entry)
        {
            if (nodeChain == null || entry == null) return false;
            if (IsWhitelistEntryExpired(entry, DateTime.UtcNow.Ticks)) return false;

            string scope = GetStr(entry, "MatchScope", "");
            string eInst = GetStr(entry, "InstanceId", "");
            string eHw = GetStr(entry, "HardwareId", "");
            string eSer = GetStr(entry, "SerialNumber", "");

            // Strict Serial Match: requires exact serial token + VID/PID (or exact InstanceId if device lacks burned-in serial)
            if (string.Equals(scope, "Serial", StringComparison.OrdinalIgnoreCase))
            {
                foreach (string node in nodeChain)
                {
                    if (!string.IsNullOrEmpty(eSer))
                    {
                        string nodeBaseHw = ExtractBaseHardwareId(node);
                        bool hwOk = string.IsNullOrEmpty(eHw) ||
                                    string.Equals(nodeBaseHw, eHw, StringComparison.OrdinalIgnoreCase) ||
                                    DoesHardwareIdPrefixMatch(node, eHw) ||
                                    DoesSwdWpdMatchUsbStorBase(node, eHw) ||
                                    DoesEntryExtraIdsMatchSwdWpd(entry, node);
                        bool serOk = IsSerialBoundaryMatch(node, eSer);
                        if (hwOk && serOk) return true;
                    }
                    else
                    {
                        if (!string.IsNullOrEmpty(eInst) && string.Equals(node, eInst, StringComparison.OrdinalIgnoreCase))
                        {
                            return true;
                        }
                    }
                }
                return false;
            }

            // Model Match ("Model" or legacy entries): matches VID/PID across all units of the same model
            foreach (string node in nodeChain)
            {
                string baseHw = ExtractBaseHardwareId(node);
                if (!string.IsNullOrEmpty(eInst) && string.Equals(node, eInst, StringComparison.OrdinalIgnoreCase)) return true;
                if (!string.IsNullOrEmpty(eHw) && (string.Equals(baseHw, eHw, StringComparison.OrdinalIgnoreCase) ||
                    DoesHardwareIdPrefixMatch(node, eHw) ||
                    DoesSwdWpdMatchUsbStorBase(node, eHw) ||
                    DoesEntryExtraIdsMatchSwdWpd(entry, node))) return true;
            }
            return false;
        }

        private static bool IsWhitelistedInGraph(string instanceId, List<Dictionary<string, object>> wl, Dictionary<string, PnpNode> graph)
        {
            if (wl == null || wl.Count == 0) return false;
            List<string> chain = new List<string>();
            chain.Add(instanceId);
            if (graph != null)
            {
                // V21-M10: Stop Whitelist ancestor inheritance at USB hub boundaries so a whitelisted hub NEVER exempts unauthorized downstream drives/phones!
                foreach (string anc in GetAncestors(instanceId, graph))
                {
                    PnpNode an;
                    if (graph.TryGetValue(anc, out an) && IsUsbHubNode(an)) break;
                    chain.Add(anc);
                }
            }

            foreach (Dictionary<string, object> entry in wl)
            {
                if (DoesWhitelistEntryMatchChain(chain, entry)) return true;
            }
            return false;
        }

        private static bool IsSameMasterKeyEntry(MasterKeyItem a, MasterKeyItem b)
        {
            if (a == null || b == null) return false;
            if (!string.IsNullOrEmpty(a.InstanceId) && !string.IsNullOrEmpty(b.InstanceId) &&
                string.Equals(a.InstanceId, b.InstanceId, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (!string.IsNullOrEmpty(a.Serial) && !string.IsNullOrEmpty(b.Serial) &&
                string.Equals(a.Serial, b.Serial, StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrEmpty(a.HardwareId) || string.IsNullOrEmpty(b.HardwareId) ||
                    string.Equals(a.HardwareId, b.HardwareId, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static List<MasterKeyItem> ReadMasterKeysFromSec(Dictionary<string, object> sec)
        {
            List<MasterKeyItem> list = new List<MasterKeyItem>();
            if (sec == null) return list;

            if (sec.ContainsKey("MasterKeys") && sec["MasterKeys"] is IEnumerable && !(sec["MasterKeys"] is string))
            {
                foreach (object item in (IEnumerable)sec["MasterKeys"])
                {
                    Dictionary<string, object> d = item as Dictionary<string, object>;
                    if (d == null) continue;
                    MasterKeyItem mk = new MasterKeyItem
                    {
                        Name = GetStr(d, "Name", ""),
                        HardwareId = GetStr(d, "HardwareId", ""),
                        Serial = GetStr(d, "Serial", ""),
                        InstanceId = GetStr(d, "InstanceId", "")
                    };
                    if (string.IsNullOrEmpty(mk.HardwareId) && string.IsNullOrEmpty(mk.InstanceId) && string.IsNullOrEmpty(mk.Serial)) continue;
                    bool dup = false;
                    for (int i = 0; i < list.Count; i++) { if (IsSameMasterKeyEntry(list[i], mk)) { dup = true; break; } }
                    if (!dup) list.Add(mk);
                }
            }

            // Backward compatibility: migrate legacy single-key fields when MasterKeys list is empty
            if (list.Count == 0)
            {
                string lHw = GetStr(sec, "MasterKeyHardwareId", "");
                string lSer = GetStr(sec, "MasterKeySerial", "");
                string lInst = GetStr(sec, "MasterKeyInstanceId", "");
                string lName = GetStr(sec, "MasterKeyName", "");
                if (!string.IsNullOrEmpty(lHw) || !string.IsNullOrEmpty(lInst) || !string.IsNullOrEmpty(lSer))
                {
                    list.Add(new MasterKeyItem
                    {
                        Name = string.IsNullOrEmpty(lName) ? "USB Admin" : lName,
                        HardwareId = lHw,
                        Serial = lSer,
                        InstanceId = lInst
                    });
                }
            }
            return list;
        }

        private static void WriteMasterKeysToSec(Dictionary<string, object> sec, List<MasterKeyItem> keys)
        {
            if (sec == null) return;
            List<object> rawList = new List<object>();
            if (keys != null)
            {
                for (int i = 0; i < keys.Count; i++)
                {
                    MasterKeyItem mk = keys[i];
                    if (mk == null) continue;
                    Dictionary<string, object> d = new Dictionary<string, object>();
                    d["Name"] = mk.Name ?? "";
                    d["HardwareId"] = mk.HardwareId ?? "";
                    d["Serial"] = mk.Serial ?? "";
                    d["InstanceId"] = mk.InstanceId ?? "";
                    rawList.Add(d);
                }
            }
            sec["MasterKeys"] = rawList;

            // Mirror primary entry into legacy single-key fields for backward compatibility with older agents/tests
            if (keys != null && keys.Count > 0 && keys[0] != null)
            {
                sec["MasterKeyName"] = keys[0].Name ?? "";
                sec["MasterKeyHardwareId"] = keys[0].HardwareId ?? "";
                sec["MasterKeySerial"] = keys[0].Serial ?? "";
                sec["MasterKeyInstanceId"] = keys[0].InstanceId ?? "";
            }
            else
            {
                sec["MasterKeyName"] = "";
                sec["MasterKeyHardwareId"] = "";
                sec["MasterKeySerial"] = "";
                sec["MasterKeyInstanceId"] = "";
            }
        }

        private static bool IsNodeMatchingSingleMasterKey(List<string> chain, MasterKeyItem mk)
        {
            if (chain == null || mk == null) return false;
            string mkHw = mk.HardwareId ?? "";
            string mkSer = mk.Serial ?? "";
            string mkInst = mk.InstanceId ?? "";
            if (string.IsNullOrEmpty(mkHw) && string.IsNullOrEmpty(mkInst) && string.IsNullOrEmpty(mkSer)) return false;

            foreach (string node in chain)
            {
                if (!string.IsNullOrEmpty(mkSer))
                {
                    string baseHw = ExtractBaseHardwareId(node);
                    bool hwMatch = string.IsNullOrEmpty(mkHw) ||
                                   string.Equals(baseHw, mkHw, StringComparison.OrdinalIgnoreCase) ||
                                   DoesHardwareIdPrefixMatch(node, mkHw) ||
                                   DoesSwdWpdMatchUsbStorBase(node, mkHw);
                    if (hwMatch && IsSerialBoundaryMatch(node, mkSer))
                    {
                        return true;
                    }
                }
                else if (!string.IsNullOrEmpty(mkInst) && string.Equals(node, mkInst, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        private static MasterKeyItem FindMatchingMasterKeyForNode(string instanceId, Dictionary<string, PnpNode> graph, Dictionary<string, object> cfg)
        {
            if (cfg == null || !GetBool(cfg, "MasterKeyEnabled", false)) return null;
            List<MasterKeyItem> keys = ReadMasterKeysFromSec(cfg);
            if (keys.Count == 0) return null;

            List<string> chain = new List<string>();
            chain.Add(instanceId);
            if (graph != null) chain.AddRange(GetAncestors(instanceId, graph));

            for (int i = 0; i < keys.Count; i++)
            {
                if (IsNodeMatchingSingleMasterKey(chain, keys[i])) return keys[i];
            }
            return null;
        }

        private static bool IsNodeMatchingMasterKey(string instanceId, Dictionary<string, PnpNode> graph, Dictionary<string, object> cfg)
        {
            return FindMatchingMasterKeyForNode(instanceId, graph, cfg) != null;
        }

        private static string FindPluggedMasterKeyNameInternal(Dictionary<string, object> cfg, Dictionary<string, PnpNode> existingPresentGraph)
        {
            if (cfg == null || !GetBool(cfg, "MasterKeyEnabled", false)) return "USB Admin";
            Dictionary<string, PnpNode> graph = existingPresentGraph ?? FastPnp.ScanGraph(true);
            foreach (PnpNode n in graph.Values)
            {
                if (!n.Present) continue;
                MasterKeyItem matched = FindMatchingMasterKeyForNode(n.InstanceId, graph, cfg);
                if (matched != null) return string.IsNullOrEmpty(matched.Name) ? "USB Admin" : matched.Name;
            }
            string fallback = GetStr(cfg, "MasterKeyName", "USB Admin");
            return string.IsNullOrEmpty(fallback) ? "USB Admin" : fallback;
        }

        private static bool IsMasterKeyPluggedInInternal(Dictionary<string, object> cfg, Dictionary<string, PnpNode> existingPresentGraph)
        {
            if (cfg == null || !GetBool(cfg, "MasterKeyEnabled", false)) return false;
            Dictionary<string, PnpNode> graph = existingPresentGraph ?? FastPnp.ScanGraph(true);
            foreach (PnpNode n in graph.Values)
            {
                if (!n.Present) continue;
                if (IsNodeMatchingMasterKey(n.InstanceId, graph, cfg)) return true;
            }
            return false;
        }

        public bool IsMasterKeyPluggedIn()
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            return IsMasterKeyPluggedInInternal(cfg, null);
        }

        private bool HasWhitelistedStorage(List<Dictionary<string, object>> wl)
        {
            return HasWhitelistedStorage(wl, LoadSecurityConfig());
        }

        internal static bool IsPolicyEntryShadowedByBlacklist(Dictionary<string, object> wlItem, List<Dictionary<string, object>> bl)
        {
            if (wlItem == null || bl == null || bl.Count == 0) return false;
            string wScope = GetStr(wlItem, "MatchScope", "");
            if (string.IsNullOrEmpty(wScope)) wScope = "Model";
            string wInst = GetStr(wlItem, "InstanceId", "");
            string wHw = GetStr(wlItem, "HardwareId", "");
            string wSer = GetStr(wlItem, "SerialNumber", "");
            for (int i = 0; i < bl.Count; i++)
            {
                Dictionary<string, object> b = bl[i];
                if (b == null) continue;
                string bScope = GetStr(b, "MatchScope", "");
                if (string.IsNullOrEmpty(bScope)) bScope = "Model";
                string bInst = GetStr(b, "InstanceId", "");
                string bHw = GetStr(b, "HardwareId", "");
                string bSer = GetStr(b, "SerialNumber", "");
                if (string.Equals(bScope, "Model", StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.IsNullOrEmpty(bHw) && !string.IsNullOrEmpty(wHw) &&
                        string.Equals(bHw, wHw, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                else
                {
                    // V19-H10: A narrow Serial-scope Blacklist must NEVER shadow a broad corporate Model-scope Whitelist!
                    if (string.Equals(wScope, "Model", StringComparison.OrdinalIgnoreCase)) continue;
                    if (!string.IsNullOrEmpty(bInst) && !string.IsNullOrEmpty(wInst) &&
                        string.Equals(bInst, wInst, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                    if (!string.IsNullOrEmpty(bHw) && !string.IsNullOrEmpty(wHw) &&
                        !string.IsNullOrEmpty(bSer) && !string.IsNullOrEmpty(wSer) &&
                        string.Equals(bHw, wHw, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(bSer, wSer, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        private static bool IsInstanceIdExplicitlyBlacklisted(string instId, List<Dictionary<string, object>> bl)
        {
            if (string.IsNullOrEmpty(instId) || bl == null || bl.Count == 0) return false;
            List<string> chain = new List<string>(1);
            chain.Add(instId);
            for (int i = 0; i < bl.Count; i++)
            {
                if (DoesBlacklistEntryMatchChain(chain, bl[i])) return true;
            }
            return false;
        }

        private static bool IsThreeSegmentPolicyInstanceId(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return false;
            string[] segs = s.Trim().Split('\\');
            return segs.Length >= 3 && !string.IsNullOrEmpty(segs[0]) && !string.IsNullOrEmpty(segs[1]) && !string.IsNullOrEmpty(segs[2]);
        }

        // V21-H6: Verify a serial-less 3-segment PnP InstanceId uses a Windows port-bound auto-generated tail (^\d+&)
        // and NEVER smuggles a burned-in hardware serial token in segment 3!
        internal static bool IsPortBoundThreeSegmentInstanceId(string s)
        {
            if (!IsThreeSegmentPolicyInstanceId(s)) return false;
            if (!string.IsNullOrEmpty(ExtractUsbSerialToken(s))) return false;
            string[] segs = s.Trim().Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (segs.Length != 3) return false;
            string tail = segs[2].Trim();
            if (string.Equals(segs[0], "SWD", StringComparison.OrdinalIgnoreCase))
            {
                int h1 = tail.IndexOf('#');
                if (h1 >= 0)
                {
                    int h2 = tail.IndexOf('#', h1 + 1);
                    if (h2 > h1)
                    {
                        string after = tail.Substring(h2 + 1);
                        int h3 = after.IndexOf('#');
                        string tok = h3 > 0 ? after.Substring(0, h3) : after;
                        return RxPnpAutoPortPrefix.IsMatch(tok);
                    }
                }
                return false;
            }
            return RxPnpAutoPortPrefix.IsMatch(tail);
        }

        private bool HasWhitelistedStorage(List<Dictionary<string, object>> wl, Dictionary<string, object> cfg)
        {
            return HasWhitelistedStorage(wl, cfg, LoadBlacklistRaw());
        }

        private bool HasWhitelistedStorage(List<Dictionary<string, object>> wl, Dictionary<string, object> cfg, List<Dictionary<string, object>> bl)
        {
            if (_hostIsUsbStorage) return true;
            if (cfg != null && GetBool(cfg, "MasterKeyEnabled", false)) return true;
            long nowTicks = DateTime.UtcNow.Ticks;
            if (wl != null)
            {
                foreach (Dictionary<string, object> item in wl)
                {
                    if (IsWhitelistEntryExpired(item, nowTicks)) continue;
                    // V18-M6: Ignore storage Whitelist entries shadowed by an active Blacklist entry
                    if (bl != null && IsPolicyEntryShadowedByBlacklist(item, bl)) continue;
                    if (IsStorageWhitelistEntry(item)) return true;
                }
            }
            return false;
        }

        // V19-H11 / V20-M10: Only drop global kernel WriteProtect=1 -> 0 in ReadOnly mode when a whitelisted storage drive / MasterKey
        // that ITSELF yields a matchable non-blacklisted serial is ACTUALLY PRESENT (or host runs from USB)!
        private bool HasPresentWhitelistedStorageForReadOnly(
            List<Dictionary<string, object>> wl,
            Dictionary<string, object> cfg,
            List<Dictionary<string, object>> bl,
            Dictionary<string, PnpNode> graph)
        {
            if (_hostIsUsbStorage) return true;
            if (graph == null) return false;
            List<string> roSer = ExtractWhitelistSerialsForReadOnly(wl, bl, cfg, graph);
            if (roSer.Count == 0) return false;
            HashSet<string> roSerSet = new HashSet<string>(roSer, StringComparer.OrdinalIgnoreCase);
            HashSet<string> blSerSet = new HashSet<string>(ExtractBlacklistSerialsForReadOnly(bl, graph), StringComparer.OrdinalIgnoreCase);
            List<Dictionary<string, object>> storageWl = new List<Dictionary<string, object>>();
            long nowTicks = DateTime.UtcNow.Ticks;
            if (wl != null)
            {
                foreach (Dictionary<string, object> w in wl)
                {
                    if (IsWhitelistEntryExpired(w, nowTicks)) continue;
                    if (!IsStorageWhitelistEntry(w)) continue;
                    if (bl != null && (IsPolicyEntryShadowedByBlacklist(w, bl) || IsInstanceIdExplicitlyBlacklisted(GetStr(w, "InstanceId", ""), bl))) continue;
                    storageWl.Add(w);
                }
            }
            bool mkOn = cfg != null && GetBool(cfg, "MasterKeyEnabled", false);
            if (storageWl.Count == 0 && !mkOn) return false;
            foreach (PnpNode n in graph.Values)
            {
                if (!n.Present) continue;
                if (!HasUsbAncestor(n.InstanceId, graph) && !n.InstanceId.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase)) continue;
                if (!IsUsbOrSdStoragePnpNode(n, graph)) continue;
                Dictionary<string, object> blHit;
                if (bl != null && IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) continue;
                if ((storageWl.Count > 0 && IsWhitelistedInGraph(n.InstanceId, storageWl, graph)) ||
                    (mkOn && IsNodeMatchingMasterKey(n.InstanceId, graph, cfg)))
                {
                    // V20-M10: Confirm THIS present storage node (or its USB root ancestor) has a matchable serial in roSerSet and NOT in blSerSet
                    string tok = NativeDiskHelper.NormalizeDiskSerialForMatch(ExtractUsbSerialToken(n.InstanceId));
                    if (tok.Length >= 4 && roSerSet.Contains(tok) && !blSerSet.Contains(tok))
                    {
                        return true;
                    }
                    foreach (string anc in GetAncestors(n.InstanceId, graph))
                    {
                        // V21-M10: Stop ancestor walk at USB hubs so a whitelisted hub serial never exempts unauthorized child disks!
                        PnpNode ancNode;
                        if ((graph.TryGetValue(anc, out ancNode) && IsUsbHubNode(ancNode)) ||
                            (!anc.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) && !anc.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase)))
                        {
                            break;
                        }
                        string aTok = NativeDiskHelper.NormalizeDiskSerialForMatch(ExtractUsbSerialToken(anc));
                        if (aTok.Length >= 4 && roSerSet.Contains(aTok) && !blSerSet.Contains(aTok))
                        {
                            return true;
                        }
                    }
                }
            }
            return false;
        }

        private bool MatchesHostUsbSerialToken(string id)
        {
            if (string.IsNullOrEmpty(id) || string.IsNullOrEmpty(_hostUsbSerial)) return false;
            if (IsSerialBoundaryMatch(id, _hostUsbSerial)) return true;
            string tok = NativeDiskHelper.NormalizeDiskSerialForMatch(ExtractUsbSerialToken(id));
            return tok.Length >= 4 && string.Equals(tok, _hostUsbSerial, StringComparison.OrdinalIgnoreCase);
        }

        private bool IsHostAppUsbNode(PnpNode n, Dictionary<string, PnpNode> graph)
        {
            if (!_hostIsUsbStorage || n == null || string.IsNullOrEmpty(_hostUsbSerial) || _hostUsbSerial.Length < 4) return false;
            if (MatchesHostUsbSerialToken(n.InstanceId)) return true;
            if (graph != null)
            {
                foreach (string anc in GetAncestors(n.InstanceId, graph))
                {
                    if (MatchesHostUsbSerialToken(anc)) return true;
                }
                foreach (string desc in GetDescendants(n.InstanceId, graph, 4))
                {
                    if (MatchesHostUsbSerialToken(desc)) return true;
                }
            }
            return false;
        }

        // V21-M9: On composite usbccgp hubs with a dedicated &MI_xx USBSTOR/UASPStor interface child, cycle ONLY the storage interface so sibling HID/Audio/Webcam stay uninterrupted
        internal static bool ShouldSkipCompositeUsbParentCycle(PnpNode n, Dictionary<string, PnpNode> graph)
        {
            if (n == null || graph == null) return false;
            if (!string.Equals(n.Service, "usbccgp", StringComparison.OrdinalIgnoreCase)) return false;
            foreach (string childId in GetDescendants(n.InstanceId, graph, 2))
            {
                PnpNode ch;
                if (graph.TryGetValue(childId, out ch) && ch != null && ch.Present && ch.IsStarted && IsUsbStorageParentNode(ch, graph))
                {
                    return true;
                }
            }
            return false;
        }

        private bool CycleUsbStorParentWithRetry(string instanceId)
        {
            return CycleUsbStorParentWithRetry(instanceId, false);
        }

        private bool CycleUsbStorParentWithRetry(string instanceId, bool bypassCooldown)
        {
            if (string.IsNullOrEmpty(instanceId)) return false;
            long nowMs = (long)NativeWin32.GetTickCount64();
            if (!bypassCooldown)
            {
                lock (_usbStorCycleLock)
                {
                    long lastMs;
                    if (_lastUsbStorCycleMs.TryGetValue(instanceId, out lastMs) && (nowMs - lastMs) < 3000L)
                    {
                        return false;
                    }
                }
            }
            if (!FastPnp.SetDeviceState(instanceId, false)) return false;
            // V21-M9: Stamp cooldown ONLY after disable actually succeeded so failed attempts never suppress immediate retries
            lock (_usbStorCycleLock)
            {
                _lastUsbStorCycleMs[instanceId] = (long)NativeWin32.GetTickCount64();
            }
            for (int attempt = 0; attempt < 3; attempt++)
            {
                if (FastPnp.SetDeviceState(instanceId, true)) return true;
                try { Thread.Sleep(120); } catch { }
            }
            return false;
        }

        private void CyclePresentWhitelistedUsbStorParents(
            Dictionary<string, PnpNode> graph,
            List<Dictionary<string, object>> wl,
            List<Dictionary<string, object>> bl,
            Dictionary<string, object> cfg)
        {
            if (_portable || graph == null) return;
            bool cycled = false;
            foreach (PnpNode n in graph.Values)
            {
                if (!n.Present || !n.IsStarted) continue;
                if (!IsUsbStorageParentNode(n, graph)) continue;
                if (ShouldSkipCompositeUsbParentCycle(n, graph)) continue;
                if (IsHostAppUsbNode(n, graph)) continue;
                Dictionary<string, object> blHit;
                if (bl != null && IsBlacklistedInGraph(n.InstanceId, bl, graph, out blHit)) continue;
                bool isWlOrMk = (wl != null && IsWhitelistedInGraph(n.InstanceId, wl, graph)) ||
                                (cfg != null && IsNodeMatchingMasterKey(n.InstanceId, graph, cfg));
                if (!isWlOrMk) continue;
                if (CycleUsbStorParentWithRetry(n.InstanceId, false)) cycled = true;
            }
            if (cycled)
            {
                try { FastPnp.RescanHardware(); } catch { }
            }
        }

        // V19-H11 / V20-C2 / V21-H10: Fast zero-debounce kernel disk ReadOnly enforcement immediately upon GUID_DEVINTERFACE_DISK arrival.
        // Phase 1 (~3ms lock-free IOCTL) runs synchronously and releases _fastRoArrivalBusy immediately; Phase 2 (_gate + PnP scan) runs on an independent _fastRoPhase2Busy worker!
        public void ApplyFastReadOnlyOnDiskArrival()
        {
            if (_portable || _uninstalled || _disposed) return;
            if (!RefreshCachedIntendedReadOnlyIfStale()) return;
            if (Interlocked.CompareExchange(ref _fastRoArrivalBusy, 1, 0) != 0) return;
            bool needPhase2 = false;
            try
            {
                bool readErr;
                Dictionary<string, object> cfg = LoadSecurityConfig(out readErr);
                if (readErr) return;
                if (!string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase) ||
                    GetBool(cfg, "TimedUnlockActive", false) ||
                    GetBool(cfg, "MasterKeyUnlockActive", false))
                {
                    UpdateCachedIntendedReadOnlyFromConfig(cfg, true);
                    return;
                }
                List<Dictionary<string, object>> wl = LoadWhitelistRaw(false);
                List<Dictionary<string, object>> bl = LoadBlacklistRaw();
                // Phase 1 (~3ms, lock-free, no PnP scan): lock any newly arrived non-WL USB disk Read-Only BEFORE Windows mounts its volume
                List<string> fastWlSer = ExtractWhitelistSerialsForReadOnly(wl, bl, cfg, null);
                List<string> fastBlSer = ExtractBlacklistSerialsForReadOnly(bl, null);
                NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(true, _hostIsUsbStorage ? _hostDiskNumber : -1, fastWlSer, fastBlSer);
                needPhase2 = HasWhitelistedStorage(wl, cfg, bl);
            }
            catch { }
            finally { Interlocked.Exchange(ref _fastRoArrivalBusy, 0); }

            // V21-H10: Offload _gate-serialized Phase 2 onto independent single-flight worker so slow _gate holders never starve Phase 1 for subsequent arrivals!
            if (needPhase2 && !_uninstalled && !_disposed && Interlocked.CompareExchange(ref _fastRoPhase2Busy, 1, 0) == 0)
            {
                try
                {
                    ThreadPool.QueueUserWorkItem(delegate
                    {
                        try
                        {
                            if (_uninstalled || _disposed) return;
                            bool gotGate = false;
                            try { gotGate = _gate.Wait(1500); } catch { gotGate = false; }
                            if (!gotGate) return;
                            try
                            {
                                if (_uninstalled || _disposed) return;
                                bool lockedReadErr;
                                Dictionary<string, object> lockedCfg = LoadSecurityConfig(out lockedReadErr);
                                if (lockedReadErr) return;
                                if (!string.Equals(GetStr(lockedCfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase) ||
                                    GetBool(lockedCfg, "TimedUnlockActive", false) ||
                                    GetBool(lockedCfg, "MasterKeyUnlockActive", false))
                                {
                                    UpdateCachedIntendedReadOnlyFromConfig(lockedCfg, true);
                                    return;
                                }
                                List<Dictionary<string, object>> lockedWl = LoadWhitelistRaw(false);
                                List<Dictionary<string, object>> lockedBl = LoadBlacklistRaw();
                                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(true);
                                bool hasPresWl = HasPresentWhitelistedStorageForReadOnly(lockedWl, lockedCfg, lockedBl, graph);
                                int curWp = GetRegDword(RegStoragePolPath, "WriteProtect", 0);
                                if (hasPresWl && curWp == 1)
                                {
                                    SetRegDword(RegStoragePolPath, "WriteProtect", 0);
                                    CyclePresentWhitelistedUsbStorParents(graph, lockedWl, lockedBl, lockedCfg);
                                }
                                List<string> fullWlSer = ExtractWhitelistSerialsForReadOnly(lockedWl, lockedBl, lockedCfg, graph);
                                List<string> fullBlSer = ExtractBlacklistSerialsForReadOnly(lockedBl, graph);
                                NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(true, _hostIsUsbStorage ? _hostDiskNumber : -1, fullWlSer, fullBlSer);
                            }
                            finally { _gate.Release(); }
                        }
                        catch { }
                        finally { Interlocked.Exchange(ref _fastRoPhase2Busy, 0); }
                    });
                }
                catch { Interlocked.Exchange(ref _fastRoPhase2Busy, 0); }
            }
        }

        internal static void BuildAllowDevicePolicyLists(
            List<Dictionary<string, object>> wl,
            Dictionary<string, object> cfg,
            out List<string> hwIdsOut,
            out List<string> instIdsOut)
        {
            BuildAllowDevicePolicyLists(wl, null, cfg, out hwIdsOut, out instIdsOut);
        }

        internal static void BuildAllowDevicePolicyLists(
            List<Dictionary<string, object>> wl,
            List<Dictionary<string, object>> bl,
            Dictionary<string, object> cfg,
            out List<string> hwIdsOut,
            out List<string> instIdsOut)
        {
            hwIdsOut = new List<string>();
            instIdsOut = new List<string>();
            HashSet<string> addedHw = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> addedInst = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // Master Keys: register exact Device Instance IDs in AllowDeviceInstanceIDs (never broad VID/PID in AllowDeviceIDs)
            if (cfg != null && GetBool(cfg, "MasterKeyEnabled", false))
            {
                List<MasterKeyItem> mks = ReadMasterKeysFromSec(cfg);
                for (int mi = 0; mi < mks.Count; mi++)
                {
                    string mkInst = mks[mi].InstanceId ?? "";
                    string mkHw = mks[mi].HardwareId ?? "";
                    if (!string.IsNullOrEmpty(mkInst) && IsSafeSpecificUsbPolicyId(mkInst) && addedInst.Add(mkInst)) instIdsOut.Add(mkInst);
                    else if (string.IsNullOrEmpty(mkInst) && !string.IsNullOrEmpty(mkHw) && IsSafeSpecificUsbPolicyId(mkHw) && addedHw.Add(mkHw)) hwIdsOut.Add(mkHw);
                }
            }

            if (wl != null)
            {
                long nowAllowTicks = DateTime.UtcNow.Ticks;
                foreach (Dictionary<string, object> item in wl)
                {
                    if (IsWhitelistEntryExpired(item, nowAllowTicks)) continue;
                    // V18-M6 / V19-H10: Never emit GPO Allow entries for Whitelist items shadowed by Blacklist
                    if (bl != null && bl.Count > 0 && IsPolicyEntryShadowedByBlacklist(item, bl)) continue;
                    string scope = GetStr(item, "MatchScope", "");
                    string hw = GetStr(item, "HardwareId", "");
                    string inst = GetStr(item, "InstanceId", "");

                    if (string.Equals(scope, "Serial", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!string.IsNullOrEmpty(inst) && IsSafeSpecificUsbPolicyId(inst) && !IsInstanceIdExplicitlyBlacklisted(inst, bl) && addedInst.Add(inst)) instIdsOut.Add(inst);
                        if (item.ContainsKey("ExtraHardwareIds") && item["ExtraHardwareIds"] is IEnumerable && !(item["ExtraHardwareIds"] is string))
                        {
                            string ser = GetStr(item, "SerialNumber", "");
                            foreach (object eh in (IEnumerable)item["ExtraHardwareIds"])
                            {
                                string s = Convert.ToString(eh);
                                if (string.IsNullOrWhiteSpace(s) || !IsSafeSpecificUsbPolicyId(s) || IsInstanceIdExplicitlyBlacklisted(s, bl)) continue;
                                if (!string.IsNullOrEmpty(ser))
                                {
                                    if (IsSerialBoundaryMatch(s, ser) && addedInst.Add(s)) instIdsOut.Add(s);
                                }
                                else
                                {
                                    // V19-H16: For port-bound serial-less Serial entries, emit validated 3-segment child InstanceIds matching base VID/PID
                                    string sBase = ExtractBaseHardwareId(s);
                                    bool sameVidPid = string.IsNullOrEmpty(hw) || string.Equals(sBase, hw, StringComparison.OrdinalIgnoreCase);
                                    if (sameVidPid && IsThreeSegmentPolicyInstanceId(s) && addedInst.Add(s)) instIdsOut.Add(s);
                                }
                            }
                        }
                    }
                    else
                    {
                        // V11-H4 / V19-H10: Strictly filter Model-scope HardwareId & ExtraHardwareIds; never emit seed inst into AllowInstanceIDs if that seed unit is individually Blacklisted!
                        if (!string.IsNullOrEmpty(hw) && IsSafeSpecificUsbPolicyId(hw) && addedHw.Add(hw)) hwIdsOut.Add(hw);
                        if (!string.IsNullOrEmpty(inst) && IsSafeSpecificUsbPolicyId(inst) && !IsInstanceIdExplicitlyBlacklisted(inst, bl) && addedInst.Add(inst)) instIdsOut.Add(inst);
                        if (item.ContainsKey("ExtraHardwareIds") && item["ExtraHardwareIds"] is IEnumerable && !(item["ExtraHardwareIds"] is string))
                        {
                            foreach (object eh in (IEnumerable)item["ExtraHardwareIds"])
                            {
                                string s = Convert.ToString(eh);
                                if (string.IsNullOrWhiteSpace(s) || !IsSafeSpecificUsbPolicyId(s) || IsInstanceIdExplicitlyBlacklisted(s, bl)) continue;
                                if (s.StartsWith("STORAGE\\VOLUME\\", StringComparison.OrdinalIgnoreCase))
                                {
                                    if (addedInst.Add(s)) instIdsOut.Add(s);
                                }
                                else if (addedHw.Add(s))
                                {
                                    hwIdsOut.Add(s);
                                }
                            }
                        }
                    }
                }
            }
        }

        private static List<string> BuildAllowDeviceIdsList(List<Dictionary<string, object>> wl, Dictionary<string, object> cfg)
        {
            List<string> hwIds, instIds;
            BuildAllowDevicePolicyLists(wl, cfg, out hwIds, out instIds);
            List<string> combined = new List<string>(instIds.Count + hwIds.Count);
            combined.AddRange(instIds);
            combined.AddRange(hwIds);
            return combined;
        }

        private void SyncAllowDeviceIdsPolicy()
        {
            SyncAllowDeviceIdsPolicyInternal(LoadWhitelistRaw(), LoadSecurityConfig());
        }

        internal const string GpoAllowInstanceIdsName = "AllowInstanceIDs";
        internal const string GpoDenyInstanceIdsName = "DenyInstanceIDs";
        internal const string GpoDenyInstanceIdsRetroName = "DenyInstanceIDsRetroactive";

        private void SyncAllowDeviceIdsPolicyInternal(List<Dictionary<string, object>> wl, Dictionary<string, object> cfg)
        {
            if (_portable) return;
            // Clean legacy mistyped AllowDeviceInstanceIDs if present from v3.9.3
            DeleteRegTree(RegRestrictionsPath + @"\AllowDeviceInstanceIDs");
            DeleteRegValue(RegRestrictionsPath, "AllowDeviceInstanceIDs");

            string hwKey = RegRestrictionsPath + @"\AllowDeviceIDs";
            string instKey = RegRestrictionsPath + @"\" + GpoAllowInstanceIdsName;
            DeleteRegTree(hwKey);
            DeleteRegTree(instKey);

            List<Dictionary<string, object>> syncBl = LoadBlacklistRaw();
            List<string> hwIds, instIds;
            BuildAllowDevicePolicyLists(wl, syncBl, cfg, out hwIds, out instIds);

            // v4.4.7: Also allow exact InstanceIds of currently-present non-blacklisted Whitelisted / MasterKey descendants
            // (e.g. newly spawned USBSTOR\Disk..., STORAGE\VOLUME\_??_USBSTOR#..., SWD\WPDBUSENUM\..., &MI_xx) so Mode Ketat DenyUnspecified never blocks child/volume drivers!
            bool hasAnyAllowSource = (wl != null && wl.Count > 0) || (cfg != null && GetBool(cfg, "MasterKeyEnabled", false));
            if (hasAnyAllowSource)
            {
                try
                {
                    Dictionary<string, PnpNode> liveGraph = FastPnp.ScanGraph(true);
                    HashSet<string> addedInst = new HashSet<string>(instIds, StringComparer.OrdinalIgnoreCase);
                    HashSet<string> presentWlDiskInsts = CollectPresentWhitelistedStorageDiskIds(liveGraph, wl, syncBl, cfg);
                    foreach (PnpNode dn in liveGraph.Values)
                    {
                        if (dn == null || !dn.Present || string.IsNullOrEmpty(dn.InstanceId)) continue;
                        if (IsUsbHubNode(dn) || IsUsbRootHubNode(dn) || IsUsbHostControllerNode(dn)) continue;
                        if (!IsSafeSpecificUsbPolicyId(dn.InstanceId)) continue;
                        Dictionary<string, object> blHitLive;
                        if (IsBlacklistedInGraph(dn.InstanceId, syncBl, liveGraph, out blHitLive) || IsInstanceIdExplicitlyBlacklisted(dn.InstanceId, syncBl)) continue;
                        if (IsWhitelistedInGraph(dn.InstanceId, wl, liveGraph) ||
                            IsNodeMatchingMasterKey(dn.InstanceId, liveGraph, cfg) ||
                            IsVolumeOrWpdMatchingPresentDisks(dn.InstanceId, presentWlDiskInsts))
                        {
                            if (addedInst.Add(dn.InstanceId)) instIds.Add(dn.InstanceId);
                        }
                    }
                }
                catch { }
            }

            if (hwIds.Count == 0)
            {
                DeleteRegValue(RegRestrictionsPath, "AllowDeviceIDs");
            }
            else
            {
                SetRegDword(RegRestrictionsPath, "AllowDeviceIDs", 1);
                using (RegistryKey k = CreateHklm64SubKey(hwKey))
                {
                    if (k != null)
                    {
                        for (int i = 0; i < hwIds.Count; i++) k.SetValue((i + 1).ToString(), hwIds[i], RegistryValueKind.String);
                    }
                }
            }

            if (instIds.Count == 0)
            {
                DeleteRegValue(RegRestrictionsPath, GpoAllowInstanceIdsName);
            }
            else
            {
                SetRegDword(RegRestrictionsPath, GpoAllowInstanceIdsName, 1);
                using (RegistryKey k = CreateHklm64SubKey(instKey))
                {
                    if (k != null)
                    {
                        for (int i = 0; i < instIds.Count; i++) k.SetValue((i + 1).ToString(), instIds[i], RegistryValueKind.String);
                    }
                }
            }

            // Enable Windows layered Device Installation evaluation so AllowInstanceIDs/AllowDeviceIDs supersede broad DenyRemovableDevices/DenyDeviceClasses while DenyInstanceIDs (Blacklist) still wins
            if (hwIds.Count > 0 || instIds.Count > 0)
            {
                SetRegDword(RegRestrictionsPath, "AllowDenyLayered", 1);
            }
            else
            {
                DeleteRegValue(RegRestrictionsPath, "AllowDenyLayered");
            }
        }

        private int ComputeExpectedStorageDriverStart(List<Dictionary<string, object>> wl, Dictionary<string, object> cfg)
        {
            if (HasWhitelistedStorage(wl, cfg)) return 3;
            bool lockedStorage = string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
            bool tempOpen = GetBool(cfg, "TimedUnlockActive", false) || GetBool(cfg, "MasterKeyUnlockActive", false);
            return (lockedStorage && !tempOpen) ? 4 : 3;
        }

        private void SyncWhitelistAndMasterKeyHardwarePolicyInternal(List<Dictionary<string, object>> wl, Dictionary<string, object> cfg)
        {
            if (_portable) return;
            SyncAllowDeviceIdsPolicyInternal(wl, cfg);
            int targetStart = ComputeExpectedStorageDriverStart(wl, cfg);
            foreach (string drv in new string[] { "USBSTOR", "UASPStor", "sdstor" })
            {
                if (!ServiceExists(drv)) continue;
                int cur = GetServiceStart(drv);
                if (targetStart == 3 && cur == 4)
                {
                    SetServiceStart(drv, 3);
                }
                else if (targetStart == 4 && cur != 4)
                {
                    SetServiceStart(drv, 4);
                }
            }
            string intendedStor = GetStr(cfg, "IntendedStorage", "Open");
            bool lockedStorage = string.Equals(intendedStor, "Locked", StringComparison.OrdinalIgnoreCase);
            bool readOnlyStorage = string.Equals(intendedStor, "ReadOnly", StringComparison.OrdinalIgnoreCase);
            bool tempOpen = GetBool(cfg, "TimedUnlockActive", false) || GetBool(cfg, "MasterKeyUnlockActive", false);
            // V19-H15: Keep PCIe SD card reader services locked whenever Storage is Locked or ReadOnly (never unlocked by USB Whitelist!)
            if (!_hostIsUsbStorage)
            {
                int pcieTarget = ((lockedStorage || readOnlyStorage) && !tempOpen) ? 4 : 3;
                for (int pi = 0; pi < PcieSdReaderServices.Length; pi++)
                {
                    string pDrv = PcieSdReaderServices[pi];
                    if (!ServiceExists(pDrv)) continue;
                    int curP = GetServiceStart(pDrv);
                    if (pcieTarget == 4 && curP != 4) SetServiceStart(pDrv, 4);
                    else if (pcieTarget == 3 && curP == 4) SetServiceStart(pDrv, 3);
                }
            }
            if (lockedStorage && !tempOpen)
            {
                if (HasWhitelistedStorage(wl, cfg))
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
            }
            else if (readOnlyStorage && !tempOpen)
            {
                // V19-M8 / V19-H11 / V20-H8: Restore WriteProtect=1 when last storage WL/MasterKey is absent, AND cycle WL parents when dropping 1 -> 0!
                List<Dictionary<string, object>> roSyncBl = LoadBlacklistRaw();
                Dictionary<string, PnpNode> roSyncGraph = FastPnp.ScanGraph(true);
                int prevWpSync = GetRegDword(RegStoragePolPath, "WriteProtect", 0);
                bool needWp0 = HasPresentWhitelistedStorageForReadOnly(wl, cfg, roSyncBl, roSyncGraph);
                SetRegDword(RegStoragePolPath, "WriteProtect", needWp0 ? 0 : 1);
                if (prevWpSync == 1 && needWp0)
                {
                    CyclePresentWhitelistedUsbStorParents(roSyncGraph, wl, roSyncBl, cfg);
                }
                NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(
                    true,
                    _hostIsUsbStorage ? _hostDiskNumber : -1,
                    ExtractWhitelistSerialsForReadOnly(wl, roSyncBl, cfg, roSyncGraph),
                    ExtractBlacklistSerialsForReadOnly(roSyncBl, roSyncGraph));
            }
            // V21-H14: If Tether is Locked and a verified non-blacklisted UsbNcm wired Ethernet dock was just whitelisted (or present), restore UsbNcm=3 & refresh tether GPO!
            bool lockedTether = string.Equals(GetStr(cfg, "IntendedTether", "Open"), "Locked", StringComparison.OrdinalIgnoreCase);
            if (lockedTether && !tempOpen && wl != null && wl.Count > 0)
            {
                bool hasNonStorWl = false;
                for (int wi = 0; wi < wl.Count; wi++)
                {
                    if (!IsStorageWhitelistEntry(wl[wi])) { hasNonStorWl = true; break; }
                }
                if (hasNonStorWl)
                {
                    List<Dictionary<string, object>> tBl = LoadBlacklistRaw();
                    Dictionary<string, PnpNode> tGraph = FastPnp.ScanGraph(false);
                    bool hasWlNcm = false;
                    foreach (PnpNode dn in tGraph.Values)
                    {
                        if ((dn.Present || IsWhitelistedInGraph(dn.InstanceId, wl, tGraph)) &&
                            string.Equals(dn.ClassName, "Net", StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(dn.Service, "UsbNcm", StringComparison.OrdinalIgnoreCase) &&
                            IsKnownWiredEthernetDockNode(dn, tGraph))
                        {
                            Dictionary<string, object> blNcmHit;
                            if (!IsBlacklistedInGraph(dn.InstanceId, tBl, tGraph, out blNcmHit))
                            {
                                hasWlNcm = true;
                                break;
                            }
                        }
                    }
                    if (hasWlNcm)
                    {
                        if (ServiceExists("UsbNcm") && GetServiceStart("UsbNcm") == 4) SetServiceStart("UsbNcm", 3);
                        SetModuleDenyPolicies("tether", null, new string[] {
                            @"USB\MS_COMP_RNDIS",
                            @"USB\Class_E0&SubClass_01&Prot_03", @"USB\Class_EF&SubClass_04&Prot_01",
                            @"USB\Class_02&SubClass_02&Prot_FF", @"USB\Class_02&SubClass_0E"
                        });
                    }
                }
            }
        }

        public List<string> ComputeAllowDeviceIdsForTest(out int expectedStorageDriverStart)
        {
            List<Dictionary<string, object>> wl = LoadWhitelistRaw();
            List<Dictionary<string, object>> bl = LoadBlacklistRaw();
            Dictionary<string, object> cfg = LoadSecurityConfig();
            expectedStorageDriverStart = ComputeExpectedStorageDriverStart(wl, cfg);
            List<string> hwIds, instIds;
            BuildAllowDevicePolicyLists(wl, bl, cfg, out hwIds, out instIds);
            List<string> combined = new List<string>(instIds.Count + hwIds.Count);
            combined.AddRange(instIds);
            combined.AddRange(hwIds);
            return combined;
        }

        public void SeedStorageLockAndWhitelistForTest(string intendedStorage, bool hasSerialStorageWl)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                cfg["IntendedStorage"] = string.IsNullOrEmpty(intendedStorage) ? "Open" : intendedStorage;
                SaveSecurityConfig(cfg);
                List<Dictionary<string, object>> wl = new List<Dictionary<string, object>>();
                if (hasSerialStorageWl)
                {
                    Dictionary<string, object> item = new Dictionary<string, object>();
                    item["FriendlyName"] = "SanDisk Test WL";
                    item["Class"] = "DiskDrive";
                    item["IsStorage"] = true;
                    item["HardwareId"] = "USB\\VID_0781&PID_5581";
                    item["InstanceId"] = "USB\\VID_0781&PID_5581\\SNTEST108";
                    item["SerialNumber"] = "SNTEST108";
                    item["MatchScope"] = "Serial";
                    wl.Add(item);
                }
                SaveWhitelistRaw(wl);
            }
            finally { _gate.Release(); }
        }

        private Dictionary<string, Dictionary<string, List<string>>> LoadPolicyMap()
        {
            Dictionary<string, Dictionary<string, List<string>>> res = new Dictionary<string, Dictionary<string, List<string>>>(StringComparer.OrdinalIgnoreCase);
            res["Classes"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            res["IDs"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

            try
            {
                bool existed, hadErr;
                Dictionary<string, object> raw = ReadJsonFileWithBackupFallback<Dictionary<string, object>>(_policyMapFile, out existed, out hadErr);
                if (raw != null)
                {
                    foreach (string topKey in new string[] { "Classes", "IDs" })
                    {
                        if (raw.ContainsKey(topKey) && raw[topKey] is Dictionary<string, object>)
                        {
                            Dictionary<string, object> sub = (Dictionary<string, object>)raw[topKey];
                            foreach (KeyValuePair<string, object> kv in sub)
                            {
                                List<string> vals = new List<string>();
                                if (kv.Value is IEnumerable && !(kv.Value is string))
                                {
                                    foreach (object o in (IEnumerable)kv.Value)
                                    {
                                        string sv = Convert.ToString(o);
                                        if (!string.IsNullOrWhiteSpace(sv)) vals.Add(sv);
                                    }
                                }
                                else if (kv.Value != null)
                                {
                                    vals.Add(kv.Value.ToString());
                                }
                                if (vals.Count > 0) res[topKey][kv.Key] = vals;
                            }
                        }
                    }
                }
            }
            catch { }
            return res;
        }

        private void SyncDenyPoliciesToRegistry(Dictionary<string, Dictionary<string, List<string>>> map)
        {
            EnsureDirs(false);
            WriteFileAtomicWithBackup(_policyMapFile, _json.Serialize(map));

            List<string> classes = new List<string>();
            HashSet<string> seenC = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (List<string> lv in map["Classes"].Values)
            {
                foreach (string s in lv) if (seenC.Add(s)) classes.Add(s);
            }
            string classKey = RegRestrictionsPath + @"\DenyDeviceClasses";
            DeleteRegTree(classKey);
            if (classes.Count > 0)
            {
                SetRegDword(RegRestrictionsPath, "DenyDeviceClasses", 1);
                SetRegDword(RegRestrictionsPath, "DenyDeviceClassesRetroactive", 1);
                using (RegistryKey k = CreateHklm64SubKey(classKey))
                {
                    if (k != null)
                    {
                        for (int i = 0; i < classes.Count; i++) k.SetValue((i + 1).ToString(), classes[i], RegistryValueKind.String);
                    }
                }
            }
            else
            {
                DeleteRegValue(RegRestrictionsPath, "DenyDeviceClasses");
                DeleteRegValue(RegRestrictionsPath, "DenyDeviceClassesRetroactive");
            }

            List<string> ids = new List<string>();
            HashSet<string> seenI = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (List<string> lv in map["IDs"].Values)
            {
                foreach (string s in lv) if (seenI.Add(s)) ids.Add(s);
            }
            string idKey = RegRestrictionsPath + @"\DenyDeviceIDs";
            DeleteRegTree(idKey);
            if (ids.Count > 0)
            {
                SetRegDword(RegRestrictionsPath, "DenyDeviceIDs", 1);
                SetRegDword(RegRestrictionsPath, "DenyDeviceIDsRetroactive", 1);
                using (RegistryKey k = CreateHklm64SubKey(idKey))
                {
                    if (k != null)
                    {
                        for (int i = 0; i < ids.Count; i++) k.SetValue((i + 1).ToString(), ids[i], RegistryValueKind.String);
                    }
                }
            }
            else
            {
                DeleteRegValue(RegRestrictionsPath, "DenyDeviceIDs");
                DeleteRegValue(RegRestrictionsPath, "DenyDeviceIDsRetroactive");
            }
        }

        private void SetModuleDenyPolicies(string mod, string[] classGuids, string[] deviceIds)
        {
            Dictionary<string, Dictionary<string, List<string>>> map = LoadPolicyMap();
            if (classGuids != null && classGuids.Length > 0) map["Classes"][mod] = new List<string>(classGuids);
            else map["Classes"].Remove(mod);

            if (deviceIds != null && deviceIds.Length > 0) map["IDs"][mod] = new List<string>(deviceIds);
            else map["IDs"].Remove(mod);

            SyncDenyPoliciesToRegistry(map);
        }

        private void RemoveModuleDenyPolicies(string mod)
        {
            Dictionary<string, Dictionary<string, List<string>>> map = LoadPolicyMap();
            map["Classes"].Remove(mod);
            map["IDs"].Remove(mod);
            SyncDenyPoliciesToRegistry(map);
        }

        // ---------------- STATE BACKUP & RESTORE ----------------

        private void BackupSystemState(string currentLiveMode)
        {
            if (File.Exists(_backupFile)) return;
            EnsureDirs(false);
            bool alreadyLocked = !string.Equals(currentLiveMode, "Open", StringComparison.OrdinalIgnoreCase);

            Dictionary<string, object> svcMap = new Dictionary<string, object>();
            foreach (string svc in ManagedServices)
            {
                if (ServiceExists(svc))
                {
                    int st = GetServiceStart(svc);
                    if (alreadyLocked && st == 4) st = 3;
                    svcMap[svc] = st;
                }
            }

            Dictionary<string, object> snap = new Dictionary<string, object>();
            snap["CreatedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            snap["Services"] = svcMap;
            snap["WriteProtect"] = alreadyLocked ? 0 : GetRegDword(RegStoragePolPath, "WriteProtect", 0);
            snap["RestrictionsExist"] = false;
            WriteFileAtomicWithBackup(_backupFile, _json.Serialize(snap));
        }

        internal void RestoreSystemStateForTest()
        {
            RestoreSystemState();
        }

        private void RestoreSystemState()
        {
            lock (_jsonFileLock)
            {
                bool heldPolMtx;
                Mutex polMtx = AcquireJsonCrossProcessMutex(out heldPolMtx);
                try
                {
                    try { if (File.Exists(_policyMapFile)) File.Delete(_policyMapFile); } catch { }
                    try { if (File.Exists(_policyMapFile + ".bak")) File.Delete(_policyMapFile + ".bak"); } catch { }
                }
                finally
                {
                    if (polMtx != null)
                    {
                        if (heldPolMtx) { try { polMtx.ReleaseMutex(); } catch { } }
                        try { polMtx.Dispose(); } catch { }
                    }
                }
            }

            foreach (string svc in ManagedServices)
            {
                if (ServiceExists(svc) && GetServiceStart(svc) == 4) SetServiceStart(svc, 3);
            }

            if (File.Exists(_backupFile) || File.Exists(_backupFile + ".bak"))
            {
                try
                {
                    bool bkExisted, bkErr;
                    Dictionary<string, object> snap = ReadJsonFileWithBackupFallback<Dictionary<string, object>>(_backupFile, out bkExisted, out bkErr);
                    if (snap != null && snap.ContainsKey("Services") && snap["Services"] is Dictionary<string, object>)
                    {
                        Dictionary<string, object> sm = (Dictionary<string, object>)snap["Services"];
                        foreach (KeyValuePair<string, object> kv in sm)
                        {
                            if (kv.Value != null && ServiceExists(kv.Key))
                            {
                                int rv = Convert.ToInt32(kv.Value);
                                SetServiceStart(kv.Key, rv == 4 ? 3 : rv);
                            }
                        }
                    }
                    try { if (File.Exists(_backupFile)) File.Delete(_backupFile); } catch { }
                    try { if (File.Exists(_backupFile + ".bak")) File.Delete(_backupFile + ".bak"); } catch { }
                }
                catch { }
            }

            SetRegDword(RegStoragePolPath, "WriteProtect", 0);
            foreach (string sub in new string[] { "DenyDeviceClasses", "DenyDeviceIDs", "DenyInstanceIDs", "DenyDeviceInstanceIDs", "AllowDeviceIDs", "AllowInstanceIDs", "AllowDeviceInstanceIDs" })
            {
                DeleteRegTree(RegRestrictionsPath + @"\" + sub);
            }
            foreach (string fn in new string[] { "DenyUnspecified", "DenyRemovableDevices", "DenyDeviceClasses", "DenyDeviceClassesRetroactive", "DenyDeviceIDs", "DenyDeviceIDsRetroactive", "DenyInstanceIDs", "DenyInstanceIDsRetroactive", "DenyDeviceInstanceIDs", "DenyDeviceInstanceIDsRetroactive", "AllowDeviceIDs", "AllowInstanceIDs", "AllowDeviceInstanceIDs", "AllowDenyLayered" })
            {
                DeleteRegValue(RegRestrictionsPath, fn);
            }
        }

        // ---------------- PROTECTION GRAPH HELPERS (HOST USB + KB/MOUSE + WHITELIST) ----------------

        internal HashSet<string> BuildProtectedSet(Dictionary<string, PnpNode> graph, List<Dictionary<string, object>> wl)
        {
            HashSet<string> set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Regex rxHidInput = new Regex(@"Keyboard|Mouse|Touchpad|Keypad|Input|Consumer|System Controller", RegexOptions.IgnoreCase);
            Dictionary<string, object> cfg = LoadSecurityConfig();
            List<Dictionary<string, object>> bl = LoadBlacklistRaw();
            bool webcamOnViolation = GetBool(cfg, "WebcamOnViolation", false);
            bool antiUnplugOn = GetBool(cfg, "AntiUnplugEnabled", false);
            HashSet<string> baselineCamRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (antiUnplugOn)
            {
                List<Dictionary<string, object>> bline = ReadAntiUnplugBaselineInternal(cfg);
                for (int bi = 0; bi < bline.Count; bi++)
                {
                    string bInst = GetStr(bline[bi], "InstanceId", "");
                    if (!string.IsNullOrEmpty(bInst)) baselineCamRoots.Add(bInst);
                }
            }

            foreach (PnpNode n in graph.Values)
            {
                bool isHostUsb = _hostIsUsbStorage &&
                                 !string.IsNullOrEmpty(_hostUsbSerial) &&
                                 _hostUsbSerial.Length >= 4 &&
                                 IsSerialBoundaryMatch(n.InstanceId, _hostUsbSerial);

                if (isHostUsb)
                {
                    set.Add(n.InstanceId);
                    foreach (string anc in GetAncestors(n.InstanceId, graph)) set.Add(anc);
                    foreach (string desc in GetDescendants(n.InstanceId, graph, 4)) set.Add(desc);
                    continue;
                }

                if (n.Present && IsNodeMatchingMasterKey(n.InstanceId, graph, cfg))
                {
                    set.Add(n.InstanceId);
                    foreach (string anc in GetAncestors(n.InstanceId, graph)) set.Add(anc);
                    foreach (string desc in GetDescendants(n.InstanceId, graph, 4)) set.Add(desc);
                    continue;
                }

                if (!n.Present || !n.IsStarted) continue;
                bool isKbOrMouse = string.Equals(n.ClassName, "Keyboard", StringComparison.OrdinalIgnoreCase) ||
                                   string.Equals(n.ClassName, "Mouse", StringComparison.OrdinalIgnoreCase);
                bool isInput = isKbOrMouse ||
                               (string.Equals(n.ClassName, "HIDClass", StringComparison.OrdinalIgnoreCase) && rxHidInput.IsMatch(n.DisplayName));

                // V18-M6: Blacklist always supersedes Whitelist & generic HID input protection in BuildProtectedSet
                Dictionary<string, object> blProtHit;
                bool isBlNode = IsBlacklistedInGraph(n.InstanceId, bl, graph, out blProtHit);
                if (isBlNode)
                {
                    isInput = false;
                }
                bool isWl = !isBlNode && IsWhitelistedInGraph(n.InstanceId, wl, graph);
                bool isGenuineCam = !isBlNode && IsGenuineUvcCameraNode(n, graph, bl);
                bool inCamBaseline = false;
                if (isGenuineCam && antiUnplugOn && baselineCamRoots.Count > 0)
                {
                    if (baselineCamRoots.Contains(n.InstanceId)) inCamBaseline = true;
                    else
                    {
                        foreach (string ancCam in GetAncestors(n.InstanceId, graph))
                        {
                            if (baselineCamRoots.Contains(ancCam)) { inCamBaseline = true; break; }
                        }
                    }
                }
                bool isProtectedCamera = isGenuineCam && (webcamOnViolation || inCamBaseline);

                if (isInput || isWl || isProtectedCamera)
                {
                    set.Add(n.InstanceId);
                    List<string> ancs = GetAncestors(n.InstanceId, graph);
                    foreach (string anc in ancs)
                    {
                        set.Add(anc);
                        // Protect sibling HID interfaces on composite wireless keyboard/mouse dongles (e.g. Logitech Unifying)
                        PnpNode ancNode;
                        if (isKbOrMouse && graph.TryGetValue(anc, out ancNode) &&
                            string.Equals(ancNode.Service, "usbccgp", StringComparison.OrdinalIgnoreCase))
                        {
                            foreach (string desc in GetDescendants(anc, graph, 3))
                            {
                                PnpNode dn;
                                if (graph.TryGetValue(desc, out dn) &&
                                    (string.Equals(dn.ClassName, "HIDClass", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(dn.ClassName, "Keyboard", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(dn.ClassName, "Mouse", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(dn.Service, "HidUsb", StringComparison.OrdinalIgnoreCase)))
                                {
                                    set.Add(desc);
                                }
                            }
                        }
                    }
                }
            }
            return set;
        }

        private static bool IsSafePeripheral(PnpNode n, Dictionary<string, PnpNode> graph, HashSet<string> protectedSet, List<Dictionary<string, object>> wl)
        {
            if (protectedSet.Contains(n.InstanceId)) return true;
            if (IsWhitelistedInGraph(n.InstanceId, wl, graph)) return true;

            HashSet<string> safeClasses = new HashSet<string>(new string[] {
                "Keyboard", "Mouse", "HIDClass", "AudioEndpoint", "MEDIA", "Camera", "Printer", "PrintQueue", "SmartCardReader"
            }, StringComparer.OrdinalIgnoreCase);

            if (safeClasses.Contains(n.ClassName)) return true;
            if (IsUsbHubNode(n)) return true;

            foreach (string cid in GetDescendants(n.InstanceId, graph, 3))
            {
                if (protectedSet.Contains(cid)) return true;
                PnpNode cn;
                if (graph.TryGetValue(cid, out cn) && safeClasses.Contains(cn.ClassName)) return true;
            }
            return false;
        }

        public static string CleanHardwareName(string name, int maxLen)
        {
            if (string.IsNullOrWhiteSpace(name)) return "Perangkat USB";
            string c = Regex.Replace(name, @"\(R\)|\(TM\)|\(tm\)", "");
            c = Regex.Replace(c, @"\s*-\s*\d+(\.\d+)*\s*\(Microsoft\)", "");
            c = Regex.Replace(c, @"\s*\(Microsoft\)", "");
            c = Regex.Replace(c, @"^HID-compliant\s+", "HID ");
            c = Regex.Replace(c, @"\s{2,}", " ").Trim();
            if (c.Length <= maxLen) return c;
            return c.Substring(0, Math.Max(1, maxLen - 3)).TrimEnd() + "...";
        }

        private static LogEntryItem ParseStructuredLog(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            Match m = Regex.Match(raw, @"^\[(\d{4})-(\d{2})-(\d{2})\s+(\d{2}:\d{2}:\d{2})\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s*(.*)$");
            if (!m.Success)
            {
                return new LogEntryItem { Time = "--:--", Badge = "LOG", Level = "Info", Message = raw.Trim() };
            }

            string shortTime = m.Groups[3].Value + "/" + m.Groups[2].Value + " " + m.Groups[4].Value;
            string evt = m.Groups[6].Value.Trim().ToUpperInvariant();
            string msg = m.Groups[7].Value.Trim();
            msg = Regex.Replace(msg, @"pada percobaan ke-(\d+)", "percobaan $1");
            msg = msg.Replace("(WHITELIST_MENU)", "(Whitelist)")
                     .Replace("(PIN_CHANGE)", "(Ganti PIN)")
                     .Replace("(PIN_DISABLE)", "(Hapus PIN)")
                     .Replace("(BT_TOGGLE)", "(Bluetooth)")
                     .Replace("Preset=Full", "Mode Ketat (Kunci Total) diaktifkan")
                     .Replace("Preset=Safe", "Mode Kantor / Ujian diaktifkan")
                     .Replace("Preset=ReadOnly", "Mode Tempat Print (Baca Saja) diaktifkan");
            if (string.IsNullOrEmpty(msg)) msg = evt;

            string badge = "INFO";
            string level = "Info";
            if (evt == "DITOLAK" || evt == "ANTI_TAMPER" || evt == "AUTH_LOCKOUT" || evt == "AUTH_FAIL" || evt == "RECOVERY_FAIL")
            {
                badge = evt == "ANTI_TAMPER" ? "TAMPER" : (evt == "AUTH_LOCKOUT" ? "LOCKOUT" : (evt == "DITOLAK" ? "DITOLAK" : "GAGAL"));
                level = "Danger";
            }
            else if (evt == "USB_LOCK" || evt.StartsWith("MANUAL_") || evt == "SYSTEM_LOCK" || evt == "TIMED_RELOCK")
            {
                badge = msg.IndexOf("-> OPEN", StringComparison.OrdinalIgnoreCase) >= 0 ? "BUKA" : "KUNCI";
                level = badge == "BUKA" ? "Success" : "Warn";
            }
            else if (evt == "USB_UNLOCK" || evt == "AUTH_OK" || evt == "PIN_RECOVERY" || evt == "WHITELIST_ADD")
            {
                badge = evt == "AUTH_OK" ? "LOGIN" : (evt == "WHITELIST_ADD" ? "WHITELIST" : "BUKA");
                level = "Success";
            }
            else if (evt == "TIMED_UNLOCK")
            {
                badge = "TIMER";
                level = "Info";
            }
            else if (evt == "MASTER_UNLOCK")
            {
                badge = "KUNCI USB";
                level = "Success";
            }
            else if (evt == "MASTER_LOCK" || evt == "MASTER_KEY")
            {
                badge = "KUNCI USB";
                level = evt == "MASTER_LOCK" ? "Warn" : "Info";
            }
            else if (evt == "SCHEDULE")
            {
                badge = "JADWAL";
                level = "Info";
            }
            else if (evt == "WHITELIST_EXPIRE" || evt == "WHITELIST_REMOVE")
            {
                badge = "WHITELIST";
                level = "Warn";
            }
            else if (evt == "FILE_ADD")
            {
                badge = "FILE+";
                level = "Success";
            }
            else if (evt == "FILE_DEL")
            {
                badge = "FILE-";
                level = "Warn";
            }
            else if (evt == "FILE_REN")
            {
                badge = "UBAH";
                level = "Info";
            }
            else if (evt == "MALWARE")
            {
                badge = "KARANTINA";
                level = "Danger";
            }
            else if (evt == "BADUSB")
            {
                badge = "BADUSB";
                level = "Danger";
            }
            else if (evt == "OTP_UNLOCK" || evt == "OTP_REQ")
            {
                badge = "IZIN PIN";
                level = evt == "OTP_UNLOCK" ? "Success" : "Info";
            }
            else if (evt == "POLICY_SYNC")
            {
                badge = "SINKRON";
                level = "Info";
            }
            else if (evt == "SNAPSHOT" || evt == "WEBCAM")
            {
                badge = evt == "WEBCAM" ? "WEBCAM" : "BUKTI";
                level = "Warn";
            }
            else if (evt == "CABUT_ALAT")
            {
                badge = "CABUT!";
                level = "Danger";
            }
            else if (evt == "TG_APPROVE")
            {
                badge = "IZIN BOT";
                level = "Success";
            }
            else if (evt == "TG_CMD")
            {
                badge = "TELEGRAM";
                level = "Info";
            }
            else if (evt == "TG_MSG")
            {
                badge = "PESAN";
                level = "Info";
            }
            else if (evt == "ENROLL" || evt == "HUB" || evt == "AGENT")
            {
                badge = evt == "HUB" ? "SERVER" : (evt == "AGENT" ? "KLIEN" : "IZIN PC");
                level = "Success";
            }
            else if (evt == "HUB_UI")
            {
                badge = "KONTROL";
                level = "Info";
            }
            else if (evt == "CLIENT_POL")
            {
                badge = "KEBIJAKAN";
                level = "Success";
            }
            else if (evt == "HUB_REQ" || evt == "HUB_EVT")
            {
                badge = evt == "HUB_REQ" ? "IZIN USB" : "KLIEN";
                level = "Warn";
            }
            else if (evt == "REVOKE")
            {
                badge = "DICABUT";
                level = "Danger";
            }
            else if (evt == "ALIAS" || evt == "GROUP")
            {
                badge = evt == "GROUP" ? "GRUP PC" : "ALIAS";
                level = "Info";
            }
            else if (evt == "SAFE_MODE" || evt == "GUARD_REVIVE")
            {
                badge = evt == "SAFE_MODE" ? "SAFE MODE" : "WATCHDOG";
                level = "Danger";
            }
            else if (evt == "SYS_BOOT" || evt == "HUB_BOOT" || evt == "SYS_SHUTDOWN")
            {
                badge = evt == "SYS_SHUTDOWN" ? "MATI" : "BOOT";
                level = "Info";
            }
            else if (evt == "BLACKLIST" || evt == "BLACKLIST_ADD" || evt == "BLACKLIST_REM")
            {
                badge = "BLACKLIST";
                level = evt == "BLACKLIST_REM" ? "Warn" : "Danger";
            }
            else if (evt == "IDLE_LOCK")
            {
                badge = "AUTO-LOCK";
                level = "Warn";
            }
            else if (evt == "MSG_SCHED")
            {
                badge = "JADWAL PESAN";
                level = "Info";
            }
            else if (evt == "USER_REPLY" || evt == "HUB_REPLY")
            {
                badge = "BALASAN";
                level = "Success";
            }
            else if (evt == "POWER_USER_CANCEL" || evt == "HUB_PWR_CANCEL")
            {
                badge = "BATAL DAYA";
                level = "Warn";
            }
            else if (evt == "POWER_CMD" || evt == "POWER_SCHED")
            {
                badge = evt == "POWER_SCHED" ? "JADWAL DAYA" : "DAYA PC";
                level = "Warn";
            }
            else if (evt == "POWER_WOL" || evt == "POWER_WAKE")
            {
                badge = evt == "POWER_WAKE" ? "BANGUN PC" : "WAKE LAN";
                level = "Success";
            }
            else if (evt == "QUAR_RESTORE")
            {
                badge = "PULIH";
                level = "Success";
            }
            else if (evt == "QUAR_DEL")
            {
                badge = "KARANTINA";
                level = "Warn";
            }
            else if (evt == "SYS_INSTALL")
            {
                badge = "SISTEM";
                level = "Success";
            }
            else if (evt == "UPDATE")
            {
                badge = "UPDATE";
                level = "Success";
            }
            else if (evt.StartsWith("PIN_") || evt.StartsWith("GUARD_") || evt.StartsWith("CONFIG_") || evt == "FILE_AUDIT" || evt == "SHIELD_CFG")
            {
                badge = "SISTEM";
                level = "Info";
            }

            return new LogEntryItem { Time = shortTime, Badge = badge, Level = level, Message = msg };
        }

        private static string FormatCompactLog(string raw, int maxLen)
        {
            if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
            Match m = Regex.Match(raw, @"^\[(\d{4})-(\d{2})-(\d{2})\s+(\d{2}:\d{2}):\d{2}\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s*(.*)$");
            if (m.Success)
            {
                string shortTime = m.Groups[3].Value + "/" + m.Groups[2].Value + " " + m.Groups[4].Value;
                string evt = m.Groups[6].Value;
                string msg = m.Groups[7].Value.Trim();
                msg = Regex.Replace(msg, @"pada percobaan ke-(\d+)", "percobaan $1");
                msg = Regex.Replace(msg, @"Akses \w+ ditolak", "Akses ditolak");
                msg = msg.Replace("(WHITELIST_MENU)", "(Whitelist)")
                         .Replace("(PIN_CHANGE)", "(Ganti PIN)")
                         .Replace("(PIN_DISABLE)", "(Hapus PIN)")
                         .Replace("(BT_TOGGLE)", "(Bluetooth)")
                         .Replace("Preset=Full", "Paket Mode Ketat diaktifkan")
                         .Replace("Preset=Safe", "Paket Mode Kantor/Ujian diaktifkan")
                         .Replace("Preset=ReadOnly", "Paket Mode Tempat Print diaktifkan");
                if (string.IsNullOrEmpty(msg)) msg = evt;
                string prefix = (evt == "DITOLAK" || evt == "ANTI_TAMPER" || evt == "AUTH_LOCKOUT") ? ("[" + evt + "] ") : "";
                string f = shortTime + "  |  " + prefix + msg;
                return f.Length <= maxLen ? f : f.Substring(0, maxLen - 3) + "...";
            }
            return raw.Length <= maxLen ? raw.Trim() : raw.Trim().Substring(0, maxLen - 3) + "...";
        }

        // ---------------- LIVE MODULE STATES & DASHBOARD DATA (~15ms TOTAL) ----------------

        private void ReadModuleStates(
            Dictionary<string, PnpNode> graph,
            Dictionary<string, object> cfg,
            List<Dictionary<string, object>> wl,
            out string storageSt, out string mtpSt, out string tetherSt, out string wifiBtSt, out string cdRomSt, out string portSt,
            out string liveMode, out string liveModeLabel)
        {
            Dictionary<string, Dictionary<string, List<string>>> pmap = LoadPolicyMap();

            int usbstor = GetServiceStart("USBSTOR");
            int wp = GetRegDword(RegStoragePolPath, "WriteProtect", 0);
            bool intendedStorageLockedWithWl =
                string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "Locked", StringComparison.OrdinalIgnoreCase) &&
                !GetBool(cfg, "TimedUnlockActive", false) &&
                !GetBool(cfg, "MasterKeyUnlockActive", false) &&
                HasWhitelistedStorage(wl, cfg);
            bool intendedStorageReadOnlyWithWl =
                string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase) &&
                !GetBool(cfg, "TimedUnlockActive", false) &&
                !GetBool(cfg, "MasterKeyUnlockActive", false) &&
                HasWhitelistedStorage(wl, cfg);
            storageSt = (usbstor == 4 || pmap["IDs"].ContainsKey("storage") || intendedStorageLockedWithWl)
                ? "Locked"
                : ((wp == 1 || intendedStorageReadOnlyWithWl) ? "ReadOnly" : "Open");

            int wpdFltr = GetServiceStart("WpdUpFltr");
            int wpdEnum = GetServiceStart("WPDBusEnum");
            mtpSt = (wpdFltr == 4 || wpdEnum == 4 || pmap["Classes"].ContainsKey("mtp")) ? "Locked" : "Open";

            int rndis = GetServiceStart("RNDISMP");
            int usbncm = GetServiceStart("UsbNcm");
            tetherSt = (rndis == 4 || usbncm == 4 || pmap["IDs"].ContainsKey("tether")) ? "Locked" : "Open";

            bool wifiDrvLocked = false;
            foreach (string wd in new string[] { "rtwlanu", "RtlWlanu", "athurx", "netr28ux" })
            {
                if (ServiceExists(wd) && GetServiceStart(wd) == 4) { wifiDrvLocked = true; break; }
            }
            wifiBtSt = (GetBool(cfg, "WifiBtLocked", false) || wifiDrvLocked) ? "Locked" : "Open";

            int cdromStart = ServiceExists("cdrom") ? GetServiceStart("cdrom") : 3;
            cdRomSt = (cdromStart == 4 || pmap["Classes"].ContainsKey("cdrom")) ? "Locked" : "Open";

            int denyUnspec = GetRegDword(RegRestrictionsPath, "DenyUnspecified", 0);
            bool disabledHub = false;
            foreach (PnpNode n in graph.Values)
            {
                if ((IsUsbRootHubNode(n) || IsUsbHostControllerNode(n)) &&
                    n.ProblemCode == NativeWin32.CM_PROB_DISABLED)
                {
                    disabledHub = true;
                    break;
                }
            }
            portSt = (denyUnspec == 1 || disabledHub) ? "Locked" : "Open";

            if (storageSt == "Open" && mtpSt == "Open" && tetherSt == "Open" && wifiBtSt == "Open" && cdRomSt == "Open" && portSt == "Open")
            {
                liveMode = "Open"; liveModeLabel = "TERBUKA (NORMAL)";
            }
            else if (storageSt == "Locked" && mtpSt == "Locked" && tetherSt == "Locked" && wifiBtSt == "Locked" && cdRomSt == "Locked" && portSt == "Locked")
            {
                liveMode = "Full"; liveModeLabel = "MODE KETAT (KUNCI TOTAL)";
            }
            else if (storageSt == "Locked" && mtpSt == "Locked" && tetherSt == "Locked" && wifiBtSt == "Locked" && cdRomSt == "Locked" && portSt == "Open")
            {
                liveMode = "Safe"; liveModeLabel = "MODE KANTOR / UJIAN";
            }
            else if (storageSt == "ReadOnly" && mtpSt == "Locked" && tetherSt == "Locked" && wifiBtSt == "Locked" && cdRomSt == "Open" && portSt == "Open")
            {
                liveMode = "ReadOnly"; liveModeLabel = "MODE TEMPAT PRINT (BACA SAJA)";
            }
            else
            {
                liveMode = "Custom"; liveModeLabel = "MANUAL (ATUR SENDIRI)";
            }
            _cachedLiveMode = liveMode;
            _cachedLiveModeLabel = liveModeLabel;
        }

        private static DateTime ParseTimedUntilUtc(Dictionary<string, object> cfg)
        {
            string s = GetStr(cfg, "TimedUnlockUntilTicks", "0");
            long ticks;
            if (long.TryParse(s, out ticks) && ticks > 0)
            {
                try { return new DateTime(ticks, DateTimeKind.Utc); } catch { }
            }
            return DateTime.MinValue;
        }

        public DashboardState GetDashboardData()
        {
            _gate.Wait();
            try
            {
                DashboardState state = new DashboardState();
                Dictionary<string, object> cfg = LoadSecurityConfig();
                List<Dictionary<string, object>> wlRaw = LoadWhitelistRaw();
                List<Dictionary<string, object>> blRaw = LoadBlacklistRaw();
                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(true);
                HashSet<string> protectedSet = BuildProtectedSet(graph, wlRaw);

                string stStorage, stMtp, stTether, stWifi, stCdRom, stPort, liveMode, liveLabel;
                ReadModuleStates(graph, cfg, wlRaw, out stStorage, out stMtp, out stTether, out stWifi, out stCdRom, out stPort, out liveMode, out liveLabel);

                state.Version = AppVersion;
                state.AppTitle = AppTitleStr;
                state.LiveMode = liveMode;
                state.LiveModeLabel = liveLabel;
                state.HasPinHash = !string.IsNullOrEmpty(GetStr(cfg, "PinHash", ""));
                state.PinEnabled = GetBool(cfg, "PinEnabled", false) && state.HasPinHash;
                state.HasRecoveryKey = state.PinEnabled && !string.IsNullOrEmpty(GetStr(cfg, "RecoveryHash", ""));
                string dashRole = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
                state.ServerTempPin = (state.PinEnabled && dashRole == "Standalone")
                    ? ComputeServerTempPinForSlot(GetStr(cfg, "OtpSecret", ""), GetOtpWindowSlot(DateTime.UtcNow))
                    : string.Empty;
                state.MinimizeToTray = GetBool(cfg, "MinimizeToTray", true);
                state.GuardTaskInstalled = IsGuardTaskInstalled();

                state.StorageState = stStorage;
                state.MtpState = stMtp;
                state.TetherState = stTether;
                state.WifiBtState = stWifi;
                state.CdRomState = stCdRom;
                state.PortNewState = stPort;

                state.SystemInstalled = IsInstalledInSystem();
                state.InstalledExePath = GetSystemInstalledExePath();
                state.MalwareShieldEnabled = GetBool(cfg, "MalwareShieldEnabled", false);
                state.AntiBadUsbEnabled = GetBool(cfg, "AntiBadUsbEnabled", false);
                state.AntiUnplugEnabled = GetBool(cfg, "AntiUnplugEnabled", false);
                List<Dictionary<string, object>> unplugBase = ReadAntiUnplugBaselineInternal(cfg);
                state.AntiUnplugCount = unplugBase.Count;
                if (state.AntiUnplugEnabled && unplugBase.Count > 0)
                {
                    List<string> shortNames = new List<string>();
                    for (int k = 0; k < Math.Min(3, unplugBase.Count); k++)
                    {
                        shortNames.Add(GetStr(unplugBase[k], "FriendlyName", "Periferal"));
                    }
                    state.AntiUnplugSummary = string.Join(", ", shortNames.ToArray());
                }
                state.LockRegedit = GetBool(cfg, "LockRegedit", false);
                state.LockDeviceManager = GetBool(cfg, "LockDeviceManager", false);
                state.LockTaskManager = GetBool(cfg, "LockTaskManager", false);
                state.LockTerminal = GetBool(cfg, "LockTerminal", false);
                state.LockDiskPart = GetBool(cfg, "LockDiskPart", false);

                state.HubPolicyHash = GetStr(cfg, "HubPolicyAppliedHash", "");
                state.HubPolicySyncedAt = GetStr(cfg, "HubPolicySyncedAt", "");

                DateTime untilUtc = ParseTimedUntilUtc(cfg);
                state.TimedUnlockActive = GetBool(cfg, "TimedUnlockActive", false) && untilUtc > DateTime.UtcNow;
                state.TimedRestoreMode = GetStr(cfg, "TimedRestoreMode", "Safe");
                state.TimedUnlockUntilUtc = untilUtc;
                if (state.TimedUnlockActive)
                {
                    state.LiveModeLabel = "BUKA SEMENTARA";
                }

                // Feature 1: Master Key state
                state.MasterKeys = ReadMasterKeysFromSec(cfg);
                state.MasterKeyEnabled = GetBool(cfg, "MasterKeyEnabled", false) && state.MasterKeys.Count > 0;
                state.MasterKeyName = GetStr(cfg, "MasterKeyName", "");
                state.MasterKeyHardwareId = GetStr(cfg, "MasterKeyHardwareId", "");
                state.MasterKeySerial = GetStr(cfg, "MasterKeySerial", "");
                state.MasterKeyInstanceId = GetStr(cfg, "MasterKeyInstanceId", "");
                state.MasterKeyPresentNow = state.MasterKeyEnabled && IsMasterKeyPluggedInInternal(cfg, graph);
                state.MasterKeyUnlockActive = state.MasterKeyEnabled && GetBool(cfg, "MasterKeyUnlockActive", false);
                if (state.MasterKeyUnlockActive)
                {
                    state.LiveModeLabel = "TERBUKA (USB ADMIN)";
                }

                // Feature 2: Auto-Schedule & Idle / Win+L Auto-Lock state
                state.ScheduleEnabled = GetBool(cfg, "ScheduleEnabled", false);
                state.ScheduleDays = GetStr(cfg, "ScheduleDays", "1,2,3,4,5");
                state.ScheduleStart = GetStr(cfg, "ScheduleStart", "08:00");
                state.ScheduleEnd = GetStr(cfg, "ScheduleEnd", "17:00");
                state.ScheduleInsideMode = GetStr(cfg, "ScheduleInsideMode", "Safe");
                state.ScheduleOutsideMode = GetStr(cfg, "ScheduleOutsideMode", "Full");

                state.IdleLockEnabled = GetBool(cfg, "IdleLockEnabled", false);
                int idleMins = 10;
                int.TryParse(GetStr(cfg, "IdleLockMinutes", "10"), out idleMins);
                state.IdleLockMinutes = idleMins < 0 ? 0 : idleMins;
                state.IdleLockTargetMode = GetStr(cfg, "IdleLockTargetMode", "Full");

                state.PowerScheduleEnabled = GetBool(cfg, "PowerScheduleEnabled", false);
                state.PowerScheduleAction = NormalizePowerScheduleAction(GetStr(cfg, "PowerScheduleAction", "Shutdown"));
                state.PowerScheduleDays = GetStr(cfg, "PowerScheduleDays", "1,2,3,4,5");
                state.PowerScheduleTime = GetStr(cfg, "PowerScheduleTime", "17:30");
                int pwrWarn = 60;
                int.TryParse(GetStr(cfg, "PowerScheduleWarnSeconds", "60"), out pwrWarn);
                state.PowerScheduleWarnSeconds = NormalizePowerWarnSeconds(pwrWarn);
                state.PowerScheduleMessage = GetStr(cfg, "PowerScheduleMessage", "");

                state.LocalWakeScheduleEnabled = GetBool(cfg, "LocalWakeScheduleEnabled", false);
                state.LocalWakeScheduleDays = GetStr(cfg, "LocalWakeScheduleDays", "1,2,3,4,5");
                state.LocalWakeScheduleTime = GetStr(cfg, "LocalWakeScheduleTime", "07:25");

                state.MsgScheduleEnabled = GetBool(cfg, "MsgScheduleEnabled", false);
                state.MsgScheduleDays = GetStr(cfg, "MsgScheduleDays", "1,2,3,4,5");
                state.MsgScheduleTime = GetStr(cfg, "MsgScheduleTime", "16:50");
                state.MsgScheduleText = GetStr(cfg, "MsgScheduleText", "");

                // Feature 4: USB File Audit state
                state.FileAuditEnabled = GetBool(cfg, "FileAuditEnabled", true);

                state.NotifyEnabled = GetBool(cfg, "NotifyEnabled", false);
                state.ScreenshotOnViolation = GetBool(cfg, "ScreenshotOnViolation", true);
                state.WebcamOnViolation = GetBool(cfg, "WebcamOnViolation", false);
                state.BootNotifyEnabled = GetBool(cfg, "BootNotifyEnabled", false);
                state.TelegramRemoteEnabled = GetBool(cfg, "TelegramRemoteEnabled", true);
                state.PcGroupName = GetStr(cfg, "PcGroupName", "");
                state.PcAlias = GetStr(cfg, "PcAlias", "");
                state.DeviceUniqueId = GetLocalDeviceUniqueId();
                state.FleetRole = NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone"));
                int hubPort = 47821;
                int.TryParse(GetStr(cfg, "FleetHubPort", "47821"), out hubPort);
                state.FleetHubPort = (hubPort >= 1024 && hubPort <= 65535) ? hubPort : 47821;
                state.FleetHubUrl = GetStr(cfg, "FleetHubUrl", "");
                state.FleetSecretKey = GetStr(cfg, "FleetSecretKey", "");
                state.FleetHubLanAddress = string.Format("http://{0}:{1}", FleetCrypto.DetectPreferredLanIp(), state.FleetHubPort);
                if (state.FleetRole == "Coordinator")
                {
                    state.EnrollmentStatus = "Approved";
                }
                else if (state.FleetRole == "Standalone")
                {
                    state.EnrollmentStatus = IsStandaloneEnrolled(cfg) ? "Approved" : GetStr(cfg, "EnrollmentStatus", "Pending");
                }
                else
                {
                    state.EnrollmentStatus = GetStr(cfg, "EnrollmentStatus", "Pending");
                }
                lock (_fleetLock)
                {
                    if (_fleetHub != null && _fleetHub.IsRunning)
                    {
                        state.FleetHubRunning = true;
                        int onC, totC, pendC;
                        _fleetHub.GetFleetSummary(out onC, out totC, out pendC);
                        state.FleetHubOnlineCount = onC;
                        state.FleetHubTotalCount = totC;
                        state.FleetHubPendingCount = pendC;
                        int syncC, catchC, offC, totApp;
                        _fleetHub.GetPolicySyncSummary(out syncC, out catchC, out offC, out totApp);
                        state.FleetHubSyncedCount = syncC;
                        if (!string.IsNullOrEmpty(_fleetHub.SharedPolicyHash))
                        {
                            state.HubPolicyHash = _fleetHub.SharedPolicyHash;
                            state.FleetSharedPolicyHash = _fleetHub.SharedPolicyHash;
                        }
                        state.FleetNodes = _fleetHub.ListNodesSnapshot();
                    }
                }
                state.FleetAgentConnected = _fleetAgentConnected;
                state.AutoUpdateFromServer = GetBool(cfg, "AutoUpdateFromServer", true);
                state.FleetServerVersion = _fleetServerVersion ?? string.Empty;
                state.FleetServerSha256 = _fleetServerSha256 ?? string.Empty;
                state.ServerUpdateAvailable = (state.FleetRole == "Agent") &&
                                              state.FleetAgentConnected &&
                                              string.Equals(state.EnrollmentStatus, "Approved", StringComparison.OrdinalIgnoreCase) &&
                                              FleetCrypto.IsNewerVersion(state.FleetServerVersion, BuildVersion.Short);
                state.TelegramBotToken = GetStr(cfg, "TelegramBotToken", "");
                state.TelegramChatId = GetStr(cfg, "TelegramChatId", "");
                state.TelegramAdminIds = GetStr(cfg, "TelegramAdminIds", "");
                state.OfflineAlertEnabled = GetBool(cfg, "OfflineAlertEnabled", true);
                string normDashTok = NormalizeTelegramBotToken(state.TelegramBotToken);
                lock (_tgCacheLock)
                {
                    state.TelegramBotUsername = (!string.IsNullOrEmpty(normDashTok) && string.Equals(_tgBotUsernameToken, normDashTok, StringComparison.Ordinal))
                        ? _tgBotUsernameCached
                        : string.Empty;
                }
                state.TelegramPollHealthy = _tgPollHealthy;
                state.TelegramLastPollTime = (_tgLastSuccessPollUtc != DateTime.MinValue)
                    ? _tgLastSuccessPollUtc.ToLocalTime().ToString("HH:mm:ss")
                    : string.Empty;
                state.TelegramLastPollError = _tgLastPollError ?? string.Empty;
                state.TelegramLastPollStatusCode = _tgLastPollStatusCode;
                state.TelegramConflictActive = _tgMultiInstanceConflict;
                state.WebhookUrl = GetStr(cfg, "WebhookUrl", "");
                bool isSafeBoot;
                state.BootModeLabel = GetWindowsBootMode(out isSafeBoot);
                state.IsSafeModeBoot = isSafeBoot;

                string[,] svcSpecs = new string[,] {
                    { "USBSTOR",   "Flashdisk / HDD USB 2.0" },
                    { "UASPStor",  "SSD / HDD USB 3.0 (UASP)" },
                    { "sdstor",    "Slot Kartu SD Laptop" },
                    { "cdrom",     "Drive Optik CD / DVD" },
                    { "RNDISMP",   "Tethering Android (RNDIS)" },
                    { "UsbNcm",    "Tethering USB-C (NCM)" },
                    { "Netaapl",   "Hotspot iPhone" },
                    { "Netaapl64", "Hotspot iPhone (64-bit)" },
                    { "wmbclass",  "Modem / MiFi USB" },
                    { "WpdUpFltr", "Filter Transfer MTP" },
                    { "WPDBusEnum","Layanan MTP / PTP HP" },
                    { "BthPan",    "Tethering Bluetooth" }
                };
                for (int i = 0; i < svcSpecs.GetLength(0); i++)
                {
                    string key = svcSpecs[i, 0];
                    if (ServiceExists(key))
                    {
                        state.Drivers.Add(new DriverItem { Name = key, Desc = svcSpecs[i, 1], Locked = (GetServiceStart(key) == 4) });
                    }
                }

                foreach (PnpNode n in graph.Values)
                {
                    if (IsUsbRootHubNode(n) || IsUsbHostControllerNode(n))
                    {
                        state.Ports.Add(new PortItem {
                            Name = CleanHardwareName(n.DisplayName, 56),
                            Active = n.IsStarted && !n.HasProblem,
                            Protected = protectedSet.Contains(n.InstanceId)
                        });
                    }

                    if (n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) &&
                        n.InstanceId.IndexOf("&MI_", StringComparison.OrdinalIgnoreCase) < 0 &&
                        !IsUsbHubNode(n) &&
                        !IsUsbHostControllerNode(n) &&
                        n.DisplayName.IndexOf("Generic USB Hub", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        string devLabel = n.DisplayName;
                        string devClass = n.ClassName;
                        if (Regex.IsMatch(devLabel, @"Mass Storage|Composite Device|Input Device", RegexOptions.IgnoreCase))
                        {
                            foreach (string cid in GetDescendants(n.InstanceId, graph, 2))
                            {
                                PnpNode cn;
                                if (graph.TryGetValue(cid, out cn) && !string.IsNullOrEmpty(cn.DisplayName) &&
                                    !Regex.IsMatch(cn.DisplayName, @"Composite|Input Device|Generic Volume|consumer control|system controller", RegexOptions.IgnoreCase))
                                {
                                    devLabel = cn.DisplayName;
                                    if (!string.IsNullOrEmpty(cn.ClassName)) devClass = cn.ClassName;
                                    break;
                                }
                            }
                        }

                        Dictionary<string, object> dummyBlMatch;
                        string serialTok = ExtractUsbSerialToken(n.InstanceId);
                        state.Connected.Add(new ConnectedUsbItem {
                            Name = CleanHardwareName(devLabel, 48),
                            ClassName = devClass,
                            HardwareId = ExtractBaseHardwareId(n.InstanceId),
                            InstanceId = n.InstanceId,
                            SerialNumber = serialTok,
                            HasUniqueSerial = !string.IsNullOrEmpty(serialTok),
                            Active = n.IsStarted && !n.HasProblem,
                            Protected = protectedSet.Contains(n.InstanceId),
                            Whitelisted = IsWhitelistedInGraph(n.InstanceId, wlRaw, graph),
                            Blacklisted = IsBlacklistedInGraph(n.InstanceId, blRaw, graph, out dummyBlMatch),
                            IsMasterKey = IsNodeMatchingMasterKey(n.InstanceId, graph, cfg)
                        });
                    }
                }

                bool dashIsAgent = (dashRole == "Agent");
                bool dashHasSynced = !string.IsNullOrEmpty(state.HubPolicyHash);
                foreach (Dictionary<string, object> w in wlRaw)
                {
                    bool isTemp;
                    string expLbl = FormatWhitelistExpiryLabel(w, out isTemp);
                    string scopeVal = GetStr(w, "MatchScope", "");
                    if (string.IsNullOrEmpty(scopeVal)) scopeVal = "Model";
                    state.Whitelist.Add(new WhitelistItem {
                        Name = GetStr(w, "FriendlyName", ""),
                        HardwareId = GetStr(w, "HardwareId", ""),
                        InstanceId = GetStr(w, "InstanceId", ""),
                        SerialNumber = GetStr(w, "SerialNumber", ""),
                        MatchScope = scopeVal,
                        AddedAt = GetStr(w, "AddedAt", ""),
                        ExpiresLabel = expLbl,
                        IsTemporary = isTemp,
                        IsFromServer = dashIsAgent && IsPolicyEntryFromServer(w, true, dashHasSynced)
                    });
                }

                foreach (Dictionary<string, object> b in blRaw)
                {
                    string scopeVal = GetStr(b, "MatchScope", "Serial");
                    if (string.IsNullOrEmpty(scopeVal)) scopeVal = "Serial";
                    state.Blacklist.Add(new BlacklistItem {
                        Name = GetStr(b, "FriendlyName", ""),
                        HardwareId = GetStr(b, "HardwareId", ""),
                        InstanceId = GetStr(b, "InstanceId", ""),
                        SerialNumber = GetStr(b, "SerialNumber", ""),
                        MatchScope = scopeVal,
                        AddedAt = GetStr(b, "AddedAt", ""),
                        Reason = GetStr(b, "Reason", ""),
                        IsFromServer = dashIsAgent && IsPolicyEntryFromServer(b, true, dashHasSynced)
                    });
                }

                Dictionary<string, ClientPolicyState> grpPols;
                state.ClientPolicy = BuildClientPolicyStateAndGroupsInternal(out grpPols);
                state.GroupClientPolicies = grpPols;
                if (dashRole == "Coordinator")
                {
                    state.ServerTempPin = !string.IsNullOrEmpty(state.ClientPolicy.TempPin)
                        ? state.ClientPolicy.TempPin
                        : (state.PinEnabled ? ComputeServerTempPinForSlot(GetStr(cfg, "OtpSecret", ""), GetOtpWindowSlot(DateTime.UtcNow)) : string.Empty);
                }

                SyncUsbHistoryFromConnectedInternal(state.Connected);
                state.UsbHistory = LoadUsbHistoryItemsInternal();
                state.QuarantineItems = LoadQuarantineItemsInternal();

                lock (_logLock)
                {
                    if (IsNonPortableIoPathSafe(_logFile) && File.Exists(_logFile))
                    {
                        try
                        {
                            string[] allLines = File.ReadAllLines(_logFile, Encoding.UTF8);
                            List<string> validLines = new List<string>();
                            for (int k = 0; k < allLines.Length; k++)
                            {
                                if (!string.IsNullOrWhiteSpace(allLines[k])) validLines.Add(allLines[k]);
                            }
                            int start = Math.Max(0, validLines.Count - MaxLogEntries);
                            for (int i = validLines.Count - 1; i >= start; i--)
                            {
                                string fl = FormatCompactLog(validLines[i], 115);
                                if (!string.IsNullOrEmpty(fl)) state.Logs.Add(fl);
                                LogEntryItem item = ParseStructuredLog(validLines[i]);
                                if (item != null) state.LogEntries.Add(item);
                            }
                        }
                        catch { }
                    }
                }

                return state;
            }
            finally { _gate.Release(); }
        }

    }
}

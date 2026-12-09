// Engine/UsbEngine.ClientPolicy.cs - Hub LAN Shared Policy Sync & Isolated Client Policy Store (Default & Groups)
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
        // ---------------- AUTOMATIC HUB LAN SHARED POLICY SYNC (PIN, WHITELIST, BLACKLIST, SCHEDULE, SYSTEM LOCKS) ----------------

        private static readonly string[] SharedPolicySecurityKeys = new string[] {
            "PinEnabled", "Salt", "PinHash", "RecoverySalt", "RecoveryHash", "OtpSecret",
            "MasterKeyEnabled", "MasterKeyName", "MasterKeyHardwareId", "MasterKeySerial", "MasterKeyInstanceId", "MasterKeys",
            "ScheduleEnabled", "ScheduleDays", "ScheduleStart", "ScheduleEnd", "ScheduleInsideMode", "ScheduleOutsideMode",
            "IdleLockEnabled", "IdleLockMinutes", "IdleLockTargetMode",
            "PowerScheduleEnabled", "PowerScheduleAction", "PowerScheduleDays", "PowerScheduleTime", "PowerScheduleWarnSeconds", "PowerScheduleMessage",
            "MsgScheduleEnabled", "MsgScheduleDays", "MsgScheduleTime", "MsgScheduleText",
            "WakeScheduleEnabled", "WakeScheduleDays", "WakeScheduleTime",
            "AutoUpdateFromServer", "MinimizeToTray", "AntiUnplugEnabled",
            "FileAuditEnabled", "MalwareShieldEnabled", "AntiBadUsbEnabled",
            "LockRegedit", "LockDeviceManager", "LockTaskManager", "LockTerminal", "LockDiskPart",
            "ScreenshotOnViolation", "WebcamOnViolation", "BootNotifyEnabled",
            "ClientDefaultMode",
            "ClientDefaultStorage", "ClientDefaultMtp", "ClientDefaultTether",
            "ClientDefaultWifiBt", "ClientDefaultCdRom", "ClientDefaultPortNew"
        };

        // ---------------- DEDICATED CLIENT POLICY STORE (ISOLATED FROM PC SERVER LOCAL SETTINGS) ----------------

        private static Dictionary<string, object> BuildDefaultClientPolicySec()
        {
            Dictionary<string, object> s = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            s["PinEnabled"] = false;
            s["Salt"] = "";
            s["PinHash"] = "";
            s["RecoverySalt"] = "";
            s["RecoveryHash"] = "";
            s["OtpSecret"] = "";
            s["MasterKeyEnabled"] = false;
            s["MasterKeyName"] = "";
            s["MasterKeyHardwareId"] = "";
            s["MasterKeySerial"] = "";
            s["MasterKeyInstanceId"] = "";
            s["MasterKeys"] = new List<object>();
            s["ScheduleEnabled"] = false;
            s["ScheduleDays"] = "1,2,3,4,5";
            s["ScheduleStart"] = "08:00";
            s["ScheduleEnd"] = "17:00";
            s["ScheduleInsideMode"] = "Safe";
            s["ScheduleOutsideMode"] = "Full";
            s["IdleLockEnabled"] = false;
            s["IdleLockMinutes"] = 10;
            s["IdleLockTargetMode"] = "Full";
            s["PowerScheduleEnabled"] = false;
            s["PowerScheduleAction"] = "Shutdown";
            s["PowerScheduleDays"] = "1,2,3,4,5";
            s["PowerScheduleTime"] = "17:30";
            s["PowerScheduleWarnSeconds"] = 60;
            s["PowerScheduleMessage"] = "";
            s["WakeScheduleEnabled"] = false;
            s["WakeScheduleDays"] = "1,2,3,4,5";
            s["WakeScheduleTime"] = "07:30";
            s["MsgScheduleEnabled"] = false;
            s["MsgScheduleDays"] = "1,2,3,4,5";
            s["MsgScheduleTime"] = "16:50";
            s["MsgScheduleText"] = "";
            s["AutoUpdateFromServer"] = true;
            s["MinimizeToTray"] = true;
            s["AntiUnplugEnabled"] = false;
            s["FileAuditEnabled"] = true;
            s["MalwareShieldEnabled"] = false;
            s["AntiBadUsbEnabled"] = false;
            s["LockRegedit"] = false;
            s["LockDeviceManager"] = false;
            s["LockTaskManager"] = false;
            s["LockTerminal"] = false;
            s["LockDiskPart"] = false;
            s["ScreenshotOnViolation"] = true;
            s["WebcamOnViolation"] = false;
            s["BootNotifyEnabled"] = false;
            s["ClientDefaultMode"] = "";
            s["ClientDefaultStorage"] = "Open";
            s["ClientDefaultMtp"] = "Open";
            s["ClientDefaultTether"] = "Open";
            s["ClientDefaultWifiBt"] = "Open";
            s["ClientDefaultCdRom"] = "Open";
            s["ClientDefaultPortNew"] = "Open";
            return s;
        }

        public static string NormalizeClientDefaultMode(string mode)
        {
            string m = (mode ?? string.Empty).Trim();
            if (string.Equals(m, "Full", StringComparison.OrdinalIgnoreCase)) return "Full";
            if (string.Equals(m, "Safe", StringComparison.OrdinalIgnoreCase)) return "Safe";
            if (string.Equals(m, "ReadOnly", StringComparison.OrdinalIgnoreCase)) return "ReadOnly";
            if (string.Equals(m, "Open", StringComparison.OrdinalIgnoreCase)) return "Open";
            if (string.Equals(m, "Custom", StringComparison.OrdinalIgnoreCase)) return "Custom";
            return string.Empty;
        }

        private static string NormalizeModuleTriState(string val)
        {
            string v = (val ?? string.Empty).Trim();
            if (string.Equals(v, "Locked", StringComparison.OrdinalIgnoreCase)) return "Locked";
            if (string.Equals(v, "ReadOnly", StringComparison.OrdinalIgnoreCase)) return "ReadOnly";
            return "Open";
        }

        private static string NormalizeModuleBiState(string val)
        {
            return string.Equals((val ?? string.Empty).Trim(), "Locked", StringComparison.OrdinalIgnoreCase) ? "Locked" : "Open";
        }

        public static void ResolveClientDefaultModulesForPreset(
            string mode,
            out string st, out string mtp, out string tet, out string wifi, out string cd, out string port)
        {
            string m = NormalizeClientDefaultMode(mode);
            if (m == "Full")
            {
                st = "Locked"; mtp = "Locked"; tet = "Locked"; wifi = "Locked"; cd = "Locked"; port = "Locked";
            }
            else if (m == "Safe")
            {
                st = "Locked"; mtp = "Locked"; tet = "Locked"; wifi = "Locked"; cd = "Locked"; port = "Open";
            }
            else if (m == "ReadOnly")
            {
                st = "ReadOnly"; mtp = "Locked"; tet = "Locked"; wifi = "Locked"; cd = "Open"; port = "Open";
            }
            else
            {
                st = "Open"; mtp = "Open"; tet = "Open"; wifi = "Open"; cd = "Open"; port = "Open";
            }
        }

        public static string DeriveClientDefaultModeFromModules(string st, string mtp, string tet, string wifi, string cd, string port)
        {
            string s1 = NormalizeModuleTriState(st);
            string s2 = NormalizeModuleBiState(mtp);
            string s3 = NormalizeModuleBiState(tet);
            string s4 = NormalizeModuleBiState(wifi);
            string s5 = NormalizeModuleBiState(cd);
            string s6 = NormalizeModuleBiState(port);
            if (s1 == "Open" && s2 == "Open" && s3 == "Open" && s4 == "Open" && s5 == "Open" && s6 == "Open") return "Open";
            if (s1 == "Locked" && s2 == "Locked" && s3 == "Locked" && s4 == "Locked" && s5 == "Locked" && s6 == "Locked") return "Full";
            if (s1 == "Locked" && s2 == "Locked" && s3 == "Locked" && s4 == "Locked" && s5 == "Locked" && s6 == "Open") return "Safe";
            if (s1 == "ReadOnly" && s2 == "Locked" && s3 == "Locked" && s4 == "Locked" && s5 == "Open" && s6 == "Open") return "ReadOnly";
            return "Custom";
        }

        private static void ReadClientDefaultModulesFromSec(
            Dictionary<string, object> sec,
            out string st, out string mtp, out string tet, out string wifi, out string cd, out string port)
        {
            string dm = NormalizeClientDefaultMode(GetStr(sec, "ClientDefaultMode", ""));
            // V9-H7: Presets (Full/Safe/ReadOnly/Open) and Unset ("") always define all 6 modules authoritatively,
            // preventing legacy v4.0.3/v4.0.4 client_policy.json (merged with BuildDefaultClientPolicySec Open defaults) from misreading Full as 6x Open!
            if (dm == "Full" || dm == "Safe" || dm == "ReadOnly" || dm == "Open" || string.IsNullOrEmpty(dm))
            {
                ResolveClientDefaultModulesForPreset(dm, out st, out mtp, out tet, out wifi, out cd, out port);
                return;
            }
            st = NormalizeModuleTriState(GetStr(sec, "ClientDefaultStorage", "Open"));
            mtp = NormalizeModuleBiState(GetStr(sec, "ClientDefaultMtp", "Open"));
            tet = NormalizeModuleBiState(GetStr(sec, "ClientDefaultTether", "Open"));
            wifi = NormalizeModuleBiState(GetStr(sec, "ClientDefaultWifiBt", "Open"));
            cd = NormalizeModuleBiState(GetStr(sec, "ClientDefaultCdRom", "Open"));
            port = NormalizeModuleBiState(GetStr(sec, "ClientDefaultPortNew", "Open"));
        }

        private static void NormalizeClientDefaultModuleKeysInSec(Dictionary<string, object> sec)
        {
            if (sec == null) return;
            string dm = NormalizeClientDefaultMode(GetStr(sec, "ClientDefaultMode", ""));
            sec["ClientDefaultMode"] = dm;
            string s1, s2, s3, s4, s5, s6;
            ReadClientDefaultModulesFromSec(sec, out s1, out s2, out s3, out s4, out s5, out s6);
            sec["ClientDefaultStorage"] = s1;
            sec["ClientDefaultMtp"] = s2;
            sec["ClientDefaultTether"] = s3;
            sec["ClientDefaultWifiBt"] = s4;
            sec["ClientDefaultCdRom"] = s5;
            sec["ClientDefaultPortNew"] = s6;
        }

        private static string ComputeResolvedClientDefaultSignature(Dictionary<string, object> sec)
        {
            if (sec == null) return string.Empty;
            string dm = NormalizeClientDefaultMode(GetStr(sec, "ClientDefaultMode", ""));
            if (string.IsNullOrEmpty(dm)) return string.Empty;
            if (dm != "Custom") return dm;
            string s1, s2, s3, s4, s5, s6;
            ReadClientDefaultModulesFromSec(sec, out s1, out s2, out s3, out s4, out s5, out s6);
            return "Custom:" + s1 + "," + s2 + "," + s3 + "," + s4 + "," + s5 + "," + s6;
        }

        private static Dictionary<string, object> BuildClientDefaultCustomSnapshotDict(Dictionary<string, object> sec)
        {
            string cSt, cMtp, cTet, cWifi, cCd, cPort;
            ReadClientDefaultModulesFromSec(sec, out cSt, out cMtp, out cTet, out cWifi, out cCd, out cPort);
            Dictionary<string, object> polSnap = new Dictionary<string, object>();
            polSnap["Storage"] = cSt;
            polSnap["Mtp"] = cMtp;
            polSnap["Tether"] = cTet;
            polSnap["WifiBt"] = cWifi;
            polSnap["CdRom"] = cCd;
            polSnap["PortNew"] = cPort;
            return polSnap;
        }

        private static readonly HashSet<string> GlobalOnlyPolicyKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "PinEnabled", "Salt", "PinHash", "RecoverySalt", "RecoveryHash", "OtpSecret",
            "MasterKeyEnabled", "MasterKeyName", "MasterKeyHardwareId", "MasterKeySerial", "MasterKeyInstanceId", "MasterKeys"
        };

        private sealed class GroupPolicyRawBundle
        {
            public string UpdatedAt = string.Empty;
            public Dictionary<string, object> Security = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            public List<Dictionary<string, object>> Whitelist = new List<Dictionary<string, object>>();
            public List<Dictionary<string, object>> Blacklist = new List<Dictionary<string, object>>();
        }

        private static string NormalizePolicyGroupKey(string rawGroup)
        {
            string clean = NormalizePcGroupName(rawGroup);
            return string.IsNullOrEmpty(clean) ? string.Empty : clean.ToUpperInvariant();
        }

        private static Dictionary<string, object> SanitizeGroupSecurityDict(Dictionary<string, object> rawSec, Dictionary<string, object> fallbackDefaultSec)
        {
            Dictionary<string, object> clean = BuildDefaultClientPolicySec();
            if (fallbackDefaultSec != null)
            {
                for (int i = 0; i < SharedPolicySecurityKeys.Length; i++)
                {
                    string k = SharedPolicySecurityKeys[i];
                    if (fallbackDefaultSec.ContainsKey(k) && fallbackDefaultSec[k] != null) clean[k] = fallbackDefaultSec[k];
                }
            }
            if (rawSec != null)
            {
                for (int i = 0; i < SharedPolicySecurityKeys.Length; i++)
                {
                    string k = SharedPolicySecurityKeys[i];
                    if (GlobalOnlyPolicyKeys.Contains(k)) continue;
                    if (rawSec.ContainsKey(k) && rawSec[k] != null) clean[k] = rawSec[k];
                }
            }
            // Always enforce global PIN & MasterKey keys from Default
            if (fallbackDefaultSec != null)
            {
                foreach (string gk in GlobalOnlyPolicyKeys)
                {
                    if (fallbackDefaultSec.ContainsKey(gk) && fallbackDefaultSec[gk] != null) clean[gk] = fallbackDefaultSec[gk];
                }
            }
            NormalizeClientDefaultModuleKeysInSec(clean);
            return clean;
        }

        private static List<Dictionary<string, object>> CloneDictList(List<Dictionary<string, object>> src)
        {
            List<Dictionary<string, object>> dst = new List<Dictionary<string, object>>();
            if (src == null) return dst;
            for (int i = 0; i < src.Count; i++)
            {
                Dictionary<string, object> item = src[i];
                if (item == null) continue;
                Dictionary<string, object> copy = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
                foreach (KeyValuePair<string, object> kv in item)
                {
                    if (kv.Value is IEnumerable && !(kv.Value is string) && !(kv.Value is Dictionary<string, object>))
                    {
                        List<object> lst = new List<object>();
                        foreach (object el in (IEnumerable)kv.Value) lst.Add(el);
                        copy[kv.Key] = lst;
                    }
                    else
                    {
                        copy[kv.Key] = kv.Value;
                    }
                }
                dst.Add(copy);
            }
            return dst;
        }

        private static GroupPolicyRawBundle CloneGroupBundleFromDefault(
            Dictionary<string, object> defaultSec,
            List<Dictionary<string, object>> defaultWl,
            List<Dictionary<string, object>> defaultBl)
        {
            GroupPolicyRawBundle gb = new GroupPolicyRawBundle();
            gb.UpdatedAt = DateTime.Now.ToString("dd/MM/yyyy HH:mm");
            gb.Security = SanitizeGroupSecurityDict(defaultSec, defaultSec);
            gb.Whitelist = CloneDictList(defaultWl);
            gb.Blacklist = CloneDictList(defaultBl);
            return gb;
        }

        private static Dictionary<string, object> SerializeGroupBundlesToRawDict(Dictionary<string, GroupPolicyRawBundle> groups)
        {
            Dictionary<string, object> map = new Dictionary<string, object>();
            if (groups == null) return map;
            foreach (KeyValuePair<string, GroupPolicyRawBundle> kv in groups)
            {
                string gk = NormalizePolicyGroupKey(kv.Key);
                if (string.IsNullOrEmpty(gk) || kv.Value == null) continue;
                Dictionary<string, object> grpSecOnly = new Dictionary<string, object>();
                for (int i = 0; i < SharedPolicySecurityKeys.Length; i++)
                {
                    string k = SharedPolicySecurityKeys[i];
                    if (GlobalOnlyPolicyKeys.Contains(k)) continue;
                    if (kv.Value.Security != null && kv.Value.Security.ContainsKey(k) && kv.Value.Security[k] != null)
                    {
                        grpSecOnly[k] = kv.Value.Security[k];
                    }
                }
                Dictionary<string, object> gObj = new Dictionary<string, object>();
                gObj["UpdatedAt"] = string.IsNullOrEmpty(kv.Value.UpdatedAt) ? DateTime.Now.ToString("dd/MM/yyyy HH:mm") : kv.Value.UpdatedAt;
                gObj["Security"] = grpSecOnly;
                gObj["Whitelist"] = kv.Value.Whitelist ?? new List<Dictionary<string, object>>();
                gObj["Blacklist"] = kv.Value.Blacklist ?? new List<Dictionary<string, object>>();
                map[gk] = gObj;
            }
            return map;
        }

        private static Dictionary<string, GroupPolicyRawBundle> ParseGroupBundlesFromContainer(
            Dictionary<string, object> container,
            Dictionary<string, object> defaultSec)
        {
            bool dummyPruned;
            return ParseGroupBundlesFromContainer(container, defaultSec, out dummyPruned);
        }

        private static Dictionary<string, GroupPolicyRawBundle> ParseGroupBundlesFromContainer(
            Dictionary<string, object> container,
            Dictionary<string, object> defaultSec,
            out bool prunedAnyOut)
        {
            prunedAnyOut = false;
            Dictionary<string, GroupPolicyRawBundle> res = new Dictionary<string, GroupPolicyRawBundle>(StringComparer.OrdinalIgnoreCase);
            if (container == null || !container.ContainsKey("Groups")) return res;
            Dictionary<string, object> rawGroups = container["Groups"] as Dictionary<string, object>;
            if (rawGroups == null) return res;

            long nowTicks = DateTime.UtcNow.Ticks;
            foreach (KeyValuePair<string, object> kv in rawGroups)
            {
                string gk = NormalizePolicyGroupKey(kv.Key);
                Dictionary<string, object> gObj = kv.Value as Dictionary<string, object>;
                if (string.IsNullOrEmpty(gk) || gObj == null) continue;

                GroupPolicyRawBundle gb = new GroupPolicyRawBundle();
                gb.UpdatedAt = GetStr(gObj, "UpdatedAt", "");
                Dictionary<string, object> rawSec = gObj.ContainsKey("Security") ? (gObj["Security"] as Dictionary<string, object>) : null;
                gb.Security = SanitizeGroupSecurityDict(rawSec, defaultSec);

                if (gObj.ContainsKey("Whitelist") && gObj["Whitelist"] is IEnumerable)
                {
                    foreach (object item in (IEnumerable)gObj["Whitelist"])
                    {
                        Dictionary<string, object> d = item as Dictionary<string, object>;
                        if (d == null) continue;
                        long expTicks = 0;
                        long.TryParse(GetStr(d, "ExpiresAtTicks", "0"), out expTicks);
                        if (expTicks > 0 && expTicks <= nowTicks) { prunedAnyOut = true; continue; }
                        gb.Whitelist.Add(d);
                    }
                }
                if (gObj.ContainsKey("Blacklist") && gObj["Blacklist"] is IEnumerable)
                {
                    foreach (object item in (IEnumerable)gObj["Blacklist"])
                    {
                        Dictionary<string, object> d = item as Dictionary<string, object>;
                        if (d != null) gb.Blacklist.Add(d);
                    }
                }
                res[gk] = gb;
            }
            return res;
        }

        private void InitializeCleanClientPolicyFileInternal()
        {
            Dictionary<string, object> sec = BuildDefaultClientPolicySec();
            SaveClientPolicyBundleWithGroupsInternal(sec, new List<Dictionary<string, object>>(), new List<Dictionary<string, object>>(), new Dictionary<string, GroupPolicyRawBundle>(StringComparer.OrdinalIgnoreCase), false);
        }

        private void SaveClientPolicyBundleInternal(
            Dictionary<string, object> sec,
            List<Dictionary<string, object>> wl,
            List<Dictionary<string, object>> bl,
            bool refreshHubNow)
        {
            // Preserve existing per-group policy overrides when saving Default/Global settings
            Dictionary<string, GroupPolicyRawBundle> existingGroups = new Dictionary<string, GroupPolicyRawBundle>(StringComparer.OrdinalIgnoreCase);
            bool existed;
            bool readErr;
            Dictionary<string, object> curDoc = ReadJsonFileWithBackupFallback<Dictionary<string, object>>(_clientPolicyFile, out existed, out readErr);
            if (existed && (readErr || curDoc == null))
            {
                WriteLog("WARN", "Penyimpanan kebijakan dibatalkan karena client_policy.json gagal dibaca.");
                throw new InvalidOperationException("Gagal membaca kebijakan grup yang tersimpan; penyimpanan dibatalkan untuk mencegah kehilangan data.");
            }
            if (curDoc != null)
            {
                existingGroups = ParseGroupBundlesFromContainer(curDoc, sec);
            }
            SaveClientPolicyBundleWithGroupsInternal(sec, wl, bl, existingGroups, refreshHubNow);
        }

        private void SaveClientPolicyBundleWithGroupsInternal(
            Dictionary<string, object> sec,
            List<Dictionary<string, object>> wl,
            List<Dictionary<string, object>> bl,
            Dictionary<string, GroupPolicyRawBundle> groups,
            bool refreshHubNow)
        {
            if (_uninstalled) return;
            if (sec == null) sec = BuildDefaultClientPolicySec();
            if (string.IsNullOrEmpty(GetStr(sec, "OtpSecret", "")))
            {
                sec["OtpSecret"] = GenerateRandomRecoveryCode().Replace("-", "") + GenerateRandomRecoveryCode().Replace("-", "");
            }
            Dictionary<string, object> cleanSec = BuildDefaultClientPolicySec();
            for (int i = 0; i < SharedPolicySecurityKeys.Length; i++)
            {
                string k = SharedPolicySecurityKeys[i];
                if (sec.ContainsKey(k) && sec[k] != null) cleanSec[k] = sec[k];
            }
            NormalizeClientDefaultModuleKeysInSec(cleanSec);

            Dictionary<string, object> doc = new Dictionary<string, object>();
            doc["Format"] = "DaysprojectUSBLockClientPolicy_v1";
            doc["BootNotifyDefaultMigrated"] = true;
            doc["UpdatedAt"] = DateTime.Now.ToString("dd/MM/yyyy HH:mm");
            doc["Security"] = cleanSec;
            doc["Whitelist"] = wl ?? new List<Dictionary<string, object>>();
            doc["Blacklist"] = bl ?? new List<Dictionary<string, object>>();
            if (groups != null && groups.Count > 0)
            {
                doc["Groups"] = SerializeGroupBundlesToRawDict(groups);
            }

            EnsureDirs(false);
            WriteFileAtomicWithBackup(_clientPolicyFile, _json.Serialize(doc));
            if (refreshHubNow)
            {
                RefreshHubSharedPolicySnapshotIfActive();
            }
        }

        private void LoadClientPolicyBundleInternal(
            out Dictionary<string, object> secOut,
            out List<Dictionary<string, object>> wlOut,
            out List<Dictionary<string, object>> blOut,
            out string updatedAtOut)
        {
            Dictionary<string, GroupPolicyRawBundle> dummyGroups;
            bool dummyErr;
            LoadClientPolicyBundleWithGroupsInternal(out secOut, out wlOut, out blOut, out updatedAtOut, out dummyGroups, out dummyErr);
        }

        private void LoadClientPolicyBundleWithGroupsInternal(
            out Dictionary<string, object> secOut,
            out List<Dictionary<string, object>> wlOut,
            out List<Dictionary<string, object>> blOut,
            out string updatedAtOut,
            out Dictionary<string, GroupPolicyRawBundle> groupsOut)
        {
            bool dummyErr;
            LoadClientPolicyBundleWithGroupsInternal(out secOut, out wlOut, out blOut, out updatedAtOut, out groupsOut, out dummyErr);
        }

        private void LoadClientPolicyBundleWithGroupsInternal(
            out Dictionary<string, object> secOut,
            out List<Dictionary<string, object>> wlOut,
            out List<Dictionary<string, object>> blOut,
            out string updatedAtOut,
            out Dictionary<string, GroupPolicyRawBundle> groupsOut,
            out bool loadFailedOut)
        {
            LoadClientPolicyBundleWithGroupsInternal(out secOut, out wlOut, out blOut, out updatedAtOut, out groupsOut, out loadFailedOut, true);
        }

        private void LoadClientPolicyBundleWithGroupsInternal(
            out Dictionary<string, object> secOut,
            out List<Dictionary<string, object>> wlOut,
            out List<Dictionary<string, object>> blOut,
            out string updatedAtOut,
            out Dictionary<string, GroupPolicyRawBundle> groupsOut,
            out bool loadFailedOut,
            bool allowDiskAutoSave)
        {
            secOut = BuildDefaultClientPolicySec();
            wlOut = new List<Dictionary<string, object>>();
            blOut = new List<Dictionary<string, object>>();
            updatedAtOut = string.Empty;
            groupsOut = new Dictionary<string, GroupPolicyRawBundle>(StringComparer.OrdinalIgnoreCase);
            loadFailedOut = false;

            bool existed;
            bool readErr;
            Dictionary<string, object> doc = ReadJsonFileWithBackupFallback<Dictionary<string, object>>(_clientPolicyFile, out existed, out readErr);
            if (!existed)
            {
                // Seamless 1x upgrade migration from v3.4.x if this PC is ALREADY a Coordinator
                bool secReadErr;
                Dictionary<string, object> localCfg = LoadSecurityConfig(out secReadErr);
                if (!secReadErr && NormalizeFleetRole(GetStr(localCfg, "FleetRole", "Standalone")) == "Coordinator")
                {
                    for (int i = 0; i < SharedPolicySecurityKeys.Length; i++)
                    {
                        string k = SharedPolicySecurityKeys[i];
                        if (localCfg.ContainsKey(k) && localCfg[k] != null) secOut[k] = localCfg[k];
                    }
                    wlOut = LoadWhitelistRaw();
                    blOut = LoadBlacklistRaw();
                }
                if (string.IsNullOrEmpty(GetStr(secOut, "OtpSecret", "")))
                {
                    if (allowDiskAutoSave)
                    {
                        secOut["OtpSecret"] = GenerateRandomRecoveryCode().Replace("-", "") + GenerateRandomRecoveryCode().Replace("-", "");
                    }
                    else
                    {
                        // V14-M9: Never mint an ephemeral random OtpSecret on read-only snapshot loads (causes PolicyHash churn!)
                        secOut["OtpSecret"] = (!secReadErr) ? GetStr(localCfg, "OtpSecret", "") : string.Empty;
                    }
                }
                if (allowDiskAutoSave) SaveClientPolicyBundleWithGroupsInternal(secOut, wlOut, blOut, groupsOut, false);
                updatedAtOut = DateTime.Now.ToString("dd/MM/yyyy HH:mm");
                return;
            }
            if (readErr || doc == null)
            {
                loadFailedOut = true;
                WriteLog("WARN", "Gagal membaca client_policy.json (tidak menimpa file).");
                return;
            }

            bool prunedAny = false;
            try
            {
                updatedAtOut = GetStr(doc, "UpdatedAt", "");
                Dictionary<string, object> rawSec = doc.ContainsKey("Security") ? (doc["Security"] as Dictionary<string, object>) : null;
                if (rawSec != null)
                {
                    foreach (KeyValuePair<string, object> kv in rawSec)
                    {
                        if (kv.Value != null) secOut[kv.Key] = kv.Value;
                    }
                }
                NormalizeClientDefaultModuleKeysInSec(secOut);
                if (doc.ContainsKey("Whitelist") && doc["Whitelist"] is IEnumerable)
                {
                    long nowTicks = DateTime.UtcNow.Ticks;
                    foreach (object item in (IEnumerable)doc["Whitelist"])
                    {
                        Dictionary<string, object> d = item as Dictionary<string, object>;
                        if (d == null) continue;
                        long expTicks = 0;
                        long.TryParse(GetStr(d, "ExpiresAtTicks", "0"), out expTicks);
                        if (expTicks > 0 && expTicks <= nowTicks) { prunedAny = true; continue; }
                        wlOut.Add(d);
                    }
                }
                if (doc.ContainsKey("Blacklist") && doc["Blacklist"] is IEnumerable)
                {
                    foreach (object item in (IEnumerable)doc["Blacklist"])
                    {
                        Dictionary<string, object> d = item as Dictionary<string, object>;
                        if (d != null) blOut.Add(d);
                    }
                }
                bool grpPruned;
                groupsOut = ParseGroupBundlesFromContainer(doc, secOut, out grpPruned);
                if (grpPruned) prunedAny = true;
                if (!GetBool(doc, "BootNotifyDefaultMigrated", false))
                {
                    // v4.4.6 1x upgrade migration: reset legacy pre-v4.3.8 BootNotifyEnabled=true on default & group policies once
                    secOut["BootNotifyEnabled"] = false;
                    foreach (GroupPolicyRawBundle mgb in groupsOut.Values)
                    {
                        if (mgb != null && mgb.Security != null) mgb.Security["BootNotifyEnabled"] = false;
                    }
                    prunedAny = true;
                }
            }
            catch (Exception ex)
            {
                loadFailedOut = true;
                WriteLog("WARN", "Format client_policy.json tidak valid (tidak menimpa file): " + ex.Message);
                return;
            }

            bool needSave = prunedAny;
            if (string.IsNullOrEmpty(GetStr(secOut, "OtpSecret", "")))
            {
                if (allowDiskAutoSave)
                {
                    secOut["OtpSecret"] = GenerateRandomRecoveryCode().Replace("-", "") + GenerateRandomRecoveryCode().Replace("-", "");
                    needSave = true;
                }
                else
                {
                    // V14-M9: Deterministic fallback on read-only snapshot builds (zero PolicyHash churn)
                    bool secErrRo;
                    Dictionary<string, object> localSec = LoadSecurityConfig(out secErrRo);
                    secOut["OtpSecret"] = (!secErrRo) ? GetStr(localSec, "OtpSecret", "") : string.Empty;
                }
            }
            if (needSave && allowDiskAutoSave)
            {
                SaveClientPolicyBundleWithGroupsInternal(secOut, wlOut, blOut, groupsOut, false);
            }
        }

        private string ComputeClientPolicyHashInternal(
            Dictionary<string, object> cpSec,
            List<Dictionary<string, object>> cpWl,
            List<Dictionary<string, object>> cpBl,
            out string canonicalJsonOut)
        {
            Dictionary<string, object> sharedSec = new Dictionary<string, object>();
            for (int i = 0; i < SharedPolicySecurityKeys.Length; i++)
            {
                string k = SharedPolicySecurityKeys[i];
                if (cpSec.ContainsKey(k) && cpSec[k] != null)
                {
                    sharedSec[k] = cpSec[k];
                }
            }
            Dictionary<string, object> bundle = new Dictionary<string, object>();
            bundle["Format"] = "DaysprojectUSBLockHubPolicy_v1";
            bundle["Security"] = sharedSec;
            bundle["Whitelist"] = cpWl ?? new List<Dictionary<string, object>>();
            bundle["Blacklist"] = cpBl ?? new List<Dictionary<string, object>>();
            canonicalJsonOut = _json.Serialize(bundle);
            return FleetCrypto.ComputeSha256Hex(Encoding.UTF8.GetBytes(canonicalJsonOut)).Substring(0, 16).ToUpperInvariant();
        }

        private ClientPolicyState BuildClientPolicyStateAndGroupsInternal(out Dictionary<string, ClientPolicyState> groupStatesOut)
        {
            groupStatesOut = new Dictionary<string, ClientPolicyState>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, object> sec;
            List<Dictionary<string, object>> wl, bl;
            string upd;
            Dictionary<string, GroupPolicyRawBundle> groups;
            LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out groups);

            ClientPolicyState defState = BuildClientPolicyStateFromPartsInternal(sec, wl, bl, upd, string.Empty, false);
            foreach (KeyValuePair<string, GroupPolicyRawBundle> kv in groups)
            {
                Dictionary<string, object> mergedSec = SanitizeGroupSecurityDict(kv.Value.Security, sec);
                groupStatesOut[kv.Key] = BuildClientPolicyStateFromPartsInternal(mergedSec, kv.Value.Whitelist, kv.Value.Blacklist, kv.Value.UpdatedAt, kv.Key, true);
            }
            return defState;
        }

        private ClientPolicyState BuildClientPolicyStateFromPartsInternal(
            Dictionary<string, object> sec,
            List<Dictionary<string, object>> wl,
            List<Dictionary<string, object>> bl,
            string upd,
            string groupName,
            bool isCustomGroup)
        {
            ClientPolicyState ps = new ClientPolicyState();
            string canonical;
            ps.GroupName = groupName ?? string.Empty;
            ps.IsCustomGroup = isCustomGroup;
            ps.UpdatedAt = upd ?? string.Empty;
            ps.PolicyHash = ComputeClientPolicyHashInternal(sec, wl, bl, out canonical);
            ps.ClientDefaultMode = NormalizeClientDefaultMode(GetStr(sec, "ClientDefaultMode", ""));
            string dmSt, dmMtp, dmTet, dmWifi, dmCd, dmPort;
            ReadClientDefaultModulesFromSec(sec, out dmSt, out dmMtp, out dmTet, out dmWifi, out dmCd, out dmPort);
            ps.ClientDefaultStorage = dmSt;
            ps.ClientDefaultMtp = dmMtp;
            ps.ClientDefaultTether = dmTet;
            ps.ClientDefaultWifiBt = dmWifi;
            ps.ClientDefaultCdRom = dmCd;
            ps.ClientDefaultPortNew = dmPort;
            ps.HasPinHash = !string.IsNullOrEmpty(GetStr(sec, "PinHash", ""));
            ps.PinEnabled = GetBool(sec, "PinEnabled", false) && ps.HasPinHash;
            ps.HasRecoveryKey = ps.PinEnabled && !string.IsNullOrEmpty(GetStr(sec, "RecoveryHash", ""));
            ps.TempPin = ps.PinEnabled
                ? ComputeServerTempPinForSlot(GetStr(sec, "OtpSecret", ""), GetOtpWindowSlot(DateTime.UtcNow))
                : string.Empty;

            ps.MasterKeys = ReadMasterKeysFromSec(sec);
            ps.MasterKeyEnabled = GetBool(sec, "MasterKeyEnabled", false) && ps.MasterKeys.Count > 0;
            ps.MasterKeyName = GetStr(sec, "MasterKeyName", "");
            ps.MasterKeyHardwareId = GetStr(sec, "MasterKeyHardwareId", "");
            ps.MasterKeySerial = GetStr(sec, "MasterKeySerial", "");
            ps.MasterKeyInstanceId = GetStr(sec, "MasterKeyInstanceId", "");

            ps.ScheduleEnabled = GetBool(sec, "ScheduleEnabled", false);
            ps.ScheduleDays = GetStr(sec, "ScheduleDays", "1,2,3,4,5");
            ps.ScheduleStart = GetStr(sec, "ScheduleStart", "08:00");
            ps.ScheduleEnd = GetStr(sec, "ScheduleEnd", "17:00");
            ps.ScheduleInsideMode = GetStr(sec, "ScheduleInsideMode", "Safe");
            ps.ScheduleOutsideMode = GetStr(sec, "ScheduleOutsideMode", "Full");

            ps.IdleLockEnabled = GetBool(sec, "IdleLockEnabled", false);
            int idMin = 10;
            int.TryParse(GetStr(sec, "IdleLockMinutes", "10"), out idMin);
            ps.IdleLockMinutes = idMin < 0 ? 0 : idMin;
            ps.IdleLockTargetMode = GetStr(sec, "IdleLockTargetMode", "Full");

            ps.PowerScheduleEnabled = GetBool(sec, "PowerScheduleEnabled", false);
            ps.PowerScheduleAction = NormalizePowerScheduleAction(GetStr(sec, "PowerScheduleAction", "Shutdown"));
            ps.PowerScheduleDays = GetStr(sec, "PowerScheduleDays", "1,2,3,4,5");
            ps.PowerScheduleTime = GetStr(sec, "PowerScheduleTime", "17:30");
            int cpPwrWarn = 60;
            int.TryParse(GetStr(sec, "PowerScheduleWarnSeconds", "60"), out cpPwrWarn);
            ps.PowerScheduleWarnSeconds = NormalizePowerWarnSeconds(cpPwrWarn);
            ps.PowerScheduleMessage = GetStr(sec, "PowerScheduleMessage", "");

            ps.WakeScheduleEnabled = GetBool(sec, "WakeScheduleEnabled", false);
            ps.WakeScheduleDays = GetStr(sec, "WakeScheduleDays", "1,2,3,4,5");
            ps.WakeScheduleTime = GetStr(sec, "WakeScheduleTime", "07:30");

            ps.MsgScheduleEnabled = GetBool(sec, "MsgScheduleEnabled", false);
            ps.MsgScheduleDays = GetStr(sec, "MsgScheduleDays", "1,2,3,4,5");
            ps.MsgScheduleTime = GetStr(sec, "MsgScheduleTime", "16:50");
            ps.MsgScheduleText = GetStr(sec, "MsgScheduleText", "");

            ps.AutoUpdateFromServer = GetBool(sec, "AutoUpdateFromServer", true);
            ps.MinimizeToTray = GetBool(sec, "MinimizeToTray", true);
            ps.AntiUnplugEnabled = GetBool(sec, "AntiUnplugEnabled", false);
            ps.FileAuditEnabled = GetBool(sec, "FileAuditEnabled", true);
            ps.MalwareShieldEnabled = GetBool(sec, "MalwareShieldEnabled", false);
            ps.AntiBadUsbEnabled = GetBool(sec, "AntiBadUsbEnabled", false);
            ps.ScreenshotOnViolation = GetBool(sec, "ScreenshotOnViolation", true);
            ps.WebcamOnViolation = GetBool(sec, "WebcamOnViolation", false);
            ps.BootNotifyEnabled = GetBool(sec, "BootNotifyEnabled", false);

            ps.LockRegedit = GetBool(sec, "LockRegedit", false);
            ps.LockDeviceManager = GetBool(sec, "LockDeviceManager", false);
            ps.LockTaskManager = GetBool(sec, "LockTaskManager", false);
            ps.LockTerminal = GetBool(sec, "LockTerminal", false);
            ps.LockDiskPart = GetBool(sec, "LockDiskPart", false);

            foreach (Dictionary<string, object> w in wl)
            {
                bool isTemp;
                string expLbl = FormatWhitelistExpiryLabel(w, out isTemp);
                string scopeVal = GetStr(w, "MatchScope", "");
                if (string.IsNullOrEmpty(scopeVal)) scopeVal = "Model";
                ps.Whitelist.Add(new WhitelistItem
                {
                    Name = GetStr(w, "FriendlyName", ""),
                    HardwareId = GetStr(w, "HardwareId", ""),
                    InstanceId = GetStr(w, "InstanceId", ""),
                    SerialNumber = GetStr(w, "SerialNumber", ""),
                    MatchScope = scopeVal,
                    AddedAt = GetStr(w, "AddedAt", ""),
                    ExpiresLabel = expLbl,
                    IsTemporary = isTemp
                });
            }

            foreach (Dictionary<string, object> b in bl)
            {
                string scopeVal = GetStr(b, "MatchScope", "Serial");
                if (string.IsNullOrEmpty(scopeVal)) scopeVal = "Serial";
                ps.Blacklist.Add(new BlacklistItem
                {
                    Name = GetStr(b, "FriendlyName", ""),
                    HardwareId = GetStr(b, "HardwareId", ""),
                    InstanceId = GetStr(b, "InstanceId", ""),
                    SerialNumber = GetStr(b, "SerialNumber", ""),
                    MatchScope = scopeVal,
                    AddedAt = GetStr(b, "AddedAt", ""),
                    Reason = GetStr(b, "Reason", "")
                });
            }
            return ps;
        }

        private static readonly string[] GlobalAccessSyncKeys = new string[]
        {
            "PinEnabled", "PinHash", "Salt", "RecoveryHash", "RecoverySalt", "OtpSecret",
            "MasterKeyEnabled", "MasterKeyName", "MasterKeyHardwareId", "MasterKeySerial", "MasterKeyInstanceId", "MasterKeys"
        };

        private void EnsureCoordinatorUnifiedAccessOnStartup()
        {
            bool secErr;
            Dictionary<string, object> cfg = LoadSecurityConfig(out secErr);
            if (secErr || cfg == null) return;
            if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) != "Coordinator") return;
            if (GetBool(cfg, "UnifiedAccessMigrated", false)) return;
            _gate.Wait();
            try
            {
                cfg = LoadSecurityConfig(out secErr);
                if (secErr || cfg == null) return;
                if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) != "Coordinator") return;
                if (GetBool(cfg, "UnifiedAccessMigrated", false)) return;
                EnsureCoordinatorUnifiedAccessLocked(cfg);
            }
            finally { _gate.Release(); }
        }

        private void EnsureCoordinatorUnifiedAccessLocked(Dictionary<string, object> localCfg)
        {
            if (localCfg == null) return;
            if (NormalizeFleetRole(GetStr(localCfg, "FleetRole", "Standalone")) != "Coordinator") return;

            Dictionary<string, object> defSec;
            List<Dictionary<string, object>> defWl, defBl;
            string upd;
            Dictionary<string, GroupPolicyRawBundle> groups;
            bool loadFailed;
            LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
            if (loadFailed || defSec == null) return;

            bool localChanged = false;
            bool cpChanged = false;

            bool cpHasPin = GetBool(defSec, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(defSec, "PinHash", ""));
            bool localHasPin = GetBool(localCfg, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(localCfg, "PinHash", ""));
            string cpHash = GetStr(defSec, "PinHash", "");
            string localHash = GetStr(localCfg, "PinHash", "");
            string cpOtp = GetStr(defSec, "OtpSecret", "");
            string localOtp = GetStr(localCfg, "OtpSecret", "");

            // Prefer active ClientPolicy PIN on upgrade migration so live office clients are never disrupted
            if (cpHasPin)
            {
                if (!localHasPin || !string.Equals(localHash, cpHash, StringComparison.Ordinal) ||
                    !string.Equals(GetStr(localCfg, "Salt", ""), GetStr(defSec, "Salt", ""), StringComparison.Ordinal) ||
                    !string.Equals(GetStr(localCfg, "RecoveryHash", ""), GetStr(defSec, "RecoveryHash", ""), StringComparison.Ordinal))
                {
                    localCfg["PinEnabled"] = true;
                    localCfg["PinHash"] = cpHash;
                    localCfg["Salt"] = GetStr(defSec, "Salt", "");
                    localCfg["RecoveryHash"] = GetStr(defSec, "RecoveryHash", "");
                    localCfg["RecoverySalt"] = GetStr(defSec, "RecoverySalt", "");
                    localCfg["PinFailedStreak"] = 0;
                    localCfg["PinLockoutUntilTicks"] = "0";
                    localCfg["__LockoutDirty"] = true;
                    localChanged = true;
                }
            }
            else if (localHasPin)
            {
                defSec["PinEnabled"] = true;
                defSec["PinHash"] = localHash;
                defSec["Salt"] = GetStr(localCfg, "Salt", "");
                defSec["RecoveryHash"] = GetStr(localCfg, "RecoveryHash", "");
                defSec["RecoverySalt"] = GetStr(localCfg, "RecoverySalt", "");
                cpChanged = true;
            }
            else if (!string.IsNullOrEmpty(cpHash) && !string.Equals(localHash, cpHash, StringComparison.Ordinal))
            {
                localCfg["PinEnabled"] = false;
                localCfg["PinHash"] = cpHash;
                localCfg["Salt"] = GetStr(defSec, "Salt", "");
                localCfg["RecoveryHash"] = GetStr(defSec, "RecoveryHash", "");
                localCfg["RecoverySalt"] = GetStr(defSec, "RecoverySalt", "");
                localChanged = true;
            }
            else if (!string.IsNullOrEmpty(localHash) && string.IsNullOrEmpty(cpHash))
            {
                defSec["PinEnabled"] = false;
                defSec["PinHash"] = localHash;
                defSec["Salt"] = GetStr(localCfg, "Salt", "");
                defSec["RecoveryHash"] = GetStr(localCfg, "RecoveryHash", "");
                defSec["RecoverySalt"] = GetStr(localCfg, "RecoverySalt", "");
                cpChanged = true;
            }

            if (!string.IsNullOrEmpty(cpOtp) && !string.Equals(localOtp, cpOtp, StringComparison.Ordinal))
            {
                localCfg["OtpSecret"] = cpOtp;
                localChanged = true;
            }
            else if (string.IsNullOrEmpty(cpOtp) && !string.IsNullOrEmpty(localOtp))
            {
                defSec["OtpSecret"] = localOtp;
                cpChanged = true;
            }

            List<MasterKeyItem> cpMks = ReadMasterKeysFromSec(defSec);
            List<MasterKeyItem> locMks = ReadMasterKeysFromSec(localCfg);
            bool cpMkOn = GetBool(defSec, "MasterKeyEnabled", false) && cpMks.Count > 0;
            bool locMkOn = GetBool(localCfg, "MasterKeyEnabled", false) && locMks.Count > 0;
            if (cpMks.Count > 0 || locMks.Count > 0)
            {
                List<MasterKeyItem> merged = new List<MasterKeyItem>();
                for (int i = 0; i < cpMks.Count; i++) merged.Add(cpMks[i]);
                for (int i = 0; i < locMks.Count; i++)
                {
                    bool dup = false;
                    for (int j = 0; j < merged.Count; j++) { if (IsSameMasterKeyEntry(merged[j], locMks[i])) { dup = true; break; } }
                    if (!dup) merged.Add(locMks[i]);
                }
                bool mergedOn = cpMks.Count > 0 ? cpMkOn : locMkOn;
                if (merged.Count != locMks.Count || locMkOn != mergedOn)
                {
                    WriteMasterKeysToSec(localCfg, merged);
                    localCfg["MasterKeyEnabled"] = mergedOn;
                    localChanged = true;
                }
                if (merged.Count != cpMks.Count || cpMkOn != mergedOn)
                {
                    WriteMasterKeysToSec(defSec, merged);
                    defSec["MasterKeyEnabled"] = mergedOn;
                    cpChanged = true;
                }
            }

            if (!GetBool(localCfg, "UnifiedAccessMigrated", false))
            {
                localCfg["UnifiedAccessMigrated"] = true;
                localChanged = true;
            }
            if (localChanged)
            {
                SaveSecurityConfig(localCfg);
                SyncWhitelistAndMasterKeyHardwarePolicyInternal(LoadWhitelistRaw(), localCfg);
            }
            if (cpChanged)
            {
                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
            }
        }

        private void SyncLocalAccessToClientPolicyInternal(Dictionary<string, object> localCfg)
        {
            if (localCfg == null) return;
            if (NormalizeFleetRole(GetStr(localCfg, "FleetRole", "Standalone")) != "Coordinator") return;
            Dictionary<string, object> defSec;
            List<Dictionary<string, object>> defWl, defBl;
            string upd;
            Dictionary<string, GroupPolicyRawBundle> groups;
            bool loadFailed;
            LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
            if (loadFailed || defSec == null) return;

            string keepCpOtp = GetStr(defSec, "OtpSecret", "");
            for (int i = 0; i < GlobalAccessSyncKeys.Length; i++)
            {
                string k = GlobalAccessSyncKeys[i];
                if (localCfg.ContainsKey(k) && localCfg[k] != null)
                {
                    defSec[k] = localCfg[k];
                }
            }
            if (string.IsNullOrEmpty(GetStr(defSec, "OtpSecret", "")) && !string.IsNullOrEmpty(keepCpOtp))
            {
                defSec["OtpSecret"] = keepCpOtp;
                localCfg["OtpSecret"] = keepCpOtp;
                SaveSecurityConfig(localCfg);
            }
            SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
        }

        private void SyncClientPolicyAccessToLocalInternal(Dictionary<string, object> cpSec)
        {
            SyncClientPolicyAccessToLocalInternal(cpSec, false);
        }

        private void SyncClientPolicyAccessToLocalInternal(Dictionary<string, object> cpSec, bool armMasterKeyOnRemove)
        {
            if (cpSec == null) return;
            bool secErr;
            Dictionary<string, object> localCfg = LoadSecurityConfig(out secErr);
            if (secErr || localCfg == null) return;
            if (NormalizeFleetRole(GetStr(localCfg, "FleetRole", "Standalone")) != "Coordinator") return;

            for (int i = 0; i < GlobalAccessSyncKeys.Length; i++)
            {
                string k = GlobalAccessSyncKeys[i];
                if (cpSec.ContainsKey(k) && cpSec[k] != null)
                {
                    localCfg[k] = cpSec[k];
                }
            }
            localCfg["PinFailedStreak"] = 0;
            localCfg["PinLockoutUntilTicks"] = "0";
            localCfg["__LockoutDirty"] = true;
            bool needRelock = false;
            if (!GetBool(localCfg, "MasterKeyEnabled", false))
            {
                localCfg["MasterKeyActiveName"] = "";
                localCfg["MasterKeyArmedOnRemove"] = false;
                needRelock = GetBool(localCfg, "MasterKeyUnlockActive", false);
            }
            else
            {
                if (GetBool(localCfg, "MasterKeyUnlockActive", false) && !IsMasterKeyPluggedInInternal(localCfg, null))
                {
                    needRelock = true;
                }
                else if (armMasterKeyOnRemove && !GetBool(localCfg, "MasterKeyUnlockActive", false))
                {
                    localCfg["MasterKeyArmedOnRemove"] = true;
                }
            }
            SaveSecurityConfig(localCfg);
            if (needRelock)
            {
                RelockIfMasterKeyWasUnlockedLocked(localCfg);
                localCfg = LoadSecurityConfig();
            }
            SyncWhitelistAndMasterKeyHardwarePolicyInternal(LoadWhitelistRaw(), localCfg);
        }

        public string SetClientPolicyPinWithRecovery(string newPin)
        {
            _gate.Wait();
            try
            {
                byte[] sb = new byte[16];
                byte[] rb = new byte[16];
                using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
                {
                    rng.GetBytes(sb);
                    rng.GetBytes(rb);
                }
                string salt = Convert.ToBase64String(sb);
                string recSalt = Convert.ToBase64String(rb);
                string recCode = GenerateRandomRecoveryCode();
                string normRec = NormalizeRecoveryCode(recCode);

                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> dummyG1;
                bool lf1;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out dummyG1, out lf1);
                if (lf1) throw new InvalidOperationException("File kebijakan klien sedang rusak/tidak dapat dibaca.");
                sec["Salt"] = salt;
                sec["PinHash"] = ComputePbkdf2Hash(salt, newPin, 60000);
                sec["RecoverySalt"] = recSalt;
                sec["RecoveryHash"] = ComputePbkdf2Hash(recSalt, "REC:" + normRec, 60000);
                sec["PinEnabled"] = true;
                SaveClientPolicyBundleInternal(sec, wl, bl, true);
                SyncClientPolicyAccessToLocalInternal(sec);
                WriteLog("CLIENT_POL", "Akses Global: PIN & Kode Pemulihan diperbarui");
                return recCode;
            }
            finally { _gate.Release(); }
        }

        public void DisableClientPolicyPin()
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> dummyG2;
                bool lf2;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out dummyG2, out lf2);
                if (lf2) throw new InvalidOperationException("File kebijakan klien sedang rusak/tidak dapat dibaca.");
                sec["PinEnabled"] = false;
                sec["Salt"] = "";
                sec["PinHash"] = "";
                sec["RecoverySalt"] = "";
                sec["RecoveryHash"] = "";
                SaveClientPolicyBundleInternal(sec, wl, bl, true);
                SyncClientPolicyAccessToLocalInternal(sec);
                WriteLog("CLIENT_POL", "Akses Global: PIN dinonaktifkan");
            }
            finally { _gate.Release(); }
        }

        public bool SetClientPolicyPinEnabled(bool enabled)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> dummyG3;
                bool lf3;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out dummyG3, out lf3);
                if (lf3) return false;
                if (enabled && string.IsNullOrEmpty(GetStr(sec, "PinHash", "")))
                {
                    return false;
                }
                sec["PinEnabled"] = enabled;
                SaveClientPolicyBundleInternal(sec, wl, bl, true);
                SyncClientPolicyAccessToLocalInternal(sec);
                WriteLog("CLIENT_POL", enabled ? "Akses Global: PIN diaktifkan" : "Akses Global: PIN dimatikan");
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool VerifyClientPolicyPin(string pin)
        {
            Dictionary<string, object> sec;
            List<Dictionary<string, object>> wl, bl;
            string upd;
            Dictionary<string, GroupPolicyRawBundle> dummyGroups;
            bool loadFailed;
            LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out dummyGroups, out loadFailed);
            if (loadFailed) return false;
            if (!GetBool(sec, "PinEnabled", false)) return true;
            string hash = GetStr(sec, "PinHash", "");
            string salt = GetStr(sec, "Salt", "");
            if (string.IsNullOrEmpty(hash)) return false;
            return !string.IsNullOrEmpty(pin) && VerifySaltedHash(salt, pin, hash);
        }

        public string RegenerateClientPolicyTempPin()
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> dummyG4;
                bool lf4;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out dummyG4, out lf4);
                if (lf4) throw new InvalidOperationException("File kebijakan klien sedang rusak/tidak dapat dibaca.");
                int curSlot = GetOtpWindowSlot(DateTime.UtcNow);
                int nextSlot = (curSlot + 1) % 10000;
                string oldSec = GetStr(sec, "OtpSecret", "");
                string oldPin = ComputeServerTempPinForSlot(oldSec, curSlot);
                string oldNextPin = ComputeServerTempPinForSlot(oldSec, nextSlot);
                string newSecret = "";
                string newPin = oldPin;
                for (int attempt = 0; attempt < 8; attempt++)
                {
                    newSecret = GenerateRandomRecoveryCode().Replace("-", "") + GenerateRandomRecoveryCode().Replace("-", "");
                    newPin = ComputeServerTempPinForSlot(newSecret, curSlot);
                    string newNextPin = ComputeServerTempPinForSlot(newSecret, nextSlot);
                    if (!string.IsNullOrEmpty(newPin) &&
                        !string.Equals(newPin, oldPin, StringComparison.Ordinal) &&
                        !string.Equals(newNextPin, oldPin, StringComparison.Ordinal) &&
                        !string.Equals(newNextPin, oldNextPin, StringComparison.Ordinal)) break;
                }
                sec["OtpSecret"] = newSecret;
                SaveClientPolicyBundleInternal(sec, wl, bl, true);
                SyncClientPolicyAccessToLocalInternal(sec);
                WriteLog("CLIENT_POL", "Akses Global: PIN Sementara dibuat ulang");
                int postSlot = GetOtpWindowSlot(DateTime.UtcNow);
                if (postSlot != curSlot) newPin = ComputeServerTempPinForSlot(newSecret, postSlot);
                return newPin;
            }
            finally { _gate.Release(); }
        }

        public bool RegisterClientPolicyMasterKey(string instanceId)
        {
            if (string.IsNullOrWhiteSpace(instanceId)) return false;
            _gate.Wait();
            try
            {
                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(true);
                PnpNode chosen;
                if (!graph.TryGetValue(instanceId, out chosen)) return false;

                string hwId = ExtractBaseHardwareId(chosen.InstanceId);
                string serialTok = ExtractUsbSerialToken(chosen.InstanceId);
                string label = chosen.DisplayName;
                if (Regex.IsMatch(label, @"Mass Storage|Composite Device|Input Device", RegexOptions.IgnoreCase))
                {
                    foreach (string cid in GetDescendants(chosen.InstanceId, graph, 2))
                    {
                        PnpNode cn;
                        if (graph.TryGetValue(cid, out cn) && !string.IsNullOrEmpty(cn.DisplayName) &&
                            !Regex.IsMatch(cn.DisplayName, @"Composite|Input Device|Generic Volume|consumer control|system controller", RegexOptions.IgnoreCase))
                        {
                            label = cn.DisplayName;
                            break;
                        }
                    }
                }
                label = CleanHardwareName(label, 44);

                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> dummyG5;
                bool lf5;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out dummyG5, out lf5);
                if (lf5) return false;
                List<MasterKeyItem> mkList = ReadMasterKeysFromSec(sec);
                MasterKeyItem newItem = new MasterKeyItem
                {
                    Name = label,
                    HardwareId = hwId,
                    Serial = serialTok,
                    InstanceId = chosen.InstanceId
                };
                bool exists = false;
                for (int i = 0; i < mkList.Count; i++)
                {
                    if (IsSameMasterKeyEntry(mkList[i], newItem))
                    {
                        mkList[i] = newItem;
                        exists = true;
                        break;
                    }
                }
                if (!exists) mkList.Add(newItem);
                WriteMasterKeysToSec(sec, mkList);
                sec["MasterKeyEnabled"] = true;
                SaveClientPolicyBundleInternal(sec, wl, bl, true);
                SyncClientPolicyAccessToLocalInternal(sec, true);
                WriteLog("CLIENT_POL", string.Format("Akses Global: Perangkat Kunci Admin ditambahkan ({0}, total {1})", label, mkList.Count));
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool RemoveClientPolicyMasterKey(string instanceId, string hardwareId, string serial)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> dummyG6;
                bool lf6;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out dummyG6, out lf6);
                if (lf6) return false;
                List<MasterKeyItem> mkList = ReadMasterKeysFromSec(sec);
                MasterKeyItem target = new MasterKeyItem
                {
                    InstanceId = instanceId ?? "",
                    HardwareId = hardwareId ?? "",
                    Serial = serial ?? ""
                };
                bool removedAny = false;
                string removedName = string.Empty;
                for (int i = mkList.Count - 1; i >= 0; i--)
                {
                    if (IsSameMasterKeyEntry(mkList[i], target))
                    {
                        removedAny = true;
                        removedName = string.IsNullOrWhiteSpace(mkList[i].Name) ? "USB Admin" : mkList[i].Name;
                        mkList.RemoveAt(i);
                    }
                }
                if (!removedAny) return false;

                WriteMasterKeysToSec(sec, mkList);
                if (mkList.Count == 0) sec["MasterKeyEnabled"] = false;
                SaveClientPolicyBundleInternal(sec, wl, bl, true);
                SyncClientPolicyAccessToLocalInternal(sec);
                WriteLog("CLIENT_POL", string.Format("Akses Global: Perangkat Kunci Admin dihapus ({0}, sisa {1})", removedName, mkList.Count));
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool SetClientPolicyMasterKeyEnabled(bool enabled)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> dummyG7;
                bool lf7;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out dummyG7, out lf7);
                if (lf7) return false;
                if (enabled && ReadMasterKeysFromSec(sec).Count == 0) return false;
                sec["MasterKeyEnabled"] = enabled;
                SaveClientPolicyBundleInternal(sec, wl, bl, true);
                SyncClientPolicyAccessToLocalInternal(sec);
                WriteLog("CLIENT_POL", enabled ? "Akses Global: Perangkat Kunci Admin diaktifkan" : "Akses Global: Perangkat Kunci Admin dimatikan");
                return true;
            }
            finally { _gate.Release(); }
        }

        public void ClearClientPolicyMasterKey()
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> dummyG8;
                bool lf8;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out dummyG8, out lf8);
                if (lf8) throw new InvalidOperationException("File kebijakan klien sedang rusak/tidak dapat dibaca.");
                sec["MasterKeyEnabled"] = false;
                WriteMasterKeysToSec(sec, new List<MasterKeyItem>());
                SaveClientPolicyBundleInternal(sec, wl, bl, true);
                SyncClientPolicyAccessToLocalInternal(sec);
                WriteLog("CLIENT_POL", "Akses Global: Semua Perangkat Kunci Admin dihapus");
            }
            finally { _gate.Release(); }
        }

        public void AddClientPolicyMasterKeyRawForTest(string name, string hardwareId, string serial, string instanceId)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                LoadClientPolicyBundleInternal(out sec, out wl, out bl, out upd);
                List<MasterKeyItem> mkList = ReadMasterKeysFromSec(sec);
                MasterKeyItem item = new MasterKeyItem
                {
                    Name = name ?? "",
                    HardwareId = hardwareId ?? "",
                    Serial = serial ?? "",
                    InstanceId = instanceId ?? ""
                };
                bool exists = false;
                for (int i = 0; i < mkList.Count; i++) { if (IsSameMasterKeyEntry(mkList[i], item)) { mkList[i] = item; exists = true; break; } }
                if (!exists) mkList.Add(item);
                WriteMasterKeysToSec(sec, mkList);
                sec["MasterKeyEnabled"] = true;
                SaveClientPolicyBundleInternal(sec, wl, bl, true);
                SyncClientPolicyAccessToLocalInternal(sec);
            }
            finally { _gate.Release(); }
        }

        public bool IsNodeMatchingMasterKeyForTest(string instanceId)
        {
            return IsNodeMatchingMasterKey(instanceId, null, LoadSecurityConfig());
        }

        public bool EnableGroupClientPolicy(string groupName)
        {
            string gk = NormalizePolicyGroupKey(groupName);
            if (string.IsNullOrEmpty(gk)) return false;
            _gate.Wait();
            try
            {
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out groups, out loadFailed);
                if (loadFailed) return false;
                if (!groups.ContainsKey(gk))
                {
                    groups[gk] = CloneGroupBundleFromDefault(sec, wl, bl);
                    SaveClientPolicyBundleWithGroupsInternal(sec, wl, bl, groups, true);
                    WriteLog("CLIENT_POL", string.Format("Kebijakan Klien: Grup '{0}' dikustomisasi (disalin dari Default)", gk));
                }
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool ResetGroupClientPolicyToDefault(string groupName)
        {
            string gk = NormalizePolicyGroupKey(groupName);
            if (string.IsNullOrEmpty(gk)) return false;
            _gate.Wait();
            try
            {
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out groups, out loadFailed);
                if (loadFailed) return false;
                if (!groups.Remove(gk)) return false;
                SaveClientPolicyBundleWithGroupsInternal(sec, wl, bl, groups, true);
                WriteLog("CLIENT_POL", string.Format("Kebijakan Klien: Grup '{0}' dikembalikan ke Default", gk));
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool HasCustomGroupClientPolicy(string groupName)
        {
            string gk = NormalizePolicyGroupKey(groupName);
            if (string.IsNullOrEmpty(gk)) return false;
            _gate.Wait();
            try
            {
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> groups;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out groups);
                return groups.ContainsKey(gk);
            }
            finally { _gate.Release(); }
        }

        private static void ResolveTargetBundleForWrite(
            string groupName,
            Dictionary<string, object> defSec,
            List<Dictionary<string, object>> defWl,
            List<Dictionary<string, object>> defBl,
            Dictionary<string, GroupPolicyRawBundle> groups,
            out Dictionary<string, object> targetSec,
            out List<Dictionary<string, object>> targetWl,
            out List<Dictionary<string, object>> targetBl,
            out string logScopePrefix)
        {
            ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, true, out targetSec, out targetWl, out targetBl, out logScopePrefix);
        }

        private static bool ResolveTargetBundleForWrite(
            string groupName,
            Dictionary<string, object> defSec,
            List<Dictionary<string, object>> defWl,
            List<Dictionary<string, object>> defBl,
            Dictionary<string, GroupPolicyRawBundle> groups,
            bool createIfMissing,
            out Dictionary<string, object> targetSec,
            out List<Dictionary<string, object>> targetWl,
            out List<Dictionary<string, object>> targetBl,
            out string logScopePrefix)
        {
            string gk = NormalizePolicyGroupKey(groupName);
            if (string.IsNullOrEmpty(gk))
            {
                targetSec = defSec;
                targetWl = defWl;
                targetBl = defBl;
                logScopePrefix = "Kebijakan Klien";
                return true;
            }
            GroupPolicyRawBundle gb;
            if (!groups.TryGetValue(gk, out gb) || gb == null)
            {
                if (!createIfMissing)
                {
                    targetSec = null;
                    targetWl = null;
                    targetBl = null;
                    logScopePrefix = "Kebijakan Grup " + gk;
                    return false;
                }
                gb = CloneGroupBundleFromDefault(defSec, defWl, defBl);
                groups[gk] = gb;
            }
            gb.UpdatedAt = DateTime.Now.ToString("dd/MM/yyyy HH:mm");
            targetSec = gb.Security;
            targetWl = gb.Whitelist;
            targetBl = gb.Blacklist;
            logScopePrefix = "Kebijakan Grup " + gk;
            return true;
        }

        public bool AddClientPolicyWhitelist(string instanceId, string matchScope, int expireMinutes)
        {
            return AddClientPolicyWhitelist(string.Empty, instanceId, matchScope, expireMinutes);
        }

        public bool AddClientPolicyWhitelist(string groupName, string instanceId, string matchScope, int expireMinutes)
        {
            if (string.IsNullOrWhiteSpace(instanceId)) return false;
            _gate.Wait();
            try
            {
                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(true);
                PnpNode chosen;
                if (!graph.TryGetValue(instanceId, out chosen)) return false;

                string hwId = ExtractBaseHardwareId(chosen.InstanceId);
                string serialTok = ExtractUsbSerialToken(chosen.InstanceId);
                string scope = (string.Equals(matchScope, "Serial", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(serialTok))
                    ? "Serial" : "Model";

                HashSet<string> extraIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                bool isStorage = string.Equals(chosen.Service, "USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(chosen.Service, "UASPStor", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(chosen.Service, "sdstor", StringComparison.OrdinalIgnoreCase) ||
                                 chosen.ClassName == "DiskDrive" || chosen.ClassName == "USBSTOR" ||
                                 Regex.IsMatch(chosen.DisplayName ?? string.Empty, @"Mass Storage|USB Drive|Flash", RegexOptions.IgnoreCase);
                if (!isStorage && HasStorageHardwareIdToken(chosen))
                {
                    isStorage = true;
                }
                string label = chosen.DisplayName;
                // V11-H4: Only store specific, safe USB Hardware/Instance IDs so Model-scope Client Policy Whitelist never poisons fleet GPO AllowDeviceIDs
                foreach (string h in chosen.HardwareIds)
                {
                    if (IsSafeSpecificUsbPolicyId(h)) extraIds.Add(h);
                }
                foreach (string cid in GetDescendants(chosen.InstanceId, graph, 4))
                {
                    if (IsSafeSpecificUsbPolicyId(cid)) extraIds.Add(cid);
                    PnpNode cn;
                    if (!graph.TryGetValue(cid, out cn)) continue;
                    if (cn.ClassName == "DiskDrive" || cn.ClassName == "USBSTOR" || cn.ClassName == "Volume" || cn.ClassName == "SCSIAdapter" ||
                        string.Equals(cn.Service, "USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(cn.Service, "UASPStor", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(cn.Service, "sdstor", StringComparison.OrdinalIgnoreCase) ||
                        HasStorageHardwareIdToken(cn))
                    {
                        isStorage = true;
                    }
                    foreach (string rawHw in cn.HardwareIds)
                    {
                        if (IsSafeSpecificUsbPolicyId(rawHw)) extraIds.Add(rawHw);
                    }
                    string ch = ExtractBaseHardwareId(cn.InstanceId);
                    if (!string.IsNullOrEmpty(ch) && IsSafeSpecificUsbPolicyId(ch)) extraIds.Add(ch);
                    if (Regex.IsMatch(label, @"Mass Storage|Composite Device|Input Device", RegexOptions.IgnoreCase) &&
                        !string.IsNullOrEmpty(cn.DisplayName) &&
                        !Regex.IsMatch(cn.DisplayName, @"Composite|Input Device|Generic Volume|consumer control|system controller", RegexOptions.IgnoreCase))
                    {
                        label = cn.DisplayName;
                    }
                }
                label = CleanHardwareName(label, 48);

                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return false;
                ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, out tSec, out tWl, out tBl, out scopeLbl);

                for (int i = tBl.Count - 1; i >= 0; i--)
                {
                    if (DoesUsbPolicyEntryMatchTarget(tBl[i], chosen.InstanceId, hwId, serialTok, scope))
                    {
                        tBl.RemoveAt(i);
                    }
                }
                for (int i = tWl.Count - 1; i >= 0; i--)
                {
                    string exSc = GetStr(tWl[i], "MatchScope", "Model");
                    if (string.Equals(exSc, scope, StringComparison.OrdinalIgnoreCase) &&
                        DoesUsbPolicyEntryMatchTarget(tWl[i], chosen.InstanceId, hwId, serialTok, scope))
                    {
                        tWl.RemoveAt(i);
                    }
                }

                Dictionary<string, object> entry = new Dictionary<string, object>();
                entry["FriendlyName"] = label;
                entry["Class"] = chosen.ClassName;
                entry["IsStorage"] = isStorage;
                entry["HardwareId"] = hwId;
                entry["InstanceId"] = chosen.InstanceId;
                entry["SerialNumber"] = serialTok;
                entry["MatchScope"] = scope;
                entry["ExpiresAtTicks"] = (expireMinutes > 0 ? DateTime.UtcNow.AddMinutes(expireMinutes).Ticks : 0L).ToString();
                entry["ExtraHardwareIds"] = new List<string>(extraIds);
                entry["AddedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                tWl.Add(entry);

                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                WriteLog("CLIENT_POL", string.Format("{0}: Whitelist ditambah ({1})", scopeLbl, label));
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool RemoveClientPolicyWhitelist(string instanceId)
        {
            return RemoveClientPolicyWhitelist(string.Empty, instanceId);
        }

        public bool RemoveClientPolicyWhitelist(string groupName, string instanceId)
        {
            if (string.IsNullOrWhiteSpace(instanceId)) return false;
            _gate.Wait();
            try
            {
                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return false;
                if (!ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, false, out tSec, out tWl, out tBl, out scopeLbl)) return false;
                int before = tWl.Count;
                string removedNm = string.Empty;
                for (int i = tWl.Count - 1; i >= 0; i--)
                {
                    if (string.Equals(GetStr(tWl[i], "InstanceId", ""), instanceId, StringComparison.OrdinalIgnoreCase))
                    {
                        removedNm = GetStr(tWl[i], "FriendlyName", instanceId);
                        tWl.RemoveAt(i);
                    }
                }
                if (tWl.Count == before) return false;
                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                WriteLog("CLIENT_POL", scopeLbl + ": Whitelist dihapus (" + removedNm + ")");
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool AddClientPolicyBlacklist(string instanceId, string matchScope, string reason)
        {
            return AddClientPolicyBlacklist(string.Empty, instanceId, matchScope, reason);
        }

        // V17-M6: True subsumption check — returns true ONLY if some entry in newBl still covers EVERY device covered by oldE
        // (e.g., narrowing Model -> Serial returns false so un-blacklisted sibling drives are re-enabled!)
        internal static bool IsBlacklistEntryStillSubsumedByList(Dictionary<string, object> oldE, List<Dictionary<string, object>> newBl)
        {
            if (oldE == null || newBl == null || newBl.Count == 0) return false;
            string oHw = GetStr(oldE, "HardwareId", "");
            string oSc = GetStr(oldE, "MatchScope", "Model");
            for (int ni = 0; ni < newBl.Count; ni++)
            {
                Dictionary<string, object> ne = newBl[ni];
                if (ne == null) continue;
                string nInst = GetStr(ne, "InstanceId", "");
                string nHw = GetStr(ne, "HardwareId", "");
                string nSer = GetStr(ne, "SerialNumber", "");
                string nSc = GetStr(ne, "MatchScope", "Model");
                if (string.Equals(oSc, "Model", StringComparison.OrdinalIgnoreCase))
                {
                    if (string.Equals(nSc, "Model", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrEmpty(oHw) && string.Equals(oHw, nHw, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                else
                {
                    if (DoesUsbPolicyEntryMatchTarget(oldE, nInst, nHw, nSer, nSc))
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        internal static bool DoesUsbPolicyEntryMatchTarget(Dictionary<string, object> item, string targetInstId, string targetHwId, string targetSerial, string targetScope)
        {
            if (item == null) return false;
            // V18-H4: A narrow Serial-scope target must NEVER match/evict an explicit Model-scope policy entry!
            string rawItemScope = GetStr(item, "MatchScope", "");
            if (!string.Equals(targetScope, "Model", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(rawItemScope, "Model", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            string iInst = GetStr(item, "InstanceId", "");
            if (!string.IsNullOrEmpty(targetInstId) && !string.IsNullOrEmpty(iInst) &&
                string.Equals(iInst, targetInstId, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            string iHw = GetStr(item, "HardwareId", "");
            string iSer = GetStr(item, "SerialNumber", "");
            if (!string.IsNullOrEmpty(targetHwId) && !string.IsNullOrEmpty(iHw) &&
                string.Equals(iHw, targetHwId, StringComparison.OrdinalIgnoreCase))
            {
                if (string.Equals(targetScope, "Model", StringComparison.OrdinalIgnoreCase)) return true;
                if (!string.IsNullOrEmpty(targetSerial) && !string.IsNullOrEmpty(iSer) &&
                    string.Equals(iSer, targetSerial, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            return false;
        }

        public bool AddClientPolicyBlacklist(string groupName, string instanceId, string matchScope, string reason)
        {
            if (string.IsNullOrWhiteSpace(instanceId)) return false;
            _gate.Wait();
            try
            {
                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(false);
                PnpNode chosen;
                if (!graph.TryGetValue(instanceId, out chosen)) return false;

                string hwId = ExtractBaseHardwareId(chosen.InstanceId);
                string serialTok = ExtractUsbSerialToken(chosen.InstanceId);
                string scope = (string.Equals(matchScope, "Serial", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(serialTok))
                    ? "Serial" : "Model";
                string label = CleanHardwareName(chosen.DisplayName, 48);

                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return false;
                ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, out tSec, out tWl, out tBl, out scopeLbl);

                for (int i = tWl.Count - 1; i >= 0; i--)
                {
                    if (DoesUsbPolicyEntryMatchTarget(tWl[i], chosen.InstanceId, hwId, serialTok, scope))
                        tWl.RemoveAt(i);
                }
                for (int i = tBl.Count - 1; i >= 0; i--)
                {
                    string exSc = GetStr(tBl[i], "MatchScope", "Model");
                    if (string.Equals(exSc, scope, StringComparison.OrdinalIgnoreCase) &&
                        DoesUsbPolicyEntryMatchTarget(tBl[i], chosen.InstanceId, hwId, serialTok, scope))
                    {
                        tBl.RemoveAt(i);
                    }
                }

                List<string> blExtrasPriority = new List<string>();
                List<string> blExtrasOther = new List<string>();
                HashSet<string> blExtraSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                Action<string> addBlExtra = delegate(string candidate)
                {
                    if (string.IsNullOrWhiteSpace(candidate)) return;
                    string cs = candidate.Trim();
                    if (!IsSafeSpecificUsbPolicyId(cs) || !blExtraSeen.Add(cs)) return;
                    if (cs.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase) ||
                        cs.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase))
                        blExtrasPriority.Add(cs);
                    else
                        blExtrasOther.Add(cs);
                };
                foreach (string h in chosen.HardwareIds) addBlExtra(h);
                foreach (string cid in GetDescendants(chosen.InstanceId, graph, 4))
                {
                    addBlExtra(cid);
                    string cidBase = ExtractBaseHardwareId(cid);
                    if (!string.IsNullOrEmpty(cidBase)) addBlExtra(cidBase);
                    PnpNode cn;
                    if (graph.TryGetValue(cid, out cn))
                    {
                        foreach (string ch in cn.HardwareIds) addBlExtra(ch);
                    }
                }
                List<string> blExtras = new List<string>();
                for (int ei = 0; ei < blExtrasPriority.Count && blExtras.Count < 8; ei++) blExtras.Add(blExtrasPriority[ei]);
                for (int ei = 0; ei < blExtrasOther.Count && blExtras.Count < 8; ei++) blExtras.Add(blExtrasOther[ei]);

                Dictionary<string, object> entry = new Dictionary<string, object>();
                entry["FriendlyName"] = label;
                entry["HardwareId"] = hwId;
                entry["InstanceId"] = chosen.InstanceId;
                entry["SerialNumber"] = serialTok;
                entry["MatchScope"] = scope;
                if (blExtras.Count > 0) entry["ExtraHardwareIds"] = blExtras;
                entry["AddedAt"] = DateTime.Now.ToString("dd/MM/yyyy HH:mm");
                entry["Reason"] = string.IsNullOrWhiteSpace(reason) ? "Kebijakan Blacklist Klien" : reason.Trim();
                tBl.Add(entry);

                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                WriteLog("CLIENT_POL", scopeLbl + ": Blacklist ditambah (" + label + ")");
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool RemoveClientPolicyBlacklist(string idOrHw)
        {
            return RemoveClientPolicyBlacklist(string.Empty, idOrHw);
        }

        public bool RemoveClientPolicyBlacklist(string groupName, string idOrHw)
        {
            if (string.IsNullOrWhiteSpace(idOrHw)) return false;
            _gate.Wait();
            try
            {
                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return false;
                if (!ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, false, out tSec, out tWl, out tBl, out scopeLbl)) return false;
                int targetIdx = -1;
                for (int i = 0; i < tBl.Count; i++)
                {
                    string inst = GetStr(tBl[i], "InstanceId", "");
                    if (!string.IsNullOrEmpty(inst) && string.Equals(inst, idOrHw, StringComparison.OrdinalIgnoreCase))
                    {
                        targetIdx = i;
                        break;
                    }
                }
                if (targetIdx < 0)
                {
                    for (int i = 0; i < tBl.Count; i++)
                    {
                        string hw = GetStr(tBl[i], "HardwareId", "");
                        string sc = GetStr(tBl[i], "MatchScope", "Model");
                        if (string.Equals(hw, idOrHw, StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(sc, "Model", StringComparison.OrdinalIgnoreCase))
                        {
                            targetIdx = i;
                            break;
                        }
                    }
                }
                if (targetIdx < 0)
                {
                    for (int i = 0; i < tBl.Count; i++)
                    {
                        string hw = GetStr(tBl[i], "HardwareId", "");
                        if (string.Equals(hw, idOrHw, StringComparison.OrdinalIgnoreCase))
                        {
                            targetIdx = i;
                            break;
                        }
                    }
                }
                if (targetIdx < 0) return false;
                string removedNm = GetStr(tBl[targetIdx], "FriendlyName", idOrHw);
                tBl.RemoveAt(targetIdx);
                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                WriteLog("CLIENT_POL", scopeLbl + ": Blacklist dicabut (" + removedNm + ")");
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool AddClientPolicyBlacklistFromMetadata(string name, string hardwareId, string serialNumber, string instanceId, string matchScope, string reason)
        {
            return AddClientPolicyBlacklistFromMetadata(string.Empty, name, hardwareId, serialNumber, instanceId, matchScope, reason);
        }

        public bool AddClientPolicyBlacklistFromMetadata(string groupName, string name, string hardwareId, string serialNumber, string instanceId, string matchScope, string reason)
        {
            if (string.IsNullOrWhiteSpace(hardwareId) && string.IsNullOrWhiteSpace(instanceId)) return false;
            _gate.Wait();
            try
            {
                string hw = (hardwareId ?? string.Empty).Trim();
                string sn = (serialNumber ?? string.Empty).Trim();
                string inst = string.IsNullOrWhiteSpace(instanceId) ? (string.IsNullOrEmpty(sn) ? hw : (hw + "\\" + sn)) : instanceId.Trim();
                if ((!string.IsNullOrEmpty(hw) && !IsSafeSpecificUsbPolicyId(hw)) ||
                    (!string.IsNullOrEmpty(inst) && !IsSafeSpecificUsbPolicyId(inst)))
                {
                    return false;
                }
                string scope = (string.Equals(matchScope, "Serial", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(sn)) ? "Serial" : "Model";
                string label = string.IsNullOrWhiteSpace(name) ? hw : CleanHardwareName(name, 48);

                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return false;
                ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, out tSec, out tWl, out tBl, out scopeLbl);

                for (int i = tWl.Count - 1; i >= 0; i--)
                {
                    if (DoesUsbPolicyEntryMatchTarget(tWl[i], inst, hw, sn, scope)) tWl.RemoveAt(i);
                }
                for (int i = tBl.Count - 1; i >= 0; i--)
                {
                    string exSc = GetStr(tBl[i], "MatchScope", "Model");
                    if (string.Equals(exSc, scope, StringComparison.OrdinalIgnoreCase) &&
                        DoesUsbPolicyEntryMatchTarget(tBl[i], inst, hw, sn, scope))
                    {
                        tBl.RemoveAt(i);
                    }
                }

                Dictionary<string, object> entry = new Dictionary<string, object>();
                entry["FriendlyName"] = label;
                entry["HardwareId"] = hw;
                entry["InstanceId"] = inst;
                entry["SerialNumber"] = sn;
                entry["MatchScope"] = scope;
                entry["AddedAt"] = DateTime.Now.ToString("dd/MM/yyyy HH:mm");
                entry["Reason"] = string.IsNullOrWhiteSpace(reason) ? "Kebijakan Blacklist Klien" : reason.Trim();
                tBl.Add(entry);

                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                WriteLog("CLIENT_POL", scopeLbl + ": Blacklist ditambah (" + label + ")");
                return true;
            }
            finally { _gate.Release(); }
        }

        public void SaveClientPolicySchedule(bool enabled, string daysCsv, string startHm, string endHm, string insideMode, string outsideMode)
        {
            SaveClientPolicySchedule(string.Empty, enabled, daysCsv, startHm, endHm, insideMode, outsideMode, true);
        }

        public void SaveClientPolicySchedule(string groupName, bool enabled, string daysCsv, string startHm, string endHm, string insideMode, string outsideMode)
        {
            SaveClientPolicySchedule(groupName, enabled, daysCsv, startHm, endHm, insideMode, outsideMode, true);
        }

        public void SaveClientPolicyDefaultMode(string defaultMode)
        {
            SaveClientPolicyDefaultMode(string.Empty, defaultMode, true);
        }

        public void SaveClientPolicyDefaultMode(string groupName, string defaultMode)
        {
            SaveClientPolicyDefaultMode(groupName, defaultMode, true);
        }

        public void SaveClientPolicyDefaultMode(string groupName, string defaultMode, bool createGroupIfMissing)
        {
            string normMode = NormalizeClientDefaultMode(defaultMode);
            _gate.Wait();
            try
            {
                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return;
                if (!ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, createGroupIfMissing, out tSec, out tWl, out tBl, out scopeLbl)) return;
                if (normMode == "Full" || normMode == "Safe" || normMode == "ReadOnly" || normMode == "Open")
                {
                    string s1, s2, s3, s4, s5, s6;
                    ResolveClientDefaultModulesForPreset(normMode, out s1, out s2, out s3, out s4, out s5, out s6);
                    tSec["ClientDefaultStorage"] = s1;
                    tSec["ClientDefaultMtp"] = s2;
                    tSec["ClientDefaultTether"] = s3;
                    tSec["ClientDefaultWifiBt"] = s4;
                    tSec["ClientDefaultCdRom"] = s5;
                    tSec["ClientDefaultPortNew"] = s6;
                }
                else if (normMode == "Custom")
                {
                    string s1, s2, s3, s4, s5, s6;
                    ReadClientDefaultModulesFromSec(tSec, out s1, out s2, out s3, out s4, out s5, out s6);
                    normMode = DeriveClientDefaultModeFromModules(s1, s2, s3, s4, s5, s6);
                }
                tSec["ClientDefaultMode"] = normMode;
                NormalizeClientDefaultModuleKeysInSec(tSec);
                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                WriteLog("CLIENT_POL", string.Format("{0}: Mode bawaan klien = {1}",
                    scopeLbl, string.IsNullOrEmpty(normMode) ? "Tidak Diatur" : FormatModeDisplayName(normMode)));
            }
            finally { _gate.Release(); }
        }

        public void SaveClientPolicyDefaultModule(string groupName, string module, string targetState, bool createGroupIfMissing)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return;
                if (!ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, createGroupIfMissing, out tSec, out tWl, out tBl, out scopeLbl)) return;

                string s1, s2, s3, s4, s5, s6;
                ReadClientDefaultModulesFromSec(tSec, out s1, out s2, out s3, out s4, out s5, out s6);
                if (module == "Storage") s1 = NormalizeModuleTriState(targetState);
                else if (module == "Mtp") s2 = NormalizeModuleBiState(targetState);
                else if (module == "Tether") s3 = NormalizeModuleBiState(targetState);
                else if (module == "WifiBt") s4 = NormalizeModuleBiState(targetState);
                else if (module == "CdRom") s5 = NormalizeModuleBiState(targetState);
                else if (module == "PortNew") s6 = NormalizeModuleBiState(targetState);
                else return;

                string derived = DeriveClientDefaultModeFromModules(s1, s2, s3, s4, s5, s6);
                tSec["ClientDefaultStorage"] = s1;
                tSec["ClientDefaultMtp"] = s2;
                tSec["ClientDefaultTether"] = s3;
                tSec["ClientDefaultWifiBt"] = s4;
                tSec["ClientDefaultCdRom"] = s5;
                tSec["ClientDefaultPortNew"] = s6;
                tSec["ClientDefaultMode"] = derived;

                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                WriteLog("CLIENT_POL", string.Format("{0}: Saklar {1} = {2} (Mode={3})", scopeLbl, module, targetState, FormatModeDisplayName(derived)));
            }
            finally { _gate.Release(); }
        }

        public void SaveClientPolicySchedule(string groupName, bool enabled, string daysCsv, string startHm, string endHm, string insideMode, string outsideMode, bool createGroupIfMissing)
        {
            int sMin, eMin;
            if (!TryParseHmMinutes(startHm, out sMin) || !TryParseHmMinutes(endHm, out eMin))
            {
                throw new ArgumentException("Format jam tidak valid. Gunakan format 24 jam HH:mm (contoh: 08:00).");
            }
            if (enabled && sMin == eMin) throw new ArgumentException("Jam mulai dan jam selesai tidak boleh sama.");
            string normDays = (daysCsv ?? string.Empty).Trim();
            if (enabled && string.IsNullOrEmpty(normDays)) throw new ArgumentException("Pilih minimal satu hari aktif.");

            _gate.Wait();
            try
            {
                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return;
                if (!ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, createGroupIfMissing, out tSec, out tWl, out tBl, out scopeLbl)) return;
                tSec["ScheduleEnabled"] = enabled;
                tSec["ScheduleDays"] = normDays;
                tSec["ScheduleStart"] = string.Format("{0:00}:{1:00}", sMin / 60, sMin % 60);
                tSec["ScheduleEnd"] = string.Format("{0:00}:{1:00}", eMin / 60, eMin % 60);
                tSec["ScheduleInsideMode"] = insideMode;
                tSec["ScheduleOutsideMode"] = outsideMode;
                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                WriteLog("CLIENT_POL", enabled
                    ? string.Format("{0}: Jadwal aktif ({1}-{2})", scopeLbl, tSec["ScheduleStart"], tSec["ScheduleEnd"])
                    : (scopeLbl + ": Jadwal dinonaktifkan"));
            }
            finally { _gate.Release(); }
        }

        public void SaveClientPolicyIdleLock(bool enabled, int idleMinutes, string targetMode)
        {
            SaveClientPolicyIdleLock(string.Empty, enabled, idleMinutes, targetMode, true);
        }

        public void SaveClientPolicyIdleLock(string groupName, bool enabled, int idleMinutes, string targetMode)
        {
            SaveClientPolicyIdleLock(groupName, enabled, idleMinutes, targetMode, true);
        }

        public void SaveClientPolicyIdleLock(string groupName, bool enabled, int idleMinutes, string targetMode, bool createGroupIfMissing)
        {
            int mins = idleMinutes < 0 ? 0 : (idleMinutes > 120 ? 120 : idleMinutes);
            string mode = (targetMode == "Full" || targetMode == "Safe" || targetMode == "ReadOnly") ? targetMode : "Full";
            _gate.Wait();
            try
            {
                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return;
                if (!ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, createGroupIfMissing, out tSec, out tWl, out tBl, out scopeLbl)) return;
                tSec["IdleLockEnabled"] = enabled;
                tSec["IdleLockMinutes"] = mins;
                tSec["IdleLockTargetMode"] = mode;
                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                WriteLog("CLIENT_POL", enabled
                    ? string.Format("{0}: Auto-Lock aktif ({1}, target {2})", scopeLbl, mins == 0 ? "Win+L saja" : (mins + "m diam + Win+L"), mode)
                    : (scopeLbl + ": Auto-Lock dinonaktifkan"));
            }
            finally { _gate.Release(); }
        }

        public void SaveClientPolicyPowerSchedule(bool enabled, string action, string daysCsv, string timeHm, int warnSeconds)
        {
            SaveClientPolicyPowerSchedule(string.Empty, enabled, action, daysCsv, timeHm, warnSeconds, string.Empty, true);
        }

        public void SaveClientPolicyPowerSchedule(bool enabled, string action, string daysCsv, string timeHm, int warnSeconds, string message)
        {
            SaveClientPolicyPowerSchedule(string.Empty, enabled, action, daysCsv, timeHm, warnSeconds, message, true);
        }

        public void SaveClientPolicyPowerSchedule(string groupName, bool enabled, string action, string daysCsv, string timeHm, int warnSeconds, string message)
        {
            SaveClientPolicyPowerSchedule(groupName, enabled, action, daysCsv, timeHm, warnSeconds, message, true);
        }

        public void SaveClientPolicyPowerSchedule(string groupName, bool enabled, string action, string daysCsv, string timeHm, int warnSeconds, string message, bool createGroupIfMissing)
        {
            int tMin;
            if (!TryParseHmMinutes(timeHm, out tMin))
            {
                throw new ArgumentException("Format jam tidak valid. Gunakan format 24 jam HH:mm (contoh: 17:30).");
            }
            string normDays = (daysCsv ?? string.Empty).Trim();
            if (enabled && string.IsNullOrEmpty(normDays))
            {
                throw new ArgumentException("Pilih minimal satu hari aktif untuk jadwal daya klien.");
            }
            string normAct = NormalizePowerScheduleAction(action);
            int normWarn = NormalizePowerWarnSeconds(warnSeconds);
            string fmtTime = string.Format("{0:00}:{1:00}", tMin / 60, tMin % 60);
            string normMsg = NormalizePowerMessage(message);

            _gate.Wait();
            try
            {
                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return;
                if (!ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, createGroupIfMissing, out tSec, out tWl, out tBl, out scopeLbl)) return;
                tSec["PowerScheduleEnabled"] = enabled;
                tSec["PowerScheduleAction"] = normAct;
                tSec["PowerScheduleDays"] = normDays;
                tSec["PowerScheduleTime"] = fmtTime;
                tSec["PowerScheduleWarnSeconds"] = normWarn;
                tSec["PowerScheduleMessage"] = normMsg;
                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                string cpActLbl = normAct == "Restart" ? "Restart PC" : (normAct == "Sleep" ? "Tidur (Sleep)" : "Matikan PC");
                WriteLog("CLIENT_POL", enabled
                    ? string.Format("{0}: Jadwal Daya aktif ({1} pukul {2}, jeda {3} dtk)", scopeLbl, cpActLbl, fmtTime, normWarn)
                    : (scopeLbl + ": Jadwal Daya dinonaktifkan"));
            }
            finally { _gate.Release(); }
        }

        public void SaveClientPolicyMsgSchedule(bool enabled, string daysCsv, string timesCsv, string messageText)
        {
            SaveClientPolicyMsgSchedule(string.Empty, enabled, daysCsv, timesCsv, messageText, true);
        }

        public void SaveClientPolicyMsgSchedule(string groupName, bool enabled, string daysCsv, string timesCsv, string messageText)
        {
            SaveClientPolicyMsgSchedule(groupName, enabled, daysCsv, timesCsv, messageText, true);
        }

        public void SaveClientPolicyMsgSchedule(string groupName, bool enabled, string daysCsv, string timesCsv, string messageText, bool createGroupIfMissing)
        {
            string fmtTimes;
            if (!TryNormalizeMsgScheduleTimesCsv(timesCsv, out fmtTimes))
            {
                throw new ArgumentException("Format jam tidak valid. Gunakan format 24 jam HH:mm, pisahkan koma jika lebih dari satu (maks 6 jam).");
            }
            string normDays = (daysCsv ?? string.Empty).Trim();
            if (enabled && string.IsNullOrEmpty(normDays))
            {
                throw new ArgumentException("Pilih minimal satu hari aktif untuk jadwal pesan klien.");
            }
            string normMsg = NormalizeBroadcastMessage(messageText);
            if (enabled && normMsg.Length == 0)
            {
                throw new ArgumentException("Isi pesan layar wajib diisi saat jadwal pesan klien diaktifkan.");
            }

            _gate.Wait();
            try
            {
                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return;
                if (!ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, createGroupIfMissing, out tSec, out tWl, out tBl, out scopeLbl)) return;
                tSec["MsgScheduleEnabled"] = enabled;
                tSec["MsgScheduleDays"] = normDays;
                tSec["MsgScheduleTime"] = fmtTimes;
                tSec["MsgScheduleText"] = normMsg;
                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                WriteLog("CLIENT_POL", enabled
                    ? string.Format("{0}: Jadwal Pesan Layar aktif pukul {1}", scopeLbl, fmtTimes)
                    : (scopeLbl + ": Jadwal Pesan Layar dinonaktifkan"));
            }
            finally { _gate.Release(); }
        }

        public void SaveClientPolicyWakeSchedule(bool enabled, string daysCsv, string timeHm)
        {
            SaveClientPolicyWakeSchedule(string.Empty, enabled, daysCsv, timeHm, true);
        }

        public void SaveClientPolicyWakeSchedule(string groupName, bool enabled, string daysCsv, string timeHm)
        {
            SaveClientPolicyWakeSchedule(groupName, enabled, daysCsv, timeHm, true);
        }

        public void SaveClientPolicyWakeSchedule(string groupName, bool enabled, string daysCsv, string timeHm, bool createGroupIfMissing)
        {
            int tMin;
            if (!TryParseHmMinutes(timeHm, out tMin))
            {
                throw new ArgumentException("Format jam tidak valid. Gunakan format 24 jam HH:mm (contoh: 07:30).");
            }
            string normDays = (daysCsv ?? string.Empty).Trim();
            if (enabled && string.IsNullOrEmpty(normDays))
            {
                throw new ArgumentException("Pilih minimal satu hari aktif untuk jadwal hidupkan PC.");
            }
            string fmtTime = string.Format("{0:00}:{1:00}", tMin / 60, tMin % 60);

            _gate.Wait();
            try
            {
                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return;
                if (!ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, createGroupIfMissing, out tSec, out tWl, out tBl, out scopeLbl)) return;
                tSec["WakeScheduleEnabled"] = enabled;
                tSec["WakeScheduleDays"] = normDays;
                tSec["WakeScheduleTime"] = fmtTime;
                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                WriteLog("CLIENT_POL", enabled
                    ? string.Format("{0}: Jadwal Hidupkan PC (WoL) aktif pukul {1}", scopeLbl, fmtTime)
                    : (scopeLbl + ": Jadwal Hidupkan PC (WoL) dimatikan"));
            }
            finally { _gate.Release(); }
        }

        public void SetClientPolicyBoolFlag(string key, bool val, string logLabel)
        {
            SetClientPolicyBoolFlag(string.Empty, key, val, logLabel, true);
        }

        public void SetClientPolicyBoolFlag(string groupName, string key, bool val, string logLabel)
        {
            SetClientPolicyBoolFlag(groupName, key, val, logLabel, true);
        }

        public void SetClientPolicyBoolFlag(string groupName, string key, bool val, string logLabel, bool createGroupIfMissing)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> defSec, tSec;
                List<Dictionary<string, object>> defWl, defBl, tWl, tBl;
                string upd, scopeLbl;
                Dictionary<string, GroupPolicyRawBundle> groups;
                bool loadFailed;
                LoadClientPolicyBundleWithGroupsInternal(out defSec, out defWl, out defBl, out upd, out groups, out loadFailed);
                if (loadFailed) return;
                if (GlobalOnlyPolicyKeys.Contains(key))
                {
                    defSec[key] = val;
                    scopeLbl = "Kebijakan Klien";
                }
                else
                {
                    if (!ResolveTargetBundleForWrite(groupName, defSec, defWl, defBl, groups, createGroupIfMissing, out tSec, out tWl, out tBl, out scopeLbl)) return;
                    tSec[key] = val;
                }
                SaveClientPolicyBundleWithGroupsInternal(defSec, defWl, defBl, groups, true);
                if (GlobalOnlyPolicyKeys.Contains(key))
                {
                    SyncClientPolicyAccessToLocalInternal(defSec);
                }
                WriteLog("CLIENT_POL", string.Format("{0}: {1} -> {2}", scopeLbl, logLabel, val ? "AKTIF" : "MATI"));
            }
            finally { _gate.Release(); }
        }

        public void CopyLocalConfigToClientPolicy()
        {
            _gate.Wait();
            try
            {
                bool locErr;
                Dictionary<string, object> localCfg = LoadSecurityConfig(out locErr);
                if (locErr) throw new InvalidOperationException("Gagal membaca konfigurasi lokal.");
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                Dictionary<string, GroupPolicyRawBundle> dummyG9;
                bool lf9;
                LoadClientPolicyBundleWithGroupsInternal(out sec, out wl, out bl, out upd, out dummyG9, out lf9);
                if (lf9) throw new InvalidOperationException("File kebijakan klien sedang rusak/tidak dapat dibaca.");

                string keepOtpSecret = GetStr(sec, "OtpSecret", "");
                bool hasLocalDefaultMode = !string.IsNullOrEmpty(NormalizeClientDefaultMode(GetStr(localCfg, "ClientDefaultMode", "")));
                for (int i = 0; i < SharedPolicySecurityKeys.Length; i++)
                {
                    string k = SharedPolicySecurityKeys[i];
                    if (k == "WakeScheduleEnabled" || k == "WakeScheduleDays" || k == "WakeScheduleTime") continue;
                    if (!hasLocalDefaultMode &&
                        (k == "ClientDefaultMode" || k == "ClientDefaultStorage" || k == "ClientDefaultMtp" ||
                         k == "ClientDefaultTether" || k == "ClientDefaultWifiBt" || k == "ClientDefaultCdRom" ||
                         k == "ClientDefaultPortNew"))
                    {
                        continue;
                    }
                    if (localCfg.ContainsKey(k) && localCfg[k] != null)
                    {
                        sec[k] = localCfg[k];
                    }
                }
                if (string.IsNullOrEmpty(GetStr(sec, "OtpSecret", "")))
                {
                    sec["OtpSecret"] = !string.IsNullOrEmpty(keepOtpSecret)
                        ? keepOtpSecret
                        : (GenerateRandomRecoveryCode().Replace("-", "") + GenerateRandomRecoveryCode().Replace("-", ""));
                }

                SaveClientPolicyBundleInternal(sec, LoadWhitelistRaw(), LoadBlacklistRaw(), true);
                WriteLog("CLIENT_POL", "Kebijakan Klien disalin dari pengaturan lokal PC Server");
            }
            finally { _gate.Release(); }
        }

        public void SeedClientPolicyTestStateForTest(bool masterKeyEnabled, bool hasSerialStorageWl)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> sec;
                List<Dictionary<string, object>> wl, bl;
                string upd;
                LoadClientPolicyBundleInternal(out sec, out wl, out bl, out upd);
                sec["MasterKeyEnabled"] = masterKeyEnabled;
                List<MasterKeyItem> seedMks = new List<MasterKeyItem>();
                if (masterKeyEnabled)
                {
                    seedMks.Add(new MasterKeyItem
                    {
                        Name = "Admin USB Test",
                        HardwareId = "USB\\VID_0781&PID_5581",
                        Serial = "MKTEST999",
                        InstanceId = "USBSTOR\\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\\MKTEST999&0"
                    });
                }
                WriteMasterKeysToSec(sec, seedMks);
                wl = new List<Dictionary<string, object>>();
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
                SaveClientPolicyBundleInternal(sec, wl, bl, true);
            }
            finally { _gate.Release(); }
        }

        public void BuildHubSharedPolicySnapshot(string secretKey, out string hashOut, out string encryptedPayloadOut)
        {
            BuildHubSharedPolicySnapshotForGroup(secretKey, string.Empty, out hashOut, out encryptedPayloadOut);
        }

        public void BuildHubSharedPolicySnapshotForGroup(string secretKey, string groupName, out string hashOut, out string encryptedPayloadOut)
        {
            Dictionary<string, object> cpSec;
            List<Dictionary<string, object>> cpWl, cpBl;
            string upd;
            Dictionary<string, GroupPolicyRawBundle> groups;
            bool loadFailedSnap;
            LoadClientPolicyBundleWithGroupsInternal(out cpSec, out cpWl, out cpBl, out upd, out groups, out loadFailedSnap, false);

            string gk = NormalizePolicyGroupKey(groupName);
            GroupPolicyRawBundle gb;
            string canonicalJson;
            if (!string.IsNullOrEmpty(gk) && groups.TryGetValue(gk, out gb) && gb != null)
            {
                Dictionary<string, object> mergedSec = SanitizeGroupSecurityDict(gb.Security, cpSec);
                hashOut = ComputeClientPolicyHashInternal(mergedSec, gb.Whitelist, gb.Blacklist, out canonicalJson);
            }
            else
            {
                hashOut = ComputeClientPolicyHashInternal(cpSec, cpWl, cpBl, out canonicalJson);
            }
            encryptedPayloadOut = FleetCrypto.EncryptHubPolicyPayload(secretKey, canonicalJson);
        }

        private void PushAllPolicySnapshotsToHub(FleetHubServer hub, string secretKey)
        {
            if (hub == null || string.IsNullOrEmpty(secretKey)) return;
            Dictionary<string, object> cpSec;
            List<Dictionary<string, object>> cpWl, cpBl;
            string upd;
            Dictionary<string, GroupPolicyRawBundle> groups;
            bool loadFailed;
            LoadClientPolicyBundleWithGroupsInternal(out cpSec, out cpWl, out cpBl, out upd, out groups, out loadFailed, false);
            if (loadFailed)
            {
                WriteLog("WARN", "Sinkronisasi kebijakan ke Hub ditunda karena client_policy.json gagal dibaca.");
                return;
            }

            string defCanonical;
            string defHash = ComputeClientPolicyHashInternal(cpSec, cpWl, cpBl, out defCanonical);
            string defEnc = FleetCrypto.EncryptHubPolicyPayload(secretKey, defCanonical);

            Dictionary<string, string> grpHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> grpEncs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (KeyValuePair<string, GroupPolicyRawBundle> kv in groups)
            {
                Dictionary<string, object> mergedSec = SanitizeGroupSecurityDict(kv.Value.Security, cpSec);
                string gCanonical;
                string gHash = ComputeClientPolicyHashInternal(mergedSec, kv.Value.Whitelist, kv.Value.Blacklist, out gCanonical);
                string gEnc = FleetCrypto.EncryptHubPolicyPayload(secretKey, gCanonical);
                grpHashes[kv.Key] = gHash;
                grpEncs[kv.Key] = gEnc;
            }
            hub.SetPolicySnapshots(defHash, defEnc, grpHashes, grpEncs);
        }

        private void RefreshHubSharedPolicySnapshotIfActive()
        {
            FleetHubServer hub = null;
            lock (_fleetLock)
            {
                if (_fleetHub != null && _fleetHub.IsRunning) hub = _fleetHub;
            }
            if (hub == null) return;
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                string key = GetStr(cfg, "FleetSecretKey", "").Trim();
                if (string.IsNullOrEmpty(key)) return;
                PushAllPolicySnapshotsToHub(hub, key);
            }
            catch { }
        }

        public bool ApplyHubSharedPolicyPayload(string secretKey, string expectedHash, string encryptedPayload, out bool appliedNew)
        {
            appliedNew = false;
            if (_uninstalled) return false;
            if (string.IsNullOrWhiteSpace(secretKey) || string.IsNullOrWhiteSpace(encryptedPayload)) return false;

            string plainJson;
            try
            {
                plainJson = FleetCrypto.DecryptHubPolicyPayload(secretKey, encryptedPayload);
            }
            catch { return false; }
            if (string.IsNullOrWhiteSpace(plainJson)) return false;

            string computedHash = FleetCrypto.ComputeSha256Hex(Encoding.UTF8.GetBytes(plainJson)).Substring(0, 16).ToUpperInvariant();
            if (!string.IsNullOrEmpty(expectedHash) && !string.Equals(computedHash, expectedHash.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            Dictionary<string, object> bundle = null;
            try { bundle = _json.Deserialize<Dictionary<string, object>>(plainJson); } catch { }
            if (bundle == null || GetStr(bundle, "Format", "") != "DaysprojectUSBLockHubPolicy_v1") return false;

            bool lockReg = false, lockDev = false, lockTask = false, lockTerm = false, lockDp = false, shieldOn = false;
            bool needMasterKeyRelock = false;
            string mkRelockMode = "Safe";
            bool mkRelockFromSched = false;

            _gate.Wait();
            try
            {
                if (_uninstalled || _disposed) return false;
                bool cfgReadErr;
                Dictionary<string, object> cfg = LoadSecurityConfig(out cfgReadErr);
                if (cfgReadErr) return false;
                string prevHash = GetStr(cfg, "HubPolicyAppliedHash", "");
                // V9-H9: Track initial ClientDefaultMode application persistently so re-importing .usblock on an already-enrolled Agent never triggers firstPolicySync!
                bool firstPolicySync = !GetBool(cfg, "HubInitialDefaultModeApplied", false) && string.IsNullOrEmpty(prevHash);
                if (string.Equals(prevHash, computedHash, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                bool wasSchedEnabled = GetBool(cfg, "ScheduleEnabled", false);
                string prevDefSig = ComputeResolvedClientDefaultSignature(cfg);
                bool defaultModeChanged = false;
                Dictionary<string, object> sharedSec = bundle.ContainsKey("Security") ? (bundle["Security"] as Dictionary<string, object>) : null;
                if (sharedSec != null)
                {
                    bool schedChanged = false;
                    bool pinChanged = false;
                    bool masterKeyChanged = false;
                    for (int i = 0; i < SharedPolicySecurityKeys.Length; i++)
                    {
                        string k = SharedPolicySecurityKeys[i];
                        if (sharedSec.ContainsKey(k) && sharedSec[k] != null)
                        {
                            string oldVal = (k == "MasterKeys")
                                ? (cfg.ContainsKey(k) && cfg[k] != null ? _json.Serialize(cfg[k]) : "[]")
                                : (cfg.ContainsKey(k) && cfg[k] != null ? Convert.ToString(cfg[k]) : string.Empty);
                            string newVal = (k == "MasterKeys")
                                ? _json.Serialize(sharedSec[k])
                                : (Convert.ToString(sharedSec[k]) ?? string.Empty);
                            if (!string.Equals(oldVal, newVal, StringComparison.Ordinal))
                            {
                                if (k == "ScheduleEnabled" || k == "ScheduleDays" || k == "ScheduleStart" ||
                                    k == "ScheduleEnd" || k == "ScheduleInsideMode" || k == "ScheduleOutsideMode")
                                {
                                    schedChanged = true;
                                }
                                if (k == "PinEnabled" || k == "PinHash")
                                {
                                    pinChanged = true;
                                }
                                if (k == "MasterKeyEnabled" || k == "MasterKeyHardwareId" ||
                                    k == "MasterKeySerial" || k == "MasterKeyInstanceId" || k == "MasterKeys")
                                {
                                    masterKeyChanged = true;
                                }
                            }
                            cfg[k] = (k == "ClientDefaultMode")
                                ? (object)NormalizeClientDefaultMode(Convert.ToString(sharedSec[k]))
                                : sharedSec[k];
                        }
                    }
                    NormalizeClientDefaultModuleKeysInSec(cfg);
                    // V9-H7 / V14-H12: Compare resolved ClientDefault signatures ONLY when Agent has a prior synced policy or prior ClientDefaultMode,
                    // so a delayed first policy sync after MarkHubInitialDefaultModeAppliedInternal() NEVER clobbers an explicit Admin mode command!
                    string newDefSig = ComputeResolvedClientDefaultSignature(cfg);
                    bool hadPrevPolicyOrDef = !string.IsNullOrEmpty(prevHash) || !string.IsNullOrEmpty(prevDefSig);
                    defaultModeChanged = hadPrevPolicyOrDef && !string.Equals(prevDefSig, newDefSig, StringComparison.Ordinal);

                    if (schedChanged)
                    {
                        cfg["ScheduleLastSlot"] = "";
                    }
                    if (pinChanged)
                    {
                        cfg["PinFailedStreak"] = 0;
                        cfg["PinLockoutUntilTicks"] = "0";
                        cfg["__LockoutDirty"] = true;
                    }
                    // Relock only when MasterKey got disabled, or the list changed AND no remaining valid key is still plugged in
                    if (GetBool(cfg, "MasterKeyUnlockActive", false) &&
                        (!GetBool(cfg, "MasterKeyEnabled", false) || (masterKeyChanged && !IsMasterKeyPluggedInInternal(cfg, null))))
                    {
                        DateTime activeTimedUntil = ParseTimedUntilUtc(cfg);
                        bool timedCurrentlyActive = GetBool(cfg, "TimedUnlockActive", false) && activeTimedUntil > DateTime.UtcNow;
                        cfg["MasterKeyUnlockActive"] = false;
                        cfg["MasterKeyArmedOnRemove"] = false;
                        if (!timedCurrentlyActive)
                        {
                            mkRelockMode = ResolveRelockModeWithSchedule(cfg, DateTime.Now, GetStr(cfg, "MasterKeyRestoreMode", "Safe"), out mkRelockFromSched);
                            needMasterKeyRelock = true;
                        }
                    }
                    // Anti-Unplug synced from Server: preserve THIS Client PC's local peripherals baseline or auto-capture locally if newly enabled
                    if (GetBool(cfg, "AntiUnplugEnabled", false))
                    {
                        List<Dictionary<string, object>> curBase = ReadAntiUnplugBaselineInternal(cfg);
                        if (curBase.Count == 0 && !_portable)
                        {
                            cfg["AntiUnplugBaseline"] = SnapshotPresentPeripheralsInternal(FastPnp.ScanGraph(true));
                        }
                    }
                    else
                    {
                        cfg["AntiUnplugBaseline"] = new List<object>();
                    }
                }

                // V4.2.0 / V22-H1 / V22-H3 / V22-M1:
                // - Preserve Agent Source="Local" WL/BL ONLY when Server has an active Admin PIN (prevents zombie overrides when PIN is disabled or PIN-less Server manages Agents).
                // - Prune any Agent Local Blacklist conflicting with newly synced Server Master Keys so GPO DenyInstanceIDs never locks out Admin Master Keys.
                // - Deduplicate Local Whitelist against Server Whitelist using scope-aware subsumption (InstanceId / VID+PID+Serial / Model).
                bool syncedHasServerPin = GetBool(cfg, "PinEnabled", false) && !string.IsNullOrEmpty(GetStr(cfg, "PinHash", ""));
                List<MasterKeyItem> syncedMasterKeys = GetBool(cfg, "MasterKeyEnabled", false) ? ReadMasterKeysFromSec(cfg) : null;
                List<Dictionary<string, object>> removedBlEntries = new List<Dictionary<string, object>>();
                List<Dictionary<string, object>> serverBlSyncedOnly = new List<Dictionary<string, object>>();
                if (bundle.ContainsKey("Blacklist") && bundle["Blacklist"] is IEnumerable)
                {
                    List<Dictionary<string, object>> prevBl = LoadBlacklistRaw();
                    List<Dictionary<string, object>> mergedBl = new List<Dictionary<string, object>>();
                    foreach (object item in (IEnumerable)bundle["Blacklist"])
                    {
                        Dictionary<string, object> d = item as Dictionary<string, object>;
                        Dictionary<string, object> cleanD = SanitizeSyncedUsbPolicyEntry(d, false, true);
                        if (cleanD != null)
                        {
                            cleanD["Source"] = "Server";
                            serverBlSyncedOnly.Add(cleanD);
                            mergedBl.Add(cleanD);
                        }
                    }
                    if (syncedHasServerPin)
                    {
                        int keptLocalBl = 0;
                        for (int pi = 0; pi < prevBl.Count && keptLocalBl < 200; pi++)
                        {
                            Dictionary<string, object> exBl = prevBl[pi];
                            if (exBl == null || !string.Equals(GetStr(exBl, "Source", ""), "Local", StringComparison.OrdinalIgnoreCase)) continue;
                            if (IsBlacklistEntryStillSubsumedByList(exBl, serverBlSyncedOnly)) continue;
                            if (syncedMasterKeys != null && DoesBlacklistDictConflictWithAnyMasterKey(exBl, syncedMasterKeys)) continue;
                            mergedBl.Add(exBl);
                            keptLocalBl++;
                        }
                    }
                    for (int oi = 0; oi < prevBl.Count; oi++)
                    {
                        Dictionary<string, object> oldE = prevBl[oi];
                        if (!IsBlacklistEntryStillSubsumedByList(oldE, mergedBl))
                        {
                            removedBlEntries.Add(oldE);
                        }
                    }
                    SaveBlacklistRaw(mergedBl);
                    SyncBlacklistDenyPoliciesInternal(mergedBl);
                }

                bool hubWlSynced = false;
                if (bundle.ContainsKey("Whitelist") && bundle["Whitelist"] is IEnumerable)
                {
                    hubWlSynced = true;
                    List<Dictionary<string, object>> prevWl = LoadWhitelistRaw();
                    List<Dictionary<string, object>> mergedWl = new List<Dictionary<string, object>>();
                    List<Dictionary<string, object>> serverWlSyncedOnly = new List<Dictionary<string, object>>();
                    foreach (object item in (IEnumerable)bundle["Whitelist"])
                    {
                        Dictionary<string, object> d = item as Dictionary<string, object>;
                        Dictionary<string, object> cleanD = SanitizeSyncedUsbPolicyEntry(d, true, true);
                        if (cleanD != null)
                        {
                            cleanD["Source"] = "Server";
                            serverWlSyncedOnly.Add(cleanD);
                            mergedWl.Add(cleanD);
                        }
                    }
                    if (syncedHasServerPin)
                    {
                        long nowSyncTicks = DateTime.UtcNow.Ticks;
                        int keptLocalWl = 0;
                        for (int pi = 0; pi < prevWl.Count && keptLocalWl < 200; pi++)
                        {
                            Dictionary<string, object> exWl = prevWl[pi];
                            if (exWl == null || !string.Equals(GetStr(exWl, "Source", ""), "Local", StringComparison.OrdinalIgnoreCase)) continue;
                            if (IsWhitelistEntryExpired(exWl, nowSyncTicks)) continue;
                            if (IsWhitelistEntrySubsumedByList(exWl, serverWlSyncedOnly, nowSyncTicks)) continue;
                            string lInst = GetStr(exWl, "InstanceId", "");
                            // Server Blacklist always supersedes Agent Local Whitelist!
                            if (serverBlSyncedOnly.Count > 0 && (IsPolicyEntryShadowedByBlacklist(exWl, serverBlSyncedOnly) || IsInstanceIdExplicitlyBlacklisted(lInst, serverBlSyncedOnly))) continue;
                            mergedWl.Add(exWl);
                            keptLocalWl++;
                        }
                    }
                    SaveWhitelistRaw(mergedWl);
                }

                cfg["HubPolicyAppliedHash"] = computedHash;
                cfg["HubPolicySyncedAt"] = DateTime.Now.ToString("dd/MM HH:mm");
                cfg["HubInitialDefaultModeApplied"] = true;

                string defClientMode = NormalizeClientDefaultMode(GetStr(cfg, "ClientDefaultMode", ""));
                bool schedOnNow = GetBool(cfg, "ScheduleEnabled", false);
                bool schedJustDisabled = wasSchedEnabled && !schedOnNow;
                bool shouldApplyDefault = !string.IsNullOrEmpty(defClientMode) && (firstPolicySync || defaultModeChanged || schedJustDisabled);

                // V9-H8: Propagate ClientDefaultMode change (or Schedule disable fallback) into active TimedUnlock / MasterKeyUnlock / simultaneous MasterKey relock so it is NEVER permanently dropped!
                if (shouldApplyDefault && !schedOnNow)
                {
                    bool timedOnNowPre = GetBool(cfg, "TimedUnlockActive", false) && ParseTimedUntilUtc(cfg) > DateTime.UtcNow;
                    bool mkOnNowPre = GetBool(cfg, "MasterKeyUnlockActive", false);
                    if (timedOnNowPre)
                    {
                        cfg["TimedRestoreMode"] = defClientMode;
                        if (defClientMode == "Custom") cfg["TimedCustomSnapshot"] = BuildClientDefaultCustomSnapshotDict(cfg);
                        else cfg.Remove("TimedCustomSnapshot");
                    }
                    if (mkOnNowPre)
                    {
                        cfg["MasterKeyRestoreMode"] = defClientMode;
                        if (defClientMode == "Custom") cfg["MasterKeyCustomSnapshot"] = BuildClientDefaultCustomSnapshotDict(cfg);
                        else cfg.Remove("MasterKeyCustomSnapshot");
                    }
                    if (needMasterKeyRelock)
                    {
                        mkRelockMode = defClientMode;
                        mkRelockFromSched = false;
                        if (defClientMode == "Custom") cfg["MasterKeyCustomSnapshot"] = BuildClientDefaultCustomSnapshotDict(cfg);
                        else cfg.Remove("MasterKeyCustomSnapshot");
                    }
                }

                SaveSecurityConfig(cfg);
                List<Dictionary<string, object>> activeWlPostSync = LoadWhitelistRaw();
                SyncWhitelistAndMasterKeyHardwarePolicyInternal(activeWlPostSync, cfg);

                if (needMasterKeyRelock)
                {
                    if (!_portable)
                    {
                        RestoreModeOrSnapshotInternal(mkRelockMode, mkRelockFromSched ? null : "MasterKeyCustomSnapshot", cfg);
                    }
                    else
                    {
                        ApplyPortableRelockMetadataInternal(cfg, mkRelockMode, mkRelockFromSched ? null : "MasterKeyCustomSnapshot");
                    }
                }
                else if (shouldApplyDefault)
                {
                    // Schedule, active TimedUnlock, and active MasterKeyUnlock always take precedence over immediate enforcement
                    bool timedOnNow = GetBool(cfg, "TimedUnlockActive", false) && ParseTimedUntilUtc(cfg) > DateTime.UtcNow;
                    bool mkOnNow = GetBool(cfg, "MasterKeyUnlockActive", false);
                    if (!schedOnNow && !timedOnNow && !mkOnNow)
                    {
                        if (defClientMode == "Open")
                        {
                            if (!_portable)
                            {
                                UnlockUsbOnlyInternal(cfg);
                                cfg["MasterKeyUnlockActive"] = false;
                                cfg["MasterKeyArmedOnRemove"] = false;
                                SaveSecurityConfig(cfg);
                            }
                            else
                            {
                                ApplyPortableRelockMetadataInternal(cfg, "Open", null);
                            }
                        }
                        else if (defClientMode == "Custom")
                        {
                            cfg["ClientDefaultCustomSnapshot"] = BuildClientDefaultCustomSnapshotDict(cfg);
                            if (!_portable)
                            {
                                RestoreModeOrSnapshotInternal("Custom", "ClientDefaultCustomSnapshot", cfg);
                            }
                            else
                            {
                                ApplyPortableRelockMetadataInternal(cfg, "Custom", "ClientDefaultCustomSnapshot");
                            }
                            if (cfg.ContainsKey("ClientDefaultCustomSnapshot"))
                            {
                                cfg.Remove("ClientDefaultCustomSnapshot");
                                SaveSecurityConfig(cfg);
                            }
                        }
                        else
                        {
                            if (!_portable)
                            {
                                ApplyPresetInternal(defClientMode, cfg);
                            }
                            else
                            {
                                ApplyPortableRelockMetadataInternal(cfg, defClientMode, null);
                            }
                        }
                        WriteLog("CLIENT_POL", "Mode bawaan klien diterapkan: " + FormatModeDisplayName(defClientMode));
                    }
                }

                // V16-M5: Always re-enable newly Whitelisted / MasterKey / un-Blacklisted PnP devices AFTER mode transitions + resync ReadOnly
                if ((hubWlSynced || removedBlEntries.Count > 0) && !_portable)
                {
                    List<Dictionary<string, object>> activeBlPostSync = LoadBlacklistRaw();
                    Dictionary<string, PnpNode> syncGraph = FastPnp.ScanGraph(false);
                    HashSet<string> protPostSync = BuildProtectedSet(syncGraph, activeWlPostSync);
                    bool reEnabledPostSync = false;
                    foreach (PnpNode n in syncGraph.Values)
                    {
                        bool isStuckSync = n.Present && !n.IsStarted && n.HasProblem && IsBlockedUsbProblemCode(n.ProblemCode);
                        if (!n.IsDisabled && !isStuckSync) continue;
                        Dictionary<string, object> blHitSync;
                        if (IsBlacklistedInGraph(n.InstanceId, activeBlPostSync, syncGraph, out blHitSync)) continue;
                        bool isWlOrMk = IsWhitelistedInGraph(n.InstanceId, activeWlPostSync, syncGraph) ||
                                        IsNodeMatchingMasterKey(n.InstanceId, syncGraph, cfg);
                        bool wasRemovedBl = false;
                        if (removedBlEntries.Count > 0)
                        {
                            Dictionary<string, object> oldBlHit;
                            if (IsBlacklistedInGraph(n.InstanceId, removedBlEntries, syncGraph, out oldBlHit)) wasRemovedBl = true;
                        }
                        if ((isWlOrMk || wasRemovedBl) &&
                            ShouldReEnableUsbNodeUnderPolicy(n, syncGraph, cfg, activeWlPostSync, activeBlPostSync, protPostSync, false))
                        {
                            string pRescanSy;
                            bool okSy = n.IsDisabled ? FastPnp.SetDeviceState(n.InstanceId, true) : RecoverStuckUsbNode(n, syncGraph, false, out pRescanSy);
                            if (okSy) reEnabledPostSync = true;
                        }
                    }
                    if (reEnabledPostSync) FastPnp.RescanHardware(true);
                    if (ActivateWhitelistedDevicesLocked(activeWlPostSync, activeBlPostSync, cfg, null)) reEnabledPostSync = true;
                    string iStorPost = GetStr(cfg, "IntendedStorage", "Open");
                    List<string> blSerPost = ExtractBlacklistSerialsForReadOnly(activeBlPostSync, syncGraph);
                    if (string.Equals(iStorPost, "ReadOnly", StringComparison.OrdinalIgnoreCase))
                    {
                        bool hasPresWlPost = HasPresentWhitelistedStorageForReadOnly(activeWlPostSync, cfg, activeBlPostSync, syncGraph);
                        int curWpPost = GetRegDword(RegStoragePolPath, "WriteProtect", 0);
                        if (hasPresWlPost && curWpPost == 1)
                        {
                            SetRegDword(RegStoragePolPath, "WriteProtect", 0);
                            CyclePresentWhitelistedUsbStorParents(syncGraph, activeWlPostSync, activeBlPostSync, cfg);
                        }
                        List<string> wlSerPost = ExtractWhitelistSerialsForReadOnly(activeWlPostSync, activeBlPostSync, cfg, syncGraph);
                        NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(true, _hostIsUsbStorage ? _hostDiskNumber : -1, wlSerPost, blSerPost);
                    }
                    else if (string.Equals(iStorPost, "Open", StringComparison.OrdinalIgnoreCase))
                    {
                        NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(false, _hostIsUsbStorage ? _hostDiskNumber : -1, null, blSerPost);
                        if (reEnabledPostSync) ScheduleDelayedClearUsbReadOnlyIfOpen();
                    }
                }

                lockReg = GetBool(cfg, "LockRegedit", false);
                lockDev = GetBool(cfg, "LockDeviceManager", false);
                lockTask = GetBool(cfg, "LockTaskManager", false);
                lockTerm = GetBool(cfg, "LockTerminal", false);
                lockDp = GetBool(cfg, "LockDiskPart", false);
                shieldOn = GetBool(cfg, "MalwareShieldEnabled", false);

                ApplySystemLockCore(lockReg, lockDev, lockTask, lockTerm, lockDp);
                ApplyAutorunPolicyCore(shieldOn);
                appliedNew = true;
            }
            finally { _gate.Release(); }

            if (appliedNew)
            {
                if (needMasterKeyRelock)
                {
                    WriteLog("MASTER_LOCK", "USB Kunci Admin dicabut/diubah dari Server -> otomatis kembali ke " + FormatModeDisplayName(mkRelockMode));
                }
                WriteLog("POLICY_SYNC", string.Format("Kebijakan pusat tersinkron otomatis dari Server (#{0}: PIN, Whitelist, Blacklist & Pengaturan Sistem)", computedHash.Substring(0, 8)));
                if (!_portable)
                {
                    try { EnforceActiveLocksPass(); } catch { }
                }
            }
            return true;
        }

        public void SeedPolicyTestStateForTest(bool antiUnplugOn, bool masterKeyEnabled, bool masterKeyUnlockActive, string restoreMode, string usedOtpTokens)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                cfg["AntiUnplugEnabled"] = antiUnplugOn;
                if (antiUnplugOn)
                {
                    List<object> fakeBase = new List<object>();
                    Dictionary<string, object> dev = new Dictionary<string, object>();
                    dev["InstanceId"] = "HID\\VID_TEST&PID_0001\\SRV_MOUSE";
                    dev["Name"] = "Server Test Mouse";
                    fakeBase.Add(dev);
                    cfg["AntiUnplugBaseline"] = fakeBase;
                }
                else
                {
                    cfg["AntiUnplugBaseline"] = new List<object>();
                }
                cfg["MasterKeyEnabled"] = masterKeyEnabled;
                List<MasterKeyItem> seedMks = new List<MasterKeyItem>();
                if (masterKeyEnabled)
                {
                    seedMks.Add(new MasterKeyItem
                    {
                        Name = "Admin USB Test",
                        HardwareId = "USB\\VID_0781&PID_5581",
                        Serial = "MKTEST999",
                        InstanceId = "USBSTOR\\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\\MKTEST999&0"
                    });
                }
                WriteMasterKeysToSec(cfg, seedMks);
                cfg["MasterKeyUnlockActive"] = masterKeyUnlockActive;
                cfg["MasterKeyRestoreMode"] = string.IsNullOrEmpty(restoreMode) ? "Safe" : restoreMode;
                if (masterKeyUnlockActive) cfg["CurrentMode"] = "Open";
                if (usedOtpTokens != null) cfg["UsedOtpTokens"] = usedOtpTokens;
                SaveSecurityConfig(cfg);
            }
            finally { _gate.Release(); }
        }

        public string GetUsedOtpTokensForTest()
        {
            return GetStr(LoadSecurityConfig(), "UsedOtpTokens", "");
        }

        public void GetMasterKeyRawStateForTest(out bool rawUnlockActive, out string currentMode)
        {
            Dictionary<string, object> cfg = LoadSecurityConfig();
            rawUnlockActive = GetBool(cfg, "MasterKeyUnlockActive", false);
            currentMode = GetStr(cfg, "CurrentMode", "Open");
        }

    }
}

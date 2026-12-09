// Engine/UsbEngine.GuardAndWhitelist.cs - Real-Time Auto-Guard Enforcement, Anti-Unplug, Inline Approvals & Device Policy API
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
        // ---------------- REAL-TIME AUTO-GUARD ENFORCEMENT PASS (~15ms) ----------------

        private bool ShouldEmitCooldownAlert(string key)
        {
            return ShouldEmitCooldownAlert(key, 15.0);
        }

        internal bool ShouldEmitCooldownAlert(string key, double cooldownSeconds)
        {
            DateTime now = DateTime.UtcNow;
            double dur = cooldownSeconds > 0.5 ? cooldownSeconds : 15.0;
            lock (_alertCooldown)
            {
                DateTime expUntil;
                if (_alertCooldown.TryGetValue(key, out expUntil) && now < expUntil)
                {
                    return false;
                }
                if (_alertCooldown.Count > 512)
                {
                    List<string> stale = new List<string>();
                    foreach (KeyValuePair<string, DateTime> kv in _alertCooldown)
                    {
                        if (now >= kv.Value) stale.Add(kv.Key);
                    }
                    for (int i = 0; i < stale.Count; i++) _alertCooldown.Remove(stale[i]);
                    if (_alertCooldown.Count > 512) _alertCooldown.Clear();
                }
                _alertCooldown[key] = now.AddSeconds(dur);
                return true;
            }
        }

        public EnforcementResult EnforceActiveLocksPass()
        {
            EnforcementResult res = new EnforcementResult();
            List<KeyValuePair<string, string>> pendingGroupWols = null;
            bool pendingDefaultWol = false;
            string pendingDefaultWolTime = "07:30";
            HashSet<string> pendingWolExcludeGroups = null;
            bool pendingPowerExec = false;
            string pendingPowerAct = string.Empty;
            int pendingPowerWarn = 60;
            string pendingPowerTime = "17:30";
            string pendingPowerMsg = string.Empty;
            bool pendingMsgExec = false;
            string pendingMsgText = string.Empty;

            // After official Uninstall, GUI timers must never re-disable Blacklist devices or rewrite Autorun/Deny policies
            // V12-M7: Every host-mutating path inside EnforceActiveLocksPass is strictly gated by (!_portable) so portable dry-runs (T148/T152/T252) never touch host drivers/GPO/PnP even on a protected PC.
            if (_uninstalled || _disposed) return res;
            if (!_gate.Wait(300)) return res;
            try
            {
                if (_uninstalled || _disposed) return res;
                Dictionary<string, object> cfg = LoadSecurityConfig();

                // 1. Check Timed Unlock Expiration (do NOT skip System Locks / Blacklist / Anti-Unplug while active!)
                bool timedStillActive = false;
                bool masterKeyStillActive = false;
                if (GetBool(cfg, "TimedUnlockActive", false))
                {
                    DateTime untilUtc = ParseTimedUntilUtc(cfg);
                    if (untilUtc <= DateTime.UtcNow)
                    {
                        if (!_portable)
                        {
                            RelockFromTimedUnlockInternal(cfg, true);
                        }
                        else
                        {
                            string savedTMode = GetStr(cfg, "TimedRestoreMode", "Safe");
                            bool tFromSched;
                            string resolvedTMode = ResolveRelockModeWithSchedule(cfg, DateTime.Now, savedTMode, out tFromSched);
                            cfg["TimedUnlockActive"] = false;
                            cfg["TimedUnlockUntilTicks"] = "0";
                            ApplyPortableRelockMetadataInternal(cfg, resolvedTMode, tFromSched ? null : "TimedCustomSnapshot");
                        }
                        res.TimedRelockTriggered = true;
                        res.AlertMessages.Add("Waktu Buka Sementara habis. USB dikunci kembali.");
                        cfg = LoadSecurityConfig();
                    }
                    else
                    {
                        timedStillActive = true;
                    }
                }

                // 2. Feature 1: USB Hardware Master Key Auto-Unlock & Auto-Relock
                Dictionary<string, PnpNode> mkGraph = null;
                if (!timedStillActive && !GetBool(cfg, "MasterKeyEnabled", false) && GetBool(cfg, "MasterKeyUnlockActive", false))
                {
                    // Guard: MasterKey disabled remotely (e.g. via Server policy sync) while still unlocked -> relock immediately
                    string savedMkRestore = GetStr(cfg, "MasterKeyRestoreMode", "Safe");
                    bool mkFromSched;
                    string resolvedMkMode = ResolveRelockModeWithSchedule(cfg, DateTime.Now, savedMkRestore, out mkFromSched);
                    cfg["MasterKeyUnlockActive"] = false;
                    cfg["MasterKeyArmedOnRemove"] = false;
                    if (!_portable)
                    {
                        RestoreModeOrSnapshotInternal(resolvedMkMode, mkFromSched ? null : "MasterKeyCustomSnapshot", cfg);
                    }
                    else
                    {
                        ApplyPortableRelockMetadataInternal(cfg, resolvedMkMode, mkFromSched ? null : "MasterKeyCustomSnapshot");
                    }
                    res.MasterKeyRelocked = true;
                    WriteLog("MASTER_LOCK", "USB Kunci Admin dinonaktifkan -> otomatis kembali ke " + FormatModeDisplayName(resolvedMkMode));
                    cfg = LoadSecurityConfig();
                }
                if (!timedStillActive && GetBool(cfg, "MasterKeyEnabled", false))
                {
                    mkGraph = FastPnp.ScanGraph(true);
                    bool mkPresent = IsMasterKeyPluggedInInternal(cfg, mkGraph);
                    bool mkActive = GetBool(cfg, "MasterKeyUnlockActive", false);
                    bool mkArmed = GetBool(cfg, "MasterKeyArmedOnRemove", false);
                    string mkName = mkPresent
                        ? FindPluggedMasterKeyNameInternal(cfg, mkGraph)
                        : (!string.IsNullOrEmpty(GetStr(cfg, "MasterKeyActiveName", ""))
                            ? GetStr(cfg, "MasterKeyActiveName", "USB Admin")
                            : GetStr(cfg, "MasterKeyName", "USB Admin"));

                    if (mkActive)
                    {
                        if (mkPresent)
                        {
                            // Keep general USB unlocked while Admin USB Key stays plugged in,
                            // but STILL run PowerSchedule, WoL, System Lock anti-tamper, and Blacklist below!
                            masterKeyStillActive = true;
                        }
                        else
                        {
                            // Admin USB Key unplugged -> automatically relock (respecting active Schedule if enabled)
                            string savedMkRestore = GetStr(cfg, "MasterKeyRestoreMode", "Safe");
                            bool mkFromSched;
                            string resolvedMkMode = ResolveRelockModeWithSchedule(cfg, DateTime.Now, savedMkRestore, out mkFromSched);
                            cfg["MasterKeyUnlockActive"] = false;
                            cfg["MasterKeyArmedOnRemove"] = false;
                            if (!_portable) RestoreModeOrSnapshotInternal(resolvedMkMode, mkFromSched ? null : "MasterKeyCustomSnapshot", cfg);
                            else ApplyPortableRelockMetadataInternal(cfg, resolvedMkMode, mkFromSched ? null : "MasterKeyCustomSnapshot");
                            res.MasterKeyRelocked = true;
                            string rLabel = mkFromSched
                                ? ("Jadwal Aktif (" + FormatModeDisplayName(resolvedMkMode) + ")")
                                : FormatModeDisplayName(resolvedMkMode);
                            string rMsg = string.Format("USB Kunci Admin ({0}) dicabut -> otomatis kembali ke {1}", mkName, rLabel);
                            WriteLog("MASTER_LOCK", rMsg);
                            res.AlertMessages.Add("USB Admin dicabut. Sistem dikunci kembali.");
                            cfg = LoadSecurityConfig();
                        }
                    }
                    else
                    {
                        if (mkArmed && !mkPresent)
                        {
                            cfg["MasterKeyArmedOnRemove"] = false;
                            SaveSecurityConfig(cfg);
                        }
                        else if (mkPresent && !mkArmed)
                        {
                            string cSt = GetStr(cfg, "IntendedStorage", "Open");
                            string cMtp = GetStr(cfg, "IntendedMtp", "Open");
                            string cTet = GetStr(cfg, "IntendedTether", "Open");
                            string cWifi = GetStr(cfg, "IntendedWifiBt", "Open");
                            string cCd = GetStr(cfg, "IntendedCdRom", "Open");
                            string cPort = GetStr(cfg, "IntendedPortNew", "Open");
                            bool currentlyLocked = !(cSt == "Open" && cMtp == "Open" && cTet == "Open" && cWifi == "Open" && cCd == "Open" && cPort == "Open");

                            if (currentlyLocked)
                            {
                                string curMode = GetStr(cfg, "CurrentMode", "Safe");
                                if (string.IsNullOrEmpty(curMode) || curMode == "Open") curMode = "Custom";
                                Dictionary<string, object> snap = new Dictionary<string, object>();
                                snap["Storage"] = cSt;
                                snap["Mtp"] = cMtp;
                                snap["Tether"] = cTet;
                                snap["WifiBt"] = cWifi;
                                snap["CdRom"] = cCd;
                                snap["PortNew"] = cPort;

                                if (!_portable) UnlockUsbOnlyInternal(cfg);
                                else ApplyPortableRelockMetadataInternal(cfg, "Open", null);
                                cfg["MasterKeyRestoreMode"] = curMode;
                                cfg["MasterKeyCustomSnapshot"] = snap;
                                cfg["MasterKeyActiveName"] = mkName;
                                cfg["MasterKeyUnlockActive"] = true;
                                cfg["MasterKeyArmedOnRemove"] = false;
                                SaveSecurityConfig(cfg);
                                if (!_portable) FastPnp.RescanHardware();

                                res.MasterKeyUnlocked = true;
                                string uMsg = string.Format("Kunci dibuka otomatis oleh USB Admin: {0} (kembali ke {1} saat dicabut)", mkName, FormatModeDisplayName(curMode));
                                WriteLog("MASTER_UNLOCK", uMsg);
                                res.AlertMessages.Add("USB Kunci Admin terdeteksi. Akses dibuka sementara.");
                                masterKeyStillActive = true;
                            }
                        }
                    }
                }

                // 3. Feature 2: Auto-Schedule Slot Transition (skipped while active Timed Unlock or MasterKey is running)
                if (!timedStillActive && !masterKeyStillActive && GetBool(cfg, "ScheduleEnabled", false))
                {
                    string schedTarget;
                    string slot = EvaluateScheduleSlot(cfg, DateTime.Now, out schedTarget);
                    string lastSlot = GetStr(cfg, "ScheduleLastSlot", "");
                    if (slot != lastSlot)
                    {
                        if (!_portable) RestoreModeOrSnapshotInternal(schedTarget, null, cfg);
                        else ApplyPortableRelockMetadataInternal(cfg, schedTarget, null);
                        cfg = LoadSecurityConfig();
                        cfg["ScheduleLastSlot"] = slot;
                        SaveSecurityConfig(cfg);

                        res.ScheduleSwitched = true;
                        res.ScheduleAppliedMode = schedTarget;
                        string sDesc = string.Format("Jadwal berpindah ke {0} ({1})", FormatModeDisplayName(schedTarget), slot == "IN" ? "jam aktif" : "di luar jam aktif");
                        WriteLog("SCHEDULE", sDesc);
                        res.AlertMessages.Add(sDesc);
                    }
                }

                // 3b. Scheduled Shutdown / Restart (runs autonomously on Client/Local PC with 240s boot-loop guard + cross-process atomic claim)
                if (GetBool(cfg, "PowerScheduleEnabled", false))
                {
                    string pwrAct, pwrRunKey;
                    int pwrWarn;
                    if (EvaluatePowerScheduleDue(cfg, DateTime.Now, out pwrAct, out pwrRunKey, out pwrWarn) &&
                        TryClaimScheduleRunKeyAtomic("PowerScheduleLastRunKey", pwrRunKey, false))
                    {
                        cfg["PowerScheduleLastRunKey"] = pwrRunKey;
                        bool justBooted = !_portable && NativeWin32.GetSystemUptimeSeconds() < 240UL;
                        if (!justBooted)
                        {
                            res.PowerScheduleTriggered = true;
                            res.PowerScheduleAction = pwrAct;
                            pendingPowerExec = true;
                            pendingPowerAct = pwrAct;
                            pendingPowerWarn = pwrWarn;
                            pendingPowerTime = GetStr(cfg, "PowerScheduleTime", "17:30");
                            pendingPowerMsg = GetStr(cfg, "PowerScheduleMessage", "");
                            res.AlertMessages.Add(pwrAct == "Restart" ? "Jadwal otomatis: PC sedang di-restart." : (pwrAct == "Sleep" ? "Jadwal otomatis: PC masuk mode Tidur (Sleep)." : "Jadwal otomatis: PC sedang dimatikan."));
                        }
                        else
                        {
                            WriteLog("POWER_SCHED", "Jadwal daya otomatis dilewati karena PC baru saja dinyalakan (anti boot-loop)");
                        }
                    }
                }

                // 3b-msg. Scheduled Screen Message (runs autonomously on Client/Local PC with cross-process atomic multi-slot dedup)
                if (GetBool(cfg, "MsgScheduleEnabled", false))
                {
                    string msgRunKey, msgBodyDue, msgSlotTime;
                    if (EvaluateMsgScheduleDue(cfg, DateTime.Now, out msgRunKey, out msgBodyDue, out msgSlotTime) &&
                        TryClaimScheduleRunKeyAtomic("MsgScheduleLastRunKey", msgRunKey, true))
                    {
                        cfg["MsgScheduleLastRunKey"] = AppendMsgScheduleRunKey(GetStr(cfg, "MsgScheduleLastRunKey", ""), msgRunKey);
                        res.MsgScheduleTriggered = true;
                        pendingMsgExec = true;
                        pendingMsgText = msgBodyDue;
                        WriteLog("MSG_SCHED", string.Format("Jadwal pesan otomatis ({0}) ditampilkan: {1}",
                            msgSlotTime, msgBodyDue.Length > 120 ? (msgBodyDue.Substring(0, 120) + "...") : msgBodyDue));
                    }
                }

                // 3c. Scheduled Wake-on-LAN (only evaluate when _fleetHub is running; dispatch UDP packets OUTSIDE _gate!)
                if (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) == "Coordinator")
                {
                    FleetHubServer hubSnapWol;
                    lock (_fleetLock) { hubSnapWol = _fleetHub; }
                    bool hubReady = _portable || (hubSnapWol != null && hubSnapWol.IsRunning);
                    if (hubReady)
                    {
                        Dictionary<string, object> cpSecW;
                        List<Dictionary<string, object>> cpWlW, cpBlW;
                        string cpUpdW;
                        Dictionary<string, GroupPolicyRawBundle> cpGroupsW;
                        LoadClientPolicyBundleWithGroupsInternal(out cpSecW, out cpWlW, out cpBlW, out cpUpdW, out cpGroupsW);
                        DateTime nowWol = DateTime.Now;

                        HashSet<string> customGroupSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        foreach (KeyValuePair<string, GroupPolicyRawBundle> gkv in cpGroupsW)
                        {
                            customGroupSet.Add(gkv.Key);
                            string grpLastKey = "WakeScheduleLastRunKey_" + gkv.Key;
                            string grpRunKey;
                            if (EvaluateWakeScheduleDueForKey(gkv.Value.Security, cfg, grpLastKey, nowWol, out grpRunKey) &&
                                TryClaimScheduleRunKeyAtomic(grpLastKey, grpRunKey, false))
                            {
                                cfg[grpLastKey] = grpRunKey;
                                if (pendingGroupWols == null) pendingGroupWols = new List<KeyValuePair<string, string>>();
                                pendingGroupWols.Add(new KeyValuePair<string, string>(gkv.Key, GetStr(gkv.Value.Security, "WakeScheduleTime", "07:30")));
                            }
                        }

                        string wakeRunKey;
                        if (EvaluateWakeScheduleDue(cpSecW, cfg, nowWol, out wakeRunKey) &&
                            TryClaimScheduleRunKeyAtomic("WakeScheduleLastRunKey", wakeRunKey, false))
                        {
                            cfg["WakeScheduleLastRunKey"] = wakeRunKey;
                            pendingDefaultWol = true;
                            pendingDefaultWolTime = GetStr(cpSecW, "WakeScheduleTime", "07:30");
                            pendingWolExcludeGroups = customGroupSet;
                        }
                    }
                }
                else
                {
                    EnsureWindowsWolReadinessOnAgentOnce(cfg);
                }

                // 4. Enforce System Lock (Anti-Bypass) & Autorun Shield if active
                bool lockReg = GetBool(cfg, "LockRegedit", false);
                bool lockDev = GetBool(cfg, "LockDeviceManager", false);
                bool lockTask = GetBool(cfg, "LockTaskManager", false);
                bool lockTerm = GetBool(cfg, "LockTerminal", false);
                bool lockDp = GetBool(cfg, "LockDiskPart", false);
                bool hasNewUserSid = false;
                if (!_portable && !lockReg && !lockDev && !lockTask && !lockTerm && !lockDp)
                {
                    try
                    {
                        string[] curSids = Registry.Users.GetSubKeyNames();
                        HashSet<string> mountedUserSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        for (int si = 0; si < curSids.Length; si++)
                        {
                            string s = curSids[si];
                            if (!string.IsNullOrEmpty(s) && RxUserSid.IsMatch(s)) mountedUserSids.Add(s);
                        }
                        lock (_syncedUserSids)
                        {
                            // V17-M7: Prune unloaded/logged-off SIDs so returning users always trigger a clean sync
                            _syncedUserSids.IntersectWith(mountedUserSids);
                            foreach (string ms in mountedUserSids)
                            {
                                if (!_syncedUserSids.Contains(ms))
                                {
                                    hasNewUserSid = true;
                                    break;
                                }
                            }
                        }
                    }
                    catch { }
                }
                if (lockReg || lockDev || lockTask || lockTerm || lockDp || hasNewUserSid)
                {
                    ApplySystemLockCore(lockReg, lockDev, lockTask, lockTerm, lockDp);
                }
                if (!_portable && GetBool(cfg, "MalwareShieldEnabled", false))
                {
                    ApplyAutorunPolicyCore(true);
                }

                // 4b. Anti-Unplug Peripheral Watchdog (Mouse, Keyboard, Webcam) - runs even if USB mode was Open!
                if (!_portable && GetBool(cfg, "AntiUnplugEnabled", false) && !masterKeyStillActive && !GetBool(cfg, "MasterKeyUnlockActive", false))
                {
                    CheckAntiUnplugPeripheralsCore(ref cfg, res);
                }

                // 4c. Daftar Hitam Permanen (Blacklist) selalu memblokir perangkat terlarang meski mode umum Terbuka / MasterKey / Tempat Print
                // V13-M4 / v4.4.7: Also detect & alert GPO/driver-blocked Blacklist plug-ins (ProblemCode 28/32/22/1/48) once per plug-in!
                List<Dictionary<string, object>> blList = LoadBlacklistRaw();
                Dictionary<string, PnpNode> blGraph = null;
                if (!_portable && blList.Count > 0)
                {
                    blGraph = FastPnp.ScanGraph(true);
                    HashSet<string> presentBlKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (PnpNode bn in blGraph.Values)
                    {
                        if (!bn.Present) continue;
                        string blRootInst = ResolvePhysicalUsbRootInstanceId(bn, blGraph);
                        if (string.IsNullOrEmpty(blRootInst)) blRootInst = bn.InstanceId;
                        presentBlKeys.Add("BLROOT|" + blRootInst);
                        presentBlKeys.Add("BLROOT|" + bn.InstanceId);

                        bool blGpoBlocked = !bn.IsStarted && bn.HasProblem && IsBlockedUsbProblemCode(bn.ProblemCode);
                        if (!bn.IsStarted && !blGpoBlocked) continue;
                        if (GetBool(cfg, "MasterKeyEnabled", false) && IsNodeMatchingMasterKey(bn.InstanceId, blGraph, cfg)) continue;
                        Dictionary<string, object> blHit;
                        if (IsBlacklistedInGraph(bn.InstanceId, blList, blGraph, out blHit))
                        {
                            string blTrackKey = "BLROOT|" + blRootInst;
                            bool alreadyTrackedBl = _presentBlockedUsbRoots.Contains(blTrackKey);
                            bool shouldAlertBl = false;
                            if (bn.IsStarted)
                            {
                                if (FastPnp.SetDeviceState(bn.InstanceId, false))
                                {
                                    _presentBlockedUsbRoots.Add(blTrackKey);
                                    shouldAlertBl = true;
                                }
                            }
                            else if (blGpoBlocked)
                            {
                                _presentBlockedUsbRoots.Add(blTrackKey);
                                shouldAlertBl = ShouldTriggerBlockedUsbAlertForNode(bn.Present, false, bn.HasProblem, bn.ProblemCode, _blockedUsbBaselineSeeded, alreadyTrackedBl);
                            }
                            if (shouldAlertBl)
                            {
                                res.BlockedDevices++;
                                if (ShouldEmitCooldownAlert("BL_" + blRootInst, 60.0))
                                {
                                    string cleanNm = CleanHardwareName(bn.DisplayName, 42);
                                    string hw = ExtractBaseHardwareId(blRootInst);
                                    string serBlk = ExtractUsbSerialToken(blRootInst);
                                    if (string.IsNullOrEmpty(serBlk)) serBlk = ExtractUsbSerialToken(bn.InstanceId);
                                    RecordUsbHistoryEntryInternal(cleanNm, bn.ClassName, hw, serBlk, bn.InstanceId, "Blacklist", true);
                                    string det = string.Format("Perangkat Blacklist diblokir: {0} ({1}{2})",
                                        cleanNm, hw, !string.IsNullOrEmpty(serBlk) ? (" · SN:" + serBlk) : "");
                                    WriteLog("BLACKLIST", det);
                                    res.AlertMessages.Add("Blacklist diblokir: " + cleanNm);
                                    string blKey = GetStr(blHit, "InstanceId", "");
                                    if (string.IsNullOrEmpty(blKey)) blKey = GetStr(blHit, "HardwareId", bn.InstanceId);
                                    string blMarkup = BuildBlacklistAlertInlineMarkup(GetLocalDeviceUniqueId(), ComputeShortHash4(blKey));
                                    SendAlertFromConfigWithMarkupAsync(cfg, "Perangkat Blacklist Diblokir", det, true, blMarkup);
                                }
                            }
                        }
                    }
                    _presentBlockedUsbRoots.RemoveWhere(delegate(string k) { return k.StartsWith("BLROOT|", StringComparison.OrdinalIgnoreCase) && !presentBlKeys.Contains(k); });
                }

                // During active Buka Sementara or MasterKey unlock, general USB ports stay open (Blacklist, System Locks, Power & WoL already enforced above)
                if (timedStillActive || masterKeyStillActive)
                {
                    _presentBlockedUsbRoots.RemoveWhere(delegate(string k) { return k.StartsWith("BLKROOT|", StringComparison.OrdinalIgnoreCase); });
                    _blockedUsbBaselineSeeded = true;
                    goto PostGateDispatch;
                }

                string iStorage = GetStr(cfg, "IntendedStorage", "Open");
                string iMtp = GetStr(cfg, "IntendedMtp", "Open");
                string iTether = GetStr(cfg, "IntendedTether", "Open");
                string iWifi = GetStr(cfg, "IntendedWifiBt", "Open");
                string iCdRom = GetStr(cfg, "IntendedCdRom", "Open");
                string iPort = GetStr(cfg, "IntendedPortNew", "Open");

                if (_portable || (iStorage == "Open" && iMtp == "Open" && iTether == "Open" && iWifi == "Open" && iCdRom == "Open" && iPort == "Open"))
                {
                    _presentBlockedUsbRoots.RemoveWhere(delegate(string k) { return k.StartsWith("BLKROOT|", StringComparison.OrdinalIgnoreCase); });
                    _blockedUsbBaselineSeeded = true;
                    goto PostGateDispatch;
                }

                List<Dictionary<string, object>> wl = LoadWhitelistRaw();
                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(true);

                // 3. Anti-Tamper Registry / Driver integrity check
                if ((iStorage == "Locked" || iStorage == "ReadOnly") && !_hostIsUsbStorage)
                {
                    // V19-H15: Built-in PCIe SD card reader services must remain locked in both Locked & ReadOnly modes
                    for (int pi = 0; pi < PcieSdReaderServices.Length; pi++)
                    {
                        string pDrv = PcieSdReaderServices[pi];
                        if (ServiceExists(pDrv) && GetServiceStart(pDrv) != 4)
                        {
                            SetServiceStart(pDrv, 4);
                            res.RestoredDrivers++;
                            if (ShouldEmitCooldownAlert("TAMPER_" + pDrv, 120.0))
                            {
                                string msg = "Driver pembaca kartu SD " + pDrv + " diubah paksa -> dikembalikan ke TERKUNCI";
                                WriteLog("ANTI_TAMPER", msg);
                                res.AlertMessages.Add(msg);
                                SendAlertFromConfigAsync(cfg, "Anti-Tamper Driver", msg, true);
                            }
                        }
                    }
                }
                if (iStorage == "Locked" && !HasWhitelistedStorage(wl, cfg, blList))
                {
                    foreach (string drv in new string[] { "USBSTOR", "UASPStor", "sdstor" })
                    {
                        if (ServiceExists(drv) && GetServiceStart(drv) != 4)
                        {
                            SetServiceStart(drv, 4);
                            res.RestoredDrivers++;
                            if (ShouldEmitCooldownAlert("TAMPER_" + drv, 120.0))
                            {
                                string msg = "Driver " + drv + " diubah paksa -> dikembalikan ke TERKUNCI";
                                WriteLog("ANTI_TAMPER", msg);
                                res.AlertMessages.Add(msg);
                                SendAlertFromConfigAsync(cfg, "Anti-Tamper Driver", msg, true);
                            }
                        }
                    }
                }
                else if (iStorage == "ReadOnly")
                {
                    // V19-H11 / V19-H12: Keep WriteProtect=1 unless a whitelisted storage / MasterKey drive is actively PRESENT; cycle WL parent when dropping 1->0!
                    int curWpRo = GetRegDword(RegStoragePolPath, "WriteProtect", 0);
                    int targetWp = HasPresentWhitelistedStorageForReadOnly(wl, cfg, blList, graph) ? 0 : 1;
                    if (curWpRo != targetWp)
                    {
                        SetRegDword(RegStoragePolPath, "WriteProtect", targetWp);
                        if (curWpRo == 1 && targetWp == 0)
                        {
                            CyclePresentWhitelistedUsbStorParents(graph, wl, blList, cfg);
                        }
                        else if (targetWp == 1)
                        {
                            res.RestoredDrivers++;
                            if (ShouldEmitCooldownAlert("TAMPER_WP"))
                            {
                                WriteLog("ANTI_TAMPER", "Registry WriteProtect Read-Only dipulihkan");
                            }
                        }
                    }
                    NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(
                        true,
                        _hostIsUsbStorage ? _hostDiskNumber : -1,
                        ExtractWhitelistSerialsForReadOnly(wl, blList, cfg, graph),
                        ExtractBlacklistSerialsForReadOnly(blList, graph));
                }

                if (iMtp == "Locked")
                {
                    if (ServiceExists("WpdUpFltr") && GetServiceStart("WpdUpFltr") != 4)
                    {
                        SetServiceStart("WpdUpFltr", 4);
                        res.RestoredDrivers++;
                    }
                    if (ServiceExists("WPDBusEnum") && GetServiceStart("WPDBusEnum") != 4)
                    {
                        SetWin32ServiceMode("WPDBusEnum", true);
                        res.RestoredDrivers++;
                        if (ShouldEmitCooldownAlert("TAMPER_WPD"))
                        {
                            WriteLog("ANTI_TAMPER", "Layanan WPDBusEnum diubah paksa -> dimatikan kembali");
                        }
                    }
                    // V18-H13 / V19-L3: Re-kill adb.exe safely if launched while MTP/ADB lock is active
                    KillProcessesByNameSafe("adb");
                }

                if (iTether == "Locked")
                {
                    // V19-H14 / V20-M10: Exempt UsbNcm when a verified wired Ethernet dock is currently PRESENT OR explicitly Whitelisted (non-blacklisted)!
                    bool hasWiredNcmDock = false;
                    foreach (PnpNode dn in graph.Values)
                    {
                        if (dn.Present &&
                            string.Equals(dn.ClassName, "Net", StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(dn.Service, "UsbNcm", StringComparison.OrdinalIgnoreCase) &&
                            IsKnownWiredEthernetDockNode(dn, graph))
                        {
                            Dictionary<string, object> blNcmHit;
                            if (!IsBlacklistedInGraph(dn.InstanceId, blList, graph, out blNcmHit))
                            {
                                hasWiredNcmDock = true;
                                break;
                            }
                        }
                    }
                    if (!hasWiredNcmDock && wl != null && wl.Count > 0)
                    {
                        // V21-H14: Only pay the full non-present PnP graph scan if WL actually contains a non-storage entry!
                        bool hasNonStorWlTeth = false;
                        for (int wi = 0; wi < wl.Count; wi++)
                        {
                            if (!IsStorageWhitelistEntry(wl[wi])) { hasNonStorWlTeth = true; break; }
                        }
                        if (hasNonStorWlTeth)
                        {
                            Dictionary<string, PnpNode> allNetGraph = FastPnp.ScanGraph(false);
                            foreach (PnpNode dn in allNetGraph.Values)
                            {
                                if (string.Equals(dn.ClassName, "Net", StringComparison.OrdinalIgnoreCase) &&
                                    string.Equals(dn.Service, "UsbNcm", StringComparison.OrdinalIgnoreCase) &&
                                    IsKnownWiredEthernetDockNode(dn, allNetGraph) &&
                                    IsWhitelistedInGraph(dn.InstanceId, wl, allNetGraph))
                                {
                                    Dictionary<string, object> blNcmHit2;
                                    if (!IsBlacklistedInGraph(dn.InstanceId, blList, allNetGraph, out blNcmHit2))
                                    {
                                        hasWiredNcmDock = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    foreach (string ts in new string[] { "RNDISMP", "RNDISMP6", "UsbNcm", "usbrndis6", "usb_rndisx", "usb8023", "usb80236", "qcusbnet", "qcwwan", "ew_jucdcncm", "zteusbnet", "Netaapl", "Netaapl64", "wmbclass", "usb_cdc_eem", "BthPan" })
                    {
                        if (hasWiredNcmDock && string.Equals(ts, "UsbNcm", StringComparison.OrdinalIgnoreCase)) continue;
                        if (ServiceExists(ts) && GetServiceStart(ts) != 4)
                        {
                            SetServiceStart(ts, 4);
                            res.RestoredDrivers++;
                        }
                    }
                }

                if (iWifi == "Locked")
                {
                    foreach (string wd in new string[] { "rtwlanu", "RtlWlanu", "athurx", "netr28ux", "BthPan" })
                    {
                        if (ServiceExists(wd) && GetServiceStart(wd) != 4)
                        {
                            SetServiceStart(wd, 4);
                            res.RestoredDrivers++;
                        }
                    }
                    // V18-M9 / V19-L3: Re-kill Bluetooth File Transfer (fsquirt.exe) safely if launched while Bluetooth lock is active
                    KillProcessesByNameSafe("fsquirt");
                }

                if (iCdRom == "Locked" && ServiceExists("cdrom") && GetServiceStart("cdrom") != 4)
                {
                    SetServiceStart("cdrom", 4);
                    res.RestoredDrivers++;
                    if (ShouldEmitCooldownAlert("TAMPER_CDROM"))
                    {
                        WriteLog("ANTI_TAMPER", "Driver cdrom diubah paksa -> dikembalikan ke TERKUNCI");
                    }
                }

                if (iPort == "Locked" && GetRegDword(RegRestrictionsPath, "DenyUnspecified", 0) != 1)
                {
                    SetRegDword(RegRestrictionsPath, "DenyUnspecified", 1);
                    SetRegDword(RegRestrictionsPath, "DenyRemovableDevices", 1);
                    res.RestoredDrivers++;
                }

                // 4. Real-Time PnP Scan, Whitelist Auto-Heal & Immediate Blocking/Alerting of Unauthorized Plug-ins
                HashSet<string> protectedSet = BuildProtectedSet(graph, wl);
                HashSet<string> presentBlkKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                HashSet<string> presentWlDisksNow = CollectPresentWhitelistedStorageDiskIds(graph, wl, blList, cfg);

                // 4d. v4.4.7: Rate-limited auto-heal for stuck GPO/driver-blocked Whitelisted/MasterKey parent, child & volume devnodes
                if ((wl != null && wl.Count > 0) || GetBool(cfg, "MasterKeyEnabled", false))
                {
                    List<PnpNode> stuckAllowed = new List<PnpNode>();
                    foreach (PnpNode wn in graph.Values)
                    {
                        if (wn == null || !wn.Present || wn.IsStarted || !wn.HasProblem) continue;
                        if (!IsBlockedUsbProblemCode(wn.ProblemCode)) continue;
                        if (IsUsbHubNode(wn) || IsUsbRootHubNode(wn) || IsUsbHostControllerNode(wn)) continue;
                        Dictionary<string, object> blHealHit;
                        if (blList.Count > 0 && IsBlacklistedInGraph(wn.InstanceId, blList, graph, out blHealHit)) continue;
                        bool isAllowedStuck = (wl != null && IsWhitelistedInGraph(wn.InstanceId, wl, graph)) ||
                                              IsNodeMatchingMasterKey(wn.InstanceId, graph, cfg) ||
                                              IsVolumeOrWpdMatchingPresentDisks(wn.InstanceId, presentWlDisksNow);
                        if (isAllowedStuck && ShouldEmitCooldownAlert("HEAL_WL_" + wn.InstanceId, 20.0))
                        {
                            stuckAllowed.Add(wn);
                        }
                    }
                    if (stuckAllowed.Count > 0)
                    {
                        HarvestPresentWhitelistedDescendantsLocked(graph, wl, blList, cfg, presentWlDisksNow);
                        SyncWhitelistAndMasterKeyHardwarePolicyInternal(wl, cfg);
                        HashSet<string> healParents = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        bool healedAny = false;
                        for (int hi = 0; hi < stuckAllowed.Count; hi++)
                        {
                            string hPar;
                            if (RecoverStuckUsbNode(stuckAllowed[hi], graph, false, out hPar))
                            {
                                healedAny = true;
                                if (!string.IsNullOrEmpty(hPar)) healParents.Add(hPar);
                            }
                        }
                        if (healedAny)
                        {
                            foreach (string hp in healParents)
                            {
                                try { FastPnp.RescanDevNode(hp, true); } catch { }
                            }
                            try { FastPnp.RescanHardware(true); } catch { }
                        }
                    }
                }

                foreach (PnpNode n in graph.Values)
                {
                    if (!n.Present) continue;
                    string presRoot = ResolvePhysicalUsbRootInstanceId(n, graph);
                    if (!string.IsNullOrEmpty(presRoot)) presentBlkKeys.Add("BLKROOT|" + presRoot);
                    presentBlkKeys.Add("BLKROOT|" + n.InstanceId);

                    bool isGpoOrDriverBlocked = !n.IsStarted && n.HasProblem && IsBlockedUsbProblemCode(n.ProblemCode);
                    if (!n.IsStarted && !isGpoOrDriverBlocked) continue;
                    if (protectedSet.Contains(n.InstanceId) || IsWhitelistedInGraph(n.InstanceId, wl, graph) || IsVolumeOrWpdMatchingPresentDisks(n.InstanceId, presentWlDisksNow)) continue;
                    Dictionary<string, object> blDupHit;
                    if (blList.Count > 0 && IsBlacklistedInGraph(n.InstanceId, blList, graph, out blDupHit)) continue;

                    string blockReason = null;

                    if ((iStorage == "Locked" &&
                         (IsUsbStorageParentNode(n, graph) ||
                          IsPcieCardReaderNode(n, graph) ||
                          ((n.ClassName == "DiskDrive" || n.ClassName == "USBSTOR" || n.ClassName == "SCSIAdapter" || (n.ClassName == "CDROM" && HasUsbAncestor(n.InstanceId, graph))) &&
                           (HasUsbAncestor(n.InstanceId, graph) || n.InstanceId.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase))))) ||
                        (iStorage == "ReadOnly" && !_hostIsUsbStorage && IsPcieCardReaderNode(n, graph)))
                    {
                        blockReason = (iStorage == "ReadOnly") ? "Pembaca Kartu SD (PCIe)" : "Penyimpanan USB";
                    }
                    else if (iCdRom == "Locked" && string.Equals(n.ClassName, "CDROM", StringComparison.OrdinalIgnoreCase))
                    {
                        blockReason = "Drive CD/DVD";
                    }
                    else if (iMtp == "Locked" &&
                             (n.ClassName == "WPD" || n.ClassName == "Portable Devices" || n.ClassName == "AndroidUsbDeviceClass" ||
                              (n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) &&
                               !IsUsbStorageParentNode(n, graph) &&
                               !IsUsbHubNode(n) &&
                               !(string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase) && !IsUsbTetheringNetworkNode(n, graph)) &&
                               !HasWiredEthernetDescendant(n.InstanceId, graph) &&
                               (HasMtpOrAdbCompatibleId(n) || RxPhoneVid.IsMatch(n.InstanceId) || RxPhoneName.IsMatch(n.DisplayName)) &&
                               !IsSafePeripheral(n, graph, protectedSet, wl))))
                    {
                        blockReason = "Kabel Data HP (MTP)";
                    }
                    else if (iTether == "Locked" &&
                             (IsUsbTetheringNetworkNode(n, graph) ||
                              (n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) && !IsUsbHubNode(n) && HasTetheringCompatibleId(n))))
                    {
                        blockReason = "Internet/Tethering USB";
                    }
                    else if (iWifi == "Locked" &&
                             ((string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase) && HasUsbAncestor(n.InstanceId, graph) && RxWifiName.IsMatch(n.DisplayName)) ||
                              (string.Equals(n.ClassName, "Bluetooth", StringComparison.OrdinalIgnoreCase) && n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase)) ||
                              (n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) && !IsUsbHubNode(n) && HasCompatibleOrHardwareIdPrefix(n, @"USB\Class_E0&SubClass_01&Prot_01"))))
                    {
                        blockReason = "Dongle WiFi/Bluetooth";
                    }
                    else if (iPort == "Locked" && n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) &&
                             !IsUsbHubNode(n))
                    {
                        bool portNodeIsStorage = IsUsbStorageParentNode(n, graph) ||
                                                 HasStorageHardwareIdToken(n);
                        blockReason = portNodeIsStorage ? "Penyimpanan USB" : "Port USB Terkunci";
                    }

                    if (blockReason != null)
                    {
                        // TG-H1 / V17-C2: Resolve physical USB root BEFORE cooldown & presence check so composite USBs fire 1 alert instead of N!
                        string usbRootInst = n.InstanceId;
                        string hw = ExtractBaseHardwareId(n.InstanceId);
                        string serBlk = ExtractUsbSerialToken(n.InstanceId);
                        if (!string.IsNullOrEmpty(presRoot))
                        {
                            usbRootInst = presRoot;
                            hw = ExtractBaseHardwareId(presRoot);
                            string ancSer = ExtractUsbSerialToken(presRoot);
                            if (!string.IsNullOrEmpty(ancSer)) serBlk = ancSer;
                        }
                        string trackRoot = protectedSet.Contains(usbRootInst) ? n.InstanceId : usbRootInst;
                        string trackKey = "BLKROOT|" + trackRoot;
                        bool alreadyTracked = _presentBlockedUsbRoots.Contains(trackKey);
                        bool shouldEmitBlockAlert = false;

                        if (n.IsStarted)
                        {
                            if (FastPnp.SetDeviceState(n.InstanceId, false))
                            {
                                _presentBlockedUsbRoots.Add(trackKey);
                                shouldEmitBlockAlert = true;
                            }
                        }
                        else if (isGpoOrDriverBlocked)
                        {
                            _presentBlockedUsbRoots.Add(trackKey);
                            shouldEmitBlockAlert = ShouldTriggerBlockedUsbAlertForNode(n.Present, false, n.HasProblem, n.ProblemCode, _blockedUsbBaselineSeeded, alreadyTracked);
                        }

                        if (shouldEmitBlockAlert)
                        {
                            res.BlockedDevices++;
                            string cooldownKey = "BLK_" + (!string.IsNullOrEmpty(usbRootInst) ? usbRootInst : n.InstanceId);
                            if (ShouldEmitCooldownAlert(cooldownKey, 60.0))
                            {
                                string cleanNm = CleanHardwareName(n.DisplayName, 42);

                                RecordUsbHistoryEntryInternal(cleanNm, n.ClassName, hw, serBlk, usbRootInst, "Ditolak", true);
                                string detail = string.Format("{0}: {1} ({2}{3})",
                                    blockReason,
                                    cleanNm,
                                    hw,
                                    !string.IsNullOrEmpty(serBlk) ? (" · SN:" + serBlk) : "");
                                WriteLog("DITOLAK", detail);
                                res.AlertMessages.Add("Ditolak: " + cleanNm);

                                bool isStorBlk = (blockReason == "Penyimpanan USB" || blockReason == "Drive CD/DVD" ||
                                                  n.ClassName == "DiskDrive" || n.ClassName == "USBSTOR" ||
                                                  IsUsbStorageParentNode(n, graph) ||
                                                  HasStorageHardwareIdToken(n));
                                string reqId = RegisterPendingUsbApprovalInternal(cfg, n.InstanceId, usbRootInst, hw, serBlk, cleanNm, isStorBlk);
                                string inlineMarkup = BuildBlockedUsbInlineMarkup(GetLocalDeviceUniqueId(), reqId);
                                SendAlertFromConfigWithMarkupAsync(cfg, "Perangkat USB Ditolak", detail, true, inlineMarkup);
                            }
                        }
                    }
                }
                _presentBlockedUsbRoots.RemoveWhere(delegate(string k) { return k.StartsWith("BLKROOT|", StringComparison.OrdinalIgnoreCase) && !presentBlkKeys.Contains(k); });
                _blockedUsbBaselineSeeded = true;

                PostGateDispatch: ;
            }
            finally { _gate.Release(); }

            // Execute scheduled Shutdown/Restart/Sleep OUTSIDE _gate because ExecuteSystemPowerAction calls RecordCleanShutdownAndClearGuardHeartbeat() which acquires _gate!
            if (pendingPowerExec)
            {
                string pwrErr;
                ExecuteSystemPowerAction(pendingPowerAct, pendingPowerWarn, "POWER_SCHED", "Jadwal otomatis " + pendingPowerTime, pendingPowerMsg, out pwrErr);
            }

            if (pendingMsgExec && !string.IsNullOrEmpty(pendingMsgText) && !_portable)
            {
                ShowAdminBroadcastWithReply(GetLocalPcDisplayName(), pendingMsgText, string.Empty, "JADWAL OTOMATIS");
            }

            // Dispatch scheduled Wake-on-LAN UDP magic packets OUTSIDE _gate so UI/API never stalls during 100-PC bursts
            if ((pendingGroupWols != null && pendingGroupWols.Count > 0) || pendingDefaultWol)
            {
                int totalWolSent = 0;
                if (pendingGroupWols != null)
                {
                    for (int gi = 0; gi < pendingGroupWols.Count; gi++)
                    {
                        string gKey = pendingGroupWols[gi].Key;
                        string gTime = pendingGroupWols[gi].Value;
                        int gNoMac, gOn;
                        int gSent = SendWakeOnLanGroupOnlyInternal(gKey, out gNoMac, out gOn);
                        totalWolSent += gSent;
                        res.WakeScheduleTriggered = true;
                        WriteLog("POWER_WOL", string.Format("Jadwal Wake-on-LAN Grup {0} ({1}): dikirim ke {2} PC Offline{3}",
                            gKey, gTime, gSent,
                            gNoMac > 0 ? string.Format(" ({0} belum ada MAC)", gNoMac) : ""));
                    }
                }
                if (pendingDefaultWol)
                {
                    int skipNoMac, skipOn;
                    int sentWol = (pendingWolExcludeGroups != null && pendingWolExcludeGroups.Count > 0)
                        ? SendWakeOnLanBulkExcludingGroupsInternal(pendingWolExcludeGroups, out skipNoMac, out skipOn)
                        : SendWakeOnLanBulkFromDesktop(string.Empty, out skipNoMac, out skipOn);
                    totalWolSent += sentWol;
                    res.WakeScheduleTriggered = true;
                    WriteLog("POWER_WOL", string.Format("Jadwal Wake-on-LAN ({0}): dikirim ke {1} PC Offline{2}",
                        pendingDefaultWolTime, sentWol,
                        skipNoMac > 0 ? string.Format(" ({0} belum ada MAC)", skipNoMac) : ""));
                }
                if (res.WakeScheduleTriggered) res.WakeScheduleSentCount = totalWolSent;
            }
            return res;
        }

        // ---------------- ANTI-UNPLUG PERIPHERAL WATCHDOG & TELEGRAM INLINE APPROVAL STORE ----------------

        private static string GenerateShortApprovalId()
        {
            byte[] b = new byte[6];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(b);
            }
            StringBuilder sb = new StringBuilder(6);
            for (int i = 0; i < 6; i++)
            {
                sb.Append(RecoveryAlphabet[b[i] % RecoveryAlphabet.Length]);
            }
            return sb.ToString();
        }

        private List<Dictionary<string, object>> ReadPendingApprovalsInternal(Dictionary<string, object> cfg)
        {
            List<Dictionary<string, object>> list = new List<Dictionary<string, object>>();
            if (cfg == null || !cfg.ContainsKey("PendingUsbApprovals") || !(cfg["PendingUsbApprovals"] is IEnumerable))
            {
                return list;
            }
            foreach (object item in (IEnumerable)cfg["PendingUsbApprovals"])
            {
                Dictionary<string, object> d = item as Dictionary<string, object>;
                if (d != null) list.Add(d);
            }
            return list;
        }

        private string RegisterPendingUsbApprovalInternal(
            Dictionary<string, object> cfg,
            string blockedInstanceId,
            string usbRootInstanceId,
            string hwId,
            string serial,
            string friendlyName,
            bool isStorage)
        {
            string reqId = GenerateShortApprovalId();
            List<Dictionary<string, object>> list = ReadPendingApprovalsInternal(cfg);

            Dictionary<string, object> entry = new Dictionary<string, object>();
            entry["ReqId"] = reqId;
            entry["BlockedInstanceId"] = blockedInstanceId ?? "";
            entry["UsbRootInstanceId"] = string.IsNullOrEmpty(usbRootInstanceId) ? (blockedInstanceId ?? "") : usbRootInstanceId;
            entry["HardwareId"] = hwId ?? "";
            entry["SerialNumber"] = serial ?? "";
            entry["FriendlyName"] = string.IsNullOrEmpty(friendlyName) ? "Perangkat USB" : friendlyName;
            entry["IsStorage"] = isStorage;
            entry["CreatedTicks"] = DateTime.UtcNow.Ticks.ToString();

            list.Add(entry);
            while (list.Count > 16) list.RemoveAt(0);
            cfg["PendingUsbApprovals"] = list;
            SaveSecurityConfig(cfg);
            return reqId;
        }

        public string RegisterPendingUsbApprovalForTest(string blockedInstId, string usbRootInstId, string hwId, string serial, string friendlyName)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                return RegisterPendingUsbApprovalInternal(cfg, blockedInstId, usbRootInstId, hwId, serial, friendlyName, true);
            }
            finally { _gate.Release(); }
        }

        public bool ApproveWhitelistFromCallback(string reqId, out string approvedLabelOut)
        {
            string dummyEntryJson;
            return ApproveWhitelistFromCallback(reqId, out approvedLabelOut, out dummyEntryJson);
        }

        public bool ApproveWhitelistFromCallback(string reqId, out string approvedLabelOut, out string entryJsonOut)
        {
            approvedLabelOut = string.Empty;
            entryJsonOut = string.Empty;
            if (string.IsNullOrWhiteSpace(reqId)) return false;

            string rootInst = string.Empty;
            string blockedInst = string.Empty;
            string hwId = string.Empty;
            string serial = string.Empty;
            string label = string.Empty;
            bool isStorage = true;

            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                List<Dictionary<string, object>> pending = ReadPendingApprovalsInternal(cfg);
                Dictionary<string, object> found = null;
                for (int i = pending.Count - 1; i >= 0; i--)
                {
                    if (string.Equals(GetStr(pending[i], "ReqId", ""), reqId.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        found = pending[i];
                        pending.RemoveAt(i);
                        break;
                    }
                }
                if (found == null) return false;

                cfg["PendingUsbApprovals"] = pending;
                SaveSecurityConfig(cfg);

                rootInst = GetStr(found, "UsbRootInstanceId", "");
                blockedInst = GetStr(found, "BlockedInstanceId", "");
                hwId = GetStr(found, "HardwareId", "");
                serial = GetStr(found, "SerialNumber", "");
                label = GetStr(found, "FriendlyName", "Perangkat USB");
                isStorage = GetBool(found, "IsStorage", true);

                List<string> extra = new List<string>();
                if (!string.IsNullOrEmpty(hwId)) extra.Add(hwId);
                if (!string.IsNullOrEmpty(rootInst) && !extra.Contains(rootInst)) extra.Add(rootInst);
                if (!string.IsNullOrEmpty(blockedInst) && !extra.Contains(blockedInst)) extra.Add(blockedInst);

                Dictionary<string, object> wlEntry = new Dictionary<string, object>();
                wlEntry["FriendlyName"] = label;
                wlEntry["Class"] = isStorage ? "DiskDrive" : "USB";
                wlEntry["IsStorage"] = isStorage;
                wlEntry["HardwareId"] = hwId;
                string effInst = !string.IsNullOrEmpty(rootInst) ? rootInst : blockedInst;
                wlEntry["InstanceId"] = effInst;
                wlEntry["SerialNumber"] = serial;
                // V18-L3: Preserve port-bound Serial scope even when device lacks a burned-in serial (prevents silently authorizing all units of a generic VID/PID!)
                wlEntry["MatchScope"] = !string.IsNullOrEmpty(effInst) ? "Serial" : "Model";
                wlEntry["ExpiresAtTicks"] = "0";
                wlEntry["ExtraHardwareIds"] = extra;
                wlEntry["AddedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
                entryJsonOut = _json.Serialize(wlEntry);
                wlEntry["Source"] = (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) == "Agent") ? "Server" : "Local";

                List<Dictionary<string, object>> wl = LoadWhitelistRaw();
                bool alreadyExists = false;
                bool upgradedExisting = false;
                string newSrc = GetStr(wlEntry, "Source", "Local");
                foreach (Dictionary<string, object> ex in wl)
                {
                    string exInst = GetStr(ex, "InstanceId", "");
                    string exSer = GetStr(ex, "SerialNumber", "");
                    if ((!string.IsNullOrEmpty(effInst) && string.Equals(exInst, effInst, StringComparison.OrdinalIgnoreCase)) ||
                        (!string.IsNullOrEmpty(serial) && string.Equals(exSer, serial, StringComparison.OrdinalIgnoreCase) &&
                         string.Equals(GetStr(ex, "HardwareId", ""), hwId, StringComparison.OrdinalIgnoreCase)))
                    {
                        alreadyExists = true;
                        // V22-M1: Upgrade existing temporary or Local entry to permanent / Server ownership on explicit Telegram approval
                        if (GetStr(ex, "ExpiresAtTicks", "0") != "0")
                        {
                            ex["ExpiresAtTicks"] = "0";
                            upgradedExisting = true;
                        }
                        if (string.Equals(newSrc, "Server", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(GetStr(ex, "Source", ""), "Server", StringComparison.OrdinalIgnoreCase))
                        {
                            ex["Source"] = "Server";
                            upgradedExisting = true;
                        }
                        break;
                    }
                }

                if (!alreadyExists)
                {
                    wl.Add(wlEntry);
                    SaveWhitelistRaw(wl);
                }
                else if (upgradedExisting)
                {
                    SaveWhitelistRaw(wl);
                }

                // V19-M8: Scope-aware Blacklist eviction when Admin explicitly approves a device via Telegram
                List<Dictionary<string, object>> curBlApprove = LoadBlacklistRaw();
                List<Dictionary<string, object>> nextBlApprove = new List<Dictionary<string, object>>();
                bool removedFromBlApprove = false;
                string approveScope = GetStr(wlEntry, "MatchScope", "Serial");
                for (int bi = 0; bi < curBlApprove.Count; bi++)
                {
                    if (DoesUsbPolicyEntryMatchTarget(curBlApprove[bi], effInst, hwId, serial, approveScope)) removedFromBlApprove = true;
                    else nextBlApprove.Add(curBlApprove[bi]);
                }
                if (removedFromBlApprove)
                {
                    SaveBlacklistRaw(nextBlApprove);
                    SyncBlacklistDenyPoliciesInternal(nextBlApprove);
                    curBlApprove = nextBlApprove;
                }

                if (!_portable)
                {
                    int wpBeforeApprove = GetRegDword(RegStoragePolPath, "WriteProtect", 0);
                    SyncWhitelistAndMasterKeyHardwarePolicyInternal(wl, cfg);

                    // Immediately re-enable or auto-reinstall (DIF_REMOVE + rescan) newly whitelisted USB devices & child disk/volume nodes!
                    Dictionary<string, PnpNode> fullGraph = FastPnp.ScanGraph(false);
                    Dictionary<string, object> blHit;
                    foreach (PnpNode n in fullGraph.Values)
                    {
                        if (n.IsDisabled && !n.Present && IsWhitelistedInGraph(n.InstanceId, wl, fullGraph) && !IsBlacklistedInGraph(n.InstanceId, curBlApprove, fullGraph, out blHit))
                        {
                            FastPnp.SetDeviceState(n.InstanceId, true);
                        }
                    }
                    bool activatedTg = ActivateWhitelistedDevicesLocked(wl, curBlApprove, cfg, !string.IsNullOrEmpty(rootInst) ? rootInst : blockedInst);
                    if (!activatedTg) FastPnp.RescanHardware(true);
                    if (string.Equals(GetStr(cfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase))
                    {
                        Dictionary<string, PnpNode> roApGraph = FastPnp.ScanGraph(true);
                        if (HasPresentWhitelistedStorageForReadOnly(wl, cfg, curBlApprove, roApGraph))
                        {
                            SetRegDword(RegStoragePolPath, "WriteProtect", 0);
                            if (wpBeforeApprove == 1) CyclePresentWhitelistedUsbStorParents(roApGraph, wl, curBlApprove, cfg);
                        }
                        NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(true, _hostIsUsbStorage ? _hostDiskNumber : -1,
                            ExtractWhitelistSerialsForReadOnly(wl, curBlApprove, cfg, roApGraph),
                            ExtractBlacklistSerialsForReadOnly(curBlApprove, roApGraph));
                    }
                }

                approvedLabelOut = !string.IsNullOrEmpty(serial) ? (label + " (SN:" + serial + ")") : label;
                WriteLog("TG_APPROVE", "Disetujui masuk Whitelist lewat Telegram: " + approvedLabelOut);
                return true;
            }
            finally { _gate.Release(); }
        }

        private List<Dictionary<string, object>> ReadAntiUnplugBaselineInternal(Dictionary<string, object> cfg)
        {
            List<Dictionary<string, object>> list = new List<Dictionary<string, object>>();
            if (cfg == null || !cfg.ContainsKey("AntiUnplugBaseline") || !(cfg["AntiUnplugBaseline"] is IEnumerable))
            {
                return list;
            }
            foreach (object item in (IEnumerable)cfg["AntiUnplugBaseline"])
            {
                Dictionary<string, object> d = item as Dictionary<string, object>;
                if (d != null && !string.IsNullOrEmpty(GetStr(d, "InstanceId", ""))) list.Add(d);
            }
            return list;
        }

        private List<Dictionary<string, object>> SnapshotPresentPeripheralsInternal(Dictionary<string, PnpNode> graph)
        {
            List<Dictionary<string, object>> list = new List<Dictionary<string, object>>();
            Dictionary<string, Dictionary<string, object>> byRoot = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);

            foreach (PnpNode n in graph.Values)
            {
                if (!n.Present || !n.IsStarted) continue;
                bool isMouse = string.Equals(n.ClassName, "Mouse", StringComparison.OrdinalIgnoreCase);
                bool isKbd = string.Equals(n.ClassName, "Keyboard", StringComparison.OrdinalIgnoreCase);
                bool isCam = IsGenuineUvcCameraNode(n, graph);
                if (!isMouse && !isKbd && !isCam) continue;
                if (!HasUsbAncestor(n.InstanceId, graph)) continue;

                // V17-C2: Walk up to the physical external USB\VID_XXXX&PID_XXXX root plug WITHOUT climbing into external USB Hubs
                string rootUsbId = ResolvePhysicalUsbRootInstanceId(n, graph);
                if (string.IsNullOrEmpty(rootUsbId)) continue;

                string cat = isMouse ? "Mouse" : (isKbd ? "Keyboard" : "Webcam");
                Dictionary<string, object> existing;
                if (byRoot.TryGetValue(rootUsbId, out existing))
                {
                    string prevCat = GetStr(existing, "Category", "");
                    if (prevCat.IndexOf(cat, StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        existing["Category"] = prevCat + "/" + cat;
                    }
                    continue;
                }

                PnpNode rootNode;
                string rawName = n.DisplayName;
                if (graph.TryGetValue(rootUsbId, out rootNode) && !string.IsNullOrEmpty(rootNode.DisplayName) &&
                    !Regex.IsMatch(rootNode.DisplayName, @"Composite Device|Input Device", RegexOptions.IgnoreCase))
                {
                    rawName = rootNode.DisplayName;
                }
                string cleanName = CleanHardwareName(rawName, 36);
                if (string.IsNullOrEmpty(cleanName) || Regex.IsMatch(cleanName, @"^HID-compliant|^USB Input Device", RegexOptions.IgnoreCase))
                {
                    cleanName = "USB " + cat;
                }

                Dictionary<string, object> rec = new Dictionary<string, object>();
                rec["InstanceId"] = rootUsbId;
                rec["HardwareId"] = ExtractBaseHardwareId(rootUsbId);
                rec["Category"] = cat;
                rec["FriendlyName"] = cleanName;
                byRoot[rootUsbId] = rec;
                list.Add(rec);
            }
            return list;
        }

        public int SetAntiUnplugEnabled(bool enabled)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "Alarm Anti-Cabut Periferal");
                if (enabled)
                {
                    Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(true);
                    List<Dictionary<string, object>> snap = SnapshotPresentPeripheralsInternal(graph);
                    cfg["AntiUnplugEnabled"] = true;
                    cfg["AntiUnplugBaseline"] = snap;
                    SaveSecurityConfig(cfg);
                    WriteLog("SHIELD_CFG", string.Format("Alarm Anti-Cabut Periferal diaktifkan ({0} alat dipantau)", snap.Count));
                    return snap.Count;
                }
                else
                {
                    cfg["AntiUnplugEnabled"] = false;
                    cfg["AntiUnplugBaseline"] = new List<object>();
                    SaveSecurityConfig(cfg);
                    WriteLog("SHIELD_CFG", "Alarm Anti-Cabut Periferal dimatikan");
                    return 0;
                }
            }
            finally { _gate.Release(); }
        }

        public static List<string> EvaluateMissingPeripherals(List<Dictionary<string, object>> baseline, HashSet<string> presentIds)
        {
            List<string> missingLabels = new List<string>();
            if (baseline == null) return missingLabels;
            for (int i = 0; i < baseline.Count; i++)
            {
                string inst = GetStr(baseline[i], "InstanceId", "");
                if (string.IsNullOrEmpty(inst)) continue;
                if (presentIds == null || !presentIds.Contains(inst))
                {
                    string cat = GetStr(baseline[i], "Category", "Periferal");
                    string nm = GetStr(baseline[i], "FriendlyName", cat);
                    missingLabels.Add(string.Format("{0} ({1})", nm, cat));
                }
            }
            return missingLabels;
        }

        public void PauseAntiUnplugGrace(int seconds)
        {
            int secs = seconds < 5 ? 5 : (seconds > 120 ? 120 : seconds);
            long untilTicks = DateTime.UtcNow.AddSeconds(secs).Ticks;
            long prev = Interlocked.Read(ref _antiUnplugSuspendUntilUtcTicks);
            if (untilTicks > prev)
            {
                Interlocked.Exchange(ref _antiUnplugSuspendUntilUtcTicks, untilTicks);
            }
        }

        private void CheckAntiUnplugPeripheralsCore(ref Dictionary<string, object> cfg, EnforcementResult res)
        {
            List<Dictionary<string, object>> baseline = ReadAntiUnplugBaselineInternal(cfg);
            if (baseline.Count == 0) return;

            // Grace period after Sleep/Resume or power transition so USB hubs finish re-enumerating
            if (DateTime.UtcNow.Ticks < Interlocked.Read(ref _antiUnplugSuspendUntilUtcTicks))
            {
                _antiUnplugMissCounts.Clear();
                return;
            }

            Dictionary<string, PnpNode> presentGraph = FastPnp.ScanGraph(true);
            HashSet<string> presentIds = new HashSet<string>(presentGraph.Keys, StringComparer.OrdinalIgnoreCase);

            List<string> newlyUnplugged = new List<string>();
            for (int i = 0; i < baseline.Count; i++)
            {
                string inst = GetStr(baseline[i], "InstanceId", "");
                if (string.IsNullOrEmpty(inst)) continue;
                if (presentIds.Contains(inst))
                {
                    // Peripheral is present (or reconnected) -> clear debounce & removal latch
                    _antiUnplugMissCounts.Remove(inst);
                    _currentlyMissingPeripherals.Remove(inst);
                    continue;
                }

                res.UnpluggedPeripherals++;
                // Require 3 consecutive missing polls (~3-6s) to ignore transient KVM / dock re-enumeration glitches
                int misses = 0;
                _antiUnplugMissCounts.TryGetValue(inst, out misses);
                misses++;
                _antiUnplugMissCounts[inst] = misses;
                if (misses < 3) continue;

                // Latch once per removal cycle so we do NOT spam alerts/ApplyPreset every 15s while peripheral stays away
                if (_currentlyMissingPeripherals.Add(inst))
                {
                    string cat = GetStr(baseline[i], "Category", "Periferal");
                    string nm = GetStr(baseline[i], "FriendlyName", cat);
                    newlyUnplugged.Add(string.Format("{0} [{1}]", nm, cat));
                }
            }

            if (newlyUnplugged.Count > 0)
            {
                IntrusionCaptureHelper.PlayUnplugAlarmAsync();

                // Immediately lock all USB ports & storage to Mode Ketat so the freed USB port cannot be exploited!
                cfg["TimedUnlockActive"] = false;
                cfg["TimedUnlockUntilTicks"] = "0";
                ApplyPresetInternal("Full", cfg);
                cfg = LoadSecurityConfig();

                string joined = string.Join(", ", newlyUnplugged.ToArray());
                string logDetail = string.Format("Periferal dicabut tanpa izin: {0} -> Port otomatis dikunci ke Mode Ketat", joined);
                WriteLog("CABUT_ALAT", logDetail);
                res.AlertMessages.Add("PERINGATAN: " + joined + " dicabut! Mode Ketat aktif.");
                if (ShouldEmitCooldownAlert("UNPLUG_ALERT", 60.0))
                {
                    SendAlertFromConfigAsync(
                        cfg,
                        "Periferal Dicabut",
                        string.Format("{0} dicabut. Mode Ketat aktif.", joined),
                        true);
                }
            }
        }

        // ---------------- WHITELIST, MASTER KEY, SCHEDULE & FILE AUDIT API ----------------

        public bool AddWhitelist(string instanceId)
        {
            return AddWhitelistEx(instanceId, "Serial", 0);
        }

        public bool AddWhitelistEx(string instanceId, string matchScope, int expireMinutes)
        {
            _gate.Wait();
            try
            {
                bool isAgentWl;
                Dictionary<string, object> wlCfg = EnsureCanManageLocalDevicePolicyInternal(null, "Whitelist", out isAgentWl);

                Dictionary<string, PnpNode> graph = FastPnp.ScanGraph(false);
                PnpNode chosen;
                if (!graph.TryGetValue(instanceId, out chosen)) return false;

                string hwId = ExtractBaseHardwareId(chosen.InstanceId);
                string serialTok = ExtractUsbSerialToken(chosen.InstanceId);
                string scope = string.Equals(matchScope, "Model", StringComparison.OrdinalIgnoreCase) ? "Model" : "Serial";

                string label = chosen.DisplayName;
                if (Regex.IsMatch(label, @"Mass Storage|Composite Device|Input Device", RegexOptions.IgnoreCase))
                {
                    foreach (string cid in GetDescendants(chosen.InstanceId, graph, 2))
                    {
                        PnpNode cn;
                        if (graph.TryGetValue(cid, out cn) && !string.IsNullOrEmpty(cn.DisplayName) &&
                            !Regex.IsMatch(cn.DisplayName, @"Composite|Input Device|Generic Volume|consumer control|system controller", RegexOptions.IgnoreCase))
                        {
                            label = CleanHardwareName(cn.DisplayName, 44);
                            break;
                        }
                    }
                }
                label = CleanHardwareName(label, 44);

                HashSet<string> extraIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                bool isStorage = string.Equals(chosen.Service, "USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(chosen.Service, "UASPStor", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(chosen.Service, "sdstor", StringComparison.OrdinalIgnoreCase) ||
                                 chosen.ClassName == "DiskDrive" || chosen.ClassName == "USBSTOR" || chosen.ClassName == "SCSIAdapter" ||
                                 HasStorageHardwareIdToken(chosen) ||
                                 Regex.IsMatch(chosen.DisplayName ?? string.Empty, @"Mass Storage|USB Drive|Flash|Disk|Thumb|SSD|Card Reader", RegexOptions.IgnoreCase);
                // V11-H4: Only store specific, safe USB Hardware/Instance IDs (never raw USBSTOR\GenDisk, GenDisk, or STORAGE\Volume)
                foreach (string h in chosen.HardwareIds)
                {
                    if (IsSafeSpecificUsbPolicyId(h)) extraIds.Add(h);
                }
                foreach (string cid in GetDescendants(chosen.InstanceId, graph, 4))
                {
                    if (IsSafeSpecificUsbPolicyId(cid))
                    {
                        extraIds.Add(cid);
                        string cidBase = ExtractBaseHardwareId(cid);
                        if (!string.IsNullOrEmpty(cidBase) && IsSafeSpecificUsbPolicyId(cidBase)) extraIds.Add(cidBase);
                    }
                    PnpNode cn;
                    if (graph.TryGetValue(cid, out cn))
                    {
                        if (cn.ClassName == "DiskDrive" || cn.ClassName == "USBSTOR" || cn.ClassName == "Volume" || cn.ClassName == "SCSIAdapter" ||
                            string.Equals(cn.Service, "USBSTOR", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(cn.Service, "UASPStor", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(cn.Service, "sdstor", StringComparison.OrdinalIgnoreCase) ||
                            HasStorageHardwareIdToken(cn))
                        {
                            isStorage = true;
                        }
                        foreach (string ch in cn.HardwareIds)
                        {
                            if (IsSafeSpecificUsbPolicyId(ch)) extraIds.Add(ch);
                        }
                    }
                }

                return AddWhitelistEntryLockedCore(wlCfg, isAgentWl, label, chosen.ClassName, isStorage, hwId, chosen.InstanceId, serialTok, scope, expireMinutes, new List<string>(extraIds), graph);
            }
            finally { _gate.Release(); }
        }

        internal bool AddWhitelistFromMetadataForTest(string name, string hwId, string serial, string instanceId, string matchScope, int expireMinutes, bool isStorage)
        {
            _gate.Wait();
            try
            {
                bool isAgentWl;
                Dictionary<string, object> wlCfg = EnsureCanManageLocalDevicePolicyInternal(null, "Whitelist", out isAgentWl);
                string cleanInst = !string.IsNullOrEmpty(instanceId) ? instanceId.Trim() : (!string.IsNullOrEmpty(serial) ? (hwId + "\\" + serial) : hwId);
                string scope = string.Equals(matchScope, "Model", StringComparison.OrdinalIgnoreCase) ? "Model" : "Serial";
                return AddWhitelistEntryLockedCore(wlCfg, isAgentWl, CleanHardwareName(name, 44), isStorage ? "DiskDrive" : "USB", isStorage, hwId ?? string.Empty, cleanInst ?? string.Empty, serial ?? string.Empty, scope, expireMinutes, new List<string>(), null);
            }
            finally { _gate.Release(); }
        }

        private bool AddWhitelistEntryLockedCore(
            Dictionary<string, object> wlCfg,
            bool isAgentWl,
            string label,
            string clsName,
            bool isStorage,
            string hwId,
            string instId,
            string serialTok,
            string scope,
            int expireMinutes,
            List<string> extraIds,
            Dictionary<string, PnpNode> graph)
        {
            if (string.IsNullOrWhiteSpace(instId) && string.IsNullOrWhiteSpace(hwId)) return false;
            bool hasSynced = !string.IsNullOrEmpty(GetStr(wlCfg, "HubPolicyAppliedHash", ""));
            List<Dictionary<string, object>> wl = LoadWhitelistRaw();
            long nowAddTicks = DateTime.UtcNow.Ticks;
            long reqExpVal = expireMinutes > 0 ? DateTime.UtcNow.AddMinutes(expireMinutes).Ticks : 0L;
            string expTicks = reqExpVal > 0L ? reqExpVal.ToString() : "0";
            bool reqIsModel = string.Equals(scope, "Model", StringComparison.OrdinalIgnoreCase);
            int localWlCount = 0;
            int upgradeLocalIdx = -1;
            for (int wi = 0; wi < wl.Count; wi++)
            {
                Dictionary<string, object> ex = wl[wi];
                if (ex == null) continue;
                bool exIsServer = isAgentWl && IsPolicyEntryFromServer(ex, true, hasSynced);
                if (isAgentWl && !exIsServer) localWlCount++;

                long exExpVal = ParseWhitelistExpiryTicks(ex);
                bool exExpired = (exExpVal > 0L && exExpVal <= nowAddTicks);
                bool exLifetimeCovers = !exExpired && ((exExpVal == 0L) || (reqExpVal > 0L && exExpVal >= reqExpVal));

                string exInst = GetStr(ex, "InstanceId", "");
                string exHw = GetStr(ex, "HardwareId", "");
                string exSer = GetStr(ex, "SerialNumber", "");
                string exSc = GetStr(ex, "MatchScope", "Serial");
                bool exIsModel = string.Equals(exSc, "Model", StringComparison.OrdinalIgnoreCase);

                bool sameInst = !string.IsNullOrEmpty(instId) && string.Equals(exInst, instId, StringComparison.OrdinalIgnoreCase);
                bool sameModelHw = !string.IsNullOrEmpty(exHw) && !string.IsNullOrEmpty(hwId) && string.Equals(exHw, hwId, StringComparison.OrdinalIgnoreCase);
                bool sameSer = !string.IsNullOrEmpty(serialTok) && !string.IsNullOrEmpty(exSer) &&
                               string.Equals(exSer, serialTok, StringComparison.OrdinalIgnoreCase) &&
                               (string.IsNullOrEmpty(exHw) || string.IsNullOrEmpty(hwId) || string.Equals(exHw, hwId, StringComparison.OrdinalIgnoreCase));

                if (exLifetimeCovers)
                {
                    if ((!reqIsModel || exIsModel) && sameInst) return false;
                    if (exIsModel && sameModelHw) return false;
                    if (!reqIsModel && !exIsModel && sameSer) return false;
                }
                if (!exIsServer && sameInst && upgradeLocalIdx < 0)
                {
                    // Existing mutable Local entry on same InstanceId is narrower in scope or shorter/expired -> upgrade in place cleanly
                    upgradeLocalIdx = wi;
                }
            }
            if (isAgentWl && upgradeLocalIdx < 0 && localWlCount >= 200)
            {
                throw new InvalidOperationException("Batas maksimal Whitelist lokal PC Klien (200 entri) telah tercapai.");
            }

            Dictionary<string, object> entry = new Dictionary<string, object>();
            entry["FriendlyName"] = label;
            entry["Class"] = clsName ?? string.Empty;
            entry["IsStorage"] = isStorage;
            entry["HardwareId"] = hwId;
            entry["InstanceId"] = instId;
            entry["SerialNumber"] = serialTok;
            entry["MatchScope"] = scope;
            entry["ExpiresAtTicks"] = expTicks;
            entry["ExtraHardwareIds"] = extraIds ?? new List<string>();
            entry["AddedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            entry["Source"] = "Local";

            // V4.2.0: On Agent PCs, a PC Server Blacklist ALWAYS wins — refuse local Whitelist if blocked by Server Blacklist!
            List<Dictionary<string, object>> curBlWl = LoadBlacklistRaw();
            if (isAgentWl && curBlWl.Count > 0)
            {
                List<Dictionary<string, object>> serverBlOnly = new List<Dictionary<string, object>>();
                for (int bi = 0; bi < curBlWl.Count; bi++)
                {
                    if (IsPolicyEntryFromServer(curBlWl[bi], true, hasSynced)) serverBlOnly.Add(curBlWl[bi]);
                }
                if (serverBlOnly.Count > 0)
                {
                    bool blockedByServer = IsPolicyEntryShadowedByBlacklist(entry, serverBlOnly) ||
                                           IsInstanceIdExplicitlyBlacklisted(instId, serverBlOnly);
                    if (!blockedByServer && graph != null)
                    {
                        Dictionary<string, object> srvBlHit;
                        blockedByServer = IsBlacklistedInGraph(instId, serverBlOnly, graph, out srvBlHit);
                    }
                    if (blockedByServer)
                    {
                        throw new InvalidOperationException("Perangkat ini diblokir oleh Blacklist PC Server dan tidak dapat ditambahkan ke Whitelist lokal.");
                    }
                }
            }

            if (upgradeLocalIdx >= 0 && upgradeLocalIdx < wl.Count) wl[upgradeLocalIdx] = entry;
            else wl.Add(entry);
            SaveWhitelistRaw(wl);

            // V19-M8 / V4.2.0: Scope-aware Blacklist eviction when Admin explicitly adds a device to Whitelist locally (NEVER evict Server Blacklist on Agent!)
            List<Dictionary<string, object>> nextBlWl = new List<Dictionary<string, object>>();
            bool removedBlOnWlAdd = false;
            for (int bi = 0; bi < curBlWl.Count; bi++)
            {
                bool isSrvBl = isAgentWl && IsPolicyEntryFromServer(curBlWl[bi], true, hasSynced);
                if (!isSrvBl && DoesUsbPolicyEntryMatchTarget(curBlWl[bi], instId, hwId, serialTok, scope)) removedBlOnWlAdd = true;
                else nextBlWl.Add(curBlWl[bi]);
            }
            if (removedBlOnWlAdd)
            {
                SaveBlacklistRaw(nextBlWl);
                SyncBlacklistDenyPoliciesInternal(nextBlWl);
                curBlWl = nextBlWl;
            }

            int wpBeforeWlAdd = _portable ? 0 : GetRegDword(RegStoragePolPath, "WriteProtect", 0);
            SyncWhitelistAndMasterKeyHardwarePolicyInternal(wl, wlCfg);
            if (!_portable && graph != null)
            {
                foreach (PnpNode n in graph.Values)
                {
                    if (!n.IsDisabled || n.Present) continue;
                    Dictionary<string, object> blHitWl;
                    if (IsBlacklistedInGraph(n.InstanceId, curBlWl, graph, out blHitWl)) continue;
                    if (IsWhitelistedInGraph(n.InstanceId, wl, graph))
                    {
                        FastPnp.SetDeviceState(n.InstanceId, true);
                    }
                }
                ActivateWhitelistedDevicesLocked(wl, curBlWl, wlCfg, instId);
                if (string.Equals(GetStr(wlCfg, "IntendedStorage", "Open"), "ReadOnly", StringComparison.OrdinalIgnoreCase))
                {
                    // V19-H11 / V19-H12: Release WriteProtect & cycle already-present WL USBSTOR parent when transitioning 1->0
                    Dictionary<string, PnpNode> roWlGraph = FastPnp.ScanGraph(true);
                    if (HasPresentWhitelistedStorageForReadOnly(wl, wlCfg, curBlWl, roWlGraph))
                    {
                        SetRegDword(RegStoragePolPath, "WriteProtect", 0);
                        if (wpBeforeWlAdd == 1) CyclePresentWhitelistedUsbStorParents(roWlGraph, wl, curBlWl, wlCfg);
                    }
                    List<string> wlSerRo = ExtractWhitelistSerialsForReadOnly(wl, curBlWl, wlCfg, roWlGraph);
                    List<string> blSerRo = ExtractBlacklistSerialsForReadOnly(curBlWl, roWlGraph);
                    NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(true, _hostIsUsbStorage ? _hostDiskNumber : -1, wlSerRo, blSerRo);
                }
            }

            string scopeNote = (scope == "Serial")
                ? (!string.IsNullOrEmpty(serialTok) ? "Serial:" + serialTok : "Unit Spesifik")
                : "Semua Tipe " + hwId;
            string expNote = expireMinutes > 0 ? string.Format(", Izin {0}m", expireMinutes) : ", Permanen";
            WriteLog("WHITELIST_ADD", string.Format("{0} ({1}{2}{3})", label, scopeNote, expNote, isAgentWl ? ", Lokal Klien" : ""));
            return true;
        }

        public bool RegisterMasterKey(string instanceId)
        {
            if (string.IsNullOrWhiteSpace(instanceId)) return false;
            _gate.Wait();
            try
            {
                EnsureNotServerManagedAgentInternal(null, "USB Kunci Admin");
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

                Dictionary<string, object> cfg = LoadSecurityConfig();
                List<MasterKeyItem> mkList = ReadMasterKeysFromSec(cfg);
                MasterKeyItem newItem = new MasterKeyItem { Name = label, HardwareId = hwId, Serial = serialTok, InstanceId = chosen.InstanceId };
                bool exists = false;
                for (int i = 0; i < mkList.Count; i++) { if (IsSameMasterKeyEntry(mkList[i], newItem)) { mkList[i] = newItem; exists = true; break; } }
                if (!exists) mkList.Add(newItem);
                WriteMasterKeysToSec(cfg, mkList);
                cfg["MasterKeyEnabled"] = true;
                if (!GetBool(cfg, "MasterKeyUnlockActive", false))
                {
                    cfg["MasterKeyUnlockActive"] = false;
                }
                cfg["MasterKeyArmedOnRemove"] = true;
                SaveSecurityConfig(cfg);
                SyncWhitelistAndMasterKeyHardwarePolicyInternal(LoadWhitelistRaw(), cfg);
                SyncLocalAccessToClientPolicyInternal(cfg);

                WriteLog("MASTER_KEY", string.Format("USB Kunci Admin didaftarkan: {0} ({1})", label, !string.IsNullOrEmpty(serialTok) ? "SN:" + serialTok : hwId));
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool RemoveMasterKey(string instanceId, string hardwareId, string serial)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "USB Kunci Admin");
                List<MasterKeyItem> mkList = ReadMasterKeysFromSec(cfg);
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

                WriteMasterKeysToSec(cfg, mkList);
                if (mkList.Count == 0)
                {
                    cfg["MasterKeyEnabled"] = false;
                    cfg["MasterKeyActiveName"] = "";
                    cfg["MasterKeyArmedOnRemove"] = false;
                }
                // Relock immediately if MasterKeyUnlockActive was active AND either no keys remain or no remaining key is currently plugged in
                bool needRelock = GetBool(cfg, "MasterKeyUnlockActive", false) &&
                                  (mkList.Count == 0 || !IsMasterKeyPluggedInInternal(cfg, null));
                SaveSecurityConfig(cfg);
                if (needRelock)
                {
                    RelockIfMasterKeyWasUnlockedLocked(cfg);
                    cfg = LoadSecurityConfig();
                }
                SyncWhitelistAndMasterKeyHardwarePolicyInternal(LoadWhitelistRaw(), cfg);
                SyncLocalAccessToClientPolicyInternal(cfg);
                WriteLog("MASTER_KEY", string.Format("USB Kunci Admin dihapus: {0} (sisa {1})", removedName, mkList.Count));
                return true;
            }
            finally { _gate.Release(); }
        }

        private void ApplyPortableRelockMetadataInternal(Dictionary<string, object> cfg, string resolvedMode, string snapshotKey)
        {
            if (cfg == null) return;
            cfg["CurrentMode"] = resolvedMode;
            if (resolvedMode == "Open")
            {
                cfg["WifiBtLocked"] = false;
                cfg["BlockBluetooth"] = false;
                StoreIntendedStates(cfg, "Open", "Open", "Open", "Open", "Open", "Open");
            }
            else if (resolvedMode == "Full" || resolvedMode == "Safe")
            {
                cfg["WifiBtLocked"] = true;
                cfg["BlockBluetooth"] = true;
                StoreIntendedStates(cfg, "Locked", "Locked", "Locked", "Locked", "Locked", resolvedMode == "Full" ? "Locked" : "Open");
            }
            else if (resolvedMode == "ReadOnly")
            {
                cfg["WifiBtLocked"] = true;
                cfg["BlockBluetooth"] = true;
                StoreIntendedStates(cfg, "ReadOnly", "Locked", "Locked", "Locked", "Open", "Open");
            }
            else
            {
                Dictionary<string, object> snap = (!string.IsNullOrEmpty(snapshotKey) && cfg.ContainsKey(snapshotKey))
                    ? (cfg[snapshotKey] as Dictionary<string, object>)
                    : null;
                if (snap != null && snap.Count > 0)
                {
                    string tSt = GetStr(snap, "Storage", "Locked");
                    string tMtp = GetStr(snap, "Mtp", "Locked");
                    string tTet = GetStr(snap, "Tether", "Locked");
                    string tWifi = GetStr(snap, "WifiBt", "Locked");
                    string tCd = GetStr(snap, "CdRom", "Open");
                    string tPort = GetStr(snap, "PortNew", "Open");
                    if (tSt == "Open" && tMtp == "Open" && tTet == "Open" && tWifi == "Open" && tCd == "Open" && tPort == "Open")
                    {
                        cfg["CurrentMode"] = "Open";
                    }
                    cfg["WifiBtLocked"] = (tWifi == "Locked");
                    cfg["BlockBluetooth"] = (tWifi == "Locked");
                    StoreIntendedStates(cfg, tSt, tMtp, tTet, tWifi, tCd, tPort);
                }
                else
                {
                    cfg["CurrentMode"] = "Safe";
                    cfg["WifiBtLocked"] = true;
                    cfg["BlockBluetooth"] = true;
                    StoreIntendedStates(cfg, "Locked", "Locked", "Locked", "Locked", "Locked", "Open");
                }
            }
            SaveSecurityConfig(cfg);
            InvalidateLiveModeCache();
        }

        private void RelockIfMasterKeyWasUnlockedLocked(Dictionary<string, object> cfg)
        {
            if (cfg == null || !GetBool(cfg, "MasterKeyUnlockActive", false)) return;
            DateTime timedUntil = ParseTimedUntilUtc(cfg);
            bool timedActive = GetBool(cfg, "TimedUnlockActive", false) && timedUntil > DateTime.UtcNow;
            cfg["MasterKeyUnlockActive"] = false;
            cfg["MasterKeyArmedOnRemove"] = false;
            cfg["MasterKeyActiveName"] = "";
            if (timedActive)
            {
                SaveSecurityConfig(cfg);
                InvalidateLiveModeCache();
                return;
            }
            string savedMkRestore = GetStr(cfg, "MasterKeyRestoreMode", "Safe");
            bool mkFromSched;
            string resolvedMkMode = ResolveRelockModeWithSchedule(cfg, DateTime.Now, savedMkRestore, out mkFromSched);
            if (!_portable)
            {
                RestoreModeOrSnapshotInternal(resolvedMkMode, mkFromSched ? null : "MasterKeyCustomSnapshot", cfg);
            }
            else
            {
                ApplyPortableRelockMetadataInternal(cfg, resolvedMkMode, mkFromSched ? null : "MasterKeyCustomSnapshot");
            }
            WriteLog("MASTER_LOCK", "USB Kunci Admin dinonaktifkan -> otomatis kembali ke " + FormatModeDisplayName(resolvedMkMode));
        }

        public bool SetMasterKeyEnabled(bool enabled)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "USB Kunci Admin");
                if (enabled && ReadMasterKeysFromSec(cfg).Count == 0) return false;
                cfg["MasterKeyEnabled"] = enabled;
                bool needRelock = false;
                if (!enabled)
                {
                    cfg["MasterKeyArmedOnRemove"] = false;
                    needRelock = GetBool(cfg, "MasterKeyUnlockActive", false);
                }
                SaveSecurityConfig(cfg);
                if (needRelock)
                {
                    RelockIfMasterKeyWasUnlockedLocked(cfg);
                    cfg = LoadSecurityConfig();
                }
                SyncWhitelistAndMasterKeyHardwarePolicyInternal(LoadWhitelistRaw(), cfg);
                SyncLocalAccessToClientPolicyInternal(cfg);
                WriteLog("MASTER_KEY", enabled ? "Perangkat Kunci Admin diaktifkan" : "Perangkat Kunci Admin dimatikan");
                return true;
            }
            finally { _gate.Release(); }
        }

        public void ClearMasterKey()
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "USB Kunci Admin");
                string oldName = GetStr(cfg, "MasterKeyName", "USB Admin");
                cfg["MasterKeyEnabled"] = false;
                WriteMasterKeysToSec(cfg, new List<MasterKeyItem>());
                cfg["MasterKeyActiveName"] = "";
                cfg["MasterKeyArmedOnRemove"] = false;
                bool needRelock = GetBool(cfg, "MasterKeyUnlockActive", false);
                SaveSecurityConfig(cfg);
                if (needRelock)
                {
                    RelockIfMasterKeyWasUnlockedLocked(cfg);
                    cfg = LoadSecurityConfig();
                }
                SyncWhitelistAndMasterKeyHardwarePolicyInternal(LoadWhitelistRaw(), cfg);
                SyncLocalAccessToClientPolicyInternal(cfg);
                WriteLog("MASTER_KEY", "USB Kunci Admin dihapus (" + oldName + ")");
            }
            finally { _gate.Release(); }
        }

        public void SaveScheduleConfig(bool enabled, string daysCsv, string startHm, string endHm, string insideMode, string outsideMode)
        {
            int sMin, eMin;
            if (!TryParseHmMinutes(startHm, out sMin)) throw new ArgumentException("Format jam mulai tidak valid. Gunakan format HH:mm (contoh: 08:00).");
            if (!TryParseHmMinutes(endHm, out eMin)) throw new ArgumentException("Format jam selesai tidak valid. Gunakan format HH:mm (contoh: 17:00).");
            if (enabled && sMin == eMin) throw new ArgumentException("Jam mulai dan jam selesai tidak boleh sama.");
            if (enabled && string.IsNullOrWhiteSpace(daysCsv)) throw new ArgumentException("Pilih minimal satu hari aktif untuk jadwal.");

            if (_uninstalled) return;
            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "Jadwal Kunci Otomatis");
                cfg["ScheduleEnabled"] = enabled;
                cfg["ScheduleDays"] = (daysCsv ?? "").Trim();
                cfg["ScheduleStart"] = string.Format("{0:00}:{1:00}", sMin / 60, sMin % 60);
                cfg["ScheduleEnd"] = string.Format("{0:00}:{1:00}", eMin / 60, eMin % 60);
                cfg["ScheduleInsideMode"] = string.IsNullOrEmpty(insideMode) ? "Safe" : insideMode;
                cfg["ScheduleOutsideMode"] = string.IsNullOrEmpty(outsideMode) ? "Full" : outsideMode;
                cfg["ScheduleLastSlot"] = "";

                if (enabled && !_portable && !GetBool(cfg, "TimedUnlockActive", false) && !GetBool(cfg, "MasterKeyUnlockActive", false))
                {
                    string targetMode;
                    string slot = EvaluateScheduleSlot(cfg, DateTime.Now, out targetMode);
                    SaveSecurityConfig(cfg);
                    RestoreModeOrSnapshotInternal(targetMode, null, cfg);
                    cfg = LoadSecurityConfig();
                    cfg["ScheduleLastSlot"] = slot;
                    SaveSecurityConfig(cfg);
                    WriteLog("SCHEDULE", string.Format("Jadwal diaktifkan ({0}-{1}) -> {2}", cfg["ScheduleStart"], cfg["ScheduleEnd"], FormatModeDisplayName(targetMode)));
                }
                else
                {
                    SaveSecurityConfig(cfg);
                    WriteLog("SCHEDULE", enabled
                        ? string.Format("Jadwal disimpan ({0}-{1})", cfg["ScheduleStart"], cfg["ScheduleEnd"])
                        : "Jadwal kunci otomatis dimatikan");
                }
            }
            finally { _gate.Release(); }
        }

        public void SavePowerScheduleConfig(bool enabled, string action, string daysCsv, string timeHm, int warnSeconds)
        {
            SavePowerScheduleConfig(enabled, action, daysCsv, timeHm, warnSeconds, string.Empty);
        }

        public void SavePowerScheduleConfig(bool enabled, string action, string daysCsv, string timeHm, int warnSeconds, string message)
        {
            int tMin;
            if (!TryParseHmMinutes(timeHm, out tMin))
            {
                throw new ArgumentException("Format jam tidak valid. Gunakan format 24 jam HH:mm (contoh: 17:30).");
            }
            string normDays = (daysCsv ?? string.Empty).Trim();
            if (enabled && string.IsNullOrEmpty(normDays))
            {
                throw new ArgumentException("Pilih minimal satu hari aktif untuk jadwal daya.");
            }
            string normAct = NormalizePowerScheduleAction(action);
            int normWarn = NormalizePowerWarnSeconds(warnSeconds);
            string fmtTime = string.Format("{0:00}:{1:00}", tMin / 60, tMin % 60);
            string normMsg = NormalizePowerMessage(message);

            if (_uninstalled) return;
            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "Jadwal Daya Otomatis");
                cfg["PowerScheduleEnabled"] = enabled;
                cfg["PowerScheduleAction"] = normAct;
                cfg["PowerScheduleDays"] = normDays;
                cfg["PowerScheduleTime"] = fmtTime;
                cfg["PowerScheduleWarnSeconds"] = normWarn;
                cfg["PowerScheduleMessage"] = normMsg;
                SaveSecurityConfig(cfg);
                string actLogLbl = normAct == "Restart" ? "Restart PC" : (normAct == "Sleep" ? "Tidur (Sleep)" : "Matikan PC");
                WriteLog("POWER_SCHED", enabled
                    ? string.Format("Jadwal daya aktif: {0} pukul {1} (peringatan {2} dtk)", actLogLbl, fmtTime, normWarn)
                    : "Jadwal daya otomatis dimatikan");
            }
            finally { _gate.Release(); }
        }

        public void SaveMsgScheduleConfig(bool enabled, string daysCsv, string timesCsv, string messageText)
        {
            string fmtTimes;
            if (!TryNormalizeMsgScheduleTimesCsv(timesCsv, out fmtTimes))
            {
                throw new ArgumentException("Format jam tidak valid. Gunakan format 24 jam HH:mm, pisahkan koma jika lebih dari satu (maks 6 jam).");
            }
            string normDays = (daysCsv ?? string.Empty).Trim();
            if (enabled && string.IsNullOrEmpty(normDays))
            {
                throw new ArgumentException("Pilih minimal satu hari aktif untuk jadwal pesan layar.");
            }
            string normMsg = NormalizeBroadcastMessage(messageText);
            if (enabled && normMsg.Length == 0)
            {
                throw new ArgumentException("Isi pesan layar wajib diisi saat jadwal pesan diaktifkan.");
            }

            if (_uninstalled) return;
            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "Jadwal Pesan Layar");
                cfg["MsgScheduleEnabled"] = enabled;
                cfg["MsgScheduleDays"] = normDays;
                cfg["MsgScheduleTime"] = fmtTimes;
                cfg["MsgScheduleText"] = normMsg;
                SaveSecurityConfig(cfg);
                WriteLog("MSG_SCHED", enabled
                    ? string.Format("Jadwal pesan layar aktif pukul {0}", fmtTimes)
                    : "Jadwal pesan layar otomatis dimatikan");
            }
            finally { _gate.Release(); }
        }

        public void SaveLocalWakeScheduleConfig(bool enabled, string daysCsv, string timeHm)
        {
            int tMin;
            if (!TryParseHmMinutes(timeHm, out tMin))
            {
                throw new ArgumentException("Format jam tidak valid. Gunakan format 24 jam HH:mm (contoh: 07:25).");
            }
            string normDays = (daysCsv ?? string.Empty).Trim();
            if (enabled && string.IsNullOrEmpty(normDays))
            {
                throw new ArgumentException("Pilih minimal satu hari aktif untuk jadwal bangun otomatis.");
            }
            string fmtTime = string.Format("{0:00}:{1:00}", tMin / 60, tMin % 60);

            if (_uninstalled) return;
            _gate.Wait();
            try
            {
                if (_uninstalled) return;
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "Jadwal Bangun Otomatis");
                cfg["LocalWakeScheduleEnabled"] = enabled;
                cfg["LocalWakeScheduleDays"] = normDays;
                cfg["LocalWakeScheduleTime"] = fmtTime;
                SaveSecurityConfig(cfg);

                if (!_portable)
                {
                    string taskErr;
                    if (!NativeWin32.SyncWindowsLocalWakeTask(enabled, normDays, fmtTime, out taskErr))
                    {
                        WriteLog("POWER_WAKE", "Peringatan Windows Wake Timer: " + taskErr);
                    }
                }
                WriteLog("POWER_WAKE", enabled
                    ? string.Format("Jadwal bangun otomatis PC lokal aktif pukul {0} (Windows Wake Timer)", fmtTime)
                    : "Jadwal bangun otomatis PC lokal dimatikan");
            }
            finally { _gate.Release(); }
        }

        public static string FormatModeDisplayName(string modeCode)
        {
            if (string.Equals(modeCode, "Full", StringComparison.OrdinalIgnoreCase)) return "Mode Ketat";
            if (string.Equals(modeCode, "Safe", StringComparison.OrdinalIgnoreCase)) return "Mode Kantor / Ujian";
            if (string.Equals(modeCode, "ReadOnly", StringComparison.OrdinalIgnoreCase)) return "Mode Tempat Print";
            if (string.Equals(modeCode, "Open", StringComparison.OrdinalIgnoreCase)) return "Terbuka";
            if (string.Equals(modeCode, "Custom", StringComparison.OrdinalIgnoreCase)) return "Manual";
            return modeCode ?? "Manual";
        }

        public bool IsFileAuditEnabled()
        {
            return GetBool(LoadSecurityConfig(), "FileAuditEnabled", true);
        }

        public void SetFileAuditEnabled(bool enabled)
        {
            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                EnsureNotServerManagedAgentInternal(cfg, "Audit File USB");
                cfg["FileAuditEnabled"] = enabled;
                SaveSecurityConfig(cfg);
                WriteLog("FILE_AUDIT", enabled ? "Audit aktivitas file USB diaktifkan" : "Audit aktivitas file USB dimatikan");
            }
            finally { _gate.Release(); }
        }

        public void RecordFileAudit(string evtCode, string detail)
        {
            if (string.IsNullOrWhiteSpace(detail)) return;
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                if (!GetBool(cfg, "FileAuditEnabled", true)) return;
                WriteLog(evtCode, detail);
            }
            catch { }
        }

        public bool RemoveWhitelist(string instanceId)
        {
            _gate.Wait();
            try
            {
                bool isAgentRem;
                Dictionary<string, object> remCfg = EnsureCanManageLocalDevicePolicyInternal(null, "Whitelist", out isAgentRem);
                bool hasSynced = !string.IsNullOrEmpty(GetStr(remCfg, "HubPolicyAppliedHash", ""));
                List<Dictionary<string, object>> wl = LoadWhitelistRaw();
                Dictionary<string, object> target = null;
                bool matchedServerOnly = false;
                List<Dictionary<string, object>> next = new List<Dictionary<string, object>>();
                foreach (Dictionary<string, object> w in wl)
                {
                    if (target == null && string.Equals(GetStr(w, "InstanceId", ""), instanceId, StringComparison.OrdinalIgnoreCase))
                    {
                        if (isAgentRem && IsPolicyEntryFromServer(w, true, hasSynced))
                        {
                            matchedServerOnly = true;
                            next.Add(w);
                        }
                        else
                        {
                            target = w;
                        }
                    }
                    else
                    {
                        next.Add(w);
                    }
                }
                if (target == null)
                {
                    if (matchedServerOnly)
                    {
                        throw new InvalidOperationException("Whitelist dari PC Server hanya dapat dihapus melalui PC Server.");
                    }
                    return false;
                }
                SaveWhitelistRaw(next);
                SyncWhitelistAndMasterKeyHardwarePolicyInternal(next, remCfg);
                // V22-L1: Quietly disable any currently started PnP node whose access depended solely on the removed Whitelist entry
                if (!_portable)
                {
                    try
                    {
                        string iStorage = GetStr(remCfg, "IntendedStorage", "Open");
                        string iMtp = GetStr(remCfg, "IntendedMtp", "Open");
                        string iTether = GetStr(remCfg, "IntendedTether", "Open");
                        string iWifi = GetStr(remCfg, "IntendedWifiBt", "Open");
                        string iCdRom = GetStr(remCfg, "IntendedCdRom", "Open");
                        string iPort = GetStr(remCfg, "IntendedPortNew", "Open");
                        if (iStorage == "Locked" || iMtp == "Locked" || iTether == "Locked" || iWifi == "Locked" || iCdRom == "Locked" || iPort == "Locked")
                        {
                            Dictionary<string, PnpNode> remGraph = FastPnp.ScanGraph(true);
                            HashSet<string> remProt = BuildProtectedSet(remGraph, next);
                            bool remMkOn = GetBool(remCfg, "MasterKeyEnabled", false);
                            List<Dictionary<string, object>> singleRemoved = new List<Dictionary<string, object>> { target };
                            foreach (PnpNode n in remGraph.Values)
                            {
                                if (!n.Present || !n.IsStarted) continue;
                                if (remProt.Contains(n.InstanceId)) continue;
                                if (remMkOn && IsNodeMatchingMasterKey(n.InstanceId, remGraph, remCfg)) continue;
                                if (IsWhitelistedInGraph(n.InstanceId, next, remGraph)) continue;
                                if (!IsWhitelistedInGraph(n.InstanceId, singleRemoved, remGraph)) continue;
                                bool shouldDis =
                                    (iStorage == "Locked" && (IsUsbStorageParentNode(n, remGraph) || IsPcieCardReaderNode(n, remGraph) ||
                                        ((n.ClassName == "DiskDrive" || n.ClassName == "USBSTOR" || n.ClassName == "SCSIAdapter" || (n.ClassName == "CDROM" && HasUsbAncestor(n.InstanceId, remGraph))) &&
                                         (HasUsbAncestor(n.InstanceId, remGraph) || n.InstanceId.StartsWith(@"SD\", StringComparison.OrdinalIgnoreCase))))) ||
                                    (iCdRom == "Locked" && string.Equals(n.ClassName, "CDROM", StringComparison.OrdinalIgnoreCase)) ||
                                    (iMtp == "Locked" && (n.ClassName == "WPD" || n.ClassName == "Portable Devices" || n.ClassName == "AndroidUsbDeviceClass")) ||
                                    (iTether == "Locked" && IsUsbTetheringNetworkNode(n, remGraph)) ||
                                    (iWifi == "Locked" && ((string.Equals(n.ClassName, "Net", StringComparison.OrdinalIgnoreCase) && HasUsbAncestor(n.InstanceId, remGraph) && RxWifiName.IsMatch(n.DisplayName)) ||
                                        (string.Equals(n.ClassName, "Bluetooth", StringComparison.OrdinalIgnoreCase) && n.InstanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase)))) ||
                                    (iPort == "Locked" && n.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase) && !IsUsbHubNode(n));
                                if (shouldDis)
                                {
                                    FastPnp.SetDeviceState(n.InstanceId, false);
                                }
                            }
                        }
                    }
                    catch { }
                }
                WriteLog("WHITELIST_REMOVE", GetStr(target, "FriendlyName", "") + " (" + GetStr(target, "HardwareId", "") + (isAgentRem ? ", Lokal Klien)" : ")"));
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool AddBlacklistEx(string instanceId, string matchScope, string reason)
        {
            if (string.IsNullOrWhiteSpace(instanceId)) return false;
            _gate.Wait();
            try
            {
                bool isAgentBl;
                EnsureCanManageLocalDevicePolicyInternal(null, "Blacklist", out isAgentBl);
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
                return AddBlacklistMetadataCore(label, hwId, serialTok, chosen.InstanceId, matchScope, reason, graph, "Local");
            }
            finally { _gate.Release(); }
        }

        public bool AddBlacklistFromMetadata(string name, string hwId, string serial, string instanceId, string matchScope, string reason)
        {
            _gate.Wait();
            try
            {
                bool isAgentBl;
                EnsureCanManageLocalDevicePolicyInternal(null, "Blacklist", out isAgentBl);
                Dictionary<string, PnpNode> graph = _portable ? null : FastPnp.ScanGraph(true);
                return AddBlacklistMetadataCore(name, hwId, serial, instanceId, matchScope, reason, graph, "Local");
            }
            finally { _gate.Release(); }
        }

        private bool AddBlacklistMetadataCore(string name, string hwId, string serial, string instanceId, string matchScope, string reason, Dictionary<string, PnpNode> graph)
        {
            return AddBlacklistMetadataCore(name, hwId, serial, instanceId, matchScope, reason, graph, "Local");
        }

        private bool AddBlacklistMetadataCore(string name, string hwId, string serial, string instanceId, string matchScope, string reason, Dictionary<string, PnpNode> graph, string entrySource)
        {
            string cleanHw = (hwId ?? string.Empty).Trim().ToUpperInvariant();
            string cleanSer = (serial ?? string.Empty).Trim().ToUpperInvariant();
            string cleanInst = (instanceId ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(cleanInst)) cleanInst = !string.IsNullOrEmpty(cleanSer) ? (cleanHw + "\\" + cleanSer) : cleanHw;
            if (string.IsNullOrEmpty(cleanInst) && string.IsNullOrEmpty(cleanHw)) return false;
            if ((!string.IsNullOrEmpty(cleanHw) && !IsSafeSpecificUsbPolicyId(cleanHw)) ||
                (!string.IsNullOrEmpty(cleanInst) && !IsSafeSpecificUsbPolicyId(cleanInst)))
            {
                return false;
            }

            string scope = string.Equals(matchScope, "Model", StringComparison.OrdinalIgnoreCase) ? "Model" : "Serial";
            if (scope == "Serial" && string.IsNullOrEmpty(cleanSer) && string.Equals(cleanInst, cleanHw, StringComparison.OrdinalIgnoreCase))
            {
                scope = "Model";
            }

            Dictionary<string, object> blSecCfg = LoadSecurityConfig();
            bool blIsAgent = (NormalizeFleetRole(GetStr(blSecCfg, "FleetRole", "Standalone")) == "Agent");
            bool blHasSynced = !string.IsNullOrEmpty(GetStr(blSecCfg, "HubPolicyAppliedHash", ""));
            string normSource = string.Equals(entrySource, "Server", StringComparison.OrdinalIgnoreCase) ? "Server" : "Local";

            // V4.2.0 / V22-H3: On Agent PCs, never allow local Blacklist to target a PC Server Master Key (incl. PnP graph & serial boundary)
            if (blIsAgent && normSource == "Local" && GetBool(blSecCfg, "MasterKeyEnabled", false))
            {
                bool matchMk = (graph != null && !string.IsNullOrEmpty(cleanInst) && IsNodeMatchingMasterKey(cleanInst, graph, blSecCfg));
                if (!matchMk)
                {
                    List<MasterKeyItem> srvMks = ReadMasterKeysFromSec(blSecCfg);
                    for (int mi = 0; mi < srvMks.Count; mi++)
                    {
                        if (DoesBlacklistEntryConflictWithMasterKey(cleanInst, cleanHw, cleanSer, scope, srvMks[mi]))
                        {
                            matchMk = true;
                            break;
                        }
                    }
                }
                if (matchMk)
                {
                    throw new InvalidOperationException("Perangkat ini terdaftar sebagai Kunci Admin dari PC Server dan tidak bisa diblokir lokal.");
                }
            }

            string cleanNm = CleanHardwareName(string.IsNullOrEmpty(name) ? "Perangkat USB" : name, 44);
            List<Dictionary<string, object>> bl = LoadBlacklistRaw();
            int localBlCount = 0;
            foreach (Dictionary<string, object> ex in bl)
            {
                if (blIsAgent && !IsPolicyEntryFromServer(ex, true, blHasSynced)) localBlCount++;
                string exSc = GetStr(ex, "MatchScope", "Model");
                string exHw = GetStr(ex, "HardwareId", "");
                bool exModelSubsumes = string.Equals(exSc, "Model", StringComparison.OrdinalIgnoreCase) &&
                                       !string.IsNullOrEmpty(exHw) && !string.IsNullOrEmpty(cleanHw) &&
                                       string.Equals(exHw, cleanHw, StringComparison.OrdinalIgnoreCase);
                bool sameScopeMatch = DoesUsbPolicyEntryMatchTarget(ex, cleanInst, cleanHw, cleanSer, scope) &&
                                      string.Equals(exSc, scope, StringComparison.OrdinalIgnoreCase);
                if (exModelSubsumes || sameScopeMatch)
                {
                    // V22-M1: If Server/Telegram approves Blacklist on Agent where an equivalent Local entry already exists, upgrade Source to Server!
                    if (sameScopeMatch && string.Equals(normSource, "Server", StringComparison.OrdinalIgnoreCase) &&
                        !string.Equals(GetStr(ex, "Source", ""), "Server", StringComparison.OrdinalIgnoreCase))
                    {
                        ex["Source"] = "Server";
                        SaveBlacklistRaw(bl);
                        return true;
                    }
                    return false;
                }
            }
            if (blIsAgent && normSource == "Local" && localBlCount >= 200)
            {
                throw new InvalidOperationException("Batas maksimal Blacklist lokal PC Klien (200 entri) telah tercapai.");
            }

            // Hapus dari Whitelist bila sebelumnya pernah diizinkan (Blacklist selalu menang; di mode Klien, pertahankan entri Whitelist Server agar pulih jika Blacklist lokal dicabut!)
            List<Dictionary<string, object>> wl = LoadWhitelistRaw();
            List<Dictionary<string, object>> nextWl = new List<Dictionary<string, object>>();
            bool removedFromWl = false;
            foreach (Dictionary<string, object> w in wl)
            {
                bool keepServerWlOnAgent = blIsAgent && normSource == "Local" && IsPolicyEntryFromServer(w, true, blHasSynced);
                if (!keepServerWlOnAgent && DoesUsbPolicyEntryMatchTarget(w, cleanInst, cleanHw, cleanSer, scope)) removedFromWl = true;
                else nextWl.Add(w);
            }
            if (removedFromWl)
            {
                SaveWhitelistRaw(nextWl);
            }

            HashSet<string> blExtraIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (graph != null && !string.IsNullOrEmpty(cleanInst))
            {
                PnpNode blChosen;
                if (graph.TryGetValue(cleanInst, out blChosen) && blChosen != null)
                {
                    foreach (string bh in blChosen.HardwareIds)
                    {
                        if (IsSafeSpecificUsbPolicyId(bh)) blExtraIds.Add(bh);
                    }
                }
                foreach (string bcid in GetDescendants(cleanInst, graph, 4))
                {
                    if (IsSafeSpecificUsbPolicyId(bcid))
                    {
                        blExtraIds.Add(bcid);
                        string bcidBase = ExtractBaseHardwareId(bcid);
                        if (!string.IsNullOrEmpty(bcidBase) && IsSafeSpecificUsbPolicyId(bcidBase)) blExtraIds.Add(bcidBase);
                    }
                    PnpNode bcn;
                    if (graph.TryGetValue(bcid, out bcn) && bcn != null)
                    {
                        foreach (string bch in bcn.HardwareIds)
                        {
                            if (IsSafeSpecificUsbPolicyId(bch)) blExtraIds.Add(bch);
                        }
                    }
                }
            }

            Dictionary<string, object> entry = new Dictionary<string, object>();
            entry["FriendlyName"] = cleanNm;
            entry["HardwareId"] = cleanHw;
            entry["InstanceId"] = cleanInst;
            entry["SerialNumber"] = cleanSer;
            entry["MatchScope"] = scope;
            if (blExtraIds.Count > 0) entry["ExtraHardwareIds"] = new List<string>(blExtraIds);
            entry["Reason"] = string.IsNullOrWhiteSpace(reason) ? "Diblokir permanen oleh Admin" : reason.Trim();
            entry["AddedAt"] = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            entry["Source"] = normSource;
            bl.Add(entry);
            SaveBlacklistRaw(bl);
            SyncBlacklistDenyPoliciesInternal(bl);
            // V20-H9: Always re-sync AllowDeviceIDs / USBSTOR / WriteProtect AFTER SaveBlacklistRaw so Model-scope Blacklists & shadowed Whitelists update GPO immediately!
            SyncWhitelistAndMasterKeyHardwarePolicyInternal(nextWl, LoadSecurityConfig());

            if (!_portable && graph != null)
            {
                // V13-M4: Explicitly blacklisted HID/BadUSB/composite devices must be disabled immediately (only protect active MasterKey)
                Dictionary<string, object> blCurCfg = LoadSecurityConfig();
                bool blMkOn = GetBool(blCurCfg, "MasterKeyEnabled", false);
                foreach (PnpNode n in graph.Values)
                {
                    if (!n.Present || !n.IsStarted) continue;
                    if (blMkOn && IsNodeMatchingMasterKey(n.InstanceId, graph, blCurCfg)) continue;
                    Dictionary<string, object> hit;
                    if (IsBlacklistedInGraph(n.InstanceId, bl, graph, out hit))
                    {
                        FastPnp.SetDeviceState(n.InstanceId, false);
                    }
                }
                SeedPresentBlockedUsbBaselineLocked();
            }

            RecordUsbHistoryEntryInternal(cleanNm, "USB", cleanHw, cleanSer, cleanInst, "Blacklist", false);
            string idTag = !string.IsNullOrEmpty(cleanSer) ? ("SN:" + cleanSer) : cleanHw;
            WriteLog("BLACKLIST_ADD", string.Format("{0} ({1} · {2})", cleanNm, idTag, scope == "Serial" ? "Serial Unik" : "Semua Tipe"));
            return true;
        }

        public bool RemoveBlacklist(string instanceIdOrHw)
        {
            if (string.IsNullOrWhiteSpace(instanceIdOrHw)) return false;
            _gate.Wait();
            try
            {
                bool isAgentRemBl;
                Dictionary<string, object> remBlCfg = EnsureCanManageLocalDevicePolicyInternal(null, "Blacklist", out isAgentRemBl);
                bool hasSyncedBl = !string.IsNullOrEmpty(GetStr(remBlCfg, "HubPolicyAppliedHash", ""));
                List<Dictionary<string, object>> bl = LoadBlacklistRaw();
                int targetIdx = -1;
                bool matchedServerBlOnly = false;
                for (int i = 0; i < bl.Count; i++)
                {
                    string bInst = GetStr(bl[i], "InstanceId", "");
                    if (!string.IsNullOrEmpty(bInst) && string.Equals(bInst, instanceIdOrHw, StringComparison.OrdinalIgnoreCase))
                    {
                        if (isAgentRemBl && IsPolicyEntryFromServer(bl[i], true, hasSyncedBl)) { matchedServerBlOnly = true; continue; }
                        targetIdx = i;
                        break;
                    }
                }
                if (targetIdx < 0)
                {
                    for (int i = 0; i < bl.Count; i++)
                    {
                        string bHw = GetStr(bl[i], "HardwareId", "");
                        string bScope = GetStr(bl[i], "MatchScope", "Model");
                        if (string.Equals(bHw, instanceIdOrHw, StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(bScope, "Model", StringComparison.OrdinalIgnoreCase))
                        {
                            if (isAgentRemBl && IsPolicyEntryFromServer(bl[i], true, hasSyncedBl)) { matchedServerBlOnly = true; continue; }
                            targetIdx = i;
                            break;
                        }
                    }
                }
                if (targetIdx < 0)
                {
                    for (int i = 0; i < bl.Count; i++)
                    {
                        string bHw = GetStr(bl[i], "HardwareId", "");
                        if (string.Equals(bHw, instanceIdOrHw, StringComparison.OrdinalIgnoreCase))
                        {
                            if (isAgentRemBl && IsPolicyEntryFromServer(bl[i], true, hasSyncedBl)) { matchedServerBlOnly = true; continue; }
                            targetIdx = i;
                            break;
                        }
                    }
                }
                if (targetIdx < 0)
                {
                    if (matchedServerBlOnly)
                    {
                        throw new InvalidOperationException("Blacklist dari PC Server hanya dapat dicabut melalui PC Server.");
                    }
                    return false;
                }
                Dictionary<string, object> target = bl[targetIdx];
                List<Dictionary<string, object>> next = new List<Dictionary<string, object>>();
                for (int i = 0; i < bl.Count; i++)
                {
                    if (i != targetIdx) next.Add(bl[i]);
                }
                SaveBlacklistRaw(next);
                SyncBlacklistDenyPoliciesInternal(next);

                if (!_portable)
                {
                    Dictionary<string, object> cfg = LoadSecurityConfig();
                    List<Dictionary<string, object>> wl = LoadWhitelistRaw();
                    // V20-H9: Re-sync AllowDeviceIDs / USBSTOR / WriteProtect so any previously shadowed storage Whitelist is immediately restored in GPO!
                    SyncWhitelistAndMasterKeyHardwarePolicyInternal(wl, cfg);
                    List<Dictionary<string, object>> single = new List<Dictionary<string, object>> { target };
                    Dictionary<string, PnpNode> fullGraph = FastPnp.ScanGraph(false);
                    HashSet<string> protSet = BuildProtectedSet(fullGraph, wl);
                    bool reEnabledAny = false;
                    foreach (PnpNode n in fullGraph.Values)
                    {
                        Dictionary<string, object> hit;
                        bool isStuckBlRem = n.Present && !n.IsStarted && n.HasProblem && IsBlockedUsbProblemCode(n.ProblemCode);
                        if ((!n.IsDisabled && !isStuckBlRem) || !IsBlacklistedInGraph(n.InstanceId, single, fullGraph, out hit)) continue;
                        if (!ShouldReEnableUsbNodeUnderPolicy(n, fullGraph, cfg, wl, next, protSet, false)) continue;
                        string pRescanBl;
                        bool okBlRem = n.IsDisabled ? FastPnp.SetDeviceState(n.InstanceId, true) : RecoverStuckUsbNode(n, fullGraph, false, out pRescanBl);
                        if (okBlRem) reEnabledAny = true;
                    }
                    if (reEnabledAny)
                    {
                        FastPnp.RescanHardware(true);
                    }
                    if (ActivateWhitelistedDevicesLocked(wl, next, cfg, null)) reEnabledAny = true;
                    string iStorRem = GetStr(cfg, "IntendedStorage", "Open");
                    List<string> blSerRem = ExtractBlacklistSerialsForReadOnly(next, fullGraph);
                    if (string.Equals(iStorRem, "ReadOnly", StringComparison.OrdinalIgnoreCase))
                    {
                        List<string> wlSerRem = ExtractWhitelistSerialsForReadOnly(wl, next, cfg, fullGraph);
                        NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(true, _hostIsUsbStorage ? _hostDiskNumber : -1, wlSerRem, blSerRem);
                    }
                    else if (string.Equals(iStorRem, "Open", StringComparison.OrdinalIgnoreCase))
                    {
                        NativeDiskHelper.UpdateConnectedUsbDisksReadOnly(false, _hostIsUsbStorage ? _hostDiskNumber : -1, null, blSerRem);
                        if (reEnabledAny) ScheduleDelayedClearUsbReadOnlyIfOpen();
                    }
                }

                WriteLog("BLACKLIST_REM", GetStr(target, "FriendlyName", "") + " (" + GetStr(target, "HardwareId", "") + ")");
                return true;
            }
            finally { _gate.Release(); }
        }

        public bool ApproveBlacklistFromCallback(string reqId, out string blockedLabelOut)
        {
            string dummyEntryJson;
            return ApproveBlacklistFromCallback(reqId, out blockedLabelOut, out dummyEntryJson);
        }

        public bool ApproveBlacklistFromCallback(string reqId, out string blockedLabelOut, out string entryJsonOut)
        {
            blockedLabelOut = string.Empty;
            entryJsonOut = string.Empty;
            if (string.IsNullOrWhiteSpace(reqId)) return false;

            _gate.Wait();
            try
            {
                Dictionary<string, object> cfg = LoadSecurityConfig();
                List<Dictionary<string, object>> pending = ReadPendingApprovalsInternal(cfg);
                Dictionary<string, object> found = null;
                for (int i = pending.Count - 1; i >= 0; i--)
                {
                    if (string.Equals(GetStr(pending[i], "ReqId", ""), reqId.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        found = pending[i];
                        pending.RemoveAt(i);
                        break;
                    }
                }
                if (found == null) return false;

                cfg["PendingUsbApprovals"] = pending;
                SaveSecurityConfig(cfg);

                string rootInst = GetStr(found, "UsbRootInstanceId", "");
                string blockedInst = GetStr(found, "BlockedInstanceId", "");
                string hwId = GetStr(found, "HardwareId", "");
                string serial = GetStr(found, "SerialNumber", "");
                string label = GetStr(found, "FriendlyName", "Perangkat USB");
                string chosenInst = !string.IsNullOrEmpty(rootInst) ? rootInst : blockedInst;
                // V21-H7: Keep serial-less 1-click Telegram Blacklist tightly port-bound ("Serial" + exact chosenInst) instead of widening to fleet-wide Model DoS!
                string scope = !string.IsNullOrEmpty(serial) ? "Serial" : (!string.IsNullOrEmpty(chosenInst) ? "Serial" : "Model");

                Dictionary<string, PnpNode> graph = _portable ? null : FastPnp.ScanGraph(true);
                string cbBlSrc = (NormalizeFleetRole(GetStr(cfg, "FleetRole", "Standalone")) == "Agent") ? "Server" : "Local";
                bool blAdded = AddBlacklistMetadataCore(label, hwId, serial, chosenInst, scope, "Dimasukkan lewat Telegram", graph, cbBlSrc);
                if (!blAdded)
                {
                    blockedLabelOut = string.Empty;
                    entryJsonOut = string.Empty;
                    return false;
                }

                Dictionary<string, object> blMeta = new Dictionary<string, object>();
                blMeta["FriendlyName"] = label;
                blMeta["HardwareId"] = hwId;
                blMeta["InstanceId"] = chosenInst;
                blMeta["SerialNumber"] = serial;
                blMeta["MatchScope"] = scope;
                blMeta["AddedAt"] = DateTime.Now.ToString("dd/MM/yyyy HH:mm");
                blMeta["Reason"] = "Dimasukkan lewat Telegram";
                entryJsonOut = _json.Serialize(blMeta);

                blockedLabelOut = !string.IsNullOrEmpty(serial) ? (label + " (SN:" + serial + ")") : label;
                return true;
            }
            finally { _gate.Release(); }
        }

    }
}

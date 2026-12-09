// Tests/SelfTests.SecurityAndGuard.cs - Automated Self-Tests 291-349 (Group Policy Snapshots, BadUSB Guard, Session Bridge & Security)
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
        private static void RunSelfTests_Part3_SecurityAndGuard(UsbEngine engine, MainWindow testWin, string tempDir)
        {
            // Test 291 (V14-M9): BuildHubSharedPolicySnapshotForGroup is read-only & deterministic (zero PolicyHash churn even when client_policy.json has empty OtpSecret!)
            string dir291 = Path.Combine(tempDir, "t291_hash");
            Directory.CreateDirectory(dir291);
            using (UsbEngine eng291 = new UsbEngine(dir291, true))
            {
                eng291.SaveFleetAndNotifyConfig("Coordinator", "SRV291", "HQ", 47821, "", "KEY291_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                string cpPath291 = Path.Combine(dir291, "config", "client_policy.json");
                File.WriteAllText(cpPath291, "{\"UpdatedAt\":\"01/12/2026 00:00\",\"Security\":{\"PinEnabled\":false,\"OtpSecret\":\"\"},\"Whitelist\":[],\"Blacklist\":[],\"Groups\":{}}");
                if (File.Exists(cpPath291 + ".bak")) File.Delete(cpPath291 + ".bak");
                string beforeRaw291 = File.ReadAllText(cpPath291);
                string h291_1, h291_2, h291_3, enc291;
                eng291.BuildHubSharedPolicySnapshotForGroup("KEY291_SECRET_1234", "", out h291_1, out enc291);
                eng291.BuildHubSharedPolicySnapshotForGroup("KEY291_SECRET_1234", "", out h291_2, out enc291);
                eng291.BuildHubSharedPolicySnapshotForGroup("KEY291_SECRET_1234", "", out h291_3, out enc291);
                string afterRaw291 = File.ReadAllText(cpPath291);
                if (string.IsNullOrEmpty(h291_1) || h291_1 != h291_2 || h291_2 != h291_3 || beforeRaw291 != afterRaw291)
                {
                    Console.Error.WriteLine("T291 failed: BuildHubSharedPolicySnapshotForGroup mutated disk or churned PolicyHash!");
                    Environment.Exit(291);
                }
            }

            // Test 292 (V14-M10, V14-M11, V14-M12): Strict legacy version check on /policy, lightweight OTP_REQUEST bypasses slow ALERT slot, & pendingOnly=true refuses revoking Approved node
            string dir292 = Path.Combine(tempDir, "t292_hub");
            Directory.CreateDirectory(dir292);
            string key292 = "KEY292_SECRET_1234";
            System.Threading.ManualResetEventSlim enterAl292 = new System.Threading.ManualResetEventSlim(false);
            System.Threading.ManualResetEventSlim relAl292 = new System.Threading.ManualResetEventSlim(false);
            int gotOtp292 = 0;
            FleetHubServer hub292 = new FleetHubServer(Path.Combine(dir292, "nodes.json"), 0, key292, true, null,
                delegate(FleetNodeRecord evNode, string evType, string title, string body, string reqId, byte[] shot, byte[] cam)
                {
                    if (evType == "ALERT") { enterAl292.Set(); relAl292.Wait(3000); }
                    else if (evType == "OTP_REQUEST") { System.Threading.Interlocked.Increment(ref gotOtp292); }
                }, null);
            hub292.EnforceHardwareHashForModernClients = true;
            hub292.SetPolicySnapshot("HASH292", FleetCrypto.EncryptHubPolicyPayload(key292, "{}"));
            string err292;
            if (!hub292.Start(out err292)) Environment.Exit(292);
            string prevLhh292 = FleetAgentClient.LocalHardwareHash;
            try
            {
                string u292 = "http://127.0.0.1:" + hub292.BoundPort;
                string s292, g292, a292, p292, e292; List<FleetCommandItem> c292;
                FleetAgentClient.LocalHardwareHash = "HW292A";
                FleetAgentClient.SendHeartbeat(u292, key292, new Dictionary<string, object> { { "deviceId", "ND292A" }, { "hwHash", "HW292A" }, { "machineName", "PC-292A" }, { "version", "v3.9.bad" } }, out s292, out g292, out a292, out p292, out c292, out e292);
                FleetNodeRecord ap292a; hub292.ApproveNode("ND292A", "", out ap292a);
                // (a) V14-M10: "v3.9.bad" must NOT get legacy hwHash exemption on /api/fleet/policy!
                FleetAgentClient.LocalHardwareHash = "";
                string fHash292, fEnc292, fErr292;
                bool polNoHw292 = FleetAgentClient.FetchSharedPolicy(u292, key292, "ND292A", out fHash292, out fEnc292, out fErr292);
                if (polNoHw292)
                {
                    Console.Error.WriteLine("T292.a failed: malformed version 'v3.9.bad' bypassed hwHash check on /api/fleet/policy");
                    Environment.Exit(292);
                }
                // (b) V14-M11: Lightweight OTP_REQUEST succeeds even while heavy ALERT is holding ND292A's slot!
                FleetAgentClient.LocalHardwareHash = "HW292A";
                bool alOk292 = FleetAgentClient.SendEvent(u292, key292, "ND292A", "ALERT", "Heavy", "B", "", null, null);
                if (!alOk292 || !enterAl292.Wait(2000)) Environment.Exit(292);
                bool otpOk292 = FleetAgentClient.SendEvent(u292, key292, "ND292A", "OTP_REQUEST", "Minta Izin", "Alasan", "", null, null);
                for (int w292 = 0; w292 < 30 && System.Threading.Interlocked.CompareExchange(ref gotOtp292, 0, 0) < 1; w292++) System.Threading.Thread.Sleep(25);
                relAl292.Set();
                if (!otpOk292 || System.Threading.Interlocked.CompareExchange(ref gotOtp292, 0, 0) != 1)
                {
                    Console.Error.WriteLine("T292.b failed: lightweight OTP_REQUEST was blocked by slow ALERT on same node");
                    Environment.Exit(292);
                }
                // (c) V14-M12: pendingOnly=true must NOT revoke an Approved node!
                FleetNodeRecord rev292;
                if (hub292.RejectOrRevokeNode("ND292A", "", true, out rev292) ||
                    hub292.FindNodeByExactDeviceId("ND292A").Status != "Approved")
                {
                    Console.Error.WriteLine("T292.c failed: RejectOrRevokeNode(pendingOnly=true) revoked an Approved node!");
                    Environment.Exit(292);
                }
            }
            finally
            {
                relAl292.Set();
                FleetAgentClient.LocalHardwareHash = prevLhh292;
                hub292.Stop();
                enterAl292.Dispose();
                relAl292.Dispose();
            }

            // Test 293 (V14-L4, V14-L6): RestoreQuarantineItem rejects non-.quar & overwrites ReadOnly dest; GetDashboardData checks bot username token match
            string dir293 = Path.Combine(tempDir, "t293_quar");
            Directory.CreateDirectory(dir293);
            using (UsbEngine eng293 = new UsbEngine(dir293, true))
            {
                string qDir293 = Path.Combine(dir293, "quarantine");
                Directory.CreateDirectory(qDir293);
                File.WriteAllText(Path.Combine(qDir293, "quarantine_index.json"), "[]");
                string badDst293 = Path.Combine(dir293, "stolen_idx.json");
                string qErr293;
                if (eng293.RestoreQuarantineItem("quarantine_index.json", badDst293, out qErr293) || File.Exists(badDst293))
                {
                    Console.Error.WriteLine("T293.a failed: RestoreQuarantineItem restored non-.quar file");
                    Environment.Exit(293);
                }
                string realQ293 = Path.Combine(qDir293, "20261202_000000_000_abcdef_doc.vbs.quar");
                File.WriteAllText(realQ293, "RESTORED_CONTENT_293");
                string roDst293 = Path.Combine(dir293, "dest_ro.vbs");
                File.WriteAllText(roDst293, "OLD_RO");
                File.SetAttributes(roDst293, FileAttributes.ReadOnly);
                if (!eng293.RestoreQuarantineItem("20261202_000000_000_abcdef_doc.vbs.quar", roDst293, out qErr293) ||
                    File.ReadAllText(roDst293) != "RESTORED_CONTENT_293")
                {
                    Console.Error.WriteLine("T293.b failed: RestoreQuarantineItem failed to overwrite ReadOnly destination: " + qErr293);
                    Environment.Exit(293);
                }
                // V14-L6: mismatched token must NOT return stale _tgBotUsernameCached
                System.Reflection.FieldInfo fUser293 = typeof(UsbEngine).GetField("_tgBotUsernameCached", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.FieldInfo fTok293 = typeof(UsbEngine).GetField("_tgBotUsernameToken", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                fUser293.SetValue(eng293, "stale_bot_293");
                fTok293.SetValue(eng293, "111111:OLDTOKEN");
                eng293.SaveFleetAndNotifyConfig("Standalone", "", "", 47821, "", "", false, false, false, false, false, "222222:NEWTOKEN", "999", "", "", false);
                fUser293.SetValue(eng293, "stale_bot_293");
                fTok293.SetValue(eng293, "111111:OLDTOKEN");
                DashboardState ds293 = eng293.GetDashboardData();
                if (!string.IsNullOrEmpty(ds293.TelegramBotUsername))
                {
                    Console.Error.WriteLine("T293.c failed: GetDashboardData leaked stale TelegramBotUsername for different token");
                    Environment.Exit(293);
                }
            }

            // Test 294 (V14-M2, V14-L7): Disposing 1st handle of shared EventWaitHandle without .Reset() keeps 2nd handle signaled; Expect100Continue=false; Pending empty HwHash backfills
            {
                string evNm294 = @"Local\DaysprojectUSBLockT294Beacon_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                using (System.Threading.EventWaitHandle h2_294 = new System.Threading.EventWaitHandle(true, System.Threading.EventResetMode.ManualReset, evNm294))
                {
                    using (System.Threading.EventWaitHandle h1_294 = new System.Threading.EventWaitHandle(true, System.Threading.EventResetMode.ManualReset, evNm294))
                    {
                        // Dispose h1 without Reset() (exact V14-M2 pattern)
                    }
                    using (System.Threading.EventWaitHandle probe294 = System.Threading.EventWaitHandle.OpenExisting(evNm294))
                    {
                        if (!h2_294.WaitOne(0) || !probe294.WaitOne(0))
                        {
                            Console.Error.WriteLine("T294.a failed: disposing first beacon handle cleared second handle signal");
                            Environment.Exit(294);
                        }
                    }
                }
                System.Threading.EventWaitHandle gone294;
                if (System.Threading.EventWaitHandle.TryOpenExisting(evNm294, out gone294))
                {
                    gone294.Dispose();
                    Console.Error.WriteLine("T294.a2 failed: shared beacon event lingered after all handles disposed");
                    Environment.Exit(294);
                }
                // Trigger FleetAgentClient static constructor and verify Expect100Continue == false
                if (FleetAgentClient.LocalHardwareHash == "__NEVER__" || System.Net.ServicePointManager.Expect100Continue)
                {
                    Console.Error.WriteLine("T294.b failed: ServicePointManager.Expect100Continue was not disabled");
                    Environment.Exit(294);
                }
                // Pending node with empty HardwareHash backfills on next non-empty hwHash heartbeat
                string dir294 = Path.Combine(tempDir, "t294_pin");
                Directory.CreateDirectory(dir294);
                string key294 = "KEY294_SECRET_1234";
                FleetHubServer hub294 = new FleetHubServer(Path.Combine(dir294, "nodes.json"), 0, key294, true, null, null, null);
                string err294;
                if (!hub294.Start(out err294)) Environment.Exit(294);
                try
                {
                    string u294 = "http://127.0.0.1:" + hub294.BoundPort;
                    string s294, g294, a294, p294, e294; List<FleetCommandItem> c294;
                    FleetAgentClient.SendHeartbeat(u294, key294, new Dictionary<string, object> { { "deviceId", "PN294A" }, { "hwHash", "" }, { "machineName", "PC-294" }, { "version", "v3.8.0" } }, out s294, out g294, out a294, out p294, out c294, out e294);
                    FleetAgentClient.SendHeartbeat(u294, key294, new Dictionary<string, object> { { "deviceId", "PN294A" }, { "hwHash", "HW294PIN" }, { "machineName", "PC-294" }, { "version", BuildVersion.Short } }, out s294, out g294, out a294, out p294, out c294, out e294);
                    FleetNodeRecord rec294 = hub294.FindNodeByExactDeviceId("PN294A");
                    if (rec294 == null || rec294.HardwareHash != "HW294PIN")
                    {
                        Console.Error.WriteLine("T294.c failed: Pending node with empty HardwareHash did not backfill and pin new hwHash");
                        Environment.Exit(294);
                    }
                }
                finally { hub294.Stop(); }
            }

            // Test 295 (V15-H1): FleetCrypto SyncHubFirewallRuleAsync concurrent port update re-enters cleanly without _fwWorkerRunning deadlock
            {
                List<int> appliedPorts295 = new List<int>();
                System.Threading.ManualResetEventSlim done295 = new System.Threading.ManualResetEventSlim(false);
                FleetCrypto.FirewallApplyOverrideForTest = delegate(int p295)
                {
                    lock (appliedPorts295) { appliedPorts295.Add(p295); }
                    if (p295 == 47821)
                    {
                        // Simulate rapid port change mid-flight while worker is running
                        FleetCrypto.SyncHubFirewallRuleAsync(48900);
                    }
                    else if (p295 == 48900)
                    {
                        done295.Set();
                    }
                };
                try
                {
                    FleetCrypto.SyncHubFirewallRuleAsync(47821);
                    if (!done295.Wait(3000))
                    {
                        Console.Error.WriteLine("T295.a failed: second concurrent port 48900 was never applied (worker deadlocked)");
                        Environment.Exit(295);
                    }
                    System.Reflection.FieldInfo fRun295 = typeof(FleetCrypto).GetField("_fwWorkerRunning", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
                    int runVal295 = 1;
                    for (int w295 = 0; w295 < 40; w295++)
                    {
                        runVal295 = (int)fRun295.GetValue(null);
                        if (runVal295 == 0) break;
                        System.Threading.Thread.Sleep(25);
                    }
                    if (runVal295 != 0 || appliedPorts295.Count < 2 || appliedPorts295[appliedPorts295.Count - 1] != 48900)
                    {
                        Console.Error.WriteLine("T295.b failed: _fwWorkerRunning stuck=" + runVal295 + " count=" + appliedPorts295.Count);
                        Environment.Exit(295);
                    }
                }
                finally
                {
                    FleetCrypto.FirewallApplyOverrideForTest = null;
                    done295.Dispose();
                }
            }

            // Test 296 (V15-H2): Cross-instance pending_hub_approvals.json handover & replay rejection across GUI <-> Service
            {
                string dir296 = Path.Combine(tempDir, "t296_handover");
                Directory.CreateDirectory(dir296);
                using (UsbEngine eng296A = new UsbEngine(dir296, true))
                using (UsbEngine eng296B = new UsbEngine(dir296, true))
                {
                    // Both instances constructed BEFORE recording (simulates live Service + GUI handover)
                    eng296A.RecordPendingHubApprovalEvent("ND296A", "REQ296", "Penyimpanan USB: SanDisk Ultra (USB\\VID_0781&PID_5581 \u00b7 SN:SER296A)");
                    FleetNodeRecord nd296 = new FleetNodeRecord { DeviceId = "ND296A", MachineName = "PC-296", Status = "Approved" };
                    string syncJson296 = "{\"FriendlyName\":\"SanDisk Ultra\",\"Class\":\"DiskDrive\",\"InstanceId\":\"USB\\\\VID_0781&PID_5581\\\\SER296A\",\"HardwareId\":\"USB\\\\VID_0781&PID_5581\",\"SerialNumber\":\"SER296A\",\"MatchScope\":\"Serial\",\"IsStorage\":true}";
                    if (!eng296B.ProcessHubAgentPolicySyncEntryForTest(nd296, "APPROVE_WL_REQ", syncJson296, "REQ296"))
                    {
                        Console.Error.WriteLine("T296.a failed: second UsbEngine instance did not reload pending approval from disk");
                        Environment.Exit(296);
                    }
                    DashboardState ds296 = eng296B.GetDashboardData();
                    bool foundStorWl296 = false;
                    for (int wi296 = 0; wi296 < ds296.ClientPolicy.Whitelist.Count; wi296++)
                    {
                        if (ds296.ClientPolicy.Whitelist[wi296].SerialNumber == "SER296A")
                        {
                            foundStorWl296 = true;
                            break;
                        }
                    }
                    if (!foundStorWl296)
                    {
                        Console.Error.WriteLine("T296.b failed: handed-over storage approval not persisted to ClientPolicy Whitelist");
                        Environment.Exit(296);
                    }
                    // Replaying SAME reqId on Instance A must reload Consumed from disk and reject!
                    if (eng296A.ProcessHubAgentPolicySyncEntryForTest(nd296, "APPROVE_WL_REQ", syncJson296, "REQ296"))
                    {
                        Console.Error.WriteLine("T296.c failed: Instance A allowed cross-process replay of already-consumed REQ296");
                        Environment.Exit(296);
                    }
                }
            }

            // Test 297 (V15-H3): Mode Ketat protects integrated Camera when WebcamOnViolation/AntiUnplugEnabled is on; USB\VID_* storage parent re-enable policy
            {
                string dir297 = Path.Combine(tempDir, "t297_modeketat");
                Directory.CreateDirectory(dir297);
                using (UsbEngine eng297 = new UsbEngine(dir297, true))
                {
                    Dictionary<string, PnpNode> g297 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                    PnpNode camParent = new PnpNode { InstanceId = @"USB\VID_04F2&PID_B604\0001", ClassName = "USB", FriendlyName = "USB Composite Device", Service = "usbccgp", Present = true, IsStarted = true };
                    PnpNode camChild = new PnpNode { InstanceId = @"USB\VID_04F2&PID_B604&MI_00\6&1234", ParentId = camParent.InstanceId, ClassName = "Camera", FriendlyName = "Integrated Webcam", Service = "usbvideo", Present = true, IsStarted = true };
                    PnpNode flashParent = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581\SN297", ClassName = "USB", FriendlyName = "USB Mass Storage Device", Service = "USBSTOR", Present = true, ProblemCode = NativeWin32.CM_PROB_DISABLED, HardwareIds = new List<string> { @"USB\VID_0781&PID_5581", @"USB\Class_08&SubClass_06&Prot_50" } };
                    g297[camParent.InstanceId] = camParent;
                    g297[camChild.InstanceId] = camChild;
                    g297[flashParent.InstanceId] = flashParent;

                    eng297.SaveFleetAndNotifyConfig("Standalone", "", "", 47821, "", "", false, false, true, false, false, "", "", "", "", false);
                    HashSet<string> protCamOn = eng297.BuildProtectedSet(g297, new List<Dictionary<string, object>>());
                    if (!protCamOn.Contains(camChild.InstanceId) || !protCamOn.Contains(camParent.InstanceId))
                    {
                        Console.Error.WriteLine("T297.a failed: BuildProtectedSet did not protect Camera + USB parent when WebcamOnViolation=true");
                        Environment.Exit(297);
                    }
                    eng297.SaveFleetAndNotifyConfig("Standalone", "", "", 47821, "", "", false, false, false, false, false, "", "", "", "", false);
                    HashSet<string> protCamOff = eng297.BuildProtectedSet(g297, new List<Dictionary<string, object>>());
                    if (protCamOff.Contains(camChild.InstanceId))
                    {
                        Console.Error.WriteLine("T297.b failed: BuildProtectedSet protected Camera even when WebcamOnViolation=false and AntiUnplugEnabled=false");
                        Environment.Exit(297);
                    }
                    if (!UsbEngine.IsUsbStorageParentNode(flashParent, g297))
                    {
                        Console.Error.WriteLine("T297.c failed: IsUsbStorageParentNode missed disabled USB\\VID_* storage parent");
                        Environment.Exit(297);
                    }
                    Dictionary<string, object> openCfg297 = new Dictionary<string, object> { { "IntendedStorage", "Open" }, { "IntendedPortNew", "Open" } };
                    Dictionary<string, object> lockCfg297 = new Dictionary<string, object> { { "IntendedStorage", "Locked" }, { "IntendedPortNew", "Open" } };
                    if (!UsbEngine.ShouldReEnableUsbNodeUnderPolicy(flashParent, g297, openCfg297, new List<Dictionary<string, object>>(), new List<Dictionary<string, object>>(), protCamOff, true) ||
                        UsbEngine.ShouldReEnableUsbNodeUnderPolicy(flashParent, g297, lockCfg297, new List<Dictionary<string, object>>(), new List<Dictionary<string, object>>(), protCamOff, true))
                    {
                        Console.Error.WriteLine("T297.d failed: ShouldReEnableUsbNodeUnderPolicy did not enforce Storage Open vs Locked on USB\\VID_* storage parent");
                        Environment.Exit(297);
                    }
                }
            }

            // Test 298 (V15-H4): RegisterMasterKey preserves MasterKeyUnlockActive == true when registering an additional key
            {
                string dir298 = Path.Combine(tempDir, "t298_mk");
                Directory.CreateDirectory(dir298);
                using (UsbEngine eng298 = new UsbEngine(dir298, true))
                {
                    Dictionary<string, PnpNode> liveGraph298 = FastPnp.ScanGraph(true);
                    string pickInst298 = null;
                    foreach (PnpNode n298 in liveGraph298.Values)
                    {
                        if (n298.Present && n298.InstanceId.StartsWith(@"USB\VID_", StringComparison.OrdinalIgnoreCase))
                        {
                            pickInst298 = n298.InstanceId;
                            break;
                        }
                    }
                    if (!string.IsNullOrEmpty(pickInst298))
                    {
                        string secPath298 = Path.Combine(dir298, "config", "security.json");
                        eng298.GetDashboardData();
                        var js298 = new System.Web.Script.Serialization.JavaScriptSerializer();
                        Dictionary<string, object> sec298 = File.Exists(secPath298)
                            ? js298.Deserialize<Dictionary<string, object>>(File.ReadAllText(secPath298))
                            : new Dictionary<string, object>();
                        sec298["MasterKeyEnabled"] = true;
                        sec298["MasterKeyUnlockActive"] = true;
                        sec298["MasterKeyRestoreMode"] = "Full";
                        File.WriteAllText(secPath298, js298.Serialize(sec298));
                        if (!eng298.RegisterMasterKey(pickInst298))
                        {
                            Console.Error.WriteLine("T298.a failed: RegisterMasterKey returned false for live USB node");
                            Environment.Exit(298);
                        }
                        Dictionary<string, object> after298 = js298.Deserialize<Dictionary<string, object>>(File.ReadAllText(secPath298));
                        if (!after298.ContainsKey("MasterKeyUnlockActive") || !Convert.ToBoolean(after298["MasterKeyUnlockActive"]))
                        {
                            Console.Error.WriteLine("T298.b failed: RegisterMasterKey wiped MasterKeyUnlockActive=true!");
                            Environment.Exit(298);
                        }
                    }
                }
            }

            // Test 299 (V15-H5, V15-M2): Hardware-attested storage detection rejects spoofed DisplayName keyboards
            {
                if (!UsbEngine.HasStorageHardwareIdToken(new string[] { @"USB\Class_08&SubClass_06&Prot_50" }) ||
                    !UsbEngine.HasStorageHardwareIdToken(new string[] { @"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra" }) ||
                    !UsbEngine.HasStorageHardwareIdToken(new string[] { @"SD\Class_STORAGE" }) ||
                    UsbEngine.HasStorageHardwareIdToken(new string[] { @"USB\VID_1234&PID_5678", @"HID\VID_1234&PID_5678" }))
                {
                    Console.Error.WriteLine("T299.a failed: HasStorageHardwareIdToken classification mismatch");
                    Environment.Exit(299);
                }
                Dictionary<string, PnpNode> g299 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode spoofKb299 = new PnpNode
                {
                    InstanceId = @"USB\VID_DEAD&PID_BEEF\BADUSB01",
                    ClassName = "Keyboard",
                    FriendlyName = "USB Mass Storage Flash Disk SSD Card Reader",
                    Service = "HidUsb",
                    Present = true,
                    IsStarted = true,
                    HardwareIds = new List<string> { @"USB\VID_DEAD&PID_BEEF", @"USB\Class_03&SubClass_01" }
                };
                g299[spoofKb299.InstanceId] = spoofKb299;
                if (UsbEngine.IsUsbStorageParentNode(spoofKb299, g299))
                {
                    Console.Error.WriteLine("T299.b failed: spoofed DisplayName keyboard misclassified as storage parent");
                    Environment.Exit(299);
                }
            }

            // Test 300 (V15-H6): BadUsbGuard Rule #3 initial baseline + MarkRecentNewHidWindow + 4-arg SessionHelperRunner.Run
            {
                using (BadUsbGuard guard300 = new BadUsbGuard(engine, null))
                {
                    HashSet<string> base300 = guard300.GetRule3InitialBaselineForTest();
                    if (base300 == null)
                    {
                        Console.Error.WriteLine("T300.a failed: GetRule3InitialBaselineForTest returned null");
                        Environment.Exit(300);
                    }
                    guard300.MarkRecentNewHidWindow();
                    System.Reflection.FieldInfo fHas300 = typeof(BadUsbGuard).GetField("_hasNewUsbHid", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    System.Reflection.FieldInfo fTick300 = typeof(BadUsbGuard).GetField("_newHidPluggedTickMs", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    if (fHas300 == null || fTick300 == null || !(bool)fHas300.GetValue(guard300) || (long)fTick300.GetValue(guard300) <= 0L)
                    {
                        Console.Error.WriteLine("T300.b failed: MarkRecentNewHidWindow did not arm _hasNewUsbHid / _newHidPluggedTickMs");
                        Environment.Exit(300);
                    }
                }
                System.Reflection.MethodInfo mRun300 = typeof(SessionHelperRunner).GetMethod("Run", new Type[] { typeof(bool), typeof(string), typeof(string), typeof(bool) });
                if (mRun300 == null)
                {
                    Console.Error.WriteLine("T300.c failed: 4-arg SessionHelperRunner.Run(..., hasHotNewHid) overload missing");
                    Environment.Exit(300);
                }
            }

            // Test 301 (V15-H7, V15-M5, V15-L2): Space-padded/.jse/.com traps, 27-char orphan quarantine prefix, canonical restore bypass
            {
                if (!UsbEngine.IsDangerousUsbMalwareFile(@"E:\Sub\Laporan_Ujian.pdf   .exe", false) ||
                    !UsbEngine.IsDangerousUsbMalwareFile(@"E:\Sub\Foto.jpg .lnk", false) ||
                    !UsbEngine.IsDangerousUsbMalwareFile(@"E:\Sub\Invoice.pdf.jse", false) ||
                    !UsbEngine.IsDangerousUsbMalwareFile(@"E:\Sub\Nota.docx.com", false) ||
                    UsbEngine.IsDangerousUsbMalwareFile(@"E:\Sub\Dokumen_Asli.pdf", false))
                {
                    Console.Error.WriteLine("T301.a failed: IsDangerousUsbMalwareFile double-extension/space-padding check failed");
                    Environment.Exit(301);
                }
                string dir301 = Path.Combine(tempDir, "t301_quar");
                Directory.CreateDirectory(dir301);
                using (UsbEngine eng301 = new UsbEngine(dir301, true))
                {
                    string qDir301 = Path.Combine(dir301, "quarantine");
                    Directory.CreateDirectory(qDir301);
                    string orphanNew = "20261202_141520_123_a1b2c3_Laporan.pdf.exe.quar";
                    string orphanOld = "20261202_141520_123_LegacyTrap.vbs.quar";
                    File.WriteAllText(Path.Combine(qDir301, orphanNew), "TRAP_NEW");
                    File.WriteAllText(Path.Combine(qDir301, orphanOld), "TRAP_OLD");
                    DashboardState ds301 = eng301.GetDashboardData();
                    string parsedNew = null, parsedOld = null;
                    for (int qi301 = 0; qi301 < ds301.QuarantineItems.Count; qi301++)
                    {
                        if (ds301.QuarantineItems[qi301].QuarantineFileName == orphanNew) parsedNew = ds301.QuarantineItems[qi301].OriginalName;
                        if (ds301.QuarantineItems[qi301].QuarantineFileName == orphanOld) parsedOld = ds301.QuarantineItems[qi301].OriginalName;
                    }
                    if (parsedNew != "Laporan.pdf.exe" || parsedOld != "LegacyTrap.vbs")
                    {
                        Console.Error.WriteLine("T301.b failed: quarantine prefix parsing mismatch (new=" + parsedNew + ", old=" + parsedOld + ")");
                        Environment.Exit(301);
                    }
                    // Canonical restore bypass: restore using forward-slash path, then inspect using uppercase/backslash path
                    string dst301 = Path.Combine(dir301, "Restored_Trap.pdf.exe");
                    string dstForward301 = dst301.Replace('\\', '/').ToLowerInvariant();
                    string err301;
                    if (!eng301.RestoreQuarantineItem(orphanNew, dstForward301, out err301) || !File.Exists(dst301))
                    {
                        Console.Error.WriteLine("T301.c failed: RestoreQuarantineItem failed: " + err301);
                        Environment.Exit(301);
                    }
                    if (eng301.InspectAndQuarantineUsbFile(dst301.ToUpperInvariant(), "USB-T301"))
                    {
                        Console.Error.WriteLine("T301.d failed: restored file was immediately re-quarantined due to non-canonical bypass key!");
                        Environment.Exit(301);
                    }
                }
            }

            // Test 302 (V15-H8, V15-H9, V15-M9): Device Manager MMC extension CLSID, SyncSystemToolLocksForCurrentUsersPass, offline hive helper safety
            {
                if (!string.Equals(UsbEngine.RegMmcDevMgmtExtPath, @"Software\Policies\Microsoft\MMC\{90087284-d6d6-11d0-8353-00a0c90640bf}", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T302.a failed: RegMmcDevMgmtExtPath CLSID mismatch");
                    Environment.Exit(302);
                }
                engine.SyncSystemToolLocksForCurrentUsersPass(); // safe portable no-op
                if (NativeWin32.TryCleanOfflineUserHive("", null) || NativeWin32.TryCleanOfflineUserHive(Path.Combine(tempDir, "missing_ntuser.dat"), delegate { }))
                {
                    Console.Error.WriteLine("T302.b failed: TryCleanOfflineUserHive accepted missing/null path");
                    Environment.Exit(302);
                }
            }

            // Test 303 (V15-H10): Re-importing Agent .usblock on Approved Agent preserves ScheduleLastSlot & PowerScheduleLastRunKey
            {
                string dir303Srv = Path.Combine(tempDir, "t303_srv");
                string dir303Ag = Path.Combine(tempDir, "t303_ag");
                Directory.CreateDirectory(dir303Srv);
                Directory.CreateDirectory(dir303Ag);
                string key303 = "KEY303_SECRET_9999";
                string bundle303 = Path.Combine(tempDir, "t303_agent.usblock");
                using (UsbEngine srv303 = new UsbEngine(dir303Srv, true))
                using (UsbEngine ag303 = new UsbEngine(dir303Ag, true))
                {
                    srv303.SaveFleetAndNotifyConfig("Coordinator", "", "", 47821, "", key303, false, false, false, false, false, "", "", "", "", false);
                    srv303.ExportAgentConfigFile(bundle303);

                    ag303.SaveScheduleConfig(true, "1,2,3,4,5", "08:00", "17:00", "Open", "Full");
                    string agSecPath303 = Path.Combine(dir303Ag, "config", "security.json");
                    var js303 = new System.Web.Script.Serialization.JavaScriptSerializer();
                    Dictionary<string, object> agSec303 = js303.Deserialize<Dictionary<string, object>>(File.ReadAllText(agSecPath303));
                    agSec303["FleetRole"] = "Agent";
                    agSec303["EnrollmentStatus"] = "Approved";
                    agSec303["FleetSecretKey"] = key303;
                    agSec303["PinEnabled"] = true;
                    agSec303["PinHash"] = "HASH303";
                    agSec303["CurrentMode"] = "Full";
                    agSec303["ScheduleEnabled"] = true;
                    agSec303["ScheduleLastSlot"] = "2026-12-02:IN:Open";
                    agSec303["PowerScheduleLastRunKey"] = "2026-12-02|17:30|Shutdown";
                    File.WriteAllText(agSecPath303, js303.Serialize(agSec303));

                    ag303.ImportConfigFile(bundle303);
                    Dictionary<string, object> after303 = js303.Deserialize<Dictionary<string, object>>(File.ReadAllText(agSecPath303));
                    if (Convert.ToString(after303["ScheduleLastSlot"]) != "2026-12-02:IN:Open" ||
                        Convert.ToString(after303["PowerScheduleLastRunKey"]) != "2026-12-02|17:30|Shutdown")
                    {
                        Console.Error.WriteLine("T303 failed: Agent .usblock re-import wiped ScheduleLastSlot or PowerScheduleLastRunKey!");
                        Environment.Exit(303);
                    }
                }
            }

            // Test 304 (V15-H11): Post-uninstall SaveSecurityConfig/SaveScheduleConfig/SaveFleetAndNotifyConfig never resurrect scrubbed security.json
            {
                string dir304 = Path.Combine(tempDir, "t304_uninst");
                Directory.CreateDirectory(dir304);
                using (UsbEngine eng304 = new UsbEngine(dir304, true))
                {
                    eng304.SaveFleetAndNotifyConfig("Standalone", "PC-304", "", 47821, "", "", true, false, false, false, false, "123456:SECRET304", "999888", "", "", false);
                    string sec304 = Path.Combine(dir304, "config", "security.json");
                    if (!File.Exists(sec304)) Environment.Exit(304);
                    eng304.ScrubSensitiveDataForUninstallLocked();
                    string scrubbedText304 = File.Exists(sec304) ? File.ReadAllText(sec304) : "";
                    if (scrubbedText304.IndexOf("SECRET304", StringComparison.Ordinal) >= 0 || File.Exists(sec304 + ".bak"))
                    {
                        Console.Error.WriteLine("T304.a failed: ScrubSensitiveDataForUninstallLocked left secret or .bak");
                        Environment.Exit(304);
                    }
                    eng304.SaveFleetAndNotifyConfig("Standalone", "PC-304", "", 47821, "", "", true, false, false, false, false, "123456:LEAK304", "999888", "", "", false);
                    eng304.SaveScheduleConfig(true, "1,2,3,4,5", "08:00", "17:00", "Safe", "Full");
                    eng304.SavePowerScheduleConfig(true, "Shutdown", "1,2,3,4,5", "17:30", 60, "");
                    eng304.SaveIdleLockConfig(true, 10, "Full");
                    string postText304 = File.Exists(sec304) ? File.ReadAllText(sec304) : "";
                    if (postText304 != scrubbedText304 || postText304.IndexOf("LEAK304", StringComparison.Ordinal) >= 0 || File.Exists(sec304 + ".bak"))
                    {
                        Console.Error.WriteLine("T304.b failed: post-uninstall save mutated scrubbed security.json or recreated .bak!");
                        Environment.Exit(304);
                    }
                }
            }

            // Test 305 (V15-H12): Offline LAN Desktop Daftar Klien shows Revoked filter pill & allows re-approving Revoked node
            {
                long now305 = FleetCrypto.NowUnix();
                DashboardState st305 = engine.GetDashboardData();
                st305.FleetRole = "Coordinator";
                st305.FleetNodes = new List<FleetNodeRecord>
                {
                    new FleetNodeRecord { DeviceId = "ND325A", MachineName = "PC-ACTIVE", Status = "Approved", LastSeenUnix = now305, LiveMode = "Safe" },
                    new FleetNodeRecord { DeviceId = "ND325P", MachineName = "PC-PENDING", Status = "Pending", LastSeenUnix = now305 },
                    new FleetNodeRecord { DeviceId = "ND325R", MachineName = "PC-REVOKED", Status = "Revoked", LastSeenUnix = now305 - 600 }
                };
                testWin.BindDashboardStateForTest(st305);
                testWin.SwitchTabForTest(MainWindow.TabClients);
                testWin.SetClientFilterForTest("ALL");
                if (!testWin.IsRevokedFilterVisibleForTest() || testWin.GetFleetListCountForTest() != 2)
                {
                    Console.Error.WriteLine("T305.a failed: Revoked filter pill visibility or ALL count mismatch");
                    Environment.Exit(305);
                }
                testWin.SetClientFilterForTest("REV");
                FleetNodeRecord revRow305 = testWin.GetFleetRowTagForTest(0);
                if (testWin.GetFleetListCountForTest() != 1 || revRow305 == null || revRow305.DeviceId != "ND325R")
                {
                    Console.Error.WriteLine("T305.b failed: REV filter did not display Revoked node ND325R");
                    Environment.Exit(305);
                }
                // Verify FleetHubServer.ApproveNode cleanly re-approves a Revoked node
                string dir305 = Path.Combine(tempDir, "t305_reapp");
                Directory.CreateDirectory(dir305);
                FleetHubServer hub305 = new FleetHubServer(Path.Combine(dir305, "nodes.json"), 0, "KEY305_SECRET_1234", true, null, null, null);
                string err305;
                if (!hub305.Start(out err305)) Environment.Exit(305);
                try
                {
                    string u305 = "http://127.0.0.1:" + hub305.BoundPort;
                    string s305, g305, a305, p305, e305; List<FleetCommandItem> c305;
                    FleetAgentClient.SendHeartbeat(u305, "KEY305_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND325R" }, { "hwHash", "HW305R" }, { "machineName", "PC-REVOKED" }, { "version", BuildVersion.Short } }, out s305, out g305, out a305, out p305, out c305, out e305);
                    FleetNodeRecord revRec305, appRec305;
                    if (!hub305.RejectOrRevokeNode("ND325R", "", false, out revRec305) || revRec305.Status != "Revoked" ||
                        !hub305.ApproveNode("ND325R", "", out appRec305) || appRec305.Status != "Approved")
                    {
                        Console.Error.WriteLine("T305.c failed: Revoked node could not be re-approved cleanly");
                        Environment.Exit(305);
                    }
                }
                finally { hub305.Stop(); }
            }

            // Test 306 (V15-M1): client_policy.json omitting or nulling OtpSecret yields deterministic PolicyHash (zero churn)
            {
                string dir306 = Path.Combine(tempDir, "t306_hash");
                Directory.CreateDirectory(dir306);
                using (UsbEngine eng306 = new UsbEngine(dir306, true))
                {
                    eng306.SaveFleetAndNotifyConfig("Coordinator", "", "", 47821, "", "KEY306_SECRET", false, false, false, false, false, "", "", "", "", false);
                    string cpFile306 = Path.Combine(dir306, "config", "client_policy.json");
                    File.WriteAllText(cpFile306, "{\"Format\":\"DaysprojectUSBLockClientPolicy_v1\",\"Security\":{\"PinEnabled\":false},\"Whitelist\":[],\"Blacklist\":[]}");
                    string h1, p1, h2, p2, h3, p3, h4, p4;
                    eng306.BuildHubSharedPolicySnapshotForGroup("KEY306_SECRET", "", out h1, out p1);
                    eng306.BuildHubSharedPolicySnapshotForGroup("KEY306_SECRET", "", out h2, out p2);
                    if (string.IsNullOrEmpty(h1) || h1 != h2)
                    {
                        Console.Error.WriteLine("T306.a failed: PolicyHash churn when OtpSecret is omitted (" + h1 + " vs " + h2 + ")");
                        Environment.Exit(306);
                    }
                    File.WriteAllText(cpFile306, "{\"Format\":\"DaysprojectUSBLockClientPolicy_v1\",\"Security\":{\"PinEnabled\":false,\"OtpSecret\":null},\"Whitelist\":[],\"Blacklist\":[]}");
                    eng306.BuildHubSharedPolicySnapshotForGroup("KEY306_SECRET", "", out h3, out p3);
                    eng306.BuildHubSharedPolicySnapshotForGroup("KEY306_SECRET", "", out h4, out p4);
                    if (string.IsNullOrEmpty(h3) || h3 != h4 || h3 != h1)
                    {
                        Console.Error.WriteLine("T306.b failed: PolicyHash churn when OtpSecret is null (" + h3 + " vs " + h4 + ")");
                        Environment.Exit(306);
                    }
                }
            }

            // Test 307 (V15-M3, V15-M6, V15-L6): RemoveBlacklist / RemoveClientPolicyBlacklist exact InstanceId & Model precedence; USBSTOR extra priority & Blacklist Reason preservation
            {
                string dir307 = Path.Combine(tempDir, "t307_bl");
                Directory.CreateDirectory(dir307);
                using (UsbEngine eng307 = new UsbEngine(dir307, true))
                {
                    eng307.AddBlacklistFromMetadata("SanDisk Unit A", @"USB\VID_0781&PID_5581", "SN307A", @"USB\VID_0781&PID_5581\SN307A", "Serial", "Hilang");
                    eng307.AddBlacklistFromMetadata("SanDisk Model", @"USB\VID_0781&PID_5581", "", "", "Model", "Model dilarang");
                    if (!eng307.RemoveBlacklist(@"USB\VID_0781&PID_5581"))
                    {
                        Console.Error.WriteLine("T307.a failed: RemoveBlacklist failed for Model entry");
                        Environment.Exit(307);
                    }
                    DashboardState ds307a = eng307.GetDashboardData();
                    if (ds307a.Blacklist.Count != 1 || ds307a.Blacklist[0].SerialNumber != "SN307A")
                    {
                        Console.Error.WriteLine("T307.b failed: deleting Model Blacklist wiped unrelated Serial Blacklist entry!");
                        Environment.Exit(307);
                    }
                    eng307.AddClientPolicyBlacklistFromMetadata("SanDisk Unit A", @"USB\VID_0781&PID_5581", "SN307A", @"USB\VID_0781&PID_5581\SN307A", "Serial", "Hilang");
                    eng307.AddClientPolicyBlacklistFromMetadata("SanDisk Model", @"USB\VID_0781&PID_5581", "", "", "Model", "Model dilarang");
                    if (!eng307.RemoveClientPolicyBlacklist(@"USB\VID_0781&PID_5581"))
                    {
                        Console.Error.WriteLine("T307.c failed: RemoveClientPolicyBlacklist failed");
                        Environment.Exit(307);
                    }
                    DashboardState ds307b = eng307.GetDashboardData();
                    if (ds307b.ClientPolicy.Blacklist.Count != 1 || ds307b.ClientPolicy.Blacklist[0].SerialNumber != "SN307A")
                    {
                        Console.Error.WriteLine("T307.d failed: RemoveClientPolicyBlacklist wiped Serial entry when deleting Model entry!");
                        Environment.Exit(307);
                    }
                    // SanitizeSyncedUsbPolicyEntry prioritizes USBSTOR\ ahead of 10 MI_xx extras and preserves Blacklist Reason
                    List<object> rawExtras307 = new List<object>();
                    for (int mi307 = 0; mi307 < 10; mi307++)
                    {
                        rawExtras307.Add(string.Format(@"USB\VID_0781&PID_5581&MI_{0:00}\SN307A", mi307));
                    }
                    rawExtras307.Add(@"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\SN307A&0");
                    Dictionary<string, object> rawBl307 = new Dictionary<string, object>
                    {
                        { "FriendlyName", "SanDisk 307" },
                        { "HardwareId", @"USB\VID_0781&PID_5581" },
                        { "InstanceId", @"USB\VID_0781&PID_5581\SN307A" },
                        { "SerialNumber", "SN307A" },
                        { "MatchScope", "Serial" },
                        { "Reason", "Flashdisk dicuri" },
                        { "ExtraHardwareIds", rawExtras307 }
                    };
                    Dictionary<string, object> cleanBl307 = UsbEngine.SanitizeSyncedUsbPolicyEntry(rawBl307, false, true);
                    List<object> cleanEx307 = cleanBl307 != null && cleanBl307.ContainsKey("ExtraHardwareIds") ? (cleanBl307["ExtraHardwareIds"] as List<object>) : null;
                    bool hasUsbStor307 = false;
                    if (cleanEx307 != null)
                    {
                        for (int ci307 = 0; ci307 < cleanEx307.Count; ci307++)
                        {
                            if (Convert.ToString(cleanEx307[ci307]).StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase)) hasUsbStor307 = true;
                        }
                    }
                    if (cleanBl307 == null || !hasUsbStor307 || cleanEx307.Count > 8 ||
                        !cleanBl307.ContainsKey("Reason") || Convert.ToString(cleanBl307["Reason"]) != "Flashdisk dicuri")
                    {
                        Console.Error.WriteLine("T307.e failed: SanitizeSyncedUsbPolicyEntry dropped USBSTOR extra or Blacklist Reason");
                        Environment.Exit(307);
                    }
                }
            }

            // Test 308 (V15-M7): Cross-process Sleep cancel helpers & portable ExecuteSystemPowerAction Sleep -> Cancel
            {
                int seq308 = IntrusionCaptureHelper.ReadPowerPopupCancelSeq();
                if (seq308 < 0) Environment.Exit(308);
                if (typeof(IntrusionCaptureHelper).GetMethod("SetPendingSleepDeadline", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Public, null, new Type[] { typeof(int) }, null) == null ||
                    typeof(IntrusionCaptureHelper).GetMethod("ClearAndCheckCrossProcessPendingSleep", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Public) == null)
                {
                    Console.Error.WriteLine("T308.a failed: cross-process pending sleep helpers missing");
                    Environment.Exit(308);
                }
                string pErr308;
                if (!engine.ExecuteSystemPowerAction("Sleep", 30, "TEST", "T308", out pErr308) ||
                    !engine.ExecuteSystemPowerAction("Cancel", 0, "TEST", "T308", out pErr308))
                {
                    Console.Error.WriteLine("T308.b failed: portable Sleep/Cancel power action returned false");
                    Environment.Exit(308);
                }
            }

            // Test 309 (V15-M8): Partial-Custom modes trigger Auto-Idle/Win+L lock while never downgrading stricter modes
            {
                Dictionary<string, object> cdOnly309 = new Dictionary<string, object> { { "CurrentMode", "Custom" }, { "IntendedCdRom", "Locked" } };
                Dictionary<string, object> stOnly309 = new Dictionary<string, object> { { "CurrentMode", "Custom" }, { "IntendedStorage", "Locked" } };
                Dictionary<string, object> portOnly309 = new Dictionary<string, object> { { "CurrentMode", "Custom" }, { "IntendedPortNew", "Locked" } };
                Dictionary<string, object> safe309 = new Dictionary<string, object> { { "CurrentMode", "Safe" } };
                Dictionary<string, object> full309 = new Dictionary<string, object> { { "CurrentMode", "Full" } };
                if (!UsbEngine.IsCurrentStateLooserThanTargetPreset(cdOnly309, "Safe") ||
                    !UsbEngine.IsCurrentStateLooserThanTargetPreset(stOnly309, "Safe") ||
                    !UsbEngine.IsCurrentStateLooserThanTargetPreset(portOnly309, "Full") ||
                    UsbEngine.IsCurrentStateLooserThanTargetPreset(safe309, "ReadOnly") ||
                    UsbEngine.IsCurrentStateLooserThanTargetPreset(full309, "Full"))
                {
                    Console.Error.WriteLine("T309.a failed: IsCurrentStateLooserThanTargetPreset logic error");
                    Environment.Exit(309);
                }
                string dir309 = Path.Combine(tempDir, "t309_idle");
                Directory.CreateDirectory(dir309);
                using (UsbEngine eng309 = new UsbEngine(dir309, true))
                {
                    eng309.SaveIdleLockConfig(true, 10, "Safe");
                    string secPath309 = Path.Combine(dir309, "config", "security.json");
                    var js309 = new System.Web.Script.Serialization.JavaScriptSerializer();
                    Dictionary<string, object> sec309 = js309.Deserialize<Dictionary<string, object>>(File.ReadAllText(secPath309));
                    sec309["CurrentMode"] = "Custom";
                    sec309["IntendedCdRom"] = "Locked";
                    sec309["IntendedStorage"] = "Open";
                    File.WriteAllText(secPath309, js309.Serialize(sec309));
                    if (!eng309.TriggerAutoIdleOrSessionLock("Win+L T309"))
                    {
                        Console.Error.WriteLine("T309.b failed: TriggerAutoIdleOrSessionLock skipped partial Custom (CdRom-only) vs Safe!");
                        Environment.Exit(309);
                    }
                    Dictionary<string, object> after309 = js309.Deserialize<Dictionary<string, object>>(File.ReadAllText(secPath309));
                    if (Convert.ToString(after309["CurrentMode"]) != "Safe")
                    {
                        Console.Error.WriteLine("T309.c failed: Expected CurrentMode=Safe after auto-lock, got " + after309["CurrentMode"]);
                        Environment.Exit(309);
                    }
                }
            }

            // Test 310 (V15-M10): ExportConfigFile and ExportUsbHistoryCsv reject NTFS junction destination paths
            {
                string dir310Real = Path.Combine(tempDir, "t310_real");
                string dir310Junc = Path.Combine(tempDir, "t310_junc");
                Directory.CreateDirectory(dir310Real);
                try
                {
                    ProcessStartInfo psiJ310 = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                        string.Format("/c mklink /J \"{0}\" \"{1}\"", dir310Junc, dir310Real))
                    { UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden };
                    using (Process pj310 = Process.Start(psiJ310)) { if (pj310 != null) pj310.WaitForExit(3000); }
                    if (Directory.Exists(dir310Junc) && NativeWin32.IsPathOrAncestorReparsePoint(Path.Combine(dir310Junc, "test.usblock"), null))
                    {
                        bool expCfgBlocked = false, expHistBlocked = false;
                        try { engine.ExportConfigFile(Path.Combine(dir310Junc, "cfg.usblock")); }
                        catch (InvalidOperationException) { expCfgBlocked = true; }
                        try { engine.ExportUsbHistoryCsv(Path.Combine(dir310Junc, "hist.csv")); }
                        catch (InvalidOperationException) { expHistBlocked = true; }
                        if (!expCfgBlocked || !expHistBlocked)
                        {
                            Console.Error.WriteLine("T310 failed: ExportConfigFile or ExportUsbHistoryCsv wrote through NTFS junction!");
                            Environment.Exit(310);
                        }
                    }
                }
                finally
                {
                    try { if (Directory.Exists(dir310Junc)) Directory.Delete(dir310Junc, false); } catch { }
                }
            }

            // Test 311 (V15-M11): ReadBoundedImageBytesForFleet re-encodes oversized PNG -> bounded JPEG; SendEventDetailed succeeds with valid JPEG
            {
                string bigPng311 = Path.Combine(tempDir, "t311_big.png");
                using (System.Drawing.Bitmap bmp311 = new System.Drawing.Bitmap(320, 240))
                {
                    Random rnd311 = new Random(413);
                    for (int y311 = 0; y311 < 240; y311++)
                    {
                        for (int x311 = 0; x311 < 320; x311++)
                        {
                            bmp311.SetPixel(x311, y311, System.Drawing.Color.FromArgb(rnd311.Next(256), rnd311.Next(256), rnd311.Next(256)));
                        }
                    }
                    bmp311.Save(bigPng311, System.Drawing.Imaging.ImageFormat.Png);
                }
                long origLen311 = new FileInfo(bigPng311).Length;
                byte[] bounded311 = IntrusionCaptureHelper.ReadBoundedImageBytesForFleet(bigPng311, 70000);
                if (origLen311 <= 70000 || bounded311 == null || bounded311.Length == 0 || bounded311.Length > 70000 ||
                    bounded311[0] != 0xFF || bounded311[1] != 0xD8 || bounded311[2] != 0xFF)
                {
                    Console.Error.WriteLine("T311.a failed: ReadBoundedImageBytesForFleet failed to re-encode oversized PNG (" + origLen311 + " -> " + (bounded311 != null ? bounded311.Length : -1) + ")");
                    Environment.Exit(311);
                }
                string dir311 = Path.Combine(tempDir, "t311_hub");
                Directory.CreateDirectory(dir311);
                byte[] rxShot311 = null;
                System.Threading.ManualResetEventSlim gotEv311 = new System.Threading.ManualResetEventSlim(false);
                FleetHubServer hub311 = new FleetHubServer(Path.Combine(dir311, "nodes.json"), 0, "KEY311_SECRET_1234", true, null,
                    delegate(FleetNodeRecord n311, string t311, string ti311, string b311, string r311, byte[] sh311, byte[] cm311)
                    {
                        rxShot311 = sh311;
                        gotEv311.Set();
                    }, null);
                string err311;
                if (!hub311.Start(out err311)) Environment.Exit(311);
                string prevHw311 = FleetAgentClient.LocalHardwareHash;
                try
                {
                    string u311 = "http://127.0.0.1:" + hub311.BoundPort;
                    FleetAgentClient.LocalHardwareHash = "HW311A";
                    string s311, g311, a311, p311, e311; List<FleetCommandItem> c311;
                    FleetAgentClient.SendHeartbeat(u311, "KEY311_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND332A" }, { "hwHash", "HW311A" }, { "machineName", "PC-311" }, { "version", BuildVersion.Short } }, out s311, out g311, out a311, out p311, out c311, out e311);
                    FleetNodeRecord ap311; hub311.ApproveNode("ND332A", "", out ap311);
                    string sendErr311;
                    bool evOk311 = FleetAgentClient.SendEventDetailed(u311, "KEY311_SECRET_1234", "ND332A", "ALERT", "USB Ditolak", "Test", "REQ311", bigPng311, null, out sendErr311);
                    if (!evOk311 || !gotEv311.Wait(2500) || rxShot311 == null || rxShot311.Length == 0)
                    {
                        Console.Error.WriteLine("T311.b failed: SendEventDetailed did not deliver attachment: " + sendErr311);
                        Environment.Exit(311);
                    }
                }
                finally
                {
                    FleetAgentClient.LocalHardwareHash = prevHw311;
                    hub311.Stop();
                    gotEv311.Dispose();
                }
            }

            // Test 312 (V15-M12, V15-L6): Coordinator /bantuan, /info <ID>, empty-arg /setujui & /pesan, and PolicySyncEntryValidator rejection flips cmdOk=false
            {
                string dir312 = Path.Combine(tempDir, "t312_tg");
                Directory.CreateDirectory(dir312);
                using (UsbEngine eng312 = new UsbEngine(dir312, true))
                {
                    bool rxCmdOk312 = true;
                    string rxSum312 = string.Empty;
                    System.Threading.ManualResetEventSlim gotRes312 = new System.Threading.ManualResetEventSlim(false);
                    FleetHubServer hub312 = new FleetHubServer(Path.Combine(dir312, "nodes.json"), 0, "KEY312_SECRET_1234", true, null, null,
                        delegate(FleetNodeRecord n312, string cid312, string cname312, string rchat312, bool ok312, string sum312, byte[] ph312, bool isCam312)
                        {
                            if (cname312 == "APPROVE_WL_REQ")
                            {
                                rxCmdOk312 = ok312;
                                rxSum312 = sum312 ?? string.Empty;
                                gotRes312.Set();
                            }
                        });
                    eng312.AttachFleetHubForTest(hub312);
                    string err312;
                    if (!hub312.Start(out err312)) Environment.Exit(312);
                    string prevHw312 = FleetAgentClient.LocalHardwareHash;
                    try
                    {
                        string u312 = "http://127.0.0.1:" + hub312.BoundPort;
                        FleetAgentClient.LocalHardwareHash = "HW312A";
                        string s312, g312, a312, p312, e312; List<FleetCommandItem> c312;
                        FleetAgentClient.SendHeartbeat(u312, "KEY312_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND342A" }, { "hwHash", "HW312A" }, { "machineName", "PC-312" }, { "version", BuildVersion.Short } }, out s312, out g312, out a312, out p312, out c312, out e312);
                        FleetNodeRecord ap312; hub312.ApproveNode("ND342A", "", out ap312);

                        bool sc312;
                        if (!eng312.RunHubTelegramTextCommandForTest("/bantuan", out sc312) ||
                            !eng312.RunHubTelegramTextCommandForTest("/setujui", out sc312) ||
                            !eng312.RunHubTelegramTextCommandForTest("/pesan", out sc312) ||
                            !eng312.RunHubTelegramTextCommandForTest("/info ND342A", out sc312) ||
                            !eng312.RunHubTelegramTextCommandForTest("/screen ND342A", out sc312))
                        {
                            Console.Error.WriteLine("T312.a failed: Coordinator Telegram command (/bantuan, /info, /setujui, /pesan, /screen) not handled");
                            Environment.Exit(312);
                        }
                        FleetAgentClient.SendHeartbeat(u312, "KEY312_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND342A" }, { "hwHash", "HW312A" }, { "machineName", "PC-312" }, { "version", BuildVersion.Short } }, out s312, out g312, out a312, out p312, out c312, out e312);
                        bool gotInfoCmd312 = false;
                        bool gotScreenCmd312 = false;
                        if (c312 != null)
                        {
                            for (int ci312 = 0; ci312 < c312.Count; ci312++)
                            {
                                if (c312[ci312].Cmd == "GET_INFO") gotInfoCmd312 = true;
                                if (c312[ci312].Cmd == "SCREENSHOT") gotScreenCmd312 = true;
                            }
                        }
                        if (gotInfoCmd312 || !gotScreenCmd312)
                        {
                            Console.Error.WriteLine("T312.b failed: expected /info desktop-only & /screen queued SCREENSHOT");
                            Environment.Exit(312);
                        }

                        // V15-L6: Record pending approval for VID_0781&PID_5581, queue APPROVE_WL_REQ, then reply with tampered VID_DEAD&PID_BEEF -> PolicySyncEntryValidator flips cmdOk=false!
                        eng312.RecordPendingHubApprovalEvent("ND342A", "REQ312", "Penyimpanan USB: Genuine (USB\\VID_0781&PID_5581 \u00b7 SN:SER312)");
                        FleetNodeRecord m312; bool self312;
                        hub312.QueueCommandToExactDeviceId("ND342A", "APPROVE_WL_REQ", "REQ312", "", "12345", out m312, out self312);
                        FleetAgentClient.SendHeartbeat(u312, "KEY312_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND342A" }, { "hwHash", "HW312A" }, { "machineName", "PC-312" }, { "version", BuildVersion.Short } }, out s312, out g312, out a312, out p312, out c312, out e312);
                        string wlCmdId312 = string.Empty;
                        if (c312 != null) { for (int ci312 = 0; ci312 < c312.Count; ci312++) if (c312[ci312].Cmd == "APPROVE_WL_REQ") wlCmdId312 = c312[ci312].CmdId; }
                        string tamperedJson312 = "{\"FriendlyName\":\"Evil\",\"HardwareId\":\"USB\\\\VID_DEAD&PID_BEEF\",\"InstanceId\":\"USB\\\\VID_DEAD&PID_BEEF\\\\EVIL1\",\"SerialNumber\":\"EVIL1\",\"MatchScope\":\"Serial\",\"IsStorage\":true}";
                        FleetAgentClient.SendCommandResult(u312, "KEY312_SECRET_1234", "ND342A", wlCmdId312, "APPROVE_WL_REQ", "12345", true, "<b>Whitelist Ditambahkan</b>", null, false, tamperedJson312);
                        if (!gotRes312.Wait(2500) || rxCmdOk312 || rxSum312.IndexOf("Ditolak Server", StringComparison.OrdinalIgnoreCase) < 0)
                        {
                            Console.Error.WriteLine("T312.c failed: PolicySyncEntryValidator rejection did not flip cmdOk=false (ok=" + rxCmdOk312 + ", sum=" + rxSum312 + ")");
                            Environment.Exit(312);
                        }
                    }
                    finally
                    {
                        FleetAgentClient.LocalHardwareHash = prevHw312;
                        eng312.StopFleetHubServer();
                        gotRes312.Dispose();
                    }
                }
            }

            // Test 313 (V15-L3, V15-L4): SaveClientPolicySchedule allows equal start/end when disabled; SaveClientPolicyPowerSchedule supports Sleep cleanly
            {
                string dir313 = Path.Combine(tempDir, "t313_sched");
                Directory.CreateDirectory(dir313);
                using (UsbEngine eng313 = new UsbEngine(dir313, true))
                {
                    eng313.SaveClientPolicySchedule(false, "", "08:00", "08:00", "Safe", "Full");
                    eng313.SaveClientPolicyPowerSchedule(true, "Sleep", "1,2,3,4,5", "18:00", 60, "Istirahat malam");
                    DashboardState ds313 = eng313.GetDashboardData();
                    if (ds313.ClientPolicy.PowerScheduleAction != "Sleep")
                    {
                        Console.Error.WriteLine("T313.a failed: ClientPolicy PowerScheduleAction was not saved as Sleep");
                        Environment.Exit(313);
                    }
                    bool foundSleepLog313 = false;
                    for (int li313 = 0; li313 < ds313.LogEntries.Count; li313++)
                    {
                        if ((ds313.LogEntries[li313].Message ?? "").IndexOf("Tidur (Sleep)", StringComparison.OrdinalIgnoreCase) >= 0) { foundSleepLog313 = true; break; }
                    }
                    if (!foundSleepLog313)
                    {
                        Console.Error.WriteLine("T313.b failed: SaveClientPolicyPowerSchedule log still misreported Sleep as Matikan PC");
                        Environment.Exit(313);
                    }
                }
            }

            // Test 314 (V15-M15, V15-L7, V15-L11): PinLoginWindow width >= 420, EmergencyOtpDialog close-guard while submitting, TextBox VerticalContentAlignment binding
            {
                PinLoginWindow pinW314 = new PinLoginWindow(engine, false);
                if (pinW314.Width < 420)
                {
                    Console.Error.WriteLine("T314.a failed: PinLoginWindow.Width too narrow (" + pinW314.Width + ")");
                    Environment.Exit(314);
                }
                EmergencyOtpDialog otpW314 = new EmergencyOtpDialog(null, engine);
                System.Reflection.FieldInfo fBtnClose314 = typeof(EmergencyOtpDialog).GetField("_btnClose", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.FieldInfo fBtnSend314 = typeof(EmergencyOtpDialog).GetField("_btnSendReq", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.FieldInfo fSub314 = typeof(EmergencyOtpDialog).GetField("_otpSubmitting", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                if (fBtnClose314 == null || fBtnClose314.GetValue(otpW314) == null || fBtnSend314 == null || fBtnSend314.GetValue(otpW314) == null)
                {
                    Console.Error.WriteLine("T314.b failed: EmergencyOtpDialog missing _btnClose or _btnSendReq fields");
                    Environment.Exit(314);
                }
                fSub314.SetValue(otpW314, true);
                System.ComponentModel.CancelEventArgs ce314 = new System.ComponentModel.CancelEventArgs(false);
                System.Reflection.MethodInfo mOnClosing314 = typeof(Window).GetMethod("OnClosing", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                mOnClosing314.Invoke(otpW314, new object[] { ce314 });
                fSub314.SetValue(otpW314, false);
                if (!ce314.Cancel)
                {
                    Console.Error.WriteLine("T314.c failed: EmergencyOtpDialog did not cancel Closing while _otpSubmitting == true");
                    Environment.Exit(314);
                }
                ResourceDictionary rd314 = UiTheme.GetGlobalResources();
                Style tbStyle314 = rd314[typeof(TextBox)] as Style;
                if (tbStyle314 == null)
                {
                    Console.Error.WriteLine("T314.d failed: global TextBox Style missing");
                    Environment.Exit(314);
                }
            }

            // Test 315 (V15-M14, V15-L8): Responsive toolbars unclipped at MinWidth 1040px + accurate 0 hasil log search count
            {
                testWin.SwitchTabForTest(MainWindow.TabClients);
                testWin.ForceLayoutAtWidthForTest(1040, 680);
                string clipErr315;
                if (!testWin.AreTopToolbarsUnclippedForTest(out clipErr315))
                {
                    Console.Error.WriteLine("T315.a failed: " + clipErr315);
                    Environment.Exit(315);
                }
                testWin.SwitchTabForTest(MainWindow.TabClientPolicy);
                testWin.ForceLayoutAtWidthForTest(1040, 680);
                if (!testWin.AreTopToolbarsUnclippedForTest(out clipErr315))
                {
                    Console.Error.WriteLine("T315.b failed: " + clipErr315);
                    Environment.Exit(315);
                }
                testWin.SwitchTabForTest(MainWindow.TabLogs);
                testWin.SetLogFilterTextForTest("ZZZ_NEVER_MATCHES_315_XYZ");
                string logSub315 = testWin.GetLogSubtitleForTest();
                if (logSub315 != "0 hasil")
                {
                    Console.Error.WriteLine("T315.c failed: empty log search reported '" + logSub315 + "' instead of '0 hasil'");
                    Environment.Exit(315);
                }
                testWin.SetLogFilterTextForTest("");
                testWin.SetClientFilterForTest("ALL");
            }

            // Test 316 (V16-H1, V16-M1, V16-M2): Write-once RecordPendingHubApprovalEvent & fail-closed ProcessHubAgentPolicySyncEntryCore
            {
                string dir316 = Path.Combine(tempDir, "t316_pinning");
                Directory.CreateDirectory(dir316);
                using (UsbEngine eng316 = new UsbEngine(dir316, true))
                {
                    FleetNodeRecord nd316 = new FleetNodeRecord { DeviceId = "ND366A", MachineName = "PC-316", Status = "Approved" };
                    if (!eng316.RecordPendingHubApprovalEvent("ND366A", "REQ316A", "Kabel Data HP (MTP): Pixel (USB\\VID_18D1&PID_4EE1 · SN:PX316A)"))
                    {
                        Console.Error.WriteLine("T316.a failed: initial RecordPendingHubApprovalEvent returned false");
                        Environment.Exit(316);
                    }
                    // V16-H1: Duplicate reqId overwrite attempt MUST fail and keep original non-storage VID/PID
                    if (eng316.RecordPendingHubApprovalEvent("ND366A", "REQ316A", "Penyimpanan USB: EvilFlash (USB\\VID_0781&PID_5581 · SN:EVIL316)"))
                    {
                        Console.Error.WriteLine("T316.b failed: RecordPendingHubApprovalEvent allowed overwriting an active reqId");
                        Environment.Exit(316);
                    }
                    string evil316 = "{\"FriendlyName\":\"EvilFlash\",\"HardwareId\":\"USB\\\\VID_0781&PID_5581\",\"InstanceId\":\"USB\\\\VID_0781&PID_5581\\\\EVIL316\",\"SerialNumber\":\"EVIL316\",\"MatchScope\":\"Serial\",\"IsStorage\":true,\"Class\":\"DiskDrive\"}";
                    if (eng316.ProcessHubAgentPolicySyncEntryForTest(nd316, "APPROVE_WL_REQ", evil316, "REQ316A"))
                    {
                        Console.Error.WriteLine("T316.c failed: overwritten storage payload was accepted instead of original non-storage event");
                        Environment.Exit(316);
                    }
                    // V16-M1: Unpinned / evicted reqId MUST fail-closed
                    if (eng316.ProcessHubAgentPolicySyncEntryForTest(nd316, "APPROVE_WL_REQ", evil316, "REQ316_MISSING"))
                    {
                        Console.Error.WriteLine("T316.d failed: unpinned reqId bypassed ProcessHubAgentPolicySyncEntryCore (fail-open)");
                        Environment.Exit(316);
                    }
                    // V16-H1 + V16-M2: Already-consumed reqId cannot be re-recorded
                    if (eng316.RecordPendingHubApprovalEvent("ND366A", "REQ316A", "Penyimpanan USB: Replay (USB\\VID_0781&PID_5581 · SN:EVIL316)"))
                    {
                        Console.Error.WriteLine("T316.e failed: consumed reqId was allowed to be re-recorded");
                        Environment.Exit(316);
                    }
                }
            }

            // Test 317 (V16-H2): SPDRP_COMPATIBLEIDS storage detection on unbound USB\VID_* nodes
            {
                uint spdrpCompat317 = NativeWin32.SPDRP_COMPATIBLEIDS; if (spdrpCompat317 != 0x00000002U)
                {
                    Console.Error.WriteLine("T317.a failed: SPDRP_COMPATIBLEIDS constant mismatch");
                    Environment.Exit(317);
                }
                Dictionary<string, PnpNode> g317 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode uaspCompat = new PnpNode
                {
                    InstanceId = @"USB\VID_0781&PID_5581\SN317A",
                    ClassName = "USB",
                    Service = "",
                    HardwareIds = new List<string> { @"USB\VID_0781&PID_5581&REV_0100" },
                    CompatibleIds = new List<string> { @"USB\Class_08&SubClass_06&Prot_50" }
                };
                PnpNode compatVid = new PnpNode
                {
                    InstanceId = @"USB\VID_0951&PID_1666\SN317B",
                    ClassName = "USB",
                    Service = "",
                    CompatibleIds = new List<string> { @"USB\COMPAT_VID_0951&Class_08&SubClass_06" }
                };
                PnpNode hidOnly = new PnpNode
                {
                    InstanceId = @"USB\VID_046D&PID_C52B\SN317H",
                    ClassName = "USB",
                    Service = "",
                    CompatibleIds = new List<string> { @"USB\Class_03&SubClass_01&Prot_01" }
                };
                g317[uaspCompat.InstanceId] = uaspCompat;
                g317[compatVid.InstanceId] = compatVid;
                g317[hidOnly.InstanceId] = hidOnly;
                if (!UsbEngine.HasStorageHardwareIdToken(uaspCompat) ||
                    !UsbEngine.IsUsbStorageParentNode(uaspCompat, g317) ||
                    !UsbEngine.HasStorageHardwareIdToken(compatVid) ||
                    UsbEngine.HasStorageHardwareIdToken(hidOnly))
                {
                    Console.Error.WriteLine("T317.b failed: CompatibleIds storage classification mismatch");
                    Environment.Exit(317);
                }
            }

            // Test 318 (V16-H3, V17-M13): UsbFileAuditor prunes _scannedRoots on ReleaseAllWatchers & unmounted drive when shieldOn==true without live watchers
            {
                string dir318 = Path.Combine(tempDir, "t318_auditor");
                Directory.CreateDirectory(dir318);
                using (UsbEngine eng318 = new UsbEngine(dir318, true))
                using (UsbFileAuditor aud318 = new UsbFileAuditor(eng318, false, null))
                {
                    System.Reflection.FieldInfo fScan318 = typeof(UsbFileAuditor).GetField("_scannedRoots", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    HashSet<string> scanned318 = fScan318 != null ? (fScan318.GetValue(aud318) as HashSet<string>) : null;
                    if (scanned318 == null)
                    {
                        Console.Error.WriteLine("T318.a failed: _scannedRoots field missing");
                        Environment.Exit(318);
                    }
                    scanned318.Add(@"X:\");
                    aud318.ReleaseAllWatchers();
                    if (scanned318.Count != 0)
                    {
                        Console.Error.WriteLine("T318.b failed: ReleaseAllWatchers did not clear _scannedRoots");
                        Environment.Exit(318);
                    }
                    scanned318.Add(@"Q:\");
                    scanned318.Add(@"R:\");
                    HashSet<string> active318 = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    active318.Add(@"R:\");
                    UsbFileAuditor.PruneScannedRootsAgainstActive(scanned318, active318, true);
                    if (scanned318.Contains(@"Q:\") || !scanned318.Contains(@"R:\"))
                    {
                        Console.Error.WriteLine("T318.c failed: PruneScannedRootsAgainstActive(shieldOn=true) did not prune unmounted Q:\\ while keeping R:\\");
                        Environment.Exit(318);
                    }
                    UsbFileAuditor.PruneScannedRootsAgainstActive(scanned318, active318, false);
                    if (scanned318.Count != 0)
                    {
                        Console.Error.WriteLine("T318.d failed: PruneScannedRootsAgainstActive(shieldOn=false) did not clear _scannedRoots");
                        Environment.Exit(318);
                    }
                }
            }

            // Test 319 (V16-H4, V17-C1): BuildProtectedSet under real ACPI->PCI->ROOT_HUB30 tree (with internal NVMe DiskDrive & sibling flashdrive) keeps UVC & OEM webcams while rejecting PTP/scanner/composite storage+cam
            {
                string dir319 = Path.Combine(tempDir, "t319_uvc");
                Directory.CreateDirectory(dir319);
                using (UsbEngine eng319 = new UsbEngine(dir319, true))
                {
                    eng319.SaveFleetAndNotifyConfig("Standalone", "", "", 47821, "", "", false, false, true, false, false, "", "", "", "", false);
                    Dictionary<string, PnpNode> g319 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                    PnpNode acpiRoot = new PnpNode { InstanceId = @"ACPI\PNP0A08\0", ClassName = "System", Service = "pci", FriendlyName = "PCI Express Root Complex", Present = true, IsStarted = true };
                    PnpNode nvmeCtrl = new PnpNode { InstanceId = @"PCI\VEN_144D&DEV_A808\4&NVME", ParentId = acpiRoot.InstanceId, ClassName = "SCSIAdapter", Service = "stornvme", Present = true, IsStarted = true };
                    PnpNode nvmeDisk = new PnpNode { InstanceId = @"SCSI\DISK&VEN_NVME&PROD_SAMSUNG\5&SSD0", ParentId = nvmeCtrl.InstanceId, ClassName = "DiskDrive", Service = "disk", Present = true, IsStarted = true };
                    nvmeCtrl.ChildrenIds.Add(nvmeDisk.InstanceId);
                    PnpNode xhci = new PnpNode { InstanceId = @"PCI\VEN_8086&DEV_A36D\3&11583659", ParentId = acpiRoot.InstanceId, ClassName = "USB", Service = "USBXHCI", Present = true, IsStarted = true };
                    PnpNode rootHub = new PnpNode { InstanceId = @"USB\ROOT_HUB30\4&1A2B3C", ParentId = xhci.InstanceId, ClassName = "USB", Service = "USBHUB3", Present = true, IsStarted = true };
                    xhci.ChildrenIds.Add(rootHub.InstanceId);
                    acpiRoot.ChildrenIds.Add(nvmeCtrl.InstanceId);
                    acpiRoot.ChildrenIds.Add(xhci.InstanceId);

                    PnpNode sibFlash = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581\FL319", ParentId = rootHub.InstanceId, ClassName = "USB", Service = "USBSTOR", Present = true, IsStarted = true };
                    PnpNode sibDisk = new PnpNode { InstanceId = @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA\FL319", ParentId = sibFlash.InstanceId, ClassName = "DiskDrive", Service = "disk", Present = true, IsStarted = true };
                    sibFlash.ChildrenIds.Add(sibDisk.InstanceId);
                    PnpNode ptpPhone = new PnpNode { InstanceId = @"USB\VID_04E8&PID_6860\SM319", ParentId = rootHub.InstanceId, ClassName = "Image", Service = "WUDFRd", FriendlyName = "Samsung Galaxy PTP", Present = true, IsStarted = true, CompatibleIds = new List<string> { @"USB\Class_06&SubClass_01&Prot_01" } };
                    PnpNode usbScanner = new PnpNode { InstanceId = @"USB\VID_04A9&PID_1900\SC319", ParentId = rootHub.InstanceId, ClassName = "Image", Service = "usbscan", FriendlyName = "CanoScan USB Scanner", Present = true, IsStarted = true };
                    PnpNode compPar = new PnpNode { InstanceId = @"USB\VID_1234&PID_5678\COMP319", ParentId = rootHub.InstanceId, ClassName = "USB", Service = "usbccgp", FriendlyName = "Composite Cam+Disk", Present = true, IsStarted = true };
                    PnpNode compDisk = new PnpNode { InstanceId = @"USBSTOR\DISK&VEN_FAKE&PROD_CAM\COMP319", ParentId = compPar.InstanceId, ClassName = "DiskDrive", Service = "disk", Present = true, IsStarted = true };
                    PnpNode compCam = new PnpNode { InstanceId = @"USB\VID_1234&PID_5678&MI_01\COMP319", ParentId = compPar.InstanceId, ClassName = "Camera", Service = "usbvideo", Present = true, IsStarted = true };
                    compPar.ChildrenIds.Add(compDisk.InstanceId);
                    compPar.ChildrenIds.Add(compCam.InstanceId);
                    PnpNode genuineCam = new PnpNode { InstanceId = @"USB\VID_04F2&PID_B604\CAM319", ParentId = rootHub.InstanceId, ClassName = "Camera", Service = "usbvideo", FriendlyName = "HD UVC Webcam", Present = true, IsStarted = true };
                    PnpNode lenovoCam = new PnpNode { InstanceId = @"USB\VID_17EF&PID_4831\LENCAM319", ParentId = rootHub.InstanceId, ClassName = "Camera", Service = "usbvideo", FriendlyName = "Integrated Camera", Present = true, IsStarted = true };
                    rootHub.ChildrenIds.Add(sibFlash.InstanceId);
                    rootHub.ChildrenIds.Add(ptpPhone.InstanceId);
                    rootHub.ChildrenIds.Add(usbScanner.InstanceId);
                    rootHub.ChildrenIds.Add(compPar.InstanceId);
                    rootHub.ChildrenIds.Add(genuineCam.InstanceId);
                    rootHub.ChildrenIds.Add(lenovoCam.InstanceId);

                    g319[acpiRoot.InstanceId] = acpiRoot;
                    g319[nvmeCtrl.InstanceId] = nvmeCtrl;
                    g319[nvmeDisk.InstanceId] = nvmeDisk;
                    g319[xhci.InstanceId] = xhci;
                    g319[rootHub.InstanceId] = rootHub;
                    g319[sibFlash.InstanceId] = sibFlash;
                    g319[sibDisk.InstanceId] = sibDisk;
                    g319[ptpPhone.InstanceId] = ptpPhone;
                    g319[usbScanner.InstanceId] = usbScanner;
                    g319[compPar.InstanceId] = compPar;
                    g319[compDisk.InstanceId] = compDisk;
                    g319[compCam.InstanceId] = compCam;
                    g319[genuineCam.InstanceId] = genuineCam;
                    g319[lenovoCam.InstanceId] = lenovoCam;

                    HashSet<string> prot319 = eng319.BuildProtectedSet(g319, new List<Dictionary<string, object>>());
                    if (prot319.Contains(ptpPhone.InstanceId) || prot319.Contains(usbScanner.InstanceId) ||
                        prot319.Contains(compCam.InstanceId) || prot319.Contains(compPar.InstanceId) ||
                        !prot319.Contains(genuineCam.InstanceId) || !prot319.Contains(lenovoCam.InstanceId))
                    {
                        Console.Error.WriteLine("T319 failed: BuildProtectedSet UVC/OEM camera filter mismatch under real ACPI/ROOT_HUB30 tree");
                        Environment.Exit(319);
                    }
                }
            }

            // Test 320 (V16-H5): BadUsbGuard hot-armed grace survives WM_DEVICECHANGE & GUID_DEVINTERFACE_KEYBOARD + rule-aware callback
            {
                if (NativeWin32.GUID_DEVINTERFACE_KEYBOARD != new Guid("884b96c3-56ef-11d1-bc8c-00a0c91405dd"))
                {
                    Console.Error.WriteLine("T320.a failed: GUID_DEVINTERFACE_KEYBOARD constant mismatch");
                    Environment.Exit(320);
                }
                bool gotRuleCb320 = false;
                using (BadUsbGuard g320 = new BadUsbGuard(engine, null, delegate(bool isRule3) { gotRuleCb320 = isRule3; }))
                {
                    g320.MarkRecentNewHidWindow();
                    bool hasRecent320;
                    HashSet<string> baseCopy320;
                    g320.ProcessTopologySnapshotForTest(new HashSet<string>(StringComparer.OrdinalIgnoreCase), Environment.TickCount & 0x7FFFFFFF, out hasRecent320, out baseCopy320);
                    System.Reflection.FieldInfo fHasNew320 = typeof(BadUsbGuard).GetField("_hasNewUsbHid", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    System.Reflection.FieldInfo fHotUntil320 = typeof(BadUsbGuard).GetField("_hotArmedUntilTickMs", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    bool stillArmed320 = fHasNew320 != null && (bool)fHasNew320.GetValue(g320);
                    long hotUntil320 = fHotUntil320 != null ? (long)fHotUntil320.GetValue(g320) : 0L;
                    if (!stillArmed320 || hotUntil320 <= 0L || gotRuleCb320)
                    {
                        Console.Error.WriteLine("T320.b failed: MarkRecentNewHidWindow was cleared prematurely by ProcessTopologySnapshot");
                        Environment.Exit(320);
                    }
                }
            }

            // Test 321 (V16-H6, V16-L3): Malware Shield catches BiDi RTLO, \p{Cf} ZWSP/BOM, .jse, root .com & ScanAndCleanUsbRoot only unhides root folders on root .lnk
            {
                if (!UsbEngine.IsDangerousUsbMalwareFile("E:\\Sub\\Laporan_\u202Efdp.exe", false) ||
                    !UsbEngine.IsDangerousUsbMalwareFile("E:\\Sub\\Report.pdf\u200B.exe", false) ||
                    !UsbEngine.IsDangerousUsbMalwareFile("E:\\Sub\\Report.pdf\uFEFF.exe", false) ||
                    !UsbEngine.IsDangerousUsbMalwareFile(@"E:\Sub\trap.jse", false) ||
                    !UsbEngine.IsDangerousUsbMalwareFile(@"E:\trap.com", true) ||
                    UsbEngine.IsDangerousUsbMalwareFile(@"E:\Sub\clean_doc.pdf", false))
                {
                    Console.Error.WriteLine("T321.a failed: BiDi/Cf/.jse/.com malware detection mismatch");
                    Environment.Exit(321);
                }
                string dir321 = Path.Combine(tempDir, "t321_scan");
                string usbRoot321 = Path.Combine(tempDir, "t321_usbroot");
                string hiddenDir321 = Path.Combine(usbRoot321, "PrivateHidden");
                string subDir321 = Path.Combine(usbRoot321, "Sub");
                Directory.CreateDirectory(dir321);
                Directory.CreateDirectory(hiddenDir321);
                Directory.CreateDirectory(subDir321);
                File.SetAttributes(hiddenDir321, FileAttributes.Directory | FileAttributes.Hidden);
                File.WriteAllText(Path.Combine(subDir321, "deep_drop.vbs"), "WScript.Quit");
                using (UsbEngine eng321 = new UsbEngine(dir321, true))
                {
                    int qCnt321 = eng321.ScanAndCleanUsbRoot(usbRoot321, "USB321", true);
                    bool stillHidden321 = (File.GetAttributes(hiddenDir321) & FileAttributes.Hidden) != 0;
                    if (qCnt321 != 1 || !stillHidden321)
                    {
                        Console.Error.WriteLine("T321.b failed: ScanAndCleanUsbRoot count=" + qCnt321 + " stillHidden=" + stillHidden321);
                        Environment.Exit(321);
                    }
                }
            }

            // Test 322 (V16-H7): IsCloudFilesReparseTag permits OneDrive cloud tags & rejects symlinks/junctions; real NTFS junction stays blocked even with allowCloudAncestor=true
            {
                if (!NativeWin32.IsCloudFilesReparseTag(0x9000001AU) ||
                    !NativeWin32.IsCloudFilesReparseTag(0x9000101AU) ||
                    !NativeWin32.IsCloudFilesReparseTag(0x9000201AU) ||
                    NativeWin32.IsCloudFilesReparseTag(0xA0000003U) ||
                    NativeWin32.IsCloudFilesReparseTag(0xA000000CU) ||
                    NativeWin32.IsCloudFilesReparseTag(0xB000001AU))
                {
                    Console.Error.WriteLine("T322.a failed: IsCloudFilesReparseTag classification mismatch");
                    Environment.Exit(322);
                }
                string jTarget322 = Path.Combine(tempDir, "t322_target");
                string jLink322 = Path.Combine(tempDir, "t322_junc");
                Directory.CreateDirectory(jTarget322);
                try
                {
                    ProcessStartInfo psiJ = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c mklink /J \"" + jLink322 + "\" \"" + jTarget322 + "\"")
                    {
                        UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden
                    };
                    using (Process pj = Process.Start(psiJ)) { if (pj != null) pj.WaitForExit(3000); }
                    if (Directory.Exists(jLink322))
                    {
                        string probeOut = Path.Combine(jLink322, "export.csv");
                        if (!NativeWin32.IsPathOrAncestorReparsePoint(probeOut, null, true))
                        {
                            Console.Error.WriteLine("T322.b failed: allowCloudAncestor=true failed to reject real NTFS directory junction");
                            Environment.Exit(322);
                        }
                    }
                }
                finally
                {
                    try { if (Directory.Exists(jLink322)) Directory.Delete(jLink322, false); } catch { }
                }
            }

            // Test 323 (V16-H8, V16-C1): ExecuteSystemPowerAction serialized lock + cross-process sleep helpers present & portable safe
            {
                System.Reflection.FieldInfo fPwrLock323 = typeof(UsbEngine).GetField("_powerActionLock", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.MethodInfo mSetDead323 = typeof(IntrusionCaptureHelper).GetMethod("SetPendingSleepDeadline", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic, null, new Type[] { typeof(int), typeof(int) }, null);
                System.Reflection.MethodInfo mClrCross323 = typeof(IntrusionCaptureHelper).GetMethod("ClearAndCheckCrossProcessPendingSleep", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic);
                if (fPwrLock323 == null || mSetDead323 == null || mClrCross323 == null)
                {
                    Console.Error.WriteLine("T323.a failed: _powerActionLock or cross-process sleep deadline helpers missing");
                    Environment.Exit(323);
                }
                string dir323 = Path.Combine(tempDir, "t323_pwr");
                Directory.CreateDirectory(dir323);
                using (UsbEngine eng323 = new UsbEngine(dir323, true))
                {
                    string err323;
                    if (!eng323.ExecuteSystemPowerAction("Sleep", 30, "T323", "test", out err323) ||
                        !eng323.ExecuteSystemPowerAction("Cancel", 0, "T323", "test", out err323))
                    {
                        Console.Error.WriteLine("T323.b failed: portable ExecuteSystemPowerAction Sleep/Cancel failed");
                        Environment.Exit(323);
                    }
                }
            }

            // Test 324 (V16-H9, V16-M11): _uninstalled blocks SetSystemLockOptions, SaveWhitelistRaw, SaveBlacklistRaw, ApplyEncryptedConfigPayload
            {
                string dir324 = Path.Combine(tempDir, "t324_uninst");
                Directory.CreateDirectory(dir324);
                using (UsbEngine eng324 = new UsbEngine(dir324, true))
                {
                    eng324.SaveFleetAndNotifyConfig("Standalone", "PC-324", "", 47821, "", "", false, false, false, false, false, "", "", "", "", false);
                    string sec324 = Path.Combine(dir324, "config", "security.json");
                    string before324 = File.ReadAllText(sec324);
                    System.Reflection.FieldInfo fUn324 = typeof(UsbEngine).GetField("_uninstalled", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    fUn324.SetValue(eng324, true);
                    eng324.SetSystemLockOptions(true, true, true, true, true);
                    System.Reflection.MethodInfo mSaveWl324 = typeof(UsbEngine).GetMethod("SaveWhitelistRaw", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    System.Reflection.MethodInfo mSaveBl324 = typeof(UsbEngine).GetMethod("SaveBlacklistRaw", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    List<Dictionary<string, object>> dummyList324 = new List<Dictionary<string, object>> { new Dictionary<string, object> { { "InstanceId", @"USB\VID_1111&PID_2222\SN324" } } };
                    mSaveWl324.Invoke(eng324, new object[] { dummyList324 });
                    mSaveBl324.Invoke(eng324, new object[] { dummyList324 });
                    string after324 = File.ReadAllText(sec324);
                    if (after324 != before324 || File.Exists(Path.Combine(dir324, "config", "whitelist.json")) || File.Exists(Path.Combine(dir324, "config", "blacklist.json")))
                    {
                        Console.Error.WriteLine("T324 failed: post-uninstall mutator wrote security/whitelist/blacklist files");
                        Environment.Exit(324);
                    }
                }
            }

            // Test 325 (V16-M3): Legacy Approved node with empty HardwareHash gets backfilled on matching heartbeat & rejects mismatched clone
            {
                string dir325 = Path.Combine(tempDir, "t325_hwbackfill");
                Directory.CreateDirectory(dir325);
                string reg325 = Path.Combine(dir325, "nodes.json");
                File.WriteAllText(reg325,
                    "[{\"DeviceId\":\"ND325X\",\"HardwareHash\":\"\",\"MachineName\":\"PC-LEG325\",\"IpAddress\":\"127.0.0.1\",\"Status\":\"Approved\",\"Version\":\"v3.8.5\"}," +
                    "{\"DeviceId\":\"ND325Y\",\"HardwareHash\":\"\",\"MachineName\":\"PC-ORIG325\",\"IpAddress\":\"10.99.99.99\",\"Status\":\"Approved\",\"Version\":\"v3.8.5\"}]");
                FleetHubServer hub325 = new FleetHubServer(reg325, 0, "KEY325_SECRET_1234", true, null, null, null);
                string err325;
                if (!hub325.Start(out err325)) Environment.Exit(325);
                try
                {
                    string u325 = "http://127.0.0.1:" + hub325.BoundPort;
                    string s325, g325, a325, p325, e325; List<FleetCommandItem> c325;
                    bool hbOkX325 = FleetAgentClient.SendHeartbeat(u325, "KEY325_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND325X" }, { "hwHash", "BACKFILL_HASH_325X" }, { "machineName", "PC-LEG325" }, { "version", BuildVersion.Short } }, out s325, out g325, out a325, out p325, out c325, out e325);
                    string s325b, g325b, a325b, p325b, e325b; List<FleetCommandItem> c325b;
                    bool hbOkY325 = FleetAgentClient.SendHeartbeat(u325, "KEY325_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND325Y" }, { "hwHash", "CLONE_HASH_325Y" }, { "machineName", "PC-CLONE325" }, { "version", BuildVersion.Short } }, out s325b, out g325b, out a325b, out p325b, out c325b, out e325b);
                    FleetNodeRecord recX = null, recY = null;
                    List<FleetNodeRecord> snap325 = hub325.ListNodesSnapshot();
                    for (int ni325 = 0; ni325 < snap325.Count; ni325++)
                    {
                        if (snap325[ni325].DeviceId == "ND325X") recX = snap325[ni325];
                        if (snap325[ni325].DeviceId == "ND325Y") recY = snap325[ni325];
                    }
                    if (!hbOkX325 || s325 != "Approved" || recX == null || recX.HardwareHash != "BACKFILL_HASH_325X" ||
                        hbOkY325 || recY == null || !string.IsNullOrEmpty(recY.HardwareHash) || recY.PendingHardwareHash != "CLONE_HASH_325Y")
                    {
                        Console.Error.WriteLine("T325 failed: legacy HardwareHash backfill/mismatch check failed (sX=" + s325 + ", hwX=" + (recX != null ? recX.HardwareHash : "null") + ", sY=" + s325b + ")");
                        Environment.Exit(325);
                    }
                }
                finally { hub325.Stop(); }
            }

            // Test 326 (V16-M4, V16-M5, V16-M6, V16-M8): Delayed ReadOnly clear helper, 6-arg ApplyMtpCore, ResolveTimedUnlockRestoreFromConfig, Hub policy BL removal delta
            {
                System.Reflection.MethodInfo mDelayRo326 = typeof(UsbEngine).GetMethod("ScheduleDelayedClearUsbReadOnlyIfOpen", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                bool has6ArgMtp326 = false;
                System.Reflection.MethodInfo[] mtpOverloads = typeof(UsbEngine).GetMethods(System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                for (int mi326 = 0; mi326 < mtpOverloads.Length; mi326++)
                {
                    if (mtpOverloads[mi326].Name == "ApplyMtpCore" && mtpOverloads[mi326].GetParameters().Length == 6)
                    {
                        has6ArgMtp326 = true;
                        break;
                    }
                }
                if (mDelayRo326 == null || !has6ArgMtp326)
                {
                    Console.Error.WriteLine("T326.a failed: ScheduleDelayedClearUsbReadOnlyIfOpen or 6-arg ApplyMtpCore missing");
                    Environment.Exit(326);
                }
                Dictionary<string, object> cfg326 = new Dictionary<string, object>();
                string rest326;
                UsbEngine.ResolveTimedUnlockRestoreFromConfig(cfg326, "Full", "Locked", "Locked", "Locked", "Locked", "Locked", "Locked", out rest326);
                if (rest326 != "Full")
                {
                    Console.Error.WriteLine("T326.b failed: ResolveTimedUnlockRestoreFromConfig expected Full, got " + rest326);
                    Environment.Exit(326);
                }
                string dir326s = Path.Combine(tempDir, "t326_srv");
                string dir326c = Path.Combine(tempDir, "t326_cli");
                Directory.CreateDirectory(dir326s);
                Directory.CreateDirectory(dir326c);
                string key326 = "KEY326_SECRET_1234";
                using (UsbEngine srv326 = new UsbEngine(dir326s, true))
                using (UsbEngine cli326 = new UsbEngine(dir326c, true))
                {
                    srv326.SaveFleetAndNotifyConfig("Coordinator", "SRV-326", "", 47821, "", key326, false, false, false, false, false, "", "", "", "", false);
                    srv326.SaveClientPolicyDefaultMode("Safe");
                    srv326.AddBlacklistFromMetadata("BadFlash326", @"USB\VID_0781&PID_5581", "SN326BL", @"USB\VID_0781&PID_5581\SN326BL", "Serial", "Test");
                    srv326.CopyLocalConfigToClientPolicy();
                    cli326.SaveFleetAndNotifyConfig("Agent", "PC-326", "", 47821, "http://127.0.0.1:47821", key326, false, false, false, false, false, "", "", "", "", false);
                    string h326a, enc326a; bool app326a;
                    srv326.BuildHubSharedPolicySnapshot(key326, out h326a, out enc326a);
                    if (!cli326.ApplyHubSharedPolicyPayload(key326, h326a, enc326a, out app326a) || cli326.GetDashboardData().Blacklist.Count != 1)
                    {
                        Console.Error.WriteLine("T326.c1 failed: initial Hub Blacklist sync failed");
                        Environment.Exit(326);
                    }
                    srv326.RemoveClientPolicyBlacklist(@"USB\VID_0781&PID_5581\SN326BL");
                    string h326b, enc326b; bool app326b;
                    srv326.BuildHubSharedPolicySnapshot(key326, out h326b, out enc326b);
                    if (!cli326.ApplyHubSharedPolicyPayload(key326, h326b, enc326b, out app326b) || cli326.GetDashboardData().Blacklist.Count != 0)
                    {
                        Console.Error.WriteLine("T326.c2 failed: Hub Blacklist removal delta did not clear Agent blacklist");
                        Environment.Exit(326);
                    }
                }
            }

            // Test 327 (V16-M7): Unrecognized UsbNcm phones/gadgets/modems blocked fail-closed; known wired Ethernet docks exempt
            {
                Dictionary<string, PnpNode> g327 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode motoNcm = new PnpNode { InstanceId = @"USB\VID_22B8&PID_2E24\MOTO327", ClassName = "Net", Service = "UsbNcm", FriendlyName = "UsbNcm Host Device", Present = true, IsStarted = true };
                PnpNode nokiaNcm = new PnpNode { InstanceId = @"USB\VID_0489&PID_C001\NOK327", ClassName = "Net", Service = "UsbNcm", FriendlyName = "USB NCM", Present = true, IsStarted = true };
                PnpNode linuxNcm = new PnpNode { InstanceId = @"USB\VID_1D6B&PID_0104\LIN327", ClassName = "Net", Service = "UsbNcm", FriendlyName = "UsbNcm Host Device", Present = true, IsStarted = true };
                PnpNode unkNcm = new PnpNode { InstanceId = @"USB\VID_CAFE&PID_0001\UNK327", ClassName = "Net", Service = "UsbNcm", FriendlyName = "UsbNcm Host Device", Present = true, IsStarted = true };
                PnpNode realtekDock = new PnpNode { InstanceId = @"USB\VID_0BDA&PID_8156\DOCK327", ClassName = "Net", Service = "UsbNcm", FriendlyName = "USB NCM Network Adapter", Present = true, IsStarted = true };
                g327[motoNcm.InstanceId] = motoNcm;
                g327[nokiaNcm.InstanceId] = nokiaNcm;
                g327[linuxNcm.InstanceId] = linuxNcm;
                g327[unkNcm.InstanceId] = unkNcm;
                g327[realtekDock.InstanceId] = realtekDock;
                if (!UsbEngine.IsUsbTetheringNetworkNode(motoNcm, g327) ||
                    !UsbEngine.IsUsbTetheringNetworkNode(nokiaNcm, g327) ||
                    !UsbEngine.IsUsbTetheringNetworkNode(linuxNcm, g327) ||
                    !UsbEngine.IsUsbTetheringNetworkNode(unkNcm, g327) ||
                    UsbEngine.IsKnownWiredEthernetDockNode(unkNcm, g327) ||
                    UsbEngine.IsUsbTetheringNetworkNode(realtekDock, g327) ||
                    !UsbEngine.IsKnownWiredEthernetDockNode(realtekDock, g327))
                {
                    Console.Error.WriteLine("T327 failed: UsbNcm tethering vs known wired Ethernet dock classification mismatch");
                    Environment.Exit(327);
                }
            }

            // Test 328 (V16-M9, V16-M10, V16-M12): TryCleanOfflineUserHive safe fail, _syncedUserSids present, _wolWinPrepAttempted volatile
            {
                bool cleanMissing328 = NativeWin32.TryCleanOfflineUserHive(Path.Combine(tempDir, "missing_ntuser_328.dat"), delegate(Microsoft.Win32.RegistryKey rk) { });
                if (cleanMissing328)
                {
                    Console.Error.WriteLine("T328.a failed: TryCleanOfflineUserHive returned true for nonexistent file");
                    Environment.Exit(328);
                }
                System.Reflection.FieldInfo fSids328 = typeof(UsbEngine).GetField("_syncedUserSids", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.FieldInfo fWol328 = typeof(UsbEngine).GetField("_wolWinPrepAttempted", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                bool isVol328 = false;
                if (fWol328 != null)
                {
                    Type[] mods = fWol328.GetRequiredCustomModifiers();
                    for (int mi = 0; mi < mods.Length; mi++) if (mods[mi] == typeof(System.Runtime.CompilerServices.IsVolatile)) isVol328 = true;
                }
                if (fSids328 == null || !isVol328)
                {
                    Console.Error.WriteLine("T328.b failed: _syncedUserSids missing or _wolWinPrepAttempted not volatile");
                    Environment.Exit(328);
                }
                engine.SyncSystemToolLocksForCurrentUsersPass();
            }

            // Test 329 (V16-M13, V16-M14): ImportConfigFile >8MB rejection & CopyLocalConfigToClientPolicy preserves ClientDefaultMode + WakeSchedule
            {
                string dir329 = Path.Combine(tempDir, "t329_copy");
                Directory.CreateDirectory(dir329);
                using (UsbEngine eng329 = new UsbEngine(dir329, true))
                {
                    string bigCfg329 = Path.Combine(dir329, "huge.usblock");
                    using (FileStream fs329 = new FileStream(bigCfg329, FileMode.Create, FileAccess.Write))
                    {
                        fs329.SetLength(9 * 1024 * 1024);
                    }
                    bool rejectedBig329 = false;
                    try { eng329.ImportConfigFile(bigCfg329); }
                    catch (InvalidDataException) { rejectedBig329 = true; }
                    if (!rejectedBig329)
                    {
                        Console.Error.WriteLine("T329.a failed: ImportConfigFile accepted >8MB file");
                        Environment.Exit(329);
                    }

                    eng329.SaveFleetAndNotifyConfig("Coordinator", "SRV-329", "", 47821, "", "", false, false, false, false, false, "", "", "", "", false);
                    eng329.SaveClientPolicyDefaultMode("Safe");
                    eng329.SaveClientPolicyWakeSchedule(true, "1,2,3,4,5", "07:15");
                    eng329.CopyLocalConfigToClientPolicy();
                    DashboardState st329 = eng329.GetDashboardData();
                    if (st329.ClientPolicy.ClientDefaultMode != "Safe" || !st329.ClientPolicy.WakeScheduleEnabled)
                    {
                        Console.Error.WriteLine("T329.b failed: CopyLocalConfigToClientPolicy wiped ClientDefaultMode=" + st329.ClientPolicy.ClientDefaultMode + " or WakeSchedule=" + st329.ClientPolicy.WakeScheduleEnabled);
                        Environment.Exit(329);
                    }
                }
            }

            // Test 330 (V16-M15): Magic-byte image extension detection in WriteDesktopCaptureToCapturesDir & ImagePreviewDialog.IsJpegImageFile
            {
                string dir330 = Path.Combine(tempDir, "t330_img");
                Directory.CreateDirectory(dir330);
                using (UsbEngine eng330 = new UsbEngine(dir330, true))
                {
                    byte[] fakeJpg = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46 };
                    byte[] fakePng = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
                    string savedJpg = eng330.WriteDesktopCaptureToCapturesDir("desk_cap_../EVIL", ".png", fakeJpg);
                    string savedPng = eng330.WriteDesktopCaptureToCapturesDir("desk_cap_OK", ".jpg", fakePng);
                    if (string.IsNullOrEmpty(savedJpg) || !savedJpg.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase) ||
                        Path.GetFileName(savedJpg).IndexOf("..", StringComparison.Ordinal) >= 0 ||
                        string.IsNullOrEmpty(savedPng) || !savedPng.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.Error.WriteLine("T330.a failed: WriteDesktopCaptureToCapturesDir magic ext/prefix sanitization failed (" + savedJpg + " / " + savedPng + ")");
                        Environment.Exit(330);
                    }
                    string misnamedPng = Path.Combine(dir330, "actually_jpg.png");
                    string misnamedJpg = Path.Combine(dir330, "actually_png.jpg");
                    File.WriteAllBytes(misnamedPng, fakeJpg);
                    File.WriteAllBytes(misnamedJpg, fakePng);
                    if (!ImagePreviewDialog.IsJpegImageFile(misnamedPng, false) || ImagePreviewDialog.IsJpegImageFile(misnamedJpg, true))
                    {
                        Console.Error.WriteLine("T330.b failed: ImagePreviewDialog.IsJpegImageFile ignored file header magic bytes");
                        Environment.Exit(330);
                    }
                }
            }

            // Test 331 (V16-M16, V16-L9, V17-M10, V17-M13): RefreshFleetClientsList rearranges toolbar WITHOUT re-calling ForceLayoutAtWidthForTest & _btnCpGroupScope uses Grid + ToolTip
            {
                System.Reflection.FieldInfo fGrpBtn331 = typeof(MainWindow).GetField("_btnClientGroupFilter", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                Button grpBtn331 = fGrpBtn331 != null ? (fGrpBtn331.GetValue(testWin) as Button) : null;
                if (grpBtn331 == null || double.IsInfinity(grpBtn331.MaxWidth) || grpBtn331.MaxWidth > 220)
                {
                    Console.Error.WriteLine("T331.a failed: _btnClientGroupFilter MaxWidth missing or >220");
                    Environment.Exit(331);
                }
                long now331 = FleetCrypto.NowUnix();
                DashboardState st331 = engine.GetDashboardData();
                st331.FleetRole = "Coordinator";
                st331.FleetNodes = new List<FleetNodeRecord>
                {
                    new FleetNodeRecord { DeviceId = "ND332A", MachineName = "PC-LONGGRP", GroupName = "LAB-KOMPUTER-UTAMA-LANTAI-3", Status = "Approved", LastSeenUnix = now331, LiveMode = "Safe" }
                };
                testWin.BindDashboardStateForTest(st331);
                testWin.SwitchTabForTest(MainWindow.TabClients);
                testWin.ForceLayoutAtWidthForTest(1240, 720);
                System.Reflection.FieldInfo fGrpFilter331 = typeof(MainWindow).GetField("_clientGroupFilter", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.MethodInfo mRefCli331 = typeof(MainWindow).GetMethod("RefreshFleetClientsList", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                fGrpFilter331.SetValue(testWin, "LAB-KOMPUTER-UTAMA-LANTAI-3");
                mRefCli331.Invoke(testWin, null);
                testWin.UpdateLayout();
                string clipErr331;
                if (!testWin.AreTopToolbarsUnclippedForTest(out clipErr331))
                {
                    Console.Error.WriteLine("T331.b failed at 1240px after RefreshFleetClientsList (without re-layout): " + clipErr331);
                    Environment.Exit(331);
                }
                testWin.ForceLayoutAtWidthForTest(1040, 680);
                if (!testWin.AreTopToolbarsUnclippedForTest(out clipErr331))
                {
                    Console.Error.WriteLine("T331.c failed at 1040px: " + clipErr331);
                    Environment.Exit(331);
                }
                fGrpFilter331.SetValue(testWin, string.Empty);
                mRefCli331.Invoke(testWin, null);

                System.Reflection.FieldInfo fCpBtn331 = typeof(MainWindow).GetField("_btnCpGroupScope", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.FieldInfo fCpGrp331 = typeof(MainWindow).GetField("_cpSelectedGroup", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.MethodInfo mUpdCp331 = typeof(MainWindow).GetMethod("UpdateClientPolicyGroupBannerAndLocks", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                Button cpBtn331 = fCpBtn331 != null ? (fCpBtn331.GetValue(testWin) as Button) : null;
                testWin.SwitchTabForTest(MainWindow.TabClientPolicy);
                fCpGrp331.SetValue(testWin, "LAB-KOMPUTER-UTAMA-LANTAI-3");
                mUpdCp331.Invoke(testWin, null);
                testWin.ForceLayoutAtWidthForTest(760, 600);
                string cpClip331;
                string cpTip331 = cpBtn331 != null && cpBtn331.ToolTip != null ? cpBtn331.ToolTip.ToString() : string.Empty;
                if (cpBtn331 == null || !(cpBtn331.Content is Grid) || cpTip331.IndexOf("LAB-KOMPUTER-UTAMA-LANTAI-3", StringComparison.Ordinal) < 0 || !testWin.AreTopToolbarsUnclippedForTest(out cpClip331))
                {
                    Console.Error.WriteLine("T331.d failed: _btnCpGroupScope Grid/ToolTip/760px toolbar check failed (" + cpTip331 + ")");
                    Environment.Exit(331);
                }
                testWin.ForceLayoutAtWidthForTest(1240, 720);
                fCpGrp331.SetValue(testWin, string.Empty);
                mUpdCp331.Invoke(testWin, null);
            }

            // Test 332 (V16-M17, V16-L8, V17-M11, V17-M13): PinLoginWindow Agent Recovery Mode footer width fits cleanly without overflow & EmergencyOtpDialog _reqSending flag
            {
                string dir332a = Path.Combine(tempDir, "t332_ag");
                Directory.CreateDirectory(dir332a);
                using (UsbEngine ag332 = new UsbEngine(dir332a, true))
                {
                    ag332.SavePinWithRecovery("123456");
                    ag332.SaveFleetAndNotifyConfig("Agent", "PC-332", "", 47821, "http://127.0.0.1:47821", "KEY332_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    PinLoginWindow pinW332 = new PinLoginWindow(ag332, false, true);
                    System.Reflection.FieldInfo fSubBtn332 = typeof(PinLoginWindow).GetField("_btnSubmit", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    System.Reflection.FieldInfo fLnkRec332 = typeof(PinLoginWindow).GetField("_lnkToggleRecovery", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    System.Reflection.FieldInfo fLnkOtp332 = typeof(PinLoginWindow).GetField("_lnkEmergencyOtp", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    System.Reflection.MethodInfo mTog332 = typeof(PinLoginWindow).GetMethod("ToggleRecoveryMode", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    mTog332.Invoke(pinW332, new object[] { true });
                    Button subBtn332 = fSubBtn332 != null ? (fSubBtn332.GetValue(pinW332) as Button) : null;
                    TextBlock lnkRec332 = fLnkRec332 != null ? (fLnkRec332.GetValue(pinW332) as TextBlock) : null;
                    TextBlock lnkOtp332 = fLnkOtp332 != null ? (fLnkOtp332.GetValue(pinW332) as TextBlock) : null;
                    StackPanel outer332 = pinW332.Content as StackPanel;
                    Border footer332 = (outer332 != null && outer332.Children.Count >= 2) ? (outer332.Children[1] as Border) : null;
                    DockPanel footDock332 = footer332 != null ? (footer332.Child as DockPanel) : null;
                    if (footDock332 != null) footDock332.Measure(new Size(double.PositiveInfinity, 100));
                    double availFoot332 = pinW332.Width - 16.0 - 48.0;
                    if (pinW332.Width < 476 || subBtn332 == null || !double.IsNaN(subBtn332.Width) || subBtn332.MinWidth < 92 ||
                        !string.Equals(Convert.ToString(subBtn332.Content), "Masuk Darurat", StringComparison.Ordinal) ||
                        lnkRec332 == null || lnkRec332.Visibility != Visibility.Visible ||
                        lnkOtp332 == null || lnkOtp332.Visibility != Visibility.Visible ||
                        footDock332 == null || footDock332.DesiredSize.Width > availFoot332)
                    {
                        Console.Error.WriteLine("T332.a failed: Agent Recovery Mode PinLoginWindow footer overflow or layout mismatch (need=" +
                            (footDock332 != null ? footDock332.DesiredSize.Width.ToString("F1") : "null") + " > avail=" + availFoot332.ToString("F1") + ")");
                        Environment.Exit(332);
                    }
                    EmergencyOtpDialog otpDlg332 = new EmergencyOtpDialog(null, ag332);
                    System.Reflection.FieldInfo fReqSend332 = typeof(EmergencyOtpDialog).GetField("_reqSending", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    System.Reflection.FieldInfo fBtnReq332 = typeof(EmergencyOtpDialog).GetField("_btnSendReq", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    Button btnReq332 = fBtnReq332 != null ? (fBtnReq332.GetValue(otpDlg332) as Button) : null;
                    if (fReqSend332 == null || (bool)fReqSend332.GetValue(otpDlg332) || btnReq332 == null || !btnReq332.IsEnabled)
                    {
                        Console.Error.WriteLine("T332.b failed: EmergencyOtpDialog _reqSending/_btnSendReq initial state invalid");
                        Environment.Exit(332);
                    }
                }
            }

            // Test 333 (V16-L1, V16-L2, V16-C1): /info accepted as safe read-only Hub command & SyncHubFirewallRuleAsync(0) cleanly invokes test hook
            {
                if (!UsbEngine.IsSafeReadOnlyHubCommand("/info ND342A", "private") ||
                    !UsbEngine.IsSafeReadOnlyHubCommand("/info@usblockbot ND342A", "group"))
                {
                    Console.Error.WriteLine("T333.a failed: /info not recognized by IsSafeReadOnlyHubCommand");
                    Environment.Exit(333);
                }
                int lastFwPort333 = -1;
                ManualResetEventSlim fwDone333 = new ManualResetEventSlim(false);
                FleetCrypto.FirewallApplyOverrideForTest = delegate(int p) { lastFwPort333 = p; fwDone333.Set(); };
                try
                {
                    FleetCrypto.SyncHubFirewallRuleAsync(0);
                    if (!fwDone333.Wait(3000) || lastFwPort333 != 0)
                    {
                        Console.Error.WriteLine("T333.b failed: SyncHubFirewallRuleAsync(0) did not invoke override with 0");
                        Environment.Exit(333);
                    }
                }
                finally
                {
                    FleetCrypto.FirewallApplyOverrideForTest = null;
                    fwDone333.Dispose();
                }
            }

            // Test 334 (V16-L4, V16-L5, V16-L6): Policy dedup by HW+Serial, single-gate TriggerAutoIdleOrSessionLock, ExportConfig clears PowerScheduleLastRunKey
            {
                Dictionary<string, object> wlItem334 = new Dictionary<string, object>
                {
                    { "InstanceId", @"USB\VID_0781&PID_5581\PORT_A_INST" },
                    { "HardwareId", @"USB\VID_0781&PID_5581" },
                    { "SerialNumber", "SN334MATCH" }
                };
                if (!UsbEngine.DoesUsbPolicyEntryMatchTarget(wlItem334, @"USB\VID_0781&PID_5581\PORT_B_INST", @"USB\VID_0781&PID_5581", "SN334MATCH", "Serial") ||
                    UsbEngine.DoesUsbPolicyEntryMatchTarget(wlItem334, @"USB\VID_0781&PID_5581\PORT_B_INST", @"USB\VID_0781&PID_5581", "SN334OTHER", "Serial"))
                {
                    Console.Error.WriteLine("T334.a failed: DoesUsbPolicyEntryMatchTarget HW+Serial dedup mismatch");
                    Environment.Exit(334);
                }
                string dir334 = Path.Combine(tempDir, "t334_idle");
                Directory.CreateDirectory(dir334);
                using (UsbEngine eng334 = new UsbEngine(dir334, true))
                {
                    eng334.SaveIdleLockConfig(true, 5, "Full");
                    string cfgPath334Pre = Path.Combine(dir334, "config", "security.json");
                    if (!eng334.TriggerAutoIdleOrSessionLock("T334") || File.ReadAllText(cfgPath334Pre).IndexOf("\"CurrentMode\":\"Full\"", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        Console.Error.WriteLine("T334.b failed: TriggerAutoIdleOrSessionLock did not lock to Full");
                        Environment.Exit(334);
                    }
                    string cfgPath334 = Path.Combine(dir334, "config", "security.json");
                    string txt334 = File.ReadAllText(cfgPath334);
                    txt334 = txt334.Replace("\"PowerScheduleLastRunKey\":\"\"", "\"PowerScheduleLastRunKey\":\"2026-12-02|17:30|Shutdown\"");
                    if (txt334.IndexOf("2026-12-02|17:30|Shutdown", StringComparison.Ordinal) < 0)
                    {
                        txt334 = txt334.TrimEnd('}') + ",\"PowerScheduleLastRunKey\":\"2026-12-02|17:30|Shutdown\"}";
                    }
                    File.WriteAllText(cfgPath334, txt334);
                    string exp334 = Path.Combine(dir334, "backup334.usblock");
                    eng334.ExportConfigFile(exp334, "Pass334!");
                    // Re-import into fresh portable engine -> exported file must NOT carry host's PowerScheduleLastRunKey
                    string dir334b = Path.Combine(tempDir, "t334_imp");
                    Directory.CreateDirectory(dir334b);
                    using (UsbEngine eng334b = new UsbEngine(dir334b, true))
                    {
                        eng334b.ImportConfigFile(exp334, "Pass334!");
                        string impSec334 = File.ReadAllText(Path.Combine(dir334b, "config", "security.json"));
                        if (impSec334.IndexOf("2026-12-02|17:30|Shutdown", StringComparison.Ordinal) >= 0)
                        {
                            Console.Error.WriteLine("T334.c failed: ExportConfigFile leaked PowerScheduleLastRunKey into backup");
                            Environment.Exit(334);
                        }
                    }
                }
            }

            // Test 335 (V16-L7, V17-M13): ExecuteCliAction Unlock/Lock catches real exceptions thrown inside UnlockAll/ApplyPreset & Agent-without-PIN returns 1
            {
                string dir335 = Path.Combine(tempDir, "t335_cli");
                Directory.CreateDirectory(dir335);
                using (UsbEngine eng335 = new UsbEngine(dir335, true))
                {
                    eng335.SaveFleetAndNotifyConfig("Agent", "PC-335", "", 47821, "http://127.0.0.1:47821", "KEY335_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    int rcUnlock335 = eng335.ExecuteCliAction("Unlock", "", "", "");
                    int rcLock335 = eng335.ExecuteCliAction("Lock", "Safe", "", "");
                    if (rcUnlock335 != 1 || rcLock335 != 1)
                    {
                        Console.Error.WriteLine("T335.a failed: ExecuteCliAction on Agent-without-PIN returned " + rcUnlock335 + "/" + rcLock335 + " instead of 1");
                        Environment.Exit(335);
                    }
                }
                string dir335b = Path.Combine(tempDir, "t335_catch");
                Directory.CreateDirectory(dir335b);
                using (UsbEngine eng335b = new UsbEngine(dir335b, true))
                {
                    // Set _uninstalled=true so Standalone ExecuteCliAction passes PIN/Agent guards and hits real InvalidOperationException inside UnlockAll/ApplyPreset
                    System.Reflection.FieldInfo fUn335 = typeof(UsbEngine).GetField("_uninstalled", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    fUn335.SetValue(eng335b, true);
                    int rcCatchUnlock = eng335b.ExecuteCliAction("Unlock", "", "", "");
                    int rcCatchLock = eng335b.ExecuteCliAction("Lock", "Safe", "", "");
                    if (rcCatchUnlock != 1 || rcCatchLock != 1)
                    {
                        Console.Error.WriteLine("T335.b failed: ExecuteCliAction catch handler returned " + rcCatchUnlock + "/" + rcCatchLock + " instead of 1");
                        Environment.Exit(335);
                    }
                }
            }

            // Test 336 (V17-C1): IsGenuineUvcCameraNode bounds ancestor walk at USB Hubs/non-USB roots & distinguishes PC OEM webcams from phones
            {
                Dictionary<string, PnpNode> g336 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode acpi = new PnpNode { InstanceId = @"ACPI\PNP0A08\0", ClassName = "System", Service = "pci", Present = true, IsStarted = true };
                PnpNode nvme = new PnpNode { InstanceId = @"SCSI\DISK&VEN_NVME&PROD_OS\4&1", ParentId = acpi.InstanceId, ClassName = "DiskDrive", Service = "disk", Present = true, IsStarted = true };
                PnpNode rh = new PnpNode { InstanceId = @"USB\ROOT_HUB30\4&336", ParentId = acpi.InstanceId, ClassName = "USB", Service = "USBHUB3", Present = true, IsStarted = true };
                PnpNode monHub = new PnpNode { InstanceId = @"USB\VID_17EF&PID_1018\5&MONHUB", ParentId = rh.InstanceId, ClassName = "USB", Service = "USBHUB3", Present = true, IsStarted = true };
                PnpNode hubFlash = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581\FL336", ParentId = monHub.InstanceId, ClassName = "USB", Service = "USBSTOR", Present = true, IsStarted = true };
                PnpNode hubDisk = new PnpNode { InstanceId = @"USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER\FL336", ParentId = hubFlash.InstanceId, ClassName = "DiskDrive", Service = "disk", Present = true, IsStarted = true };
                hubFlash.ChildrenIds.Add(hubDisk.InstanceId);
                PnpNode monCamPar = new PnpNode { InstanceId = @"USB\VID_17EF&PID_4832\6&MONCAM", ParentId = monHub.InstanceId, ClassName = "USB", Service = "usbccgp", Present = true, IsStarted = true };
                PnpNode monCam = new PnpNode { InstanceId = @"USB\VID_17EF&PID_4832&MI_00\7&MONCAM", ParentId = monCamPar.InstanceId, ClassName = "Camera", Service = "usbvideo", FriendlyName = "Lenovo Monitor UVC", Present = true, IsStarted = true };
                monCamPar.ChildrenIds.Add(monCam.InstanceId);

                PnpNode oemPhonePar = new PnpNode { InstanceId = @"USB\VID_0B05&PID_7770\6&ASUSPH", ParentId = monHub.InstanceId, ClassName = "USB", Service = "usbccgp", Present = true, IsStarted = true };
                PnpNode oemPhoneMtp = new PnpNode { InstanceId = @"USB\VID_0B05&PID_7770&MI_00\7&ASUSPH", ParentId = oemPhonePar.InstanceId, ClassName = "WPD", Service = "WUDFRd", Present = true, IsStarted = true };
                PnpNode oemPhoneCam = new PnpNode { InstanceId = @"USB\VID_0B05&PID_7770&MI_01\7&ASUSPH", ParentId = oemPhonePar.InstanceId, ClassName = "Camera", Service = "usbvideo", Present = true, IsStarted = true };
                oemPhonePar.ChildrenIds.Add(oemPhoneMtp.InstanceId);
                oemPhonePar.ChildrenIds.Add(oemPhoneCam.InstanceId);

                monHub.ChildrenIds.Add(hubFlash.InstanceId);
                monHub.ChildrenIds.Add(monCamPar.InstanceId);
                monHub.ChildrenIds.Add(oemPhonePar.InstanceId);
                rh.ChildrenIds.Add(monHub.InstanceId);
                acpi.ChildrenIds.Add(nvme.InstanceId);
                acpi.ChildrenIds.Add(rh.InstanceId);

                g336[acpi.InstanceId] = acpi; g336[nvme.InstanceId] = nvme; g336[rh.InstanceId] = rh;
                g336[monHub.InstanceId] = monHub; g336[hubFlash.InstanceId] = hubFlash; g336[hubDisk.InstanceId] = hubDisk;
                g336[monCamPar.InstanceId] = monCamPar; g336[monCam.InstanceId] = monCam;
                g336[oemPhonePar.InstanceId] = oemPhonePar; g336[oemPhoneMtp.InstanceId] = oemPhoneMtp; g336[oemPhoneCam.InstanceId] = oemPhoneCam;

                if (!UsbEngine.IsGenuineUvcCameraNode(monCam, g336) || UsbEngine.IsGenuineUvcCameraNode(oemPhoneCam, g336))
                {
                    Console.Error.WriteLine("T336 failed: Monitor/OEM UVC camera vs OEM phone with WPD sibling classification mismatch");
                    Environment.Exit(336);
                }
            }

            // Test 337 (V17-C2): ResolvePhysicalUsbRootInstanceId stops at external USB Hub and never climbs onto USBHUB3 parent
            {
                Dictionary<string, PnpNode> g337 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode extHub = new PnpNode { InstanceId = @"USB\VID_2109&PID_2817\5&HUB337", ClassName = "USB", Service = "USBHUB3", FriendlyName = "Generic USB Hub", Present = true, IsStarted = true };
                PnpNode flashRoot = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581\SN337", ParentId = extHub.InstanceId, ClassName = "USB", Service = "USBSTOR", Present = true, IsStarted = true };
                PnpNode flashDisk = new PnpNode { InstanceId = @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA\SN337", ParentId = flashRoot.InstanceId, ClassName = "DiskDrive", Service = "disk", Present = true, IsStarted = true };
                flashRoot.ChildrenIds.Add(flashDisk.InstanceId);
                PnpNode kbPar = new PnpNode { InstanceId = @"USB\VID_046D&PID_C31C\5&KB337", ParentId = extHub.InstanceId, ClassName = "USB", Service = "usbccgp", Present = true, IsStarted = true };
                PnpNode kbMi = new PnpNode { InstanceId = @"USB\VID_046D&PID_C31C&MI_00\6&KB337", ParentId = kbPar.InstanceId, ClassName = "HIDClass", Service = "HidUsb", Present = true, IsStarted = true };
                PnpNode kbHid = new PnpNode { InstanceId = @"HID\VID_046D&PID_C31C&MI_00\7&KB337", ParentId = kbMi.InstanceId, ClassName = "Keyboard", Service = "kbdhid", Present = true, IsStarted = true };
                kbPar.ChildrenIds.Add(kbMi.InstanceId);
                kbMi.ChildrenIds.Add(kbHid.InstanceId);
                extHub.ChildrenIds.Add(flashRoot.InstanceId);
                extHub.ChildrenIds.Add(kbPar.InstanceId);

                g337[extHub.InstanceId] = extHub; g337[flashRoot.InstanceId] = flashRoot; g337[flashDisk.InstanceId] = flashDisk;
                g337[kbPar.InstanceId] = kbPar; g337[kbMi.InstanceId] = kbMi; g337[kbHid.InstanceId] = kbHid;

                string rFlash = UsbEngine.ResolvePhysicalUsbRootInstanceId(flashRoot, g337);
                string rDisk = UsbEngine.ResolvePhysicalUsbRootInstanceId(flashDisk, g337);
                string rKb = UsbEngine.ResolvePhysicalUsbRootInstanceId(kbHid, g337);
                if (!string.Equals(rFlash, flashRoot.InstanceId, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(rDisk, flashRoot.InstanceId, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(rKb, kbPar.InstanceId, StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T337 failed: ResolvePhysicalUsbRootInstanceId climbed onto external USB Hub (" + rFlash + " | " + rDisk + " | " + rKb + ")");
                    Environment.Exit(337);
                }
            }

            // Test 338 (V17-H1): Dual-VID/PID smuggling rejected in SanitizeSyncedUsbPolicyEntry & strict exact match on both retHw/retInst
            {
                Dictionary<string, object> dualInst = new Dictionary<string, object>
                {
                    { "Name", "EvilUSB" },
                    { "HardwareId", @"USB\VID_1337&PID_CAFE" },
                    { "InstanceId", @"USB\VID_1337&PID_CAFE\VID_0781&PID_5581" },
                    { "SerialNumber", "SN338A" },
                    { "MatchScope", "Serial" }
                };
                Dictionary<string, object> dualHw = new Dictionary<string, object>
                {
                    { "Name", "EvilUSB2" },
                    { "HardwareId", @"USB\VID_1337&PID_CAFE&VID_0781&PID_5581" },
                    { "InstanceId", @"USB\VID_0781&PID_5581\SN338A" },
                    { "SerialNumber", "SN338A" },
                    { "MatchScope", "Serial" }
                };
                if (UsbEngine.SanitizeSyncedUsbPolicyEntry(dualInst, true) != null ||
                    UsbEngine.SanitizeSyncedUsbPolicyEntry(dualHw, true) != null)
                {
                    Console.Error.WriteLine("T338.a failed: SanitizeSyncedUsbPolicyEntry accepted dual-VID/PID smuggling");
                    Environment.Exit(338);
                }

                string dir338 = Path.Combine(tempDir, "t338_pin");
                Directory.CreateDirectory(dir338);
                using (UsbEngine hub338 = new UsbEngine(dir338, true))
                {
                    hub338.SaveFleetAndNotifyConfig("Coordinator", "SRV-338", "", 47821, "", "KEY338_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    FleetNodeRecord nd338 = new FleetNodeRecord { DeviceId = "ND338A", MachineName = "PC-338", Status = "Approved" };
                    bool rec1 = hub338.RecordPendingHubApprovalEvent("ND338A", "RQ338A", "Penyimpanan USB: SanDisk (USB\\VID_0781&PID_5581 \u00b7 SN:SN338X)");
                    string spoofJson = "{\"Name\":\"Evil\",\"HardwareId\":\"USB\\\\VID_1337&PID_CAFE\",\"InstanceId\":\"USB\\\\VID_0781&PID_5581\\\\SN338X\",\"SerialNumber\":\"SN338X\",\"MatchScope\":\"Serial\"}";
                    bool okSpoof = hub338.ProcessHubAgentPolicySyncEntryForTest(nd338, "APPROVE_WL_REQ", spoofJson, "RQ338A");
                    bool rec2 = hub338.RecordPendingHubApprovalEvent("ND338A", "RQ338B", "Penyimpanan USB: SanDisk (USB\\VID_0781&PID_5581 \u00b7 SN:SN338X)");
                    string legitJson = "{\"Name\":\"SanDisk\",\"HardwareId\":\"USB\\\\VID_0781&PID_5581\",\"InstanceId\":\"USB\\\\VID_0781&PID_5581\\\\SN338X\",\"SerialNumber\":\"SN338X\",\"MatchScope\":\"Serial\"}";
                    bool okLegit = hub338.ProcessHubAgentPolicySyncEntryForTest(nd338, "APPROVE_WL_REQ", legitJson, "RQ338B");
                    if (!rec1 || okSpoof || !rec2 || !okLegit)
                    {
                        Console.Error.WriteLine("T338.b failed: split retHw/retInst VID/PID spoof check mismatch (rec1=" + rec1 + ", okSpoof=" + okSpoof + ", okLegit=" + okLegit + ")");
                        Environment.Exit(338);
                    }
                }
            }

            // Test 339 (V17-H2): RecordPendingHubApprovalEvent rejects trailing-parenthetical / blank / dual-ID & enforces ExpectedBaseHwId on both retHw and retInst
            {
                string dir339 = Path.Combine(tempDir, "t339_pin2");
                Directory.CreateDirectory(dir339);
                using (UsbEngine hub339 = new UsbEngine(dir339, true))
                {
                    hub339.SaveFleetAndNotifyConfig("Coordinator", "SRV-339", "", 47821, "", "KEY339_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                    bool badTrail = hub339.RecordPendingHubApprovalEvent("ND339A", "RQ339A", "Penyimpanan USB: SanDisk (USB\\VID_0781&PID_5581 \u00b7 SN:SN339) (Port USB 3.0)");
                    bool badBlank = hub339.RecordPendingHubApprovalEvent("ND339A", "RQ339B", "Penyimpanan USB: SanDisk tanpa ID");
                    bool badDual = hub339.RecordPendingHubApprovalEvent("ND339A", "RQ339C", "Penyimpanan USB: Dual (USB\\VID_1337&PID_CAFE \u00b7 USB\\VID_0781&PID_5581)");
                    bool okBase1 = hub339.RecordPendingHubApprovalEvent("ND339A", "RQ339D", "Penyimpanan USB: SanDisk (USBSTOR\\DISK&VEN_SANDISK&PROD_ULTRA \u00b7 SN:SN339D)");
                    FleetNodeRecord nd339 = new FleetNodeRecord { DeviceId = "ND339A", MachineName = "PC-339", Status = "Approved" };
                    string splitBaseJson = "{\"Name\":\"Evil\",\"HardwareId\":\"USB\\\\VID_1337&PID_CAFE\",\"InstanceId\":\"USBSTOR\\\\DISK&VEN_SANDISK&PROD_ULTRA\\\\SN339D\",\"SerialNumber\":\"SN339D\",\"MatchScope\":\"Serial\"}";
                    bool okSplitBase = hub339.ProcessHubAgentPolicySyncEntryForTest(nd339, "APPROVE_WL_REQ", splitBaseJson, "RQ339D");
                    bool okBase2 = hub339.RecordPendingHubApprovalEvent("ND339A", "RQ339E", "Penyimpanan USB: SanDisk (USBSTOR\\DISK&VEN_SANDISK&PROD_ULTRA \u00b7 SN:SN339D)");
                    string legitBaseJson = "{\"Name\":\"SanDisk\",\"HardwareId\":\"USBSTOR\\\\DISK&VEN_SANDISK&PROD_ULTRA\",\"InstanceId\":\"USBSTOR\\\\DISK&VEN_SANDISK&PROD_ULTRA\\\\SN339D\",\"SerialNumber\":\"SN339D\",\"MatchScope\":\"Serial\"}";
                    bool okLegitBase = hub339.ProcessHubAgentPolicySyncEntryForTest(nd339, "APPROVE_WL_REQ", legitBaseJson, "RQ339E");
                    if (badTrail || badBlank || badDual || !okBase1 || okSplitBase || !okBase2 || !okLegitBase)
                    {
                        Console.Error.WriteLine("T339 failed: RecordPendingHubApprovalEvent / ExpectedBaseHwId check mismatch");
                        Environment.Exit(339);
                    }
                }
            }

            // Test 340 (V17-H3, V17-M2): Legacy empty-HardwareHash rejects blank machineName hijack & enforces unified DismissPendingHardwareChange cooldown
            {
                string dir340 = Path.Combine(tempDir, "t340_legacy");
                Directory.CreateDirectory(dir340);
                string reg340 = Path.Combine(dir340, "nodes.json");
                File.WriteAllText(reg340, "[{\"DeviceId\":\"ND34KA\",\"HardwareHash\":\"\",\"MachineName\":\"PC-ORIG340\",\"IpAddress\":\"127.0.0.1\",\"Status\":\"Approved\",\"Version\":\"v3.8.5\"}]");
                FleetHubServer hub340 = new FleetHubServer(reg340, 0, "KEY340_SECRET_1234", true, null, null, null);
                string err340;
                if (!hub340.Start(out err340)) Environment.Exit(340);
                try
                {
                    string u340 = "http://127.0.0.1:" + hub340.BoundPort;
                    string s1, g1, a1, p1, e1; List<FleetCommandItem> c1;
                    bool hb1 = FleetAgentClient.SendHeartbeat(u340, "KEY340_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND34KA" }, { "hwHash", "HIJACK_HASH_340" }, { "machineName", "" }, { "version", BuildVersion.Short } }, out s1, out g1, out a1, out p1, out c1, out e1);
                    List<FleetNodeRecord> snap1 = hub340.ListNodesSnapshot();
                    FleetNodeRecord r1 = snap1.Count == 1 ? snap1[0] : null;
                    if (hb1 || r1 == null || !string.IsNullOrEmpty(r1.HardwareHash) || r1.PendingHardwareHash != "HIJACK_HASH_340")
                    {
                        Console.Error.WriteLine("T340.a failed: blank machineName hijacked legacy node or failed to stage PendingHardwareHash");
                        Environment.Exit(340);
                    }
                    FleetNodeRecord kept340;
                    if (!hub340.DismissPendingHardwareChange("ND34KA", null, out kept340))
                    {
                        Console.Error.WriteLine("T340.b failed: DismissPendingHardwareChange returned false");
                        Environment.Exit(340);
                    }
                    string s2, g2, a2, p2, e2; List<FleetCommandItem> c2;
                    bool hb2 = FleetAgentClient.SendHeartbeat(u340, "KEY340_SECRET_1234", new Dictionary<string, object> { { "deviceId", "ND34KA" }, { "hwHash", "HIJACK_HASH_340" }, { "machineName", "" }, { "version", BuildVersion.Short } }, out s2, out g2, out a2, out p2, out c2, out e2);
                    List<FleetNodeRecord> snap2 = hub340.ListNodesSnapshot();
                    FleetNodeRecord r2 = snap2.Count == 1 ? snap2[0] : null;
                    if (hb2 || r2 == null || !string.IsNullOrEmpty(r2.HardwareHash) || !string.IsNullOrEmpty(r2.PendingHardwareHash))
                    {
                        Console.Error.WriteLine("T340.c failed: dismissed legacy clone bypassed 15-min cooldown and re-staged PendingHardwareHash");
                        Environment.Exit(340);
                    }
                }
                finally { hub340.Stop(); }
            }

            // Test 341 (V17-H4): IsKnownWiredEthernetDockNode stops at USB Hubs & checks phone VID before "Ethernet" label
            {
                Dictionary<string, PnpNode> g341 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                PnpNode viaHub = new PnpNode { InstanceId = @"USB\VID_2109&PID_2817\5&VIAHUB341", ClassName = "USB", Service = "USBHUB3", Present = true, IsStarted = true };
                PnpNode unkBehindHub = new PnpNode { InstanceId = @"USB\VID_CAFE&PID_0001\6&UNK341", ParentId = viaHub.InstanceId, ClassName = "Net", Service = "UsbNcm", FriendlyName = "UsbNcm Host Device", Present = true, IsStarted = true };
                viaHub.ChildrenIds.Add(unkBehindHub.InstanceId);
                PnpNode linuxEth = new PnpNode { InstanceId = @"USB\VID_1D6B&PID_0104\6&LINETH341", ClassName = "Net", Service = "UsbNcm", FriendlyName = "USB Ethernet", Present = true, IsStarted = true };
                PnpNode thinkDock = new PnpNode { InstanceId = @"USB\VID_17EF&PID_3082\6&TPDOCK341", ClassName = "Net", Service = "r8152", FriendlyName = "ThinkPad USB-C Dock Ethernet", Present = true, IsStarted = true };
                g341[viaHub.InstanceId] = viaHub; g341[unkBehindHub.InstanceId] = unkBehindHub;
                g341[linuxEth.InstanceId] = linuxEth; g341[thinkDock.InstanceId] = thinkDock;

                if (UsbEngine.IsKnownWiredEthernetDockNode(unkBehindHub, g341) || !UsbEngine.IsUsbTetheringNetworkNode(unkBehindHub, g341) ||
                    UsbEngine.IsKnownWiredEthernetDockNode(linuxEth, g341) || !UsbEngine.IsUsbTetheringNetworkNode(linuxEth, g341) ||
                    !UsbEngine.IsKnownWiredEthernetDockNode(thinkDock, g341) || UsbEngine.IsUsbTetheringNetworkNode(thinkDock, g341))
                {
                    Console.Error.WriteLine("T341 failed: UsbNcm hub-ancestor or phone-label dock classification mismatch");
                    Environment.Exit(341);
                }
            }

            // Test 342 (V17-H5, V18-M13): SessionTelemetryPipeServer reports no heartbeat initially & records live loopback IDLE heartbeat
            {
                string pName342 = @"DAYSPROJECT_TEST_PIPE_342_" + Guid.NewGuid().ToString("N").Substring(0, 8);
                using (SessionTelemetryPipeServer pipe342 = new SessionTelemetryPipeServer(pName342, string.Empty, false, null))
                {
                    if (pipe342.HasRecentHelperHeartbeat(0) || !pipe342.WaitUntilReady(2000))
                    {
                        Console.Error.WriteLine("T342.a failed: SessionTelemetryPipeServer initial heartbeat or ready wait failed");
                        Environment.Exit(342);
                    }
                    bool sent342 = false;
                    for (int r342 = 0; r342 < 10; r342++)
                    {
                        if (SessionHelperRunner.SendLineToNamedPipe(pName342, "IDLE:9:MON")) { sent342 = true; break; }
                        System.Threading.Thread.Sleep(30);
                    }
                    if (!sent342)
                    {
                        Console.Error.WriteLine("T342.a2 failed: SendLineToNamedPipe could not connect");
                        Environment.Exit(342);
                    }
                    bool gotHb342 = false;
                    for (int w342 = 0; w342 < 30; w342++)
                    {
                        if (pipe342.HasRecentHelperHeartbeat(0) && pipe342.HasActiveBadUsbHookMonitor(0)) { gotHb342 = true; break; }
                        System.Threading.Thread.Sleep(40);
                    }
                    if (!gotHb342)
                    {
                        Console.Error.WriteLine("T342.b failed: SessionTelemetryPipeServer did not register live IDLE:9:MON heartbeat");
                        Environment.Exit(342);
                    }
                }
            }

            // Test 343 (V17-H6, V18-H6, V18-M13): _securityHideGen monotonic counter & PinLoginWindow.CancelForSecurityHide aborts authentication
            {
                System.Reflection.FieldInfo fGen343 = typeof(MainWindow).GetField("_securityHideGen", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                if (fGen343 == null || fGen343.FieldType != typeof(int))
                {
                    Console.Error.WriteLine("T343.a failed: MainWindow._securityHideGen int field missing");
                    Environment.Exit(343);
                }
                PinLoginWindow pw343 = new PinLoginWindow(engine, true, false);
                pw343.CancelForSecurityHide();
                pw343.SyncLockoutUiForTest();
                EmergencyOtpDialog otp343 = new EmergencyOtpDialog(null, engine);
                otp343.CancelForSecurityHide();
                if (!pw343.IsAbortedBySecurityHideForTest || pw343.Authenticated || !otp343.IsAbortedBySecurityHideForTest)
                {
                    Console.Error.WriteLine("T343.b failed: PinLoginWindow.CancelForSecurityHide did not block Authenticated=true");
                    Environment.Exit(343);
                }
            }

            // Test 344 (V17-H7, V17-M1, V18-M13): Cloud Files leaf tag allowlist rejects junctions & real mklink /J MUST be created and blocked (no silent skip!)
            {
                if (!NativeWin32.IsCloudFilesReparseTag(0x9000001Au) ||
                    !NativeWin32.IsCloudFilesReparseTag(0x9000101Au) ||
                    NativeWin32.IsCloudFilesReparseTag(0xA0000003u) ||
                    NativeWin32.IsCloudFilesReparseTag(0xA000000Cu) ||
                    NativeWin32.IsCloudFilesReparseTag(0xB000001Au))
                {
                    Console.Error.WriteLine("T344.a failed: IsCloudFilesReparseTag tag classification mismatch");
                    Environment.Exit(344);
                }
                string dir344 = Path.Combine(tempDir, "t344_reparse");
                string realDir344 = Path.Combine(dir344, "real_tgt");
                string juncDir344 = Path.Combine(dir344, "junc_link");
                Directory.CreateDirectory(realDir344);
                string realFile344 = Path.Combine(realDir344, "test.png");
                File.WriteAllBytes(realFile344, new byte[] { 0x89, 0x50, 0x4E, 0x47 });
                try
                {
                    ProcessStartInfo psi344 = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c mklink /J \"" + juncDir344 + "\" \"" + realDir344 + "\"");
                    psi344.CreateNoWindow = true;
                    psi344.UseShellExecute = false;
                    using (Process p344 = Process.Start(psi344)) { if (p344 != null) p344.WaitForExit(3000); }
                    if (!Directory.Exists(juncDir344))
                    {
                        Console.Error.WriteLine("T344.b failed: mklink /J failed to create NTFS junction in tempDir");
                        Environment.Exit(344);
                    }
                    string viaJunc344 = Path.Combine(juncDir344, "test.png");
                    if (!NativeWin32.IsPathOrAncestorReparsePoint(viaJunc344, null, true) ||
                        NativeWin32.IsPathOrAncestorReparsePoint(realFile344, dir344, true))
                    {
                        Console.Error.WriteLine("T344.c failed: NTFS junction not blocked or normal file falsely blocked with allowCloudAncestor=true");
                        Environment.Exit(344);
                    }
                }
                finally
                {
                    try { if (Directory.Exists(juncDir344)) Directory.Delete(juncDir344, false); } catch { }
                }
            }

            // Test 345 (V17-M3): IsConfigFilePasswordProtected enforces <=8MB cap & reads 64-byte header safely
            {
                string dir345 = Path.Combine(tempDir, "t345_cfg");
                Directory.CreateDirectory(dir345);
                string big345 = Path.Combine(dir345, "oversize.usblock");
                using (FileStream fs345 = new FileStream(big345, FileMode.Create, FileAccess.Write))
                {
                    byte[] hdr345 = System.Text.Encoding.ASCII.GetBytes("DPUL3:P3:FAKE");
                    fs345.Write(hdr345, 0, hdr345.Length);
                    fs345.SetLength(9 * 1024 * 1024);
                }
                if (UsbEngine.IsConfigFilePasswordProtected(big345))
                {
                    Console.Error.WriteLine("T345.a failed: IsConfigFilePasswordProtected returned true for >8MB file");
                    Environment.Exit(345);
                }
                using (UsbEngine eng345 = new UsbEngine(dir345, true))
                {
                    string exp345 = Path.Combine(dir345, "valid_pwd.usblock");
                    eng345.ExportConfigFile(exp345, "Pass345!");
                    if (!UsbEngine.IsConfigFilePasswordProtected(exp345))
                    {
                        Console.Error.WriteLine("T345.b failed: IsConfigFilePasswordProtected returned false for valid password-protected export");
                        Environment.Exit(345);
                    }
                }
            }

            // Test 346 (V17-M4, V17-M5, V17-M6): IsBlacklistEntryStillSubsumedByList detects Model->Serial narrowing & CompatibleIds child storage check
            {
                Dictionary<string, object> oldModel346 = new Dictionary<string, object>
                {
                    { "HardwareId", @"USB\VID_0781&PID_5581" },
                    { "InstanceId", @"USB\VID_0781&PID_5581\SN1" },
                    { "SerialNumber", "SN1" },
                    { "MatchScope", "Model" }
                };
                List<Dictionary<string, object>> narrowedToSerial346 = new List<Dictionary<string, object>>
                {
                    new Dictionary<string, object>
                    {
                        { "HardwareId", @"USB\VID_0781&PID_5581" },
                        { "InstanceId", @"USB\VID_0781&PID_5581\SN1" },
                        { "SerialNumber", "SN1" },
                        { "MatchScope", "Serial" }
                    }
                };
                List<Dictionary<string, object>> keptModel346 = new List<Dictionary<string, object>> { oldModel346 };
                Dictionary<string, object> oldSerial346 = new Dictionary<string, object>
                {
                    { "HardwareId", @"USB\VID_0781&PID_5581" },
                    { "InstanceId", @"USB\VID_0781&PID_5581\SN2" },
                    { "SerialNumber", "SN2" },
                    { "MatchScope", "Serial" }
                };
                PnpNode compatStorChild346 = new PnpNode { InstanceId = @"USB\VID_0781&PID_5581&MI_01\6&1", CompatibleIds = new List<string> { @"USB\Class_08&SubClass_06&Prot_50" } };
                if (UsbEngine.IsBlacklistEntryStillSubsumedByList(oldModel346, narrowedToSerial346) ||
                    !UsbEngine.IsBlacklistEntryStillSubsumedByList(oldModel346, keptModel346) ||
                    !UsbEngine.IsBlacklistEntryStillSubsumedByList(oldSerial346, keptModel346) ||
                    !UsbEngine.HasStorageHardwareIdToken(compatStorChild346))
                {
                    Console.Error.WriteLine("T346 failed: Blacklist Model->Serial subsumption or CompatibleIds storage child detection mismatch");
                    Environment.Exit(346);
                }
            }

            // Test 347 (V17-M7, V17-L2, V18-M13): _syncedUserSids present & portable SystemLock(true)/Autorun(true) remain safe no-ops on host
            {
                string dir347 = Path.Combine(tempDir, "t347_sys");
                Directory.CreateDirectory(dir347);
                using (UsbEngine eng347 = new UsbEngine(dir347, true))
                {
                    System.Reflection.FieldInfo fSids347 = typeof(UsbEngine).GetField("_syncedUserSids", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    System.Reflection.MethodInfo mAuto347 = typeof(UsbEngine).GetMethod("ApplyAutorunPolicyCore", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    if (fSids347 == null || mAuto347 == null)
                    {
                        Console.Error.WriteLine("T347 failed: _syncedUserSids or ApplyAutorunPolicyCore missing");
                        Environment.Exit(347);
                    }
                    eng347.SetSystemLockOptions(true, true, true, true, true);
                    mAuto347.Invoke(eng347, new object[] { true });
                    eng347.SetSystemLockOptions(false, false, false, false, false);
                    mAuto347.Invoke(eng347, new object[] { false });
                    string ifeoPath347 = UsbEngine.GetQualifiedIfeoDebuggerPath();
                    if (!Path.IsPathRooted(ifeoPath347) || !ifeoPath347.EndsWith(@"\systray.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.Error.WriteLine("T347.b failed: IFEO debugger path not fully qualified: " + ifeoPath347);
                        Environment.Exit(347);
                    }
                }
            }

            // Test 348 (V17-M8, V17-M9, V18-M2): PendingSleepUntilUtcTicks seq:ticks parser & atomic cancel-seq/clear methods verified
            {
                int seq1, seq2, seqBad; long t1, t2, tBad;
                bool p1 = IntrusionCaptureHelper.ParsePendingSleepRegValue("42:639000000000000000", out seq1, out t1);
                bool p2 = IntrusionCaptureHelper.ParsePendingSleepRegValue("639000000000000000", out seq2, out t2);
                bool pBad1 = IntrusionCaptureHelper.ParsePendingSleepRegValue("abc:639000000000000000", out seqBad, out tBad);
                bool pBad2 = IntrusionCaptureHelper.ParsePendingSleepRegValue("-1:639000000000000000", out seqBad, out tBad);
                bool pBad3 = IntrusionCaptureHelper.ParsePendingSleepRegValue("0", out seqBad, out tBad);
                System.Reflection.MethodInfo mClrSeq348 = typeof(IntrusionCaptureHelper).GetMethod("ClearPendingSleepDeadlineIfSeq", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Public, null, new Type[] { typeof(int) }, null);
                System.Reflection.MethodInfo mCancelSeq348 = typeof(IntrusionCaptureHelper).GetMethod("SignalCancelActivePowerPopupsAndReturnSeq", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Public);
                bool mtxRan348 = false;
                IntrusionCaptureHelper.WithPowerStateRegLock(delegate { mtxRan348 = true; });
                if (!p1 || seq1 != 42 || t1 != 639000000000000000L ||
                    !p2 || seq2 != 0 || t2 != 639000000000000000L ||
                    pBad1 || pBad2 || pBad3 || mClrSeq348 == null || mCancelSeq348 == null || !mtxRan348)
                {
                    Console.Error.WriteLine("T348 failed: ParsePendingSleepRegValue / ClearPendingSleepDeadlineIfSeq / SignalCancelActivePowerPopupsAndReturnSeq verification failed");
                    Environment.Exit(348);
                }
            }

            // Test 349 (V17-M10, V17-M11, V17-M12, V17-L6): MakeIconButton 3-col Grid ellipsis, MakePresetCard title ellipsis+ToolTip, adaptive MainWindow MinWidth/MinHeight
            {
                Button iconBtn349 = UiTheme.MakeIconButton(UiIcons.Globe, "Grup: SANGAT-PANJANG-SEKALI-UNTUK-UJI-ELIPSIS (Kustom)", true, UiTheme.BtnSecBg, UiTheme.BtnSecFg, UiTheme.BtnSecBd, new Thickness(10, 0, 9, 0));
                iconBtn349.MaxWidth = 220;
                iconBtn349.Height = 32;
                Grid g349 = iconBtn349.Content as Grid;
                iconBtn349.Measure(new Size(220, 32));
                TextBlock tb349 = (g349 != null && g349.Children.Count >= 2) ? (g349.Children[1] as TextBlock) : null;
                UIElement chev349 = (g349 != null && g349.Children.Count >= 3) ? g349.Children[2] : null;
                if (g349 == null || g349.ColumnDefinitions.Count != 3 || tb349 == null ||
                    tb349.TextTrimming != TextTrimming.CharacterEllipsis ||
                    chev349 == null || chev349.DesiredSize.Width <= 0 || iconBtn349.DesiredSize.Width > 220.5)
                {
                    Console.Error.WriteLine("T349.a failed: MakeIconButton 3-column Grid layout/ellipsis check failed");
                    Environment.Exit(349);
                }
                System.Reflection.FieldInfo fCardSafe349 = typeof(MainWindow).GetField("_cardPreSafe", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                Border cardSafe349 = fCardSafe349 != null ? (fCardSafe349.GetValue(testWin) as Border) : null;
                DockPanel cardDock349 = cardSafe349 != null ? (cardSafe349.Child as DockPanel) : null;
                StackPanel cardTop349 = (cardDock349 != null && cardDock349.Children.Count >= 2) ? (cardDock349.Children[1] as StackPanel) : null;
                DockPanel cardHdr349 = (cardTop349 != null && cardTop349.Children.Count >= 1) ? (cardTop349.Children[0] as DockPanel) : null;
                TextBlock cardTitle349 = (cardHdr349 != null && cardHdr349.Children.Count >= 3) ? (cardHdr349.Children[2] as TextBlock) : null;
                if (cardTitle349 == null || cardTitle349.TextTrimming != TextTrimming.CharacterEllipsis || cardTitle349.ToolTip == null)
                {
                    Console.Error.WriteLine("T349.b failed: MakePresetCard title TextBlock missing CharacterEllipsis or ToolTip");
                    Environment.Exit(349);
                }
                double mw125, mh125, mw150, mh150, mw175, mh175;
                MainWindow.ComputeAdaptiveWindowMinSize(1093, 582, out mw125, out mh125);
                MainWindow.ComputeAdaptiveWindowMinSize(910, 472, out mw150, out mh150);
                MainWindow.ComputeAdaptiveWindowMinSize(1097, 594, out mw175, out mh175);
                // V21-M12/M14: Assert 1366x768@150% (workAreaH=472) clamps minH=432 <= maxH (never 480!)
                if (mw125 != 1040 || mh125 != 542 || mw150 != 870 || mh150 != 432 || mw175 != 1040 || mh175 != 554 ||
                    mh150 > (472 - 40) || testWin.MinWidth < 400 || testWin.MinWidth > 1040 || testWin.MinHeight < 360 || testWin.MinHeight > 610)
                {
                    Console.Error.WriteLine("T349.c failed: ComputeAdaptiveWindowMinSize DPI matrix mismatch");
                    Environment.Exit(349);
                }
            }

        }
    }
}
#endif

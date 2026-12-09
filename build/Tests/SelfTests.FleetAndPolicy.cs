// Tests/SelfTests.FleetAndPolicy.cs - Automated Self-Tests 225-290 (Fleet Hub/Agent Protocol, Whitelist/Blacklist & Policy Guards)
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
        private static void RunSelfTests_Part2_FleetAndPolicy(MainWindow testWin, string tempDir)
        {
            // Test 225 (V10-H8, V10-M8): HTTP /heartbeat & /policy reject CoordinatorSelf DeviceId, and oversized heartbeat fields are bounded & control-stripped
            string dir225 = Path.Combine(tempDir, "t225_hub");
            Directory.CreateDirectory(dir225);
            string key225 = "KEY_225_SECRET_123456";
            FleetHubServer hub225 = new FleetHubServer(Path.Combine(dir225, "nodes.json"), 0, key225, true, null, null, null);
            string err225;
            if (!hub225.Start(out err225)) { Console.Error.WriteLine("T225.0 failed: " + err225); Environment.Exit(225); }
            try
            {
                hub225.UpsertCoordinatorSelf(new FleetNodeRecord { DeviceId = "SRV225", MachineName = "SERVER-PC", Status = "Approved", HardwareHash = "HW_SRV_225", IsCoordinatorSelf = true });
                string u225 = "http://127.0.0.1:" + hub225.BoundPort;
                string st225, g225, a225, p225, e225; List<FleetCommandItem> c225;
                Dictionary<string, object> hbSelf225 = new Dictionary<string, object>();
                hbSelf225["deviceId"] = "SRV225"; hbSelf225["hwHash"] = "EVIL_CLONE_HW"; hbSelf225["machineName"] = "EVIL-PC"; hbSelf225["version"] = BuildVersion.Short;
                bool hbSelfOk225 = FleetAgentClient.SendHeartbeat(u225, key225, hbSelf225, out st225, out g225, out a225, out p225, out c225, out e225);
                FleetNodeRecord selfSnap225 = hub225.FindNodeByTarget("SRV225");
                string fh225, fe225, ferr225;
                bool polSelfOk225 = FleetAgentClient.FetchSharedPolicy(u225, key225, "SRV225", out fh225, out fe225, out ferr225);
                if (hbSelfOk225 || polSelfOk225 || selfSnap225 == null || !string.IsNullOrEmpty(selfSnap225.PendingHardwareHash))
                {
                    Console.Error.WriteLine("T225.a failed: CoordinatorSelf DeviceId accepted remote HTTP request (hb=" + hbSelfOk225 + ", pol=" + polSelfOk225 + ")");
                    Environment.Exit(225);
                }
                Dictionary<string, object> hbHuge225 = new Dictionary<string, object>();
                hbHuge225["deviceId"] = "AG225A"; hbHuge225["hwHash"] = "HW225A";
                hbHuge225["machineName"] = new string('M', 5000) + "\r\nINJECT";
                hbHuge225["winUser"] = "USR\n" + new string('U', 5000);
                hbHuge225["version"] = BuildVersion.Short;
                FleetAgentClient.SendHeartbeat(u225, key225, hbHuge225, out st225, out g225, out a225, out p225, out c225, out e225);
                FleetNodeRecord agSnap225 = hub225.FindNodeByTarget("AG225A");
                if (agSnap225 == null || agSnap225.MachineName.Length > 64 || agSnap225.WindowsUser.Length > 64 ||
                    agSnap225.MachineName.IndexOf('\n') >= 0 || agSnap225.WindowsUser.IndexOf('\n') >= 0)
                {
                    Console.Error.WriteLine("T225.b failed: oversized/control heartbeat fields were not bounded");
                    Environment.Exit(225);
                }
            }
            finally { hub225.Stop(); }

            // Test 226 (V10-H9, V10-M6): Unified Telegram scope treats all-offline Approved Group as Group (never falls back to unrelated PC Alias)
            string dir226 = Path.Combine(tempDir, "t226_hub");
            Directory.CreateDirectory(dir226);
            long now226 = FleetCrypto.NowUnix();
            File.WriteAllText(Path.Combine(dir226, "nodes.json"),
                "[{\"DeviceId\":\"F226AA\",\"Status\":\"Approved\",\"MachineName\":\"PC-KASIR-OFF\",\"GroupName\":\"KASIR\",\"LastSeenUnix\":100}," +
                "{\"DeviceId\":\"N226BB\",\"Status\":\"Approved\",\"MachineName\":\"PC-GUDANG-ON\",\"Alias\":\"KASIR\",\"GroupName\":\"GUDANG\",\"LastSeenUnix\":" + now226 + "}," +
                "{\"DeviceId\":\"N226CC\",\"Status\":\"Approved\",\"MachineName\":\"PC-ALL-ALIAS\",\"Alias\":\"ALL\",\"GroupName\":\"GUDANG\",\"LastSeenUnix\":" + now226 + "}]");
            FleetHubServer hub226 = new FleetHubServer(Path.Combine(dir226, "nodes.json"), 0, "KEY_226_123456", true, null, null, null);
            string c226; bool all226, ex226, grp226;
            UsbEngine.ResolveTelegramTargetScope(hub226, "KASIR", out c226, out all226, out ex226, out grp226);
            int on226, off226; bool self226; List<FleetNodeRecord> m226;
            int shutCnt226 = hub226.QueueCommandToTargets("KASIR", "SHUTDOWN_PC", "30", "", "", false, grp226, out on226, out off226, out self226, out m226);
            int lockCnt226 = hub226.QueueCommandToTargets("KASIR", "LOCK_FULL", "", "", "", false, grp226, out on226, out off226, out self226, out m226);
            string cAll226; bool allFlag226, exAll226, grpAll226;
            UsbEngine.ResolveTelegramTargetScope(hub226, "ALL", out cAll226, out allFlag226, out exAll226, out grpAll226);
            if (!grp226 || all226 || ex226 || shutCnt226 != 0 || lockCnt226 != 1 || m226[0].DeviceId != "F226AA" || !allFlag226 || grpAll226)
            {
                Console.Error.WriteLine("T226 failed: all-offline Group fell back to colliding PC Alias or ALL misclassified");
                Environment.Exit(226);
            }

            // Test 227 (V10-M9): PIN-less bound Agent cannot tamper with WebhookUrl/Telegram/NotifyEnabled via SaveFleetAndNotifyConfig
            string dir227 = Path.Combine(tempDir, "t227_ag");
            Directory.CreateDirectory(dir227);
            using (UsbEngine ag227 = new UsbEngine(dir227, true))
            {
                ag227.SaveFleetAndNotifyConfig("Agent", "PC-227", "LAB", 47821, "http://192.168.1.10:47821", "KEY_227_SECRET", false, false, false, false, false, "", "", "", "", true);
                bool blockedWh227 = false;
                try
                {
                    ag227.SaveFleetAndNotifyConfig("Agent", "PC-227", "LAB", 47821, "http://192.168.1.10:47821", "KEY_227_SECRET", true, false, false, false, false, "", "", "https://evil.example/hook", "", true);
                }
                catch (InvalidOperationException) { blockedWh227 = true; }
                if (!blockedWh227)
                {
                    Console.Error.WriteLine("T227 failed: PIN-less Agent was allowed to modify Notify/Webhook settings");
                    Environment.Exit(227);
                }
            }

            // Test 228 (V10-M5): StopFleetHubServer releases _fleetLock before calling Stop() (no AB-BA deadlock with _gate + policy refresh)
            string dir228 = Path.Combine(tempDir, "t228_deadlock");
            Directory.CreateDirectory(dir228);
            using (UsbEngine srv228 = new UsbEngine(dir228, true))
            {
                string k228 = FleetCrypto.GenerateSecretKey();
                int p228; string e228;
                if (!srv228.StartFleetHubForTest(Path.Combine(dir228, "nodes.json"), k228, out p228, out e228)) Environment.Exit(228);
                System.Threading.Thread tStop228 = new System.Threading.Thread(new System.Threading.ThreadStart(delegate { try { srv228.StopFleetHubServer(); } catch { } }));
                System.Threading.Thread tPol228 = new System.Threading.Thread(new System.Threading.ThreadStart(delegate { try { srv228.SaveClientPolicyDefaultMode("", "Safe", false); } catch { } }));
                tStop228.Start();
                tPol228.Start();
                if (!tStop228.Join(5000) || !tPol228.Join(5000))
                {
                    Console.Error.WriteLine("T228 failed: deadlock between StopFleetHubServer and policy refresh");
                    Environment.Exit(228);
                }
            }

            // Test 229 (V10-H3, V10-M11): ShouldBlockAgentWithoutPinUi fails closed on null, allows Pending, blocks Approved/synced; upgrade exit helper safe
            DashboardState pnd229 = new DashboardState { EnrollmentStatus = "Pending", HubPolicyHash = "" };
            DashboardState app229 = new DashboardState { EnrollmentStatus = "Approved", HubPolicyHash = "" };
            DashboardState syn229 = new DashboardState { EnrollmentStatus = "Pending", HubPolicyHash = "HASH229" };
            if (MainWindow.ShouldBlockAgentWithoutPinUi(true, pnd229) ||
                !MainWindow.ShouldBlockAgentWithoutPinUi(true, null) ||
                !MainWindow.ShouldBlockAgentWithoutPinUi(true, app229) ||
                !MainWindow.ShouldBlockAgentWithoutPinUi(true, syn229) ||
                MainWindow.ShouldBlockAgentWithoutPinUi(false, app229))
            {
                Console.Error.WriteLine("T229 failed: ShouldBlockAgentWithoutPinUi mismatch");
                Environment.Exit(229);
            }
            // V12-M18: Only exercise isolated per-process UpgradeCloseEventName (never signal live host UpgradeCloseEventNameLegacy!)
            GuiPresenceBeacon.TrySignalEvent(MainWindow.UpgradeCloseEventName);
            MainWindow.WaitForUpgradedGuiExit(false);

            // Test 230 (Low #3): V2 /policy rejects missing X-USBLock-HwHash even when node Version=="", and /event sanitizes poisoned reqId (order-independent)
            string dir230 = Path.Combine(tempDir, "t230_hub");
            Directory.CreateDirectory(dir230);
            string key230 = "KEY_230_SECRET_123456";
            string capReqBad230 = "UNSET";
            string capReqGood230 = "UNSET";
            int evCount230 = 0;
            FleetHubServer hub230 = new FleetHubServer(
                Path.Combine(dir230, "nodes.json"),
                0,
                key230,
                true,
                null,
                delegate(FleetNodeRecord n230, string et230, string ti230, string bd230, string rq230, byte[] s230, byte[] cm230)
                {
                    if (ti230 == "TBAD") capReqBad230 = rq230 ?? "";
                    else if (ti230 == "TGOOD") capReqGood230 = rq230 ?? "";
                    System.Threading.Interlocked.Increment(ref evCount230);
                },
                null);
            hub230.EnforceHardwareHashForModernClients = true;
            string err230;
            if (!hub230.Start(out err230)) { Console.Error.WriteLine("T230.0 failed: " + err230); Environment.Exit(230); }
            string prevLhh230 = FleetAgentClient.LocalHardwareHash;
            try
            {
                string u230 = "http://127.0.0.1:" + hub230.BoundPort;
                string st230, g230, a230, p230, e230; List<FleetCommandItem> c230;
                Dictionary<string, object> hb230 = new Dictionary<string, object>();
                hb230["deviceId"] = "AG239A"; hb230["hwHash"] = "HW230REAL"; hb230["machineName"] = "PC-230"; hb230["version"] = "";
                FleetAgentClient.SendHeartbeat(u230, key230, hb230, out st230, out g230, out a230, out p230, out c230, out e230);
                FleetNodeRecord n230 = hub230.FindNodeByTarget("AG239A");
                FleetNodeRecord ap230;
                hub230.ApproveNode("AG239A", n230 != null ? n230.ApprovalNonce : "", out ap230);
                FleetAgentClient.LocalHardwareHash = string.Empty;
                string fh230, fe230, ferr230;
                bool noHwOk230 = FleetAgentClient.FetchSharedPolicy(u230, key230, "AG239A", out fh230, out fe230, out ferr230);
                if (noHwOk230)
                {
                    Console.Error.WriteLine("T230.a failed: V2 /policy allowed missing X-USBLock-HwHash when Version is empty");
                    Environment.Exit(230);
                }
                FleetAgentClient.LocalHardwareHash = "HW230REAL";
                FleetAgentClient.SendEvent(u230, key230, "AG239A", "USB_BLOCKED", "TBAD", "B", "BAD:INJ:1", null, null);
                FleetAgentClient.SendEvent(u230, key230, "AG239A", "USB_BLOCKED", "TGOOD", "B", "REQ230OK", null, null);
                for (int w230 = 0; w230 < 30 && System.Threading.Interlocked.CompareExchange(ref evCount230, 0, 0) < 2; w230++)
                {
                    System.Threading.Thread.Sleep(50);
                }
                if (capReqBad230 != "" || capReqGood230 != "REQ230OK")
                {
                    Console.Error.WriteLine("T230.b failed: /event reqId sanitization mismatch (bad='" + capReqBad230 + "', good='" + capReqGood230 + "')");
                    Environment.Exit(230);
                }
            }
            finally
            {
                FleetAgentClient.LocalHardwareHash = prevLhh230;
                hub230.Stop();
            }

            // Test 231 (V11-C1): Reparse-point detection & HardenTrustedAdminDirectoryTree hardens root + child dir ownership/DACL
            string dir231 = Path.Combine(tempDir, "t231_acl");
            string sub231 = Path.Combine(dir231, "config");
            Directory.CreateDirectory(sub231);
            if (NativeWin32.IsPathOrAncestorReparsePoint(sub231, null) ||
                NativeWin32.IsDirectoryTrustedAdminOwned(Path.Combine(tempDir, "missing_231")))
            {
                Console.Error.WriteLine("T231.a failed: reparse or missing dir validation wrong");
                Environment.Exit(231);
            }
            bool isAdm231 = false;
            using (System.Security.Principal.WindowsIdentity wi231 = System.Security.Principal.WindowsIdentity.GetCurrent())
            {
                isAdm231 = wi231 != null && new System.Security.Principal.WindowsPrincipal(wi231).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            if (isAdm231)
            {
                System.IO.DirectoryInfo di231 = new System.IO.DirectoryInfo(dir231);
                System.Security.AccessControl.DirectorySecurity ds231 = di231.GetAccessControl();
                ds231.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null),
                    System.Security.AccessControl.FileSystemRights.Modify,
                    System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                    System.Security.AccessControl.PropagationFlags.None,
                    System.Security.AccessControl.AccessControlType.Allow));
                di231.SetAccessControl(ds231);
                if (NativeWin32.IsDirectoryTrustedAdminOwned(dir231))
                {
                    Console.Error.WriteLine("T231.b failed: IsDirectoryTrustedAdminOwned accepted Users-writable dir");
                    Environment.Exit(231);
                }
                UsbEngine.HardenTrustedAdminDirectoryTree(dir231, false);
                if (!NativeWin32.IsDirectoryTrustedAdminOwned(dir231) || !NativeWin32.IsDirectoryTrustedAdminOwned(sub231))
                {
                    Console.Error.WriteLine("T231.c failed: HardenTrustedAdminDirectoryTree did not establish trusted Admin ownership/DACL on root & child");
                    Environment.Exit(231);
                }
            }
            else if (NativeWin32.IsDirectoryTrustedAdminOwned(dir231))
            {
                Console.Error.WriteLine("T231.d failed: user-owned temp dir should not pass IsDirectoryTrustedAdminOwned");
                Environment.Exit(231);
            }

            // Test 232 (V11-H2, V11-H3): SessionTelemetryPipeServer enforces expectedPidProvider (rejects wrong PID, accepts tracked PID)
            string pipe232 = SessionTelemetryPipeServer.CreateRandomPipeName();
            uint expectedPid232 = uint.MaxValue - 1U;
            using (SessionTelemetryPipeServer ps232 = new SessionTelemetryPipeServer(
                pipe232,
                string.Empty,
                false,
                null,
                null,
                delegate { return expectedPid232; }))
            {
                ps232.WaitUntilReady(2000);
                for (int r232a = 0; r232a < 15; r232a++)
                {
                    if (SessionHelperRunner.SendLineToNamedPipe(pipe232, "IDLE:11")) break;
                    System.Threading.Thread.Sleep(30);
                }
                System.Threading.Thread.Sleep(120);
                if (ps232.HasRecentHelperHeartbeat())
                {
                    Console.Error.WriteLine("T232.a failed: pipe accepted telemetry from unauthorized PID");
                    Environment.Exit(232);
                }
                expectedPid232 = (uint)System.Diagnostics.Process.GetCurrentProcess().Id;
                for (int r232b = 0; r232b < 15; r232b++)
                {
                    if (SessionHelperRunner.SendLineToNamedPipe(pipe232, "IDLE:42")) break;
                    System.Threading.Thread.Sleep(30);
                }
                uint gotIdle232 = 0;
                bool okIdle232 = false;
                for (int w232 = 0; w232 < 20; w232++)
                {
                    if (ps232.TryGetRecentUserIdleSeconds(out gotIdle232) && gotIdle232 == 42U) { okIdle232 = true; break; }
                    System.Threading.Thread.Sleep(40);
                }
                if (!okIdle232)
                {
                    Console.Error.WriteLine("T232.b failed: pipe rejected telemetry from exact tracked PID");
                    Environment.Exit(232);
                }
            }

            // Test 233 (V11-H4): Model-scoped Storage whitelist strips USBSTOR\GenDisk, GenDisk, STORAGE\Volume from GPO AllowDeviceIDs
            List<Dictionary<string, object>> wl233 = new List<Dictionary<string, object>>();
            wl233.Add(new Dictionary<string, object>
            {
                { "MatchScope", "Model" },
                { "HardwareId", @"USB\VID_0781&PID_5581" },
                { "InstanceId", @"USB\VID_0781&PID_5581\6&1A2B3C&0" },
                { "ExtraHardwareIds", new object[] { @"USBSTOR\GenDisk", "GenDisk", @"STORAGE\Volume", @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00" } }
            });
            List<string> hw233, inst233;
            UsbEngine.BuildAllowDevicePolicyLists(wl233, new Dictionary<string, object>(), out hw233, out inst233);
            bool hasGeneric233 = false;
            bool hasSpecific233 = false;
            for (int i233 = 0; i233 < hw233.Count; i233++)
            {
                string h233 = hw233[i233];
                if (string.Equals(h233, @"USBSTOR\GenDisk", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(h233, "GenDisk", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(h233, @"STORAGE\Volume", StringComparison.OrdinalIgnoreCase))
                {
                    hasGeneric233 = true;
                }
                if (string.Equals(h233, @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00", StringComparison.OrdinalIgnoreCase))
                {
                    hasSpecific233 = true;
                }
            }
            if (hasGeneric233 || !hasSpecific233)
            {
                Console.Error.WriteLine("T233 failed: GPO AllowDeviceIDs leaked generic storage ID or dropped specific USBSTOR ID");
                Environment.Exit(233);
            }

            // Test 234 (V11-H5, V11-H9): SanitizeSyncedUsbPolicyEntry binds HardwareId<->InstanceId, Serial ExtraHardwareIds VID/PID, & caps AddedBy
            Dictionary<string, object> badCross234 = new Dictionary<string, object>
            {
                { "HardwareId", @"USB\VID_0781&PID_5581" },
                { "InstanceId", @"USB\VID_0951&PID_1666\SN1234" },
                { "MatchScope", "Model" }
            };
            Dictionary<string, object> serSmug234 = new Dictionary<string, object>
            {
                { "HardwareId", @"USB\VID_0781&PID_5581" },
                { "InstanceId", @"USB\VID_0781&PID_5581\1234" },
                { "SerialNumber", "1234" },
                { "MatchScope", "Serial" },
                { "AddedBy", new string('A', 50000) },
                { "ExtraHardwareIds", new object[] { @"USB\VID_1111&PID_2222\1234", @"USBSTOR\DISK&VEN_SANDISK\1234&0" } }
            };
            Dictionary<string, object> clean234 = UsbEngine.SanitizeSyncedUsbPolicyEntry(serSmug234, true);
            System.Collections.IList ex234 = (clean234 != null && clean234.ContainsKey("ExtraHardwareIds")) ? (clean234["ExtraHardwareIds"] as System.Collections.IList) : null;
            string ab234 = clean234 != null ? Convert.ToString(clean234["AddedBy"]) : "";
            if (UsbEngine.SanitizeSyncedUsbPolicyEntry(badCross234, true) != null ||
                clean234 == null || ex234 == null || ex234.Count != 1 ||
                Convert.ToString(ex234[0]).IndexOf("VID_1111", StringComparison.OrdinalIgnoreCase) >= 0 ||
                ab234.Length > 48)
            {
                Console.Error.WriteLine("T234 failed: HardwareId<->InstanceId binding, Serial ExtraHardwareIds VID/PID, or AddedBy bound failed");
                Environment.Exit(234);
            }

            // Test 235 (V11-M4): Blank-vendor USBSTOR, MTP SWD\WPDBUSENUM, #-delimited serial, & delimiter-bounded Model prefix match
            Dictionary<string, object> blankVen235 = new Dictionary<string, object>
            {
                { "HardwareId", @"USBSTOR\Disk&Ven_&Prod_USB_DISK_2.0&Rev_PMAP" },
                { "MatchScope", "Model" }
            };
            Dictionary<string, object> mtpSwd235 = new Dictionary<string, object>
            {
                { "InstanceId", @"SWD\WPDBUSENUM\_??_USB#VID_04E8&PID_6860#SN235MTP#{6ac27878-a6fa-4155-ba85-f98f491d4f33}" },
                { "SerialNumber", "SN235MTP" },
                { "MatchScope", "Serial" }
            };
            Dictionary<string, object> storSwd235 = new Dictionary<string, object>
            {
                { "InstanceId", @"SWD\WPDBUSENUM\_??_USBSTOR#Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00#SN235USB&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}" },
                { "SerialNumber", "SN235USB" },
                { "MatchScope", "Serial" }
            };
            if (UsbEngine.SanitizeSyncedUsbPolicyEntry(blankVen235, true) == null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(mtpSwd235, true) == null ||
                UsbEngine.SanitizeSyncedUsbPolicyEntry(storSwd235, true) == null ||
                UsbEngine.DoesHardwareIdPrefixMatch(@"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA", @"USBSTOR\DISK&VEN_SANDISK&PROD_UL") ||
                !UsbEngine.DoesHardwareIdPrefixMatch(@"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00", @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA"))
            {
                Console.Error.WriteLine("T235 failed: blank-vendor USBSTOR / MTP SWD / #-serial / boundary prefix check mismatch");
                Environment.Exit(235);
            }

            // Test 236 (V11-H6): Effective Telegram lastUpdateId takes Max(mem, disk) so Service handover never replays GUI commands
            if (UsbEngine.ResolveEffectiveTelegramLastUpdateId(500L, 505L) != 505L ||
                UsbEngine.ResolveEffectiveTelegramLastUpdateId(512L, 505L) != 512L)
            {
                Console.Error.WriteLine("T236 failed: ResolveEffectiveTelegramLastUpdateId did not advance monotonically");
                Environment.Exit(236);
            }

            // Test 237 (V11-H7): Stopped FleetHub rejects late ApproveNode/QueueCommandToTargets & concurrent Stop()+Dispose() preserves final save
            string dir237 = Path.Combine(tempDir, "t237_hub");
            Directory.CreateDirectory(dir237);
            string reg237 = Path.Combine(dir237, "nodes.json");
            string key237 = "KEY_237_SECRET_123456";
            FleetHubServer hub237 = new FleetHubServer(reg237, 0, key237, true, null, null, null);
            string err237;
            if (!hub237.Start(out err237)) { Console.Error.WriteLine("T237.0 failed: " + err237); Environment.Exit(237); }
            string u237 = "http://127.0.0.1:" + hub237.BoundPort;
            string st237, g237, a237, p237, e237; List<FleetCommandItem> c237;
            Dictionary<string, object> hb237 = new Dictionary<string, object>();
            hb237["deviceId"] = "P237AA"; hb237["hwHash"] = "HW237"; hb237["machineName"] = "PC-237"; hb237["version"] = BuildVersion.Short;
            FleetAgentClient.SendHeartbeat(u237, key237, hb237, out st237, out g237, out a237, out p237, out c237, out e237);
            System.Threading.Thread tSt237a = new System.Threading.Thread(new System.Threading.ThreadStart(delegate { hub237.Stop(); }));
            System.Threading.Thread tSt237b = new System.Threading.Thread(new System.Threading.ThreadStart(delegate { hub237.Dispose(); }));
            tSt237a.Start(); tSt237b.Start();
            tSt237a.Join(5000); tSt237b.Join(5000);
            FleetNodeRecord lateApp237;
            bool lateOk237 = hub237.ApproveNode("P237AA", "", out lateApp237);
            string saved237 = File.Exists(reg237) ? File.ReadAllText(reg237) : "";
            if (lateOk237 || saved237.IndexOf("P237AA", StringComparison.Ordinal) < 0)
            {
                Console.Error.WriteLine("T237 failed: stopped Hub accepted late ApproveNode or lost final save (lateOk=" + lateOk237 + ")");
                Environment.Exit(237);
            }

            // Test 238 (V11-H8): exactDeviceOnly prevents rogue PC named after victim DeviceId from hijacking commands, and '@' / ':' never resolve to isAll
            string dir238 = Path.Combine(tempDir, "t238_hub");
            Directory.CreateDirectory(dir238);
            long now238 = FleetCrypto.NowUnix();
            File.WriteAllText(Path.Combine(dir238, "nodes.json"),
                "[{\"DeviceId\":\"AB23CD\",\"Status\":\"Approved\",\"MachineName\":\"VICTIM-OFF\",\"GroupName\":\"HRD\",\"LastSeenUnix\":100}," +
                "{\"DeviceId\":\"RG238A\",\"Status\":\"Approved\",\"MachineName\":\"AB23CD\",\"Alias\":\"AB23CD\",\"GroupName\":\"LAB\",\"LastSeenUnix\":" + now238 + "}]");
            FleetHubServer hub238 = new FleetHubServer(Path.Combine(dir238, "nodes.json"), 0, "KEY_238_123456", true, null, null, null);
            string cl238; bool al238, ex238, gr238;
            UsbEngine.ResolveTelegramTargetScope(hub238, "AB23CD", out cl238, out al238, out ex238, out gr238);
            int on238, off238; bool sf238; List<FleetNodeRecord> m238;
            int unl238 = hub238.QueueCommandToTargets("AB23CD", "UNLOCK_ALL", "", "", "", false, gr238, ex238, out on238, out off238, out sf238, out m238);
            int sht238 = hub238.QueueCommandToTargets("AB23CD", "SHUTDOWN_PC", "30", "", "", false, gr238, ex238, out on238, out off238, out sf238, out m238);
            string clAt238, clCol238; bool alAt238, exAt238, grAt238, alCol238, exCol238, grCol238;
            UsbEngine.ResolveTelegramTargetScope(hub238, "@", out clAt238, out alAt238, out exAt238, out grAt238);
            UsbEngine.ResolveTelegramTargetScope(hub238, ":", out clCol238, out alCol238, out exCol238, out grCol238);
            if (!ex238 || al238 || gr238 || unl238 != 1 || sht238 != 0 || alAt238 || alCol238 || !string.IsNullOrEmpty(clAt238))
            {
                Console.Error.WriteLine("T238 failed: exactDeviceOnly isolation or malformed '@' target guard failed");
                Environment.Exit(238);
            }

            // Test 239 (V11-M7): /api/fleet/event bounds title/body & WriteLog strips CR/LF to prevent audit log line forging
            string dir239 = Path.Combine(tempDir, "t239_log");
            Directory.CreateDirectory(dir239);
            string key239 = "KEY_239_SECRET_123456";
            string capTitle239 = null;
            string capBody239 = null;
            int evCnt239 = 0;
            FleetHubServer hub239 = new FleetHubServer(
                Path.Combine(dir239, "nodes.json"),
                0,
                key239,
                true,
                null,
                delegate(FleetNodeRecord n239, string et239, string ti239, string bd239, string rq239, byte[] s239, byte[] cm239)
                {
                    capTitle239 = ti239;
                    capBody239 = bd239;
                    System.Threading.Interlocked.Increment(ref evCnt239);
                },
                null);
            string err239;
            if (!hub239.Start(out err239)) { Console.Error.WriteLine("T239.0 failed: " + err239); Environment.Exit(239); }
            string prevLhh239 = FleetAgentClient.LocalHardwareHash;
            try
            {
                FleetAgentClient.LocalHardwareHash = "HW239";
                string u239 = "http://127.0.0.1:" + hub239.BoundPort;
                string st239, g239, a239, p239, e239; List<FleetCommandItem> c239;
                Dictionary<string, object> hb239 = new Dictionary<string, object>();
                hb239["deviceId"] = "AG239B"; hb239["hwHash"] = "HW239"; hb239["machineName"] = "PC-239"; hb239["version"] = BuildVersion.Short;
                FleetAgentClient.SendHeartbeat(u239, key239, hb239, out st239, out g239, out a239, out p239, out c239, out e239);
                FleetNodeRecord ap239;
                hub239.ApproveNode("AG239B", "", out ap239);
                FleetAgentClient.SendEvent(u239, key239, "AG239B", "VIOLATION", new string('T', 300) + "\r\nFORGED\nLINE", new string('B', 4000), "", null, null);
                for (int w239 = 0; w239 < 30 && System.Threading.Interlocked.CompareExchange(ref evCnt239, 0, 0) < 1; w239++) System.Threading.Thread.Sleep(50);
                if (capTitle239 == null || capTitle239.Length > 120 || capTitle239.IndexOf('\n') >= 0 || capBody239 == null || capBody239.Length > 2000)
                {
                    Console.Error.WriteLine("T239.a failed: /event title/body bounds failed (titleLen=" + (capTitle239 == null ? -1 : capTitle239.Length) + ", bodyLen=" + (capBody239 == null ? -1 : capBody239.Length) + ")");
                    Environment.Exit(239);
                }
            }
            finally { FleetAgentClient.LocalHardwareHash = prevLhh239; hub239.Stop(); }
            using (UsbEngine logEng239 = new UsbEngine(dir239, true))
            {
                logEng239.WriteLog("TEST\nEVT", "Line1\r\nLine2\nLine3");
                string[] lines239 = File.ReadAllLines(Path.Combine(dir239, "logs", "usb_lock.log"));
                if (lines239.Length != 1)
                {
                    Console.Error.WriteLine("T239.b failed: WriteLog allowed newline injection (lines=" + lines239.Length + ")");
                    Environment.Exit(239);
                }
            }

            // Test 240 (V11-M5): Upgraded pre-v4.0.8 Agent changing only Hub IP backfills HubInitialDefaultModeApplied=true & preserves live Open mode
            string dir240Srv = Path.Combine(tempDir, "t240_srv");
            string dir240Cli = Path.Combine(tempDir, "t240_cli");
            Directory.CreateDirectory(dir240Srv);
            Directory.CreateDirectory(Path.Combine(dir240Cli, "config"));
            string key240 = "KEY240_SAME_SECRET_999";
            File.WriteAllText(Path.Combine(dir240Cli, "config", "security.json"),
                "{\"FleetRole\":\"Agent\",\"EnrollmentStatus\":\"Approved\",\"FleetHubUrl\":\"http://10.0.0.1:47821\",\"FleetSecretKey\":\"" + key240 + "\",\"HubPolicyAppliedHash\":\"OLDHASH240\",\"CurrentMode\":\"Open\",\"ClientDefaultMode\":\"Full\",\"PinEnabled\":true,\"PinHash\":\"H240\",\"Salt\":\"S240\"}");
            using (UsbEngine srv240 = new UsbEngine(dir240Srv, true))
            using (UsbEngine cli240 = new UsbEngine(dir240Cli, true))
            {
                srv240.SaveClientPolicyDefaultMode("", "Full", false);
                cli240.SaveFleetAndNotifyConfig("Agent", "", "", 47821, "http://10.0.0.2:47821", key240, false, false, false, false, false, "", "", "", "", true);
                string h240, enc240;
                srv240.BuildHubSharedPolicySnapshot(key240, out h240, out enc240);
                bool app240;
                cli240.ApplyHubSharedPolicyPayload(key240, h240, enc240, out app240);
                string raw240 = File.ReadAllText(Path.Combine(dir240Cli, "config", "security.json"));
                if (!app240 || raw240.IndexOf("\"HubInitialDefaultModeApplied\":true", StringComparison.Ordinal) < 0 ||
                    raw240.IndexOf("\"CurrentMode\":\"Open\"", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T240 failed: IP-only Hub change on pre-v4.0.8 Agent clobbered live Open mode");
                    Environment.Exit(240);
                }
            }

            // Test 241 (V11-M2, V11-M3): ReportGuiSelfUpdateFailure deletes staged binary & effSha backoff applies even when srvSha==""
            string dir241 = Path.Combine(tempDir, "t241_ota");
            Directory.CreateDirectory(dir241);
            string staged241 = Path.Combine(dir241, "usblock_update_241.exe");
            File.WriteAllBytes(staged241, new byte[] { 0x4D, 0x5A, 0x00, 0x00 });
            using (UsbEngine eng241 = new UsbEngine(dir241, true))
            {
                eng241.ReportGuiSelfUpdateFailure(staged241);
                if (File.Exists(staged241) || !eng241.ShouldSkipBackgroundUpdateForTest("", ""))
                {
                    Console.Error.WriteLine("T241 failed: ReportGuiSelfUpdateFailure did not delete staged file or enforce empty-sha backoff");
                    Environment.Exit(241);
                }
            }

            // Test 242 (V11-C1): LaunchStagedUpdateHelper re-verifies RSA-2048 PE signature before Process.Start (rejects unsigned binary)
            string fakeOta242 = Path.Combine(tempDir, "unsigned_242.exe");
            File.WriteAllBytes(fakeOta242, new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00 });
            string err242;
            if (UsbEngine.LaunchStagedUpdateHelper(fakeOta242, 0, out err242) ||
                string.IsNullOrEmpty(err242) || err242.IndexOf("RSA-2048", StringComparison.OrdinalIgnoreCase) < 0)
            {
                Console.Error.WriteLine("T242 failed: LaunchStagedUpdateHelper did not reject unsigned PE before launch (" + err242 + ")");
                Environment.Exit(242);
            }

            // Test 243 (V12-C1): IsDirectoryTrustedAdminOwned rejects GENERIC_ALL InheritOnly & non-canonical DACL, and HardenTrustedAdminDirectoryTree heals it cleanly
            string dir243 = Path.Combine(tempDir, "t243_noncanon");
            Directory.CreateDirectory(dir243);
            bool isAdm243 = false;
            using (System.Security.Principal.WindowsIdentity wi243 = System.Security.Principal.WindowsIdentity.GetCurrent())
            {
                isAdm243 = wi243 != null && new System.Security.Principal.WindowsPrincipal(wi243).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            if (isAdm243)
            {
                System.Security.AccessControl.DirectorySecurity badSec243 = new System.Security.AccessControl.DirectorySecurity();
                badSec243.SetSecurityDescriptorSddlForm("D:P(A;OICIIO;GA;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(D;;WP;;;WD)");
                new System.IO.DirectoryInfo(dir243).SetAccessControl(badSec243);
                NativeWin32.TryTakeOwnershipToAdmins(dir243, true);
                if (NativeWin32.IsDirectoryTrustedAdminOwned(dir243))
                {
                    Console.Error.WriteLine("T243.a failed: IsDirectoryTrustedAdminOwned accepted non-canonical DACL with OICIIO GENERIC_ALL");
                    Environment.Exit(243);
                }
                UsbEngine.HardenTrustedAdminDirectoryTree(dir243, false);
                if (!NativeWin32.IsDirectoryTrustedAdminOwned(dir243))
                {
                    Console.Error.WriteLine("T243.b failed: HardenTrustedAdminDirectoryTree failed to replace non-canonical DACL cleanly");
                    Environment.Exit(243);
                }
            }
            else if (NativeWin32.IsDirectoryTrustedAdminOwned(dir243))
            {
                Console.Error.WriteLine("T243.c failed: user-owned dir243 should not pass IsDirectoryTrustedAdminOwned");
                Environment.Exit(243);
            }

            // Test 244 (V12-C2, V12-C3): Ancestor validation rejects child under untrusted parent & stops cleanly on stopRoot == dirPath
            string root244 = Path.Combine(tempDir, "t244_root");
            string parent244 = Path.Combine(root244, "vendor");
            string child244 = Path.Combine(parent244, "usblock");
            Directory.CreateDirectory(child244);
            if (NativeWin32.IsDirectoryTrustedAdminOwned(root244, root244))
            {
                Console.Error.WriteLine("T244.a failed: IsDirectoryTrustedAdminOwned(root, root) should return false");
                Environment.Exit(244);
            }
            if (isAdm243)
            {
                // Harden child ONLY, leave parent Users-writable -> ancestor check up to root244 must REJECT child244!
                System.IO.DirectoryInfo pdi244 = new System.IO.DirectoryInfo(parent244);
                System.Security.AccessControl.DirectorySecurity pds244 = pdi244.GetAccessControl();
                pds244.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null),
                    System.Security.AccessControl.FileSystemRights.Modify,
                    System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                    System.Security.AccessControl.PropagationFlags.None,
                    System.Security.AccessControl.AccessControlType.Allow));
                pdi244.SetAccessControl(pds244);
                UsbEngine.HardenTrustedAdminDirectoryTree(child244, false);
                if (NativeWin32.IsDirectoryTrustedAdminOwned(child244, root244))
                {
                    Console.Error.WriteLine("T244.b failed: IsDirectoryTrustedAdminOwned allowed child under Users-writable parent");
                    Environment.Exit(244);
                }
                UsbEngine.HardenTrustedAdminDirectoryTree(parent244, false);
                if (!NativeWin32.IsDirectoryTrustedAdminOwned(child244, root244))
                {
                    Console.Error.WriteLine("T244.c failed: IsDirectoryTrustedAdminOwned rejected child after hardening both parent and child");
                    Environment.Exit(244);
                }
            }

            // Test 245 (V12-H1): ScrubSensitiveDataForUninstallLocked resets FleetRole=Standalone, wipes client_policy/captures/updates, & prevents Agent lockout
            string dir245 = Path.Combine(tempDir, "t245_uninst");
            Directory.CreateDirectory(Path.Combine(dir245, "config"));
            Directory.CreateDirectory(Path.Combine(dir245, "logs", "captures"));
            Directory.CreateDirectory(Path.Combine(dir245, "updates"));
            File.WriteAllText(Path.Combine(dir245, "config", "security.json"),
                "{\"FleetRole\":\"Agent\",\"EnrollmentStatus\":\"Approved\",\"FleetHubUrl\":\"http://10.0.0.1:47821\",\"FleetSecretKey\":\"SEC245\",\"TelegramBotToken\":\"123:TOK\",\"PinEnabled\":true,\"PinHash\":\"H245\",\"Salt\":\"S245\",\"OtpSecret\":\"OTP245\"}");
            File.WriteAllText(Path.Combine(dir245, "config", "client_policy.json"), "{\"OtpSecret\":\"FLEETOTP\"}");
            File.WriteAllText(Path.Combine(dir245, "config", "client_policy.json.bak"), "{\"OtpSecret\":\"FLEETOTP\"}");
            File.WriteAllText(Path.Combine(dir245, "config", "fleet_registry.json"), "[]");
            File.WriteAllText(Path.Combine(dir245, "logs", "captures", "shot.png"), "PNG");
            File.WriteAllText(Path.Combine(dir245, "updates", "usblock_update_245.exe"), "MZ");
            using (UsbEngine eng245 = new UsbEngine(dir245, true))
            {
                eng245.ScrubSensitiveDataForUninstallLocked();
                bool filesScrubbed245 =
                    !File.Exists(Path.Combine(dir245, "config", "client_policy.json")) &&
                    !File.Exists(Path.Combine(dir245, "config", "client_policy.json.bak")) &&
                    !File.Exists(Path.Combine(dir245, "config", "fleet_registry.json")) &&
                    !File.Exists(Path.Combine(dir245, "logs", "captures", "shot.png")) &&
                    !File.Exists(Path.Combine(dir245, "updates", "usblock_update_245.exe"));
                DashboardState ds245 = eng245.GetDashboardData();
                if (!filesScrubbed245 || ds245.FleetRole != "Standalone" || eng245.IsAgentWithoutPin() ||
                    !string.IsNullOrEmpty(ds245.FleetSecretKey) || !string.IsNullOrEmpty(ds245.TelegramBotToken))
                {
                    Console.Error.WriteLine("T245 failed: Uninstall scrub left Agent role or sensitive artifacts behind");
                    Environment.Exit(245);
                }
            }

            // Test 246 (V12-H2): IsTrustedSystemServiceExePath rejects uninstalled user-writable paths
            string untrusted246 = Path.Combine(tempDir, "fake_svc_246.exe");
            File.WriteAllBytes(untrusted246, new byte[] { 0x4D, 0x5A });
            if (UsbEngine.IsTrustedSystemServiceExePath(untrusted246))
            {
                Console.Error.WriteLine("T246 failed: IsTrustedSystemServiceExePath accepted temp/uninstalled path");
                Environment.Exit(246);
            }

            // Test 247 (V12-H5): Token-bound Telegram update cursor resets when Bot Token changes & stays monotonic for same token
            if (UsbEngine.ResolveEffectiveTelegramLastUpdateId(900000000L, "111:BOT_A", "222:BOT_B", 12345L) != 12345L ||
                UsbEngine.ResolveEffectiveTelegramLastUpdateId(500L, "111:BOT_A", "111:BOT_A", 495L) != 500L ||
                UsbEngine.ResolveEffectiveTelegramLastUpdateId(500L, "", "111:BOT_A", 123L) != 123L)
            {
                Console.Error.WriteLine("T247 failed: Token-bound ResolveEffectiveTelegramLastUpdateId mismatch");
                Environment.Exit(247);
            }

            // Test 248 (V12-H6): Pending/Revoked DeviceId triggers exactDeviceOnly, FindNodeByExactDeviceId ignores Alias/MachineName, & Pending nodes never cause Ambiguity DoS
            string dir248 = Path.Combine(tempDir, "t248_hub");
            Directory.CreateDirectory(dir248);
            long now248 = FleetCrypto.NowUnix();
            File.WriteAllText(Path.Combine(dir248, "nodes.json"),
                "[{\"DeviceId\":\"PD248A\",\"Status\":\"Pending\",\"MachineName\":\"PENDING-PC\",\"LastSeenUnix\":" + now248 + "}," +
                "{\"DeviceId\":\"RG248B\",\"Status\":\"Approved\",\"MachineName\":\"PD248A\",\"Alias\":\"PD248A\",\"LastSeenUnix\":" + now248 + "}," +
                "{\"DeviceId\":\"PD248C\",\"Status\":\"Pending\",\"MachineName\":\"KASIR248\",\"LastSeenUnix\":" + now248 + "}," +
                "{\"DeviceId\":\"AP248D\",\"Status\":\"Approved\",\"MachineName\":\"KASIR248\",\"LastSeenUnix\":" + now248 + "}]");
            FleetHubServer hub248 = new FleetHubServer(Path.Combine(dir248, "nodes.json"), 0, "KEY_248_123456", true, null, null, null);
            string cl248; bool al248, ex248, gr248;
            UsbEngine.ResolveTelegramTargetScope(hub248, "PD248A", out cl248, out al248, out ex248, out gr248);
            int on248, off248; bool sf248; List<FleetNodeRecord> m248;
            int qHijack248 = hub248.QueueCommandToTargets("PD248A", "UNLOCK_ALL", "", "", "", false, gr248, ex248, out on248, out off248, out sf248, out m248);
            FleetNodeRecord exactMiss248 = hub248.FindNodeByExactDeviceId("KASIR248");
            List<FleetNodeRecord> ambApp248 = hub248.FindAmbiguousNameMatches("KASIR248", true);
            if (!ex248 || qHijack248 != 0 || exactMiss248 != null || ambApp248.Count != 0)
            {
                Console.Error.WriteLine("T248 failed: Pending DeviceId hijack, exact lookup fallback, or Pending ambiguity DoS not blocked");
                Environment.Exit(248);
            }

            // Test 249 (V12-H7, V12-M4): Block all 3 GPO smuggling vectors & strip spoofed IsStorage/Class on non-storage USB
            Dictionary<string, object> smugStor249 = new Dictionary<string, object>
            {
                { "HardwareId", @"USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER" },
                { "InstanceId", @"USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER\12345678&0" },
                { "SerialNumber", "12345678" },
                { "MatchScope", "Serial" },
                { "ExtraHardwareIds", new object[] { @"USB\VID_1111&PID_2222\12345678", @"HID\VID_3333&PID_4444\12345678" } }
            };
            Dictionary<string, object> smugMod249 = new Dictionary<string, object>
            {
                { "HardwareId", @"USB\VID_0781&PID_5567" },
                { "MatchScope", "Model" },
                { "ExtraHardwareIds", new object[] { @"USB\VID_DEAD&PID_BEEF&VID_0781&PID_5567", @"USBSTOR\DISK&VEN_EVIL&PROD_VID_0781&PID_5567" } }
            };
            Dictionary<string, object> smug2Seg249 = new Dictionary<string, object>
            {
                { "HardwareId", @"USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER" },
                { "InstanceId", @"USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER" },
                { "SerialNumber", "DISK" },
                { "MatchScope", "Serial" }
            };
            Dictionary<string, object> spoofStor249 = new Dictionary<string, object>
            {
                { "HardwareId", @"USB\VID_046D&PID_C52B" },
                { "InstanceId", @"USB\VID_046D&PID_C52B\SN249HID" },
                { "SerialNumber", "SN249HID" },
                { "MatchScope", "Serial" },
                { "IsStorage", true },
                { "Class", "DiskDrive" }
            };
            Dictionary<string, object> cStor249 = UsbEngine.SanitizeSyncedUsbPolicyEntry(smugStor249, true);
            Dictionary<string, object> cMod249 = UsbEngine.SanitizeSyncedUsbPolicyEntry(smugMod249, true);
            Dictionary<string, object> c2Seg249 = UsbEngine.SanitizeSyncedUsbPolicyEntry(smug2Seg249, true);
            Dictionary<string, object> cHid249 = UsbEngine.SanitizeSyncedUsbPolicyEntry(spoofStor249, true);
            if (cStor249 == null || cStor249.ContainsKey("ExtraHardwareIds") ||
                cMod249 == null || cMod249.ContainsKey("ExtraHardwareIds") ||
                c2Seg249 != null ||
                cHid249 == null || Convert.ToBoolean(cHid249["IsStorage"]) ||
                string.Equals(Convert.ToString(cHid249["Class"]), "DiskDrive", StringComparison.OrdinalIgnoreCase))
            {
                Console.Error.WriteLine("T249 failed: GPO smuggling or spoofed IsStorage/Class bypass not blocked");
                Environment.Exit(249);
            }

            // Test 250 (V12-H8, V12-L3): Serial-scoped USBSTOR/SD/SWD\WPDBUSENUM match in Blacklist & Whitelist + specific Windows USBSTOR HardwareId accepted
            Dictionary<string, object> blUsbStor250 = new Dictionary<string, object>
            {
                { "MatchScope", "Serial" },
                { "HardwareId", @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00" },
                { "InstanceId", @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\SN250USB&0" },
                { "SerialNumber", "SN250USB" }
            };
            Dictionary<string, object> blSd250 = new Dictionary<string, object>
            {
                { "MatchScope", "Serial" },
                { "HardwareId", @"SD\VID_03&OID_5344&PID_SU32G" },
                { "InstanceId", @"SD\VID_03&OID_5344&PID_SU32G\SN250SD1" },
                { "SerialNumber", "SN250SD1" }
            };
            List<string> chStor250 = new List<string> { @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\SN250USB&0" };
            List<string> chSwd250 = new List<string> { @"SWD\WPDBUSENUM\_??_USBSTOR#Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00#SN250USB&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}" };
            List<string> chWrong250 = new List<string> { @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\OTHER999&0" };
            List<string> chSd250 = new List<string> { @"SD\VID_03&OID_5344&PID_SU32G\SN250SD1" };
            if (!UsbEngine.DoesBlacklistEntryMatchChain(chStor250, blUsbStor250) ||
                !UsbEngine.DoesBlacklistEntryMatchChain(chSwd250, blUsbStor250) ||
                UsbEngine.DoesBlacklistEntryMatchChain(chWrong250, blUsbStor250) ||
                !UsbEngine.DoesWhitelistEntryMatchChain(chSwd250, blUsbStor250) ||
                !UsbEngine.DoesBlacklistEntryMatchChain(chSd250, blSd250) ||
                !UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DiskSanDisk_Ultra___________1.00") ||
                !UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DiskGeneric_Flash_Disk______8.07") ||
                UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\GenDisk") ||
                UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DiskGenDisk"))
            {
                Console.Error.WriteLine("T250 failed: USBSTOR/SD/SWD serial matcher or Windows USBSTOR HWID validation mismatch");
                Environment.Exit(250);
            }

            // Test 251 (V12-H9): Blacklist/MasterKey GPO filtering + un-passphrased Agent export strips OtpSecret + Approved Agent .usblock cannot weaken PIN/Schedule
            List<Dictionary<string, object>> badBl251 = new List<Dictionary<string, object>>();
            badBl251.Add(new Dictionary<string, object> { { "MatchScope", "Model" }, { "HardwareId", @"PCI\CC_0108" }, { "InstanceId", @"PCI\CC_0108\0" } });
            badBl251.Add(new Dictionary<string, object> { { "MatchScope", "Model" }, { "HardwareId", @"USB\ROOT_HUB30" }, { "InstanceId", "*" } });
            badBl251.Add(new Dictionary<string, object> { { "MatchScope", "Model" }, { "HardwareId", @"USB\VID_0781&PID_5581" }, { "InstanceId", @"USB\VID_0781&PID_5581\SN251OK" } });
            List<string> dIds251, dInst251;
            UsbEngine.BuildBlacklistDenyPolicyLists(badBl251, out dIds251, out dInst251);
            Dictionary<string, object> badMkCfg251 = new Dictionary<string, object>
            {
                { "MasterKeyEnabled", true },
                { "MasterKeyHardwareId", @"USBSTOR\GenDisk" },
                { "MasterKeyInstanceId", "" }
            };
            List<string> aHw251, aInst251;
            UsbEngine.BuildAllowDevicePolicyLists(null, badMkCfg251, out aHw251, out aInst251);
            if (dIds251.Count != 1 || dInst251.Count != 1 || aHw251.Count != 0 || aInst251.Count != 0)
            {
                Console.Error.WriteLine("T251.a failed: dangerous Blacklist or MasterKey IDs leaked into GPO lists");
                Environment.Exit(251);
            }
            string dir251Srv = Path.Combine(tempDir, "t251_srv");
            string dir251Cli = Path.Combine(tempDir, "t251_cli");
            Directory.CreateDirectory(dir251Srv);
            Directory.CreateDirectory(Path.Combine(dir251Cli, "config"));
            string key251 = "KEY251_SECRET_999999";
            string agOut251 = Path.Combine(tempDir, "t251_agent.usblock");
            using (UsbEngine srv251 = new UsbEngine(dir251Srv, true))
            {
                srv251.SaveFleetAndNotifyConfig("Coordinator", "SRV251", "", 47821, "", key251, false, false, false, false, false, "", "", "", "", true);
                srv251.ExportAgentConfigFile(agOut251, "");
            }
            // Approved Agent re-import must preserve PIN & ScheduleEnabled=false even if crafted bundle tries ScheduleEnabled=true & PinEnabled=false
            File.WriteAllText(Path.Combine(dir251Cli, "config", "security.json"),
                "{\"FleetRole\":\"Agent\",\"EnrollmentStatus\":\"Approved\",\"FleetHubUrl\":\"http://10.0.0.1:47821\",\"FleetSecretKey\":\"" + key251 + "\",\"HubPolicyAppliedHash\":\"H251\",\"PinEnabled\":true,\"PinHash\":\"HASH251\",\"Salt\":\"SALT251\",\"ScheduleEnabled\":false,\"CurrentMode\":\"Full\"}");
            string evil251 = Path.Combine(tempDir, "t251_evil.usblock");
            File.WriteAllText(evil251, UsbEngine.EncryptBundleJsonForTest(
                "{\"Format\":\"DaysprojectUSBLock_v3\",\"Security\":{\"FleetRole\":\"Agent\",\"FleetHubUrl\":\"http://10.0.0.2:47821\",\"FleetSecretKey\":\"" + key251 + "\",\"PinEnabled\":false,\"PinHash\":\"\",\"ScheduleEnabled\":true,\"ScheduleInsideMode\":\"Open\",\"ScheduleOutsideMode\":\"Open\",\"CurrentMode\":\"Open\"},\"Whitelist\":[{\"HardwareId\":\"USB\\\\VID_1111&PID_2222\",\"MatchScope\":\"Model\"}],\"Blacklist\":[]}"), System.Text.Encoding.ASCII);
            using (UsbEngine cli251 = new UsbEngine(dir251Cli, true))
            {
                cli251.ImportConfigFile(evil251, "");
                string post251 = File.ReadAllText(Path.Combine(dir251Cli, "config", "security.json"));
                if (post251.IndexOf("\"PinEnabled\":true", StringComparison.Ordinal) < 0 ||
                    post251.IndexOf("\"PinHash\":\"HASH251\"", StringComparison.Ordinal) < 0 ||
                    post251.IndexOf("\"ScheduleEnabled\":false", StringComparison.Ordinal) < 0 ||
                    cli251.GetDashboardData().Whitelist.Count != 0)
                {
                    Console.Error.WriteLine("T251.b failed: Approved Agent .usblock re-import weakened PIN, Schedule, or Whitelist");
                    Environment.Exit(251);
                }
            }
            string dir251New = Path.Combine(tempDir, "t251_new");
            Directory.CreateDirectory(dir251New);
            using (UsbEngine new251 = new UsbEngine(dir251New, true))
            {
                string prevOtp251 = new251.GetCurrentOtpChallenge();
                new251.ImportConfigFile(agOut251, "");
                string rawNew251 = File.ReadAllText(Path.Combine(dir251New, "config", "security.json"));
                if (string.IsNullOrEmpty(prevOtp251) || rawNew251.IndexOf("\"OtpSecret\":\"\"", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T251.c failed: Default un-passphrased ExportAgentConfigFile leaked OtpSecret");
                    Environment.Exit(251);
                }
            }

            // Test 252 (V12-M7): EnforceActiveLocksPass in portable mode safely skips host mutations without throwing
            string dir252 = Path.Combine(tempDir, "t252_port");
            Directory.CreateDirectory(Path.Combine(dir252, "config"));
            File.WriteAllText(Path.Combine(dir252, "config", "security.json"),
                "{\"CurrentMode\":\"Full\",\"IntendedStorage\":\"Locked\",\"IntendedMtp\":\"Locked\",\"IntendedTether\":\"Locked\",\"IntendedWifiBt\":\"Locked\",\"IntendedCdRom\":\"Locked\",\"IntendedPortNew\":\"Locked\"}");
            using (UsbEngine eng252 = new UsbEngine(dir252, true))
            {
                EnforcementResult r252 = eng252.EnforceActiveLocksPass();
                if (r252 == null || r252.RestoredDrivers != 0 || r252.BlockedDevices != 0)
                {
                    Console.Error.WriteLine("T252 failed: Portable EnforceActiveLocksPass attempted host driver/PnP mutation");
                    Environment.Exit(252);
                }
            }

            // Test 253 (V12-M11): ReadHttpRequest rejects duplicate Transfer-Encoding/Content-Length & missing auth headers BEFORE reading body
            string dir253 = Path.Combine(tempDir, "t253_http");
            Directory.CreateDirectory(dir253);
            FleetHubServer hub253 = new FleetHubServer(Path.Combine(dir253, "nodes.json"), 0, "KEY253_SECRET_1234", true, null, null, null);
            string err253;
            if (!hub253.Start(out err253)) { Console.Error.WriteLine("T253.0 failed: " + err253); Environment.Exit(253); }
            try
            {
                Func<string, string> sendRaw253 = delegate(string rawReq)
                {
                    using (System.Net.Sockets.TcpClient tc = new System.Net.Sockets.TcpClient("127.0.0.1", hub253.BoundPort))
                    {
                        tc.ReceiveTimeout = 2000;
                        tc.SendTimeout = 2000;
                        using (System.Net.Sockets.NetworkStream ns = tc.GetStream())
                        {
                            byte[] reqB = System.Text.Encoding.ASCII.GetBytes(rawReq);
                            ns.Write(reqB, 0, reqB.Length);
                            ns.Flush();
                            byte[] buf = new byte[512];
                            int n = ns.Read(buf, 0, buf.Length);
                            return n > 0 ? System.Text.Encoding.ASCII.GetString(buf, 0, n) : string.Empty;
                        }
                    }
                };
                string rTe253 = sendRaw253("POST /api/fleet/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: \r\nX-USBLock-SigVer: 2\r\nX-USBLock-Ts: 1\r\nX-USBLock-Sig: aa\r\n\r\n");
                string rCl253 = sendRaw253("POST /api/fleet/ping HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nContent-Length: 0\r\nX-USBLock-SigVer: 2\r\nX-USBLock-Ts: 1\r\nX-USBLock-Sig: aa\r\n\r\n");
                string rNoSig253 = sendRaw253("POST /api/fleet/event HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5000000\r\nX-USBLock-SigVer: 2\r\n\r\n");
                if (rTe253.IndexOf(" 400 ", StringComparison.Ordinal) < 0 ||
                    rCl253.IndexOf(" 400 ", StringComparison.Ordinal) < 0 ||
                    rNoSig253.IndexOf(" 401 ", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T253 failed: HTTP header smuggling or pre-auth body guard mismatch (te=" + rTe253.Split('\r')[0] + ", cl=" + rCl253.Split('\r')[0] + ", nosig=" + rNoSig253.Split('\r')[0] + ")");
                    Environment.Exit(253);
                }
            }
            finally { hub253.Stop(); }

            // Test 254 (V12-M10, V12-M12): /event per-node rate limiter caps flood at 6/30s & stopped Hub CheckOfflineAndRecoveredAlerts returns empty
            string dir254 = Path.Combine(tempDir, "t254_evt");
            Directory.CreateDirectory(dir254);
            string key254 = "KEY254_SECRET_1234";
            int evDisp254 = 0;
            FleetHubServer hub254 = new FleetHubServer(Path.Combine(dir254, "nodes.json"), 0, key254, true, null,
                delegate { System.Threading.Interlocked.Increment(ref evDisp254); }, null);
            string err254;
            if (!hub254.Start(out err254)) { Console.Error.WriteLine("T254.0 failed: " + err254); Environment.Exit(254); }
            string prevLhh254 = FleetAgentClient.LocalHardwareHash;
            try
            {
                FleetAgentClient.LocalHardwareHash = "HW254";
                string u254 = "http://127.0.0.1:" + hub254.BoundPort;
                string st254, g254, a254, p254, e254; List<FleetCommandItem> c254;
                Dictionary<string, object> hb254 = new Dictionary<string, object>();
                hb254["deviceId"] = "EV254B"; hb254["hwHash"] = "HW254"; hb254["machineName"] = "PC-254"; hb254["version"] = BuildVersion.Short;
                FleetAgentClient.SendHeartbeat(u254, key254, hb254, out st254, out g254, out a254, out p254, out c254, out e254);
                FleetNodeRecord ap254;
                hub254.ApproveNode("EV254B", "", out ap254);
                int okCount254 = 0;
                int rejCount254 = 0;
                for (int ei254 = 0; ei254 < 8; ei254++)
                {
                    bool sentEv254 = FleetAgentClient.SendEvent(u254, key254, "EV254B", "ALERT", "T" + ei254, "B", "", null, null);
                    if (ei254 < 6)
                    {
                        if (!sentEv254)
                        {
                            Console.Error.WriteLine("T254.a failed: event #" + ei254 + " unexpectedly rejected");
                            Environment.Exit(254);
                        }
                        okCount254++;
                        // Wait for instant callback to finish releasing V13-M9 per-node in-flight slot before next sequential event
                        for (int w254 = 0; w254 < 30 && System.Threading.Interlocked.CompareExchange(ref evDisp254, 0, 0) < okCount254; w254++)
                        {
                            System.Threading.Thread.Sleep(15);
                        }
                        System.Threading.Thread.Sleep(10);
                    }
                    else
                    {
                        if (sentEv254)
                        {
                            Console.Error.WriteLine("T254.a failed: event #" + ei254 + " bypassed 6/30s rate limiter");
                            Environment.Exit(254);
                        }
                        rejCount254++;
                    }
                }
                if (System.Threading.Interlocked.CompareExchange(ref evDisp254, 0, 0) != 6 || okCount254 != 6 || rejCount254 != 2)
                {
                    Console.Error.WriteLine("T254.a failed: /event rate limiter counts mismatch (disp=" + evDisp254 + ", ok=" + okCount254 + ", rej=" + rejCount254 + ")");
                    Environment.Exit(254);
                }
            }
            finally { FleetAgentClient.LocalHardwareHash = prevLhh254; hub254.Stop(); }
            List<FleetNodeRecord> off254, rec254;
            hub254.CheckOfflineAndRecoveredAlerts(FleetCrypto.NowUnix() + 9999L, 30, out off254, out rec254);
            if (off254.Count != 0 || rec254.Count != 0)
            {
                Console.Error.WriteLine("T254.b failed: stopped Hub CheckOfflineAndRecoveredAlerts mutated state");
                Environment.Exit(254);
            }

            // Test 255 (V12-M13): Empty hwHash rejected on V2 enrollment when enforced & DismissPendingHardwareChange enforces 15-min cooldown against requestApproval spam
            string dir255 = Path.Combine(tempDir, "t255_hw");
            Directory.CreateDirectory(dir255);
            string key255 = "KEY255_SECRET_1234";
            FleetHubServer hub255 = new FleetHubServer(Path.Combine(dir255, "nodes.json"), 0, key255, true, null, null, null);
            hub255.EnforceHardwareHashForModernClients = true;
            string err255;
            if (!hub255.Start(out err255)) { Console.Error.WriteLine("T255.0 failed: " + err255); Environment.Exit(255); }
            try
            {
                string u255 = "http://127.0.0.1:" + hub255.BoundPort;
                string st255, g255, a255, p255, e255; List<FleetCommandItem> c255;
                Dictionary<string, object> hbEmpty255 = new Dictionary<string, object>();
                hbEmpty255["deviceId"] = "EM255B"; hbEmpty255["hwHash"] = ""; hbEmpty255["machineName"] = "PC-EMPTY"; hbEmpty255["version"] = BuildVersion.Short;
                bool emptyOk255 = FleetAgentClient.SendHeartbeat(u255, key255, hbEmpty255, out st255, out g255, out a255, out p255, out c255, out e255);
                if (emptyOk255 || hub255.FindNodeByExactDeviceId("EM255B") != null)
                {
                    Console.Error.WriteLine("T255.a failed: V2 enrollment accepted empty hwHash on modern client");
                    Environment.Exit(255);
                }
                Dictionary<string, object> hb255 = new Dictionary<string, object>();
                hb255["deviceId"] = "DS255A"; hb255["hwHash"] = "HW255ORIG"; hb255["machineName"] = "PC-255"; hb255["version"] = BuildVersion.Short;
                if (!FleetAgentClient.SendHeartbeat(u255, key255, hb255, out st255, out g255, out a255, out p255, out c255, out e255))
                {
                    Console.Error.WriteLine("T255.b0 failed: initial enroll heartbeat failed: " + e255);
                    Environment.Exit(255);
                }
                FleetNodeRecord ap255;
                if (!hub255.ApproveNode("DS255A", "", out ap255))
                {
                    Console.Error.WriteLine("T255.b1 failed: ApproveNode returned false");
                    Environment.Exit(255);
                }
                hb255["hwHash"] = "HW255CLONE1";
                FleetAgentClient.SendHeartbeat(u255, key255, hb255, out st255, out g255, out a255, out p255, out c255, out e255);
                FleetNodeRecord staged255 = hub255.FindNodeByExactDeviceId("DS255A");
                if (staged255 == null || !string.Equals(staged255.PendingHardwareHash, "HW255CLONE1", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T255.b2 failed: PendingHardwareHash was not staged before dismiss");
                    Environment.Exit(255);
                }
                FleetNodeRecord kept255;
                if (!hub255.DismissPendingHardwareChange("DS255A", "", out kept255))
                {
                    Console.Error.WriteLine("T255.b3 failed: DismissPendingHardwareChange returned false");
                    Environment.Exit(255);
                }
                hb255["requestApproval"] = true;
                FleetAgentClient.SendHeartbeat(u255, key255, hb255, out st255, out g255, out a255, out p255, out c255, out e255);
                hb255["hwHash"] = "HW255CLONE2";
                FleetAgentClient.SendHeartbeat(u255, key255, hb255, out st255, out g255, out a255, out p255, out c255, out e255);
                FleetNodeRecord after255 = hub255.FindNodeByExactDeviceId("DS255A");
                if (after255 == null || !string.IsNullOrEmpty(after255.PendingHardwareHash))
                {
                    Console.Error.WriteLine("T255.b failed: DismissPendingHardwareChange cooldown bypassed by requestApproval/varying hwHash");
                    Environment.Exit(255);
                }
            }
            finally { hub255.Stop(); }

            // Test 256 (V12-M14): BuildTelegramInteractivePanel caps WL view to top 15 items (stays well under Telegram 4096-char limit)
            string dir256 = Path.Combine(tempDir, "t256_panel");
            Directory.CreateDirectory(Path.Combine(dir256, "config"));
            System.Text.StringBuilder wlJson256 = new System.Text.StringBuilder("[");
            for (int wi256 = 0; wi256 < 30; wi256++)
            {
                if (wi256 > 0) wlJson256.Append(",");
                wlJson256.Append("{\"FriendlyName\":\"SanDisk Ultra Long Name ").Append(wi256)
                    .Append("\",\"HardwareId\":\"USB\\\\VID_0781&PID_5581\",\"InstanceId\":\"USB\\\\VID_0781&PID_5581\\\\SN25600")
                    .Append(wi256).Append("\",\"SerialNumber\":\"SN25600").Append(wi256)
                    .Append("\",\"MatchScope\":\"Serial\",\"ExpiresAtTicks\":\"0\"}");
            }
            wlJson256.Append("]");
            File.WriteAllText(Path.Combine(dir256, "config", "whitelist.json"), wlJson256.ToString());
            using (UsbEngine eng256 = new UsbEngine(dir256, true))
            {
                string html256, mk256;
                eng256.BuildTelegramInteractivePanel("WL", out html256, out mk256);
                if (string.IsNullOrEmpty(html256) || html256.Length >= 4000 || html256.IndexOf("dan 15 entri Whitelist lainnya", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T256 failed: WL panel exceeded 4000 chars or missing pagination summary (len=" + (html256 == null ? -1 : html256.Length) + ")");
                    Environment.Exit(256);
                }
            }

            // Test 257 (V12-L2, V12-L4, V12-L5): RemoveMasterKey with empty Name, timestamp overflow long.MinValue guard, & IsValidDeviceId6 trim check
            string dir257 = Path.Combine(tempDir, "t257_low");
            Directory.CreateDirectory(dir257);
            using (UsbEngine eng257 = new UsbEngine(dir257, true))
            {
                eng257.AddClientPolicyMasterKeyRawForTest("", @"USB\VID_0781&PID_5581", "SN257EMP", @"USB\VID_0781&PID_5581\SN257EMP");
                if (!eng257.RemoveClientPolicyMasterKey(@"USB\VID_0781&PID_5581\SN257EMP", @"USB\VID_0781&PID_5581", "SN257EMP"))
                {
                    Console.Error.WriteLine("T257.a failed: RemoveClientPolicyMasterKey failed for empty-Name MasterKey");
                    Environment.Exit(257);
                }
            }
            long now257 = FleetCrypto.NowUnix();
            long ovfTs257 = unchecked(now257 - long.MinValue);
            string ovfSig257 = FleetCrypto.ComputeFleetHmacV2("KEY257", "GET", "/api/fleet/ping", "AB23CD", ovfTs257.ToString(), "abcdef0123456789", new byte[0]);
            string ovfRespSig257 = FleetCrypto.ComputeResponseHmac("KEY257", "GET", "/api/fleet/ping", now257.ToString(), "abcdef0123456789", ovfTs257.ToString(), 200, FleetCrypto.ComputeSha256Hex(new byte[0]));
            if (FleetCrypto.VerifyFleetHmacV2("KEY257", "GET", "/api/fleet/ping", "AB23CD", ovfTs257.ToString(), "abcdef0123456789", new byte[0], ovfSig257, now257) ||
                FleetCrypto.VerifyResponseHmac("KEY257", "GET", "/api/fleet/ping", now257.ToString(), "abcdef0123456789", ovfTs257.ToString(), 200, FleetCrypto.ComputeSha256Hex(new byte[0]), ovfRespSig257, now257) ||
                FleetCrypto.IsValidDeviceId6("      ") ||
                FleetCrypto.IsValidDeviceId6("  AB23  ") ||
                !FleetCrypto.IsValidDeviceId6("AB23CD"))
            {
                Console.Error.WriteLine("T257.b failed: timestamp overflow or IsValidDeviceId6 trim validation mismatch");
                Environment.Exit(257);
            }

            // Test 258 (V12-M2): SessionTelemetryPipeServer user-SID scoped SDDL & multi-instance tracked-PID telemetry
            string sidSddl258 = SessionTelemetryPipeServer.BuildPipeSddl("S-1-5-21-100-200-300-1001");
            string fbSddl258 = SessionTelemetryPipeServer.BuildPipeSddl("NOT_A_SID");
            if (sidSddl258.IndexOf("S-1-5-21-100-200-300-1001", StringComparison.Ordinal) < 0 ||
                sidSddl258.IndexOf(";;;AU)", StringComparison.Ordinal) >= 0 ||
                fbSddl258 != SessionTelemetryPipeServer.PipeSddl)
            {
                Console.Error.WriteLine("T258.a failed: BuildPipeSddl user SID scoping mismatch");
                Environment.Exit(258);
            }
            string curSid258 = string.Empty;
            using (System.Security.Principal.WindowsIdentity wi258 = System.Security.Principal.WindowsIdentity.GetCurrent())
            {
                if (wi258 != null && wi258.User != null) curSid258 = wi258.User.Value;
            }
            string pipe258 = SessionTelemetryPipeServer.CreateRandomPipeName();
            uint myPid258 = (uint)System.Diagnostics.Process.GetCurrentProcess().Id;
            using (SessionTelemetryPipeServer ps258 = new SessionTelemetryPipeServer(
                pipe258,
                string.Empty,
                false,
                null,
                null,
                delegate { return myPid258; },
                delegate { return curSid258; }))
            {
                ps258.WaitUntilReady(2000);
                for (int r258 = 0; r258 < 15; r258++)
                {
                    if (SessionHelperRunner.SendLineToNamedPipe(pipe258, "IDLE:55")) break;
                    System.Threading.Thread.Sleep(30);
                }
                uint idle258 = 0;
                bool ok258 = false;
                for (int w258 = 0; w258 < 20; w258++)
                {
                    if (ps258.TryGetRecentUserIdleSeconds(out idle258) && idle258 == 55U) { ok258 = true; break; }
                    System.Threading.Thread.Sleep(40);
                }
                if (!ok258)
                {
                    Console.Error.WriteLine("T258.b failed: user-SID scoped multi-instance pipe did not deliver tracked-PID telemetry");
                    Environment.Exit(258);
                }
            }

            // Test 259 (V13-H2): NormalizeCanonicalPath preserves drive root "C:\" (never relative "C:") & IsPathOrAncestorReparsePoint handles C:\Windows cleanly
            string canonRoot259 = NativeWin32.NormalizeCanonicalPath(@"C:\");
            if (!string.Equals(canonRoot259, @"C:\", StringComparison.OrdinalIgnoreCase) ||
                NativeWin32.IsPathOrAncestorReparsePoint(@"C:\Windows\System32", null))
            {
                Console.Error.WriteLine("T259 failed: NormalizeCanonicalPath/reparse drive-root handling broken (root='" + canonRoot259 + "')");
                Environment.Exit(259);
            }

            // Test 260 (V13-C1, V13-H3): Fail-closed reparse detection catches real NTFS junctions & nested children
            string dir260Real = Path.Combine(tempDir, "t260_real");
            string dir260Junc = Path.Combine(tempDir, "t260_junc");
            Directory.CreateDirectory(dir260Real);
            if (!NativeWin32.IsPathOrAncestorReparsePoint("", null))
            {
                Console.Error.WriteLine("T260.a failed: empty path did not fail closed");
                Environment.Exit(260);
            }
            try
            {
                ProcessStartInfo mkPsi260 = new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + dir260Junc + "\" \"" + dir260Real + "\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (Process mkP260 = Process.Start(mkPsi260)) { mkP260.WaitForExit(3000); }
                if (Directory.Exists(dir260Junc))
                {
                    string child260 = Path.Combine(dir260Junc, "config\\security.json");
                    if (!NativeWin32.IsPathOrAncestorReparsePoint(dir260Junc, null) ||
                        !NativeWin32.IsPathOrAncestorReparsePoint(child260, null))
                    {
                        Console.Error.WriteLine("T260.b failed: NTFS junction or nested child bypassed IsPathOrAncestorReparsePoint");
                        Environment.Exit(260);
                    }
                }
            }
            finally
            {
                try { if (Directory.Exists(dir260Junc)) Directory.Delete(dir260Junc, false); } catch { }
            }

            // Test 261 (V13-M1): IsDirectoryTrustedAdminOwnedToVolumeRoot rejects even an Admin-hardened leaf inside user-owned %TEMP% & rejects bare volume root
            string dir261 = Path.Combine(tempDir, "t261_user_leaf");
            Directory.CreateDirectory(dir261);
            bool isAdm261 = false;
            using (System.Security.Principal.WindowsIdentity wi261 = System.Security.Principal.WindowsIdentity.GetCurrent())
            {
                isAdm261 = wi261 != null && new System.Security.Principal.WindowsPrincipal(wi261).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            if (isAdm261)
            {
                UsbEngine.HardenTrustedAdminDirectoryTree(dir261, false);
                if (!NativeWin32.IsDirectoryTrustedAdminOwned(dir261, tempDir))
                {
                    Console.Error.WriteLine("T261.a failed: hardened leaf dir261 failed stopBeforeAncestor check");
                    Environment.Exit(261);
                }
            }
            if (NativeWin32.IsDirectoryTrustedAdminOwnedToVolumeRoot(dir261) ||
                NativeWin32.IsDirectoryTrustedAdminOwnedToVolumeRoot(@"C:\"))
            {
                Console.Error.WriteLine("T261.b failed: IsDirectoryTrustedAdminOwnedToVolumeRoot accepted user-owned ancestor or bare volume root");
                Environment.Exit(261);
            }

            // Test 262 (V13-M2): PipeSddlSystemOnly excludes AU & RequestPipeRotationAndWait rotates ActivePipeName synchronously
            string sysOnlySddl262 = SessionTelemetryPipeServer.BuildPipeSddl("SYSTEM_ONLY");
            if (sysOnlySddl262 != SessionTelemetryPipeServer.PipeSddlSystemOnly ||
                sysOnlySddl262.IndexOf(";;;AU)", StringComparison.Ordinal) >= 0)
            {
                Console.Error.WriteLine("T262.a failed: BuildPipeSddl(SYSTEM_ONLY) did not return PipeSddlSystemOnly");
                Environment.Exit(262);
            }
            string curSid262 = string.Empty;
            using (System.Security.Principal.WindowsIdentity wi262 = System.Security.Principal.WindowsIdentity.GetCurrent())
            {
                if (wi262 != null && wi262.User != null) curSid262 = wi262.User.Value;
            }
            string pipe262Init = SessionTelemetryPipeServer.CreateRandomPipeName();
            uint myPid262 = (uint)System.Diagnostics.Process.GetCurrentProcess().Id;
            using (SessionTelemetryPipeServer ps262 = new SessionTelemetryPipeServer(
                pipe262Init,
                string.Empty,
                false,
                null,
                null,
                delegate { return myPid262; },
                delegate { return curSid262; }))
            {
                ps262.WaitUntilReady(2000);
                string beforeRot262 = ps262.ActivePipeName;
                bool rotOk262 = ps262.RequestPipeRotationAndWait(2500);
                string afterRot262 = ps262.ActivePipeName;
                if (!rotOk262 || string.IsNullOrEmpty(afterRot262) || string.Equals(beforeRot262, afterRot262, StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T262.b failed: RequestPipeRotationAndWait did not rotate ActivePipeName (ok=" + rotOk262 + ")");
                    Environment.Exit(262);
                }
                for (int r262 = 0; r262 < 15; r262++)
                {
                    if (SessionHelperRunner.SendLineToNamedPipe(afterRot262, "IDLE:66")) break;
                    System.Threading.Thread.Sleep(30);
                }
                uint idle262 = 0;
                bool got262 = false;
                for (int w262 = 0; w262 < 20; w262++)
                {
                    if (ps262.TryGetRecentUserIdleSeconds(out idle262) && idle262 == 66U) { got262 = true; break; }
                    System.Threading.Thread.Sleep(40);
                }
                if (!got262)
                {
                    Console.Error.WriteLine("T262.c failed: rotated pipe did not receive IDLE:66");
                    Environment.Exit(262);
                }
            }

            // Test 263 (V13-H6): Malware Shield truncates long filename safely (no MAX_PATH bypass) & refuses to quarantine across a junction parent
            string dir263 = Path.Combine(tempDir, "t263_quar");
            string usb263 = Path.Combine(tempDir, "t263_usb");
            string junc263 = Path.Combine(tempDir, "t263_usbjunc");
            Directory.CreateDirectory(dir263);
            Directory.CreateDirectory(usb263);
            using (UsbEngine eng263 = new UsbEngine(dir263, true))
            {
                int padLen263 = Math.Max(115, 246 - usb263.Length - 6); string longName263 = new string('A', padLen263) + ".vbs";
                string longFile263 = Path.Combine(usb263, longName263);
                File.WriteAllText(longFile263, "WScript.Echo 1");
                bool qLong263 = eng263.InspectAndQuarantineUsbFile(longFile263, "Z: TEST");
                string[] qFiles263 = Directory.GetFiles(Path.Combine(dir263, "quarantine"), "*.quar");
                if (!qLong263 || File.Exists(longFile263) || qFiles263.Length != 1 || Path.GetFileName(qFiles263[0]).Length > 120)
                {
                    Console.Error.WriteLine("T263.a failed: long dangerous filename was not safely quarantined with truncated .quar name");
                    Environment.Exit(263);
                }
                // Junction ancestor must be refused without touching target file
                string victim263 = Path.Combine(usb263, "victim.vbs");
                File.WriteAllText(victim263, "WScript.Echo 2");
                try
                {
                    ProcessStartInfo mk263 = new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + junc263 + "\" \"" + usb263 + "\"")
                    {
                        UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
                    };
                    using (Process p263 = Process.Start(mk263)) { p263.WaitForExit(3000); }
                    if (Directory.Exists(junc263))
                    {
                        bool qJunc263 = eng263.InspectAndQuarantineUsbFile(Path.Combine(junc263, "victim.vbs"), "Z: TEST");
                        if (qJunc263 || !File.Exists(victim263))
                        {
                            Console.Error.WriteLine("T263.b failed: Malware Shield quarantined/touched file through a parent junction");
                            Environment.Exit(263);
                        }
                    }
                }
                finally
                {
                    try { if (Directory.Exists(junc263)) Directory.Delete(junc263, false); } catch { }
                }
            }

            // Test 264 (V13-H8): IsSafeSpecificUsbPolicyId rejects vendor-only & blank-vendor 8-char USBSTOR IDs while keeping specific product IDs
            if (UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DiskGeneric_") ||
                UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DiskSanDisk_") ||
                UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DiskKingston") ||
                UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\Disk________") ||
                UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\Disk________________") ||
                !UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DiskSanDisk_Ultra___________1.00") ||
                !UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00"))
            {
                Console.Error.WriteLine("T264 failed: IsSafeSpecificUsbPolicyId accepted vendor-only/blank USBSTOR ID or rejected specific model ID");
                Environment.Exit(264);
            }

            // Test 265 (V13-H7, V13-H9): Hub binds APPROVE_WL_REQ strictly to originally alerted VID/PID/Serial/Storage class AND preserves IsStorage for UASP/Mode-Ketat
            string dir265 = Path.Combine(tempDir, "t265_appr");
            Directory.CreateDirectory(dir265);
            using (UsbEngine srv265 = new UsbEngine(dir265, true))
            {
                FleetNodeRecord n265 = new FleetNodeRecord { DeviceId = "AG265A", MachineName = "PC-265", Status = "Approved" };
                // (a) Non-storage event -> VID/PID substitution rejected
                srv265.RecordPendingHubApprovalEvent("AG265A", "REQ265A", "Perangkat MTP/HP: Pixel 8 (USB\\VID_18D1&PID_4EE1) SN:PX265A");
                string subJson265 = "{\"FriendlyName\":\"EvilDisk\",\"HardwareId\":\"USB\\\\VID_0781&PID_5581\",\"InstanceId\":\"USB\\\\VID_0781&PID_5581\\\\EVIL265\",\"SerialNumber\":\"EVIL265\",\"MatchScope\":\"Serial\",\"IsStorage\":true,\"Class\":\"DiskDrive\"}";
                if (srv265.ProcessHubAgentPolicySyncEntryForTest(n265, "APPROVE_WL_REQ", subJson265, "REQ265A"))
                {
                    Console.Error.WriteLine("T265.a failed: Hub accepted VID/PID device substitution on APPROVE_WL_REQ");
                    Environment.Exit(265);
                }
                // (b) Non-storage event -> forged IsStorage=true & forged USBSTOR ExtraHardwareIds must be stripped
                srv265.RecordPendingHubApprovalEvent("AG265A", "REQ265B", "Perangkat MTP/HP: Pixel 8 (USB\\VID_18D1&PID_4EE1) SN:PX265B");
                string forgeJson265 = "{\"FriendlyName\":\"Pixel 8\",\"HardwareId\":\"USB\\\\VID_18D1&PID_4EE1\",\"InstanceId\":\"USB\\\\VID_18D1&PID_4EE1\\\\PX265B\",\"SerialNumber\":\"PX265B\",\"MatchScope\":\"Serial\",\"IsStorage\":true,\"Class\":\"DiskDrive\",\"ExtraHardwareIds\":[\"USBSTOR\\\\DiskSanDisk_Ultra___________1.00\",\"USBSTOR\\\\DISK&VEN_SANDISK\\\\PX265B&0\"]}";
                if (!srv265.ProcessHubAgentPolicySyncEntryForTest(n265, "APPROVE_WL_REQ", forgeJson265, "REQ265B"))
                {
                    Console.Error.WriteLine("T265.b1 failed: legitimate non-storage entry rejected");
                    Environment.Exit(265);
                }
                string cpRaw265 = File.ReadAllText(Path.Combine(dir265, "config", "client_policy.json"));
                if (cpRaw265.IndexOf("DiskSanDisk_Ultra", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    cpRaw265.IndexOf("VEN_SANDISK", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    cpRaw265.IndexOf("\"IsStorage\":true", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    Console.Error.WriteLine("T265.b2 failed: forged IsStorage/USBSTOR ExtraHardwareIds survived sanitization on non-storage event");
                    Environment.Exit(265);
                }
                // (c) Real storage event (UASP/Mode-Ketat bare USB\VID_...) -> IsStorage=true MUST be preserved!
                srv265.RecordPendingHubApprovalEvent("AG265A", "REQ265C", "Penyimpanan USB: Samsung T7 SSD (USB\\VID_04E8&PID_61F5) SN:T7265001");
                string uaspJson265 = "{\"FriendlyName\":\"Samsung T7 SSD\",\"HardwareId\":\"USB\\\\VID_04E8&PID_61F5\",\"InstanceId\":\"USB\\\\VID_04E8&PID_61F5\\\\T7265001\",\"SerialNumber\":\"T7265001\",\"MatchScope\":\"Serial\",\"IsStorage\":true,\"Class\":\"USB\"}";
                if (!srv265.ProcessHubAgentPolicySyncEntryForTest(n265, "APPROVE_WL_REQ", uaspJson265, "REQ265C"))
                {
                    Console.Error.WriteLine("T265.c1 failed: UASP storage approval rejected");
                    Environment.Exit(265);
                }
                string cpRaw265c = File.ReadAllText(Path.Combine(dir265, "config", "client_policy.json"));
                if (cpRaw265c.IndexOf("\"SerialNumber\":\"T7265001\"", StringComparison.OrdinalIgnoreCase) < 0 ||
                    cpRaw265c.IndexOf("\"IsStorage\":true", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    Console.Error.WriteLine("T265.c2 failed: UASP/Mode-Ketat storage approval lost IsStorage=true");
                    Environment.Exit(265);
                }
                // (d) Trusted Model-scope preserves specific USBSTOR ExtraHardwareIds
                Dictionary<string, object> rawMod265 = new Dictionary<string, object>
                {
                    { "FriendlyName", "SanDisk Model" },
                    { "HardwareId", @"USB\VID_0781&PID_5581" },
                    { "InstanceId", @"USB\VID_0781&PID_5581\6&1A2B&0" },
                    { "MatchScope", "Model" },
                    { "IsStorage", true },
                    { "ExtraHardwareIds", new object[] { @"USBSTOR\DiskSanDisk_Ultra___________1.00" } }
                };
                Dictionary<string, object> cleanMod265 = UsbEngine.SanitizeSyncedUsbPolicyEntry(rawMod265, true, true);
                System.Collections.IList exMod265 = cleanMod265 != null && cleanMod265.ContainsKey("ExtraHardwareIds") ? (cleanMod265["ExtraHardwareIds"] as System.Collections.IList) : null;
                if (exMod265 == null || exMod265.Count != 1)
                {
                    Console.Error.WriteLine("T265.d failed: trusted Model-scope entry dropped specific USBSTOR ExtraHardwareIds");
                    Environment.Exit(265);
                }
            }

            // Test 266 (V13-M3): SWD\WPDBUSENUM matching works for 3-segment USBSTOR, ExtractBaseHardwareId strips 3rd segment, and GUI USB\VID_ entries with USBSTOR ExtraHardwareIds match in Serial & Model scopes
            string swdNode266 = @"SWD\WPDBUSENUM\_??_USBSTOR#DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00#SN266999&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";
            if (!UsbEngine.DoesSwdWpdMatchUsbStorBase(swdNode266, @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\SN266999&0") ||
                !UsbEngine.DoesSwdWpdMatchUsbStorBase(swdNode266, @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00"))
            {
                Console.Error.WriteLine("T266.a failed: DoesSwdWpdMatchUsbStorBase did not match 3-seg or 2-seg USBSTOR");
                Environment.Exit(266);
            }
            System.Reflection.MethodInfo miExtBase266 = typeof(UsbEngine).GetMethod("ExtractBaseHardwareId", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            string base266 = (string)miExtBase266.Invoke(null, new object[] { @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\SN266999&0" });
            if (!string.Equals(base266, @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00", StringComparison.OrdinalIgnoreCase))
            {
                Console.Error.WriteLine("T266.b failed: ExtractBaseHardwareId kept serial segment (" + base266 + ")");
                Environment.Exit(266);
            }
            Dictionary<string, PnpNode> g266 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
            g266[swdNode266] = new PnpNode { InstanceId = swdNode266, ClassName = "WPD", FriendlyName = "SanDisk WPD", Present = true };
            List<Dictionary<string, object>> wl266Ser = new List<Dictionary<string, object>>
            {
                new Dictionary<string, object>
                {
                    { "MatchScope", "Serial" },
                    { "HardwareId", @"USB\VID_0781&PID_5581" },
                    { "InstanceId", @"USB\VID_0781&PID_5581\SN266999" },
                    { "SerialNumber", "SN266999" },
                    { "ExtraHardwareIds", new object[] { @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00" } }
                }
            };
            List<Dictionary<string, object>> wl266Mod = new List<Dictionary<string, object>>
            {
                new Dictionary<string, object>
                {
                    { "MatchScope", "Model" },
                    { "HardwareId", @"USB\VID_0781&PID_5581" },
                    { "InstanceId", @"USB\VID_0781&PID_5581\SN266999" },
                    { "SerialNumber", "" },
                    { "ExtraHardwareIds", new object[] { @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00" } }
                }
            };
            System.Reflection.MethodInfo miIsWl266 = typeof(UsbEngine).GetMethod("IsWhitelistedInGraph", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
            bool wlSerHit266 = (bool)miIsWl266.Invoke(null, new object[] { swdNode266, wl266Ser, g266 });
            bool wlModHit266 = (bool)miIsWl266.Invoke(null, new object[] { swdNode266, wl266Mod, g266 });
            if (!wlSerHit266 || !wlModHit266)
            {
                Console.Error.WriteLine("T266.c failed: SWD\\WPDBUSENUM node missed Serial/Model whitelist match via ExtraHardwareIds (ser=" + wlSerHit266 + ", mod=" + wlModHit266 + ")");
                Environment.Exit(266);
            }

            // Test 267 (V13-M5): ScrubSensitiveDataForUninstallLocked deletes whitelist/blacklist/usb_history/quarantine & clears remaining security.json fields without .bak resurrection
            string dir267 = Path.Combine(tempDir, "t267_scrub");
            Directory.CreateDirectory(dir267);
            using (UsbEngine eng267 = new UsbEngine(dir267, true))
            {
                eng267.SaveFleetAndNotifyConfig("Coordinator", "ALIAS-267", "LAB-267", 47821, "", "KEY267_SECRET_1234", true, false, false, false, true, "123:TOK", "999", "", "", false);
                File.WriteAllText(Path.Combine(dir267, "config", "whitelist.json"), "[{\"InstanceId\":\"USB\\\\VID_0781&PID_5581\\\\SN267\"}]");
                File.WriteAllText(Path.Combine(dir267, "config", "blacklist.json"), "[{\"InstanceId\":\"USB\\\\VID_0951&PID_1666\\\\SN267B\"}]");
                File.WriteAllText(Path.Combine(dir267, "config", "usb_history.json"), "[{\"Name\":\"Test\"}]");
                File.WriteAllText(Path.Combine(dir267, "quarantine", "bad267.quar"), "dummy");
                eng267.ScrubSensitiveDataForUninstallLocked();
                string sec267Txt = File.ReadAllText(Path.Combine(dir267, "config", "security.json"));
                // Trigger post-uninstall read to prove LoadSecurityConfig does NOT recreate security.json.bak
                eng267.GetDashboardData();
                if (File.Exists(Path.Combine(dir267, "config", "whitelist.json")) ||
                    File.Exists(Path.Combine(dir267, "config", "blacklist.json")) ||
                    File.Exists(Path.Combine(dir267, "config", "usb_history.json")) ||
                    Directory.GetFiles(Path.Combine(dir267, "quarantine")).Length != 0 ||
                    File.Exists(Path.Combine(dir267, "config", "security.json.bak")) ||
                    sec267Txt.IndexOf("ALIAS-267", StringComparison.Ordinal) >= 0 ||
                    sec267Txt.IndexOf("LAB-267", StringComparison.Ordinal) >= 0)
                {
                    Console.Error.WriteLine("T267 failed: ScrubSensitiveDataForUninstallLocked left sensitive files/fields or resurrected security.json.bak");
                    Environment.Exit(267);
                }
            }

            // Test 268 (V13-M6): Approved Agent .usblock re-import preserves IdleLockTargetMode/AutoUpdate/Power/Wake & resets RecoveryFailedStreak; trusted serial-less 3-seg Serial entry keeps MatchScope=Serial
            string dir268 = Path.Combine(tempDir, "t268_imp");
            Directory.CreateDirectory(dir268);
            using (UsbEngine eng268 = new UsbEngine(dir268, true))
            {
                eng268.SavePin("1234");
                eng268.SaveFleetAndNotifyConfig("Agent", "PC-268", "LAB", 47821, "http://127.0.0.1:47821", "KEY268_SECRET_9999", false, false, false, false, false, "", "", "", "", false);
                string sec268Path = Path.Combine(dir268, "config", "security.json");
                var jss268 = new System.Web.Script.Serialization.JavaScriptSerializer();
                Dictionary<string, object> d268 = jss268.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec268Path));
                d268["EnrollmentStatus"] = "Approved";
                d268["IdleLockTargetMode"] = "ReadOnly";
                d268["AutoUpdateFromServer"] = true;
                d268["PowerScheduleEnabled"] = true;
                d268["LocalWakeScheduleEnabled"] = true;
                d268["RecoveryFailedStreak"] = 4;
                File.WriteAllText(sec268Path, jss268.Serialize(d268));
                if (File.Exists(sec268Path + ".bak")) File.Delete(sec268Path + ".bak");

                string b268 = Path.Combine(tempDir, "t268.usblock");
                string raw268 = "{\"Format\":\"DaysprojectUSBLock_v3\",\"Security\":{\"FleetRole\":\"Agent\",\"FleetHubUrl\":\"http://127.0.0.1:47821\",\"FleetSecretKey\":\"KEY268_SECRET_9999\",\"IdleLockTargetMode\":\"Full\",\"AutoUpdateFromServer\":false,\"PowerScheduleEnabled\":false,\"LocalWakeScheduleEnabled\":false,\"AgentBundlePreserveMode\":true},\"Whitelist\":[],\"Blacklist\":[]}";
                File.WriteAllText(b268, UsbEngine.EncryptBundleJsonForTest(raw268), System.Text.Encoding.ASCII);
                eng268.ImportConfigFile(b268, "");
                Dictionary<string, object> after268 = jss268.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec268Path));
                if (!string.Equals(Convert.ToString(after268["IdleLockTargetMode"]), "ReadOnly", StringComparison.OrdinalIgnoreCase) ||
                    !Convert.ToBoolean(after268["AutoUpdateFromServer"]) ||
                    !Convert.ToBoolean(after268["PowerScheduleEnabled"]) ||
                    !Convert.ToBoolean(after268["LocalWakeScheduleEnabled"]) ||
                    Convert.ToInt32(after268["RecoveryFailedStreak"]) != 0)
                {
                    Console.Error.WriteLine("T268.a failed: Agent .usblock re-import dropped locked policy fields or failed to reset RecoveryFailedStreak");
                    Environment.Exit(268);
                }
                // Trusted import of serial-less 3-seg USB InstanceId must keep MatchScope=Serial (not widen to Model!)
                Dictionary<string, object> rawSerLess268 = new Dictionary<string, object>
                {
                    { "FriendlyName", "NoSerialStick" },
                    { "HardwareId", @"USB\VID_0781&PID_5581" },
                    { "InstanceId", @"USB\VID_0781&PID_5581\6&1A2B3C&0" },
                    { "SerialNumber", "" },
                    { "MatchScope", "Serial" }
                };
                Dictionary<string, object> cleanSerLess268 = UsbEngine.SanitizeSyncedUsbPolicyEntry(rawSerLess268, true, true);
                if (cleanSerLess268 == null || !string.Equals(Convert.ToString(cleanSerLess268["MatchScope"]), "Serial", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("T268.b failed: trusted serial-less 3-seg InstanceId widened from Serial to Model");
                    Environment.Exit(268);
                }
            }

            // Test 269 (V13-M8 / V14-H12 / V14-M16): Explicit LOCK_FULL + MarkHubInitialDefaultModeAppliedInternal must prevent delayed first sync with non-empty ClientDefaultMode="Open" from overwriting Full, while a later Server change to "Safe" DOES apply!
            string dir269s = Path.Combine(tempDir, "t269_srv");
            string dir269c = Path.Combine(tempDir, "t269_cli");
            Directory.CreateDirectory(dir269s); Directory.CreateDirectory(dir269c);
            using (UsbEngine s269 = new UsbEngine(dir269s, true))
            using (UsbEngine c269 = new UsbEngine(dir269c, true))
            {
                string k269 = "KEY269_SECRET_1234";
                s269.SaveFleetAndNotifyConfig("Coordinator", "SRV269", "HQ", 47821, "", k269, false, false, false, false, false, "", "", "", "", false);
                s269.SaveClientPolicyDefaultMode("Open");
                c269.SaveFleetAndNotifyConfig("Agent", "CLI269", "HQ", 47821, "http://127.0.0.1:47821", k269, false, false, false, false, false, "", "", "", "", false);
                string sec269Path = Path.Combine(dir269c, "config", "security.json");
                var jss269 = new System.Web.Script.Serialization.JavaScriptSerializer();
                Dictionary<string, object> d269 = jss269.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec269Path));
                d269["CurrentMode"] = "Full";
                d269["ClientDefaultMode"] = "";
                d269["HubPolicyAppliedHash"] = "";
                d269["HubInitialDefaultModeApplied"] = false;
                File.WriteAllText(sec269Path, jss269.Serialize(d269));
                if (File.Exists(sec269Path + ".bak")) File.Delete(sec269Path + ".bak");
                System.Reflection.MethodInfo miMark269 = typeof(UsbEngine).GetMethod("MarkHubInitialDefaultModeAppliedInternal", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                miMark269.Invoke(c269, new object[0]);
                // 1) Delayed first policy sync (ClientDefaultMode="Open") must NOT overwrite explicit Admin Full!
                string h269, enc269; bool app269;
                s269.BuildHubSharedPolicySnapshot(k269, out h269, out enc269);
                c269.ApplyHubSharedPolicyPayload(k269, h269, enc269, out app269);
                string sec269Txt = File.ReadAllText(sec269Path);
                if (sec269Txt.IndexOf("\"CurrentMode\":\"Full\"", StringComparison.OrdinalIgnoreCase) < 0 ||
                    sec269Txt.IndexOf("\"ClientDefaultMode\":\"Open\"", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    Console.Error.WriteLine("T269.a failed: delayed first policy sync overwrote explicit Admin LOCK_FULL command");
                    Environment.Exit(269);
                }
                // 2) Subsequent intentional Server change (Open -> Safe) MUST apply cleanly!
                s269.SaveClientPolicyDefaultMode("Safe");
                string h269b, enc269b; bool app269b;
                s269.BuildHubSharedPolicySnapshot(k269, out h269b, out enc269b);
                c269.ApplyHubSharedPolicyPayload(k269, h269b, enc269b, out app269b);
                string sec269TxtB = File.ReadAllText(sec269Path);
                if (sec269TxtB.IndexOf("\"ClientDefaultMode\":\"Safe\"", StringComparison.OrdinalIgnoreCase) < 0 ||
                    sec269TxtB.IndexOf("\"CurrentMode\":\"Safe\"", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    Console.Error.WriteLine("T269.b failed: subsequent Server ClientDefaultMode change (Open->Safe) did not apply");
                    Environment.Exit(269);
                }
            }

            // Test 270 (V13-H10): Telegram /tolak on an Approved PC WITHOUT PendingHardwareHash must NEVER revoke the PC
            string dir270 = Path.Combine(tempDir, "t270_tolak");
            Directory.CreateDirectory(dir270);
            using (UsbEngine srv270 = new UsbEngine(dir270, true))
            {
                string k270 = "KEY270_SECRET_1234";
                int p270; string e270;
                if (!srv270.StartFleetHubForTest(Path.Combine(dir270, "fleet_registry.json"), k270, out p270, out e270)) Environment.Exit(270);
                try
                {
                    string u270 = "http://127.0.0.1:" + p270;
                    string s270, g270, a270, ph270, er270; List<FleetCommandItem> c270;
                    Dictionary<string, object> hb270 = new Dictionary<string, object>();
                    hb270["deviceId"] = "AP27ZA"; hb270["machineName"] = "PC-270"; hb270["hwHash"] = "HW270A"; hb270["version"] = BuildVersion.Short;
                    FleetAgentClient.SendHeartbeat(u270, k270, hb270, out s270, out g270, out a270, out ph270, out c270, out er270);
                    string apLbl270; if (!srv270.ApproveFleetNodeFromDesktop("AP27ZA", out apLbl270)) Environment.Exit(270);
                    bool chg270;
                    srv270.RunHubTelegramTextCommandForTest("/tolak AP27ZA", out chg270);
                    string phSnap270;
                    List<FleetNodeRecord> nodes270 = srv270.GetFleetNodesSnapshot(out phSnap270);
                    FleetNodeRecord rec270 = null;
                    for (int i270 = 0; i270 < nodes270.Count; i270++) { if (nodes270[i270].DeviceId == "AP27ZA") { rec270 = nodes270[i270]; break; } }
                    if (rec270 == null || !string.Equals(rec270.Status, "Approved", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.Error.WriteLine("T270 failed: /tolak on Approved PC without PendingHardwareHash revoked the PC (status=" + (rec270 == null ? "null" : rec270.Status) + ")");
                        Environment.Exit(270);
                    }
                }
                finally { srv270.StopFleetHubServer(); }
            }

            // Test 271 (V13-M9): Per-node /api/fleet/event concurrency cap (max 1 in-flight per devId) prevents slow PC-A from starving PC-B
            string dir271 = Path.Combine(tempDir, "t271_conc");
            Directory.CreateDirectory(dir271);
            string key271 = "KEY271_SECRET_1234";
            System.Threading.ManualResetEventSlim enteredA271 = new System.Threading.ManualResetEventSlim(false);
            System.Threading.ManualResetEventSlim releaseA271 = new System.Threading.ManualResetEventSlim(false);
            int gotB271 = 0;
            FleetHubServer hub271 = new FleetHubServer(Path.Combine(dir271, "nodes.json"), 0, key271, true, null,
                delegate(FleetNodeRecord evNode, string evType, string title, string body, string reqId, byte[] shot, byte[] cam)
                {
                    if (evNode != null && evNode.DeviceId == "EV27KA")
                    {
                        enteredA271.Set();
                        releaseA271.Wait(3000);
                    }
                    else if (evNode != null && evNode.DeviceId == "EV27KB")
                    {
                        System.Threading.Interlocked.Increment(ref gotB271);
                    }
                }, null);
            string err271;
            if (!hub271.Start(out err271)) Environment.Exit(271);
            string prevLhh271 = FleetAgentClient.LocalHardwareHash;
            try
            {
                string u271 = "http://127.0.0.1:" + hub271.BoundPort;
                string s271, g271, a271, p271, e271; List<FleetCommandItem> c271;
                FleetAgentClient.LocalHardwareHash = "HW271A";
                Dictionary<string, object> hbA271 = new Dictionary<string, object> { { "deviceId", "EV27KA" }, { "hwHash", "HW271A" }, { "machineName", "PC-271A" }, { "version", BuildVersion.Short } };
                FleetAgentClient.SendHeartbeat(u271, key271, hbA271, out s271, out g271, out a271, out p271, out c271, out e271);
                FleetNodeRecord apA271; hub271.ApproveNode("EV27KA", "", out apA271);
                FleetAgentClient.LocalHardwareHash = "HW271B";
                Dictionary<string, object> hbB271 = new Dictionary<string, object> { { "deviceId", "EV27KB" }, { "hwHash", "HW271B" }, { "machineName", "PC-271B" }, { "version", BuildVersion.Short } };
                FleetAgentClient.SendHeartbeat(u271, key271, hbB271, out s271, out g271, out a271, out p271, out c271, out e271);
                FleetNodeRecord apB271; hub271.ApproveNode("EV27KB", "", out apB271);

                FleetAgentClient.LocalHardwareHash = "HW271A";
                bool a1Ok271 = FleetAgentClient.SendEvent(u271, key271, "EV27KA", "ALERT", "A1", "B", "", null, null);
                if (!a1Ok271 || !enteredA271.Wait(2000))
                {
                    Console.Error.WriteLine("T271.a failed: PC-A first event did not enter callback");
                    Environment.Exit(271);
                }
                // PC-A 2nd concurrent event must be rejected with 429 event_busy while 1st is still in-flight!
                bool a2Ok271 = FleetAgentClient.SendEvent(u271, key271, "EV27KA", "ALERT", "A2", "B", "", null, null);
                // Meanwhile PC-B MUST still succeed!
                FleetAgentClient.LocalHardwareHash = "HW271B";
                bool b1Ok271 = FleetAgentClient.SendEvent(u271, key271, "EV27KB", "ALERT", "B1", "B", "", null, null);
                for (int w271 = 0; w271 < 30 && System.Threading.Interlocked.CompareExchange(ref gotB271, 0, 0) < 1; w271++) System.Threading.Thread.Sleep(25);
                releaseA271.Set();
                if (a2Ok271 || !b1Ok271 || System.Threading.Interlocked.CompareExchange(ref gotB271, 0, 0) != 1)
                {
                    Console.Error.WriteLine("T271.b failed: per-node event concurrency cap broken (a2=" + a2Ok271 + ", b1=" + b1Ok271 + ", gotB=" + gotB271 + ")");
                    Environment.Exit(271);
                }
            }
            finally
            {
                releaseA271.Set();
                FleetAgentClient.LocalHardwareHash = prevLhh271;
                hub271.Stop();
                enteredA271.Dispose();
                releaseA271.Dispose();
            }

            // Test 272 (V13-M10): ReadHttpRequest rejects forged route/method, 1-byte sig, and unapproved >256KB body BEFORE allocating body
            string dir272 = Path.Combine(tempDir, "t272_preauth");
            Directory.CreateDirectory(dir272);
            FleetHubServer hub272 = new FleetHubServer(Path.Combine(dir272, "nodes.json"), 0, "KEY272_SECRET_1234", true, null, null, null);
            string err272;
            if (!hub272.Start(out err272)) Environment.Exit(272);
            try
            {
                Func<string, string> sendRaw272 = delegate(string rawReq)
                {
                    using (System.Net.Sockets.TcpClient tc = new System.Net.Sockets.TcpClient("127.0.0.1", hub272.BoundPort))
                    {
                        tc.ReceiveTimeout = 2000; tc.SendTimeout = 2000;
                        using (System.Net.Sockets.NetworkStream ns = tc.GetStream())
                        {
                            byte[] reqB = System.Text.Encoding.ASCII.GetBytes(rawReq);
                            ns.Write(reqB, 0, reqB.Length);
                            ns.Flush();
                            byte[] buf = new byte[512];
                            int n = ns.Read(buf, 0, buf.Length);
                            return n > 0 ? System.Text.Encoding.ASCII.GetString(buf, 0, n) : string.Empty;
                        }
                    }
                };
                string fakeHex64 = new string('a', 64);
                string rGetEv272 = sendRaw272("GET /api/fleet/event HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5000000\r\nX-USBLock-SigVer: 2\r\nX-USBLock-Ts: 1\r\nX-USBLock-Sig: 1\r\n\r\n");
                string rShortSig272 = sendRaw272("POST /api/fleet/event HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5000000\r\nX-USBLock-SigVer: 2\r\nX-USBLock-Ts: 1\r\nX-USBLock-Nonce: n1\r\nX-USBLock-DevId: UNK272\r\nX-USBLock-Sig: 1\r\n\r\n");
                string rUnappLarge272 = sendRaw272("POST /api/fleet/event HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 500000\r\nX-USBLock-SigVer: 2\r\nX-USBLock-Ts: " + FleetCrypto.NowUnix() + "\r\nX-USBLock-Nonce: n2\r\nX-USBLock-DevId: UNK272\r\nX-USBLock-Sig: " + fakeHex64 + "\r\n\r\n");
                // V21-L1: Pre-auth >256KB probe returns uniform 401 Unauthorized (eliminating 403 DeviceId enumeration oracle)
                if (rGetEv272.IndexOf(" 404 ", StringComparison.Ordinal) < 0 ||
                    rShortSig272.IndexOf(" 401 ", StringComparison.Ordinal) < 0 ||
                    rUnappLarge272.IndexOf(" 401 ", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T272 failed: pre-auth large-body guard mismatch (get=" + rGetEv272.Split('\r')[0] + ", sig=" + rShortSig272.Split('\r')[0] + ", unapp=" + rUnappLarge272.Split('\r')[0] + ")");
                    Environment.Exit(272);
                }
            }
            finally { hub272.Stop(); }

            // Test 273 (V13-M11): DismissPendingHardwareChange 15-min cooldown persists in fleet_registry.json across Hub restart
            string dir273 = Path.Combine(tempDir, "t273_cool");
            Directory.CreateDirectory(dir273);
            string reg273 = Path.Combine(dir273, "nodes.json");
            string key273 = "KEY273_SECRET_1234";
            FleetHubServer hub273a = new FleetHubServer(reg273, 0, key273, true, null, null, null);
            hub273a.EnforceHardwareHashForModernClients = true;
            string err273;
            if (!hub273a.Start(out err273)) Environment.Exit(273);
            try
            {
                string u273a = "http://127.0.0.1:" + hub273a.BoundPort;
                string s273, g273, a273, p273, e273; List<FleetCommandItem> c273;
                Dictionary<string, object> hb273 = new Dictionary<string, object> { { "deviceId", "DS273A" }, { "hwHash", "HW273ORIG" }, { "machineName", "PC-273" }, { "version", BuildVersion.Short } };
                FleetAgentClient.SendHeartbeat(u273a, key273, hb273, out s273, out g273, out a273, out p273, out c273, out e273);
                FleetNodeRecord ap273; hub273a.ApproveNode("DS273A", "", out ap273);
                hb273["hwHash"] = "HW273CLONE1";
                FleetAgentClient.SendHeartbeat(u273a, key273, hb273, out s273, out g273, out a273, out p273, out c273, out e273);
                FleetNodeRecord kept273;
                if (!hub273a.DismissPendingHardwareChange("DS273A", "", out kept273) || kept273.DismissedHwAtUnix <= 0)
                {
                    Console.Error.WriteLine("T273.a failed: DismissedHwAtUnix not recorded");
                    Environment.Exit(273);
                }
            }
            finally { hub273a.Stop(); }
            // Restart a fresh Hub instance from the persisted fleet_registry.json
            FleetHubServer hub273b = new FleetHubServer(reg273, 0, key273, true, null, null, null);
            hub273b.EnforceHardwareHashForModernClients = true;
            if (!hub273b.Start(out err273)) Environment.Exit(273);
            try
            {
                string u273b = "http://127.0.0.1:" + hub273b.BoundPort;
                string s273, g273, a273, p273, e273; List<FleetCommandItem> c273;
                Dictionary<string, object> hb273b = new Dictionary<string, object> { { "deviceId", "DS273A" }, { "hwHash", "HW273CLONE2" }, { "machineName", "PC-273" }, { "version", BuildVersion.Short }, { "requestApproval", true } };
                FleetAgentClient.SendHeartbeat(u273b, key273, hb273b, out s273, out g273, out a273, out p273, out c273, out e273);
                FleetNodeRecord after273 = hub273b.FindNodeByExactDeviceId("DS273A");
                if (after273 == null || !string.IsNullOrEmpty(after273.PendingHardwareHash) || after273.DismissedHwAtUnix <= 0)
                {
                    Console.Error.WriteLine("T273.b failed: DismissedHwAtUnix cooldown did not survive Hub restart");
                    Environment.Exit(273);
                }
            }
            finally { hub273b.Stop(); }

            // Test 274 (V13-M12): UpdateFleetNodeIdentityFromDesktop rejects reserved group ALL/SEMUA & mutates ONLY exact DeviceId atomically
            string dir274 = Path.Combine(tempDir, "t274_ident");
            Directory.CreateDirectory(dir274);
            using (UsbEngine srv274 = new UsbEngine(dir274, true))
            {
                string k274 = "KEY274_SECRET_1234";
                int p274; string e274;
                if (!srv274.StartFleetHubForTest(Path.Combine(dir274, "fleet_registry.json"), k274, out p274, out e274)) Environment.Exit(274);
                try
                {
                    string u274 = "http://127.0.0.1:" + p274;
                    string s274, g274, a274, ph274, er274; List<FleetCommandItem> c274;
                    FleetAgentClient.SendHeartbeat(u274, k274, new Dictionary<string, object> { { "deviceId", "ND274A" }, { "machineName", "LAB-PC" }, { "hwHash", "HW274A" }, { "version", BuildVersion.Short } }, out s274, out g274, out a274, out ph274, out c274, out er274);
                    FleetAgentClient.SendHeartbeat(u274, k274, new Dictionary<string, object> { { "deviceId", "ND274B" }, { "machineName", "LAB-PC" }, { "hwHash", "HW274B" }, { "version", BuildVersion.Short } }, out s274, out g274, out a274, out ph274, out c274, out er274);
                    string apLbl274a, apLbl274b;
                    srv274.ApproveFleetNodeFromDesktop("ND274A", out apLbl274a);
                    srv274.ApproveFleetNodeFromDesktop("ND274B", out apLbl274b);
                    string idErr274;
                    if (srv274.UpdateFleetNodeIdentityFromDesktop("ND274A", "MEJA-1", "ALL", out idErr274) ||
                        srv274.UpdateFleetNodeIdentityFromDesktop("ND274A", "MEJA-1", "SEMUA", out idErr274))
                    {
                        Console.Error.WriteLine("T274.a failed: UpdateFleetNodeIdentityFromDesktop accepted reserved group ALL/SEMUA");
                        Environment.Exit(274);
                    }
                    if (!srv274.UpdateFleetNodeIdentityFromDesktop("ND274A", "MEJA-1", "KASIR", out idErr274))
                    {
                        Console.Error.WriteLine("T274.b failed: valid exact-ID update failed: " + idErr274);
                        Environment.Exit(274);
                    }
                    string phSnap274;
                    List<FleetNodeRecord> ns274 = srv274.GetFleetNodesSnapshot(out phSnap274);
                    FleetNodeRecord rA274 = null, rB274 = null;
                    for (int i274 = 0; i274 < ns274.Count; i274++)
                    {
                        if (ns274[i274].DeviceId == "ND274A") rA274 = ns274[i274];
                        if (ns274[i274].DeviceId == "ND274B") rB274 = ns274[i274];
                    }
                    if (rA274 == null || rB274 == null || rA274.Alias != "MEJA-1" || rA274.GroupName != "KASIR" || !string.IsNullOrEmpty(rB274.Alias))
                    {
                        Console.Error.WriteLine("T274.c failed: exact-DeviceId identity mutation mismatch");
                        Environment.Exit(274);
                    }
                }
                finally { srv274.StopFleetHubServer(); }
            }

            // Test 275 (V13-M15, V13-L3): Pending node rejects conflicting hwHash metadata overwrite & IsLegacyPre391VersionString handles non-integer patch
            string dir275 = Path.Combine(tempDir, "t275_pend");
            Directory.CreateDirectory(dir275);
            string key275 = "KEY275_SECRET_1234";
            FleetHubServer hub275 = new FleetHubServer(Path.Combine(dir275, "nodes.json"), 0, key275, true, null, null, null);
            hub275.EnforceHardwareHashForModernClients = true;
            string err275;
            if (!hub275.Start(out err275)) Environment.Exit(275);
            try
            {
                string u275 = "http://127.0.0.1:" + hub275.BoundPort;
                string s275, g275, a275, p275, e275; List<FleetCommandItem> c275;
                Dictionary<string, object> hbOrig275 = new Dictionary<string, object> { { "deviceId", "PN275A" }, { "hwHash", "HW275_ORIG" }, { "machineName", "REAL-PC-275" }, { "version", BuildVersion.Short } };
                if (!FleetAgentClient.SendHeartbeat(u275, key275, hbOrig275, out s275, out g275, out a275, out p275, out c275, out e275)) Environment.Exit(275);
                Dictionary<string, object> hbSpoof275 = new Dictionary<string, object> { { "deviceId", "PN275A" }, { "hwHash", "HW275_EVIL" }, { "machineName", "SPOOF-PC-275" }, { "version", "v3.8.0" } };
                bool spoofOk275 = FleetAgentClient.SendHeartbeat(u275, key275, hbSpoof275, out s275, out g275, out a275, out p275, out c275, out e275);
                FleetNodeRecord pNode275 = hub275.FindNodeByExactDeviceId("PN275A");
                if (spoofOk275 || pNode275 == null || pNode275.MachineName != "REAL-PC-275" || pNode275.HardwareHash != "HW275_ORIG")
                {
                    Console.Error.WriteLine("T275.a failed: Pending node allowed conflicting hwHash to overwrite metadata");
                    Environment.Exit(275);
                }
                System.Reflection.MethodInfo miLeg275 = typeof(FleetHubServer).GetMethod("IsLegacyPre391VersionString", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
                bool rc1Leg275 = (bool)miLeg275.Invoke(null, new object[] { "v3.9.10-rc1" });
                bool badLeg275 = (bool)miLeg275.Invoke(null, new object[] { "v3.9.bad" });
                bool v390Leg275 = (bool)miLeg275.Invoke(null, new object[] { "v3.9.0" });
                if (rc1Leg275 || badLeg275 || !v390Leg275)
                {
                    Console.Error.WriteLine("T275.b failed: IsLegacyPre391VersionString misclassified patch suffix (rc1=" + rc1Leg275 + ", bad=" + badLeg275 + ", 390=" + v390Leg275 + ")");
                    Environment.Exit(275);
                }
            }
            finally { hub275.Stop(); }

            // Test 276 (V13-L2): Portable EnforceActiveLocksPass resets TimedUnlockUntilTicks="0" (not bogus TimedUnlockUntilUtc)
            string dir276 = Path.Combine(tempDir, "t276_timed");
            Directory.CreateDirectory(dir276);
            using (UsbEngine eng276 = new UsbEngine(dir276, true))
            {
                string sec276Path = Path.Combine(dir276, "config", "security.json");
                var jss276 = new System.Web.Script.Serialization.JavaScriptSerializer();
                Dictionary<string, object> d276 = jss276.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec276Path));
                d276["TimedUnlockActive"] = true;
                d276["TimedRestoreMode"] = "Full";
                d276["TimedUnlockUntilTicks"] = DateTime.UtcNow.AddMinutes(-5).Ticks.ToString();
                File.WriteAllText(sec276Path, jss276.Serialize(d276));
                if (File.Exists(sec276Path + ".bak")) File.Delete(sec276Path + ".bak");
                EnforcementResult er276 = eng276.EnforceActiveLocksPass();
                Dictionary<string, object> after276 = jss276.Deserialize<Dictionary<string, object>>(File.ReadAllText(sec276Path));
                if (!er276.TimedRelockTriggered ||
                    Convert.ToBoolean(after276["TimedUnlockActive"]) ||
                    !string.Equals(Convert.ToString(after276["TimedUnlockUntilTicks"]), "0", StringComparison.Ordinal) ||
                    after276.ContainsKey("TimedUnlockUntilUtc"))
                {
                    Console.Error.WriteLine("T276 failed: portable EnforceActiveLocksPass did not reset TimedUnlockUntilTicks=0 cleanly");
                    Environment.Exit(276);
                }
            }

            // Test 277 (V14-C1 CRITICAL LIVE BUG): Cached Daftar Klien rows MUST update ListBoxItem.Tag & FindLiveFleetNodeById with fresh LastSeenUnix even when fleetSig is unchanged (>35s online!)
            {
                long t0_277 = FleetCrypto.NowUnix() - 5L;
                long t1_277 = t0_277 + 45L;
                DashboardState ds277a = new DashboardState
                {
                    Version = BuildVersion.Short,
                    FleetRole = "Coordinator",
                    FleetHubRunning = true,
                    FleetHubPort = 47821,
                    HubPolicyHash = "HASH277",
                    FleetSharedPolicyHash = "HASH277",
                    LiveMode = "Open",
                    LiveModeLabel = "TERBUKA (NORMAL)",
                    FleetNodes = new List<FleetNodeRecord>
                    {
                        new FleetNodeRecord
                        {
                            DeviceId = "CL277A",
                            MachineName = "PC-KASIR-01",
                            Status = "Approved",
                            IpAddress = "192.168.1.50",
                            Version = BuildVersion.Short,
                            LiveMode = "Safe",
                            PolicyHash = "HASH277",
                            LastSeenUnix = t0_277
                        }
                    }
                };
                testWin.BindDashboardStateForTest(ds277a);
                FleetNodeRecord tagA277 = testWin.GetFleetRowTagForTest(0);
                if (tagA277 == null || tagA277.LastSeenUnix != t0_277)
                {
                    Console.Error.WriteLine("T277.a failed: initial Fleet row Tag mismatch");
                    Environment.Exit(277);
                }
                // Refresh with IDENTICAL visible fields (same fleetSig -> !needRebuildRows) EXCEPT fresher LastSeenUnix = t1_277 (45s later!)
                DashboardState ds277b = new DashboardState
                {
                    Version = BuildVersion.Short,
                    FleetRole = "Coordinator",
                    FleetHubRunning = true,
                    FleetHubPort = 47821,
                    HubPolicyHash = "HASH277",
                    FleetSharedPolicyHash = "HASH277",
                    LiveMode = "Open",
                    LiveModeLabel = "TERBUKA (NORMAL)",
                    FleetNodes = new List<FleetNodeRecord>
                    {
                        new FleetNodeRecord
                        {
                            DeviceId = "CL277A",
                            MachineName = "PC-KASIR-01",
                            Status = "Approved",
                            IpAddress = "192.168.1.50",
                            Version = BuildVersion.Short,
                            LiveMode = "Safe",
                            PolicyHash = "HASH277",
                            LastSeenUnix = t1_277
                        }
                    }
                };
                testWin.BindDashboardStateForTest(ds277b);
                FleetNodeRecord tagB277 = testWin.GetFleetRowTagForTest(0);
                FleetNodeRecord liveB277 = testWin.FindLiveFleetNodeById("CL277A");
                if (tagB277 == null || tagB277.LastSeenUnix != t1_277 ||
                    liveB277 == null || liveB277.LastSeenUnix != t1_277 ||
                    !liveB277.IsOnline(t1_277) ||
                    tagA277.IsOnline(t1_277))
                {
                    Console.Error.WriteLine("T277.b failed: cached Daftar Klien row froze stale LastSeenUnix after >35s!");
                    Environment.Exit(277);
                }
                testWin.SwitchFleetRoleForTest("Standalone");
            }

            // Test 278 (V14-H1 / V14-H3): Monotonic tick scheduler fields on UsbEngine + serialized firewall sync helper present
            {
                string[] monoFields278 = new string[] {
                    "_tgNextAllowedPollMs", "_fleetAgentNextBeatMs", "_lastOfflineWatchdogMs",
                    "_hubBindBackoffUntilMs", "_hubBindLastLogMs", "_nextUpdateRetryMs", "_hubLastSelfUpsertMs"
                };
                for (int fi278 = 0; fi278 < monoFields278.Length; fi278++)
                {
                    System.Reflection.FieldInfo f278 = typeof(UsbEngine).GetField(monoFields278[fi278], System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    if (f278 == null || f278.FieldType != typeof(long))
                    {
                        Console.Error.WriteLine("T278.a failed: missing monotonic Int64 field " + monoFields278[fi278]);
                        Environment.Exit(278);
                    }
                }
                System.Reflection.MethodInfo miFw278 = typeof(FleetCrypto).GetMethod("SyncHubFirewallRuleAsync", System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static);
                if (miFw278 == null)
                {
                    Console.Error.WriteLine("T278.b failed: FleetCrypto.SyncHubFirewallRuleAsync missing");
                    Environment.Exit(278);
                }
            }

            // Test 279 (V14-H2): Proper 403/503 HTTP reason phrases, no pre-auth HwHash oracle, AllowLegacyV1 >256KB works, and 5 concurrent >256KB uploads succeed
            string dir279 = Path.Combine(tempDir, "t279_large");
            Directory.CreateDirectory(dir279);
            string key279 = "KEY279_SECRET_1234";
            int recv279 = 0;
            FleetHubServer hub279 = new FleetHubServer(Path.Combine(dir279, "nodes.json"), 0, key279, true, null,
                delegate(FleetNodeRecord evNode, string evType, string title, string body, string reqId, byte[] shot, byte[] cam)
                {
                    System.Threading.Interlocked.Increment(ref recv279);
                }, null);
            hub279.EnforceHardwareHashForModernClients = true;
            hub279.AllowLegacyV1 = true;
            string err279;
            if (!hub279.Start(out err279)) Environment.Exit(279);
            string prevLhh279 = FleetAgentClient.LocalHardwareHash;
            try
            {
                string u279 = "http://127.0.0.1:" + hub279.BoundPort;
                string[] ids279 = new string[] { "ND279A", "ND279B", "ND279C", "ND279D", "ND279E" };
                for (int i279 = 0; i279 < ids279.Length; i279++)
                {
                    string s279, g279, a279, p279, e279; List<FleetCommandItem> c279;
                    string hw279 = "HW279_" + i279;
                    FleetAgentClient.LocalHardwareHash = hw279;
                    Dictionary<string, object> hb279 = new Dictionary<string, object> { { "deviceId", ids279[i279] }, { "hwHash", hw279 }, { "machineName", "PC-279-" + i279 }, { "version", BuildVersion.Short } };
                    FleetAgentClient.SendHeartbeat(u279, key279, hb279, out s279, out g279, out a279, out p279, out c279, out e279);
                    FleetNodeRecord ap279; hub279.ApproveNode(ids279[i279], "", out ap279);
                }

                // (a) V21-L1: Unapproved >256KB pre-auth probe returns uniform "401 Unauthorized" (no DeviceId oracle!)
                string fakeSig279 = new string('b', 64);
                string respUnapp279;
                using (System.Net.Sockets.TcpClient tc = new System.Net.Sockets.TcpClient("127.0.0.1", hub279.BoundPort))
                {
                    tc.ReceiveTimeout = 2500; tc.SendTimeout = 2500;
                    using (System.Net.Sockets.NetworkStream ns = tc.GetStream())
                    {
                        string raw = "POST /api/fleet/event HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 300000\r\nX-USBLock-SigVer: 2\r\nX-USBLock-Ts: " + FleetCrypto.NowUnix() + "\r\nX-USBLock-Nonce: n279a\r\nX-USBLock-DevId: UNK279\r\nX-USBLock-Sig: " + fakeSig279 + "\r\n\r\n";
                        byte[] b = System.Text.Encoding.ASCII.GetBytes(raw);
                        ns.Write(b, 0, b.Length); ns.Flush();
                        byte[] rb = new byte[256];
                        int n = ns.Read(rb, 0, rb.Length);
                        respUnapp279 = n > 0 ? System.Text.Encoding.ASCII.GetString(rb, 0, n) : "";
                    }
                }
                if (respUnapp279.IndexOf("401 Unauthorized", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T279.a failed: expected '401 Unauthorized', got " + respUnapp279.Split('\r')[0]);
                    Environment.Exit(279);
                }

                // (b) Approved DevId + WRONG HwHash + WRONG Sig >256KB must return 401 (no pre-auth HwHash oracle!)
                string respOracle279;
                using (System.Net.Sockets.TcpClient tc = new System.Net.Sockets.TcpClient("127.0.0.1", hub279.BoundPort))
                {
                    tc.ReceiveTimeout = 3500; tc.SendTimeout = 3500;
                    using (System.Net.Sockets.NetworkStream ns = tc.GetStream())
                    {
                        byte[] body279 = new byte[270000];
                        for (int bi = 0; bi < body279.Length; bi++) body279[bi] = (byte)' ';
                        body279[0] = (byte)'{'; body279[body279.Length - 1] = (byte)'}';
                        string hdr = "POST /api/fleet/event HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " + body279.Length + "\r\nX-USBLock-SigVer: 2\r\nX-USBLock-Ts: " + FleetCrypto.NowUnix() + "\r\nX-USBLock-Nonce: n279b\r\nX-USBLock-DevId: ND279A\r\nX-USBLock-HwHash: WRONG_HW_ORACLE\r\nX-USBLock-Sig: " + fakeSig279 + "\r\n\r\n";
                        byte[] hb = System.Text.Encoding.ASCII.GetBytes(hdr);
                        ns.Write(hb, 0, hb.Length); ns.Write(body279, 0, body279.Length); ns.Flush();
                        byte[] rb = new byte[256];
                        int n = ns.Read(rb, 0, rb.Length);
                        respOracle279 = n > 0 ? System.Text.Encoding.ASCII.GetString(rb, 0, n) : "";
                    }
                }
                if (respOracle279.IndexOf(" 401 ", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T279.b failed: pre-auth HwHash oracle leaked non-401: " + respOracle279.Split('\r')[0]);
                    Environment.Exit(279);
                }

                // (c) Per-IP large-body cap (MaxLargeReadsPerIp=2) returns "503 Service Unavailable" on 3rd stalled socket from same IP without exhausting global 6-slot pool!
                System.Net.Sockets.TcpClient stall1_279 = new System.Net.Sockets.TcpClient("127.0.0.1", hub279.BoundPort);
                System.Net.Sockets.TcpClient stall2_279 = new System.Net.Sockets.TcpClient("127.0.0.1", hub279.BoundPort);
                string resp503_279 = "";
                try
                {
                    string stallHdrA = "POST /api/fleet/event HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 300000\r\nX-USBLock-SigVer: 2\r\nX-USBLock-Ts: " + FleetCrypto.NowUnix() + "\r\nX-USBLock-Nonce: n279s1\r\nX-USBLock-DevId: ND279A\r\nX-USBLock-Sig: " + fakeSig279 + "\r\n\r\n";
                    string stallHdrB = "POST /api/fleet/event HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 300000\r\nX-USBLock-SigVer: 2\r\nX-USBLock-Ts: " + FleetCrypto.NowUnix() + "\r\nX-USBLock-Nonce: n279s2\r\nX-USBLock-DevId: ND279B\r\nX-USBLock-Sig: " + fakeSig279 + "\r\n\r\n";
                    byte[] s1b = System.Text.Encoding.ASCII.GetBytes(stallHdrA);
                    byte[] s2b = System.Text.Encoding.ASCII.GetBytes(stallHdrB);
                    stall1_279.GetStream().Write(s1b, 0, s1b.Length); stall1_279.GetStream().Flush();
                    stall2_279.GetStream().Write(s2b, 0, s2b.Length); stall2_279.GetStream().Flush();
                    System.Threading.Thread.Sleep(150);
                    using (System.Net.Sockets.TcpClient tc3 = new System.Net.Sockets.TcpClient("127.0.0.1", hub279.BoundPort))
                    {
                        tc3.ReceiveTimeout = 2500; tc3.SendTimeout = 2500;
                        string h3 = "POST /api/fleet/event HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 300000\r\nX-USBLock-SigVer: 2\r\nX-USBLock-Ts: " + FleetCrypto.NowUnix() + "\r\nX-USBLock-Nonce: n279s3\r\nX-USBLock-DevId: ND279C\r\nX-USBLock-Sig: " + fakeSig279 + "\r\n\r\n";
                        byte[] h3b = System.Text.Encoding.ASCII.GetBytes(h3);
                        tc3.GetStream().Write(h3b, 0, h3b.Length); tc3.GetStream().Flush();
                        byte[] rb3 = new byte[256];
                        int n3 = tc3.GetStream().Read(rb3, 0, rb3.Length);
                        resp503_279 = n3 > 0 ? System.Text.Encoding.ASCII.GetString(rb3, 0, n3) : "";
                    }
                }
                finally
                {
                    try { stall1_279.Close(); } catch { }
                    try { stall2_279.Close(); } catch { }
                }
                System.Threading.Thread.Sleep(150);
                if (resp503_279.IndexOf("503 Service Unavailable", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T279.c failed: expected '503 Service Unavailable' on 3rd stalled large upload from same IP, got " + resp503_279.Split('\r')[0]);
                    Environment.Exit(279);
                }

                // (d) AllowLegacyV1 >256KB POST without X-USBLock-DevId passes pre-auth gate & succeeds!
                byte[] rawPng279 = new byte[220000];
                new Random(279).NextBytes(rawPng279);
                string b64Png279 = Convert.ToBase64String(rawPng279);
                string legJson279 = "{\"deviceId\":\"ND279D\",\"eventType\":\"ALERT\",\"title\":\"Leg\",\"body\":\"B\",\"reqId\":\"\",\"screenshotB64\":\"" + b64Png279 + "\",\"webcamB64\":\"\"}";
                byte[] legBytes279 = System.Text.Encoding.UTF8.GetBytes(legJson279);
                string legTs279 = FleetCrypto.NowUnix().ToString();
                string legSig279 = FleetCrypto.ComputeFleetHmac(key279, "POST", "/api/fleet/event", legTs279, legBytes279);
                System.Net.HttpWebRequest legReq279 = (System.Net.HttpWebRequest)System.Net.WebRequest.Create(u279 + "/api/fleet/event");
                legReq279.Method = "POST"; legReq279.Timeout = 8000; legReq279.ReadWriteTimeout = 8000;
                legReq279.ContentType = "application/json"; legReq279.ContentLength = legBytes279.Length;
                legReq279.Headers["X-USBLock-Ts"] = legTs279;
                legReq279.Headers["X-USBLock-Sig"] = legSig279;
                legReq279.Headers["X-USBLock-HwHash"] = "HW279_3";
                using (Stream ls = legReq279.GetRequestStream()) { ls.Write(legBytes279, 0, legBytes279.Length); }
                using (System.Net.HttpWebResponse lres = (System.Net.HttpWebResponse)legReq279.GetResponse())
                {
                    if (lres.StatusCode != System.Net.HttpStatusCode.OK)
                    {
                        Console.Error.WriteLine("T279.d failed: AllowLegacyV1 >256KB upload returned " + lres.StatusCode);
                        Environment.Exit(279);
                    }
                }

                // (e) 5 >256KB uploads across 5 Approved nodes via SendEventDetailed (with built-in 503 retry) all succeed!
                string img279 = Path.Combine(dir279, "big279.png");
                File.WriteAllBytes(img279, rawPng279);
                int okBurst279 = 0;
                for (int i279 = 0; i279 < 5; i279++)
                {
                    FleetAgentClient.LocalHardwareHash = "HW279_" + i279;
                    string evErr279;
                    if (FleetAgentClient.SendEventDetailed(u279, key279, ids279[i279], "ALERT", "T", "B", "", img279, null, out evErr279))
                    {
                        okBurst279++;
                    }
                }
                if (okBurst279 != 5)
                {
                    Console.Error.WriteLine("T279.e failed: 5-node >256KB uploads succeeded only " + okBurst279 + "/5");
                    Environment.Exit(279);
                }
            }
            finally
            {
                FleetAgentClient.LocalHardwareHash = prevLhh279;
                hub279.Stop();
            }

            // Test 280 (V14-H6): StopFleetHubServer increments _hubStopEpoch & resets backoff state cleanly
            string dir280 = Path.Combine(tempDir, "t280_epoch");
            Directory.CreateDirectory(dir280);
            using (UsbEngine eng280 = new UsbEngine(dir280, true))
            {
                System.Reflection.FieldInfo fEp280 = typeof(UsbEngine).GetField("_hubStopEpoch", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.FieldInfo fStk280 = typeof(UsbEngine).GetField("_hubBindFailStreak", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                long epBefore280 = (long)fEp280.GetValue(eng280);
                fStk280.SetValue(eng280, 4);
                eng280.StopFleetHubServer();
                long epAfter280 = (long)fEp280.GetValue(eng280);
                int stkAfter280 = (int)fStk280.GetValue(eng280);
                if (epAfter280 <= epBefore280 || stkAfter280 != 0)
                {
                    Console.Error.WriteLine("T280 failed: StopFleetHubServer did not bump _hubStopEpoch or reset backoff streak");
                    Environment.Exit(280);
                }
            }

            // Test 281 (V14-H4, V14-H5, V14-L9): PinLoginWindow _uiStateGen & EmergencyOtpDialog _otpSubmitting poll guards
            string dir281 = Path.Combine(tempDir, "t281_dlg");
            Directory.CreateDirectory(dir281);
            using (UsbEngine eng281 = new UsbEngine(dir281, true))
            {
                PinLoginWindow plw281 = new PinLoginWindow(eng281, true);
                System.Reflection.FieldInfo fGen281 = typeof(PinLoginWindow).GetField("_uiStateGen", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.FieldInfo fCan281 = typeof(PinLoginWindow).GetField("_btnCancel", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.MethodInfo miTog281 = typeof(PinLoginWindow).GetMethod("ToggleRecoveryMode", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                int g0_281 = (int)fGen281.GetValue(plw281);
                miTog281.Invoke(plw281, new object[] { true });
                int g1_281 = (int)fGen281.GetValue(plw281);
                if (fCan281 == null || fCan281.GetValue(plw281) == null || g1_281 <= g0_281)
                {
                    Console.Error.WriteLine("T281.a failed: PinLoginWindow _uiStateGen or _btnCancel guard missing");
                    Environment.Exit(281);
                }
                EmergencyOtpDialog otp281 = new EmergencyOtpDialog(null, eng281);
                System.Reflection.FieldInfo fSub281 = typeof(EmergencyOtpDialog).GetField("_otpSubmitting", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.FieldInfo fInf281 = typeof(EmergencyOtpDialog).GetField("_pollInFlight", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                System.Reflection.MethodInfo miPol281 = typeof(EmergencyOtpDialog).GetMethod("PollLiveStatus", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                fSub281.SetValue(otp281, true);
                miPol281.Invoke(otp281, new object[0]);
                if ((int)fInf281.GetValue(otp281) != 0)
                {
                    Console.Error.WriteLine("T281.b failed: EmergencyOtpDialog PollLiveStatus ran while _otpSubmitting=true");
                    Environment.Exit(281);
                }
            }

            // Test 282 (V14-H7): TryRemoveHostileJunctionIfPresent unlinks a ReadOnly NTFS junction cleanly WITHOUT deleting target files!
            {
                string dir282 = Path.Combine(tempDir, "t282_junc");
                string tgt282 = Path.Combine(dir282, "real_target");
                string junc282 = Path.Combine(dir282, "hostile_ro_junction");
                string sent282 = Path.Combine(tgt282, "keep.txt");
                Directory.CreateDirectory(tgt282);
                File.WriteAllText(sent282, "SAFE_TARGET_282");
                ProcessStartInfo psi282 = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/c mklink /J \"" + junc282 + "\" \"" + tgt282 + "\"")
                {
                    UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden
                };
                using (Process p282 = Process.Start(psi282)) { p282.WaitForExit(4000); }
                if (!Directory.Exists(junc282))
                {
                    Console.Error.WriteLine("T282.a failed: could not create test NTFS junction");
                    Environment.Exit(282);
                }
                File.SetAttributes(junc282, File.GetAttributes(junc282) | FileAttributes.ReadOnly);
                UsbEngine.TryRemoveHostileJunctionIfPresent(junc282);
                if (Directory.Exists(junc282) || !File.Exists(sent282) || File.ReadAllText(sent282) != "SAFE_TARGET_282")
                {
                    Console.Error.WriteLine("T282.b failed: ReadOnly hostile junction was not unlinked or target was damaged");
                    Environment.Exit(282);
                }
            }

            // Test 283 (V14-H8, V14-H9, V14-M1): BuildPipeSddl SYSTEM_ONLY fallback & RequestPipeRotationAndWait gen/dispose behavior
            {
                string sddlSys283 = SessionTelemetryPipeServer.BuildPipeSddl("", true);
                string sddlAu283 = SessionTelemetryPipeServer.BuildPipeSddl("", false);
                if (sddlSys283.IndexOf(";;;AU)", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    sddlSys283.IndexOf(";;;SY)", StringComparison.OrdinalIgnoreCase) < 0 ||
                    sddlAu283.IndexOf(";;;AU)", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    Console.Error.WriteLine("T283.a failed: BuildPipeSddl fallback mismatch (sys=" + sddlSys283 + ")");
                    Environment.Exit(283);
                }
                SessionTelemetryPipeServer ps283 = new SessionTelemetryPipeServer(null, null, false, null, null, null, delegate { return "SYSTEM_ONLY"; });
                try
                {
                    if (!ps283.WaitUntilReady(2000))
                    {
                        Console.Error.WriteLine("T283.b failed: SessionTelemetryPipeServer did not become ready");
                        Environment.Exit(283);
                    }
                    string beforeNm283 = ps283.ActivePipeName;
                    bool rotOk283 = ps283.RequestPipeRotationAndWait(2000);
                    string afterNm283 = ps283.ActivePipeName;
                    if (!rotOk283 || string.Equals(beforeNm283, afterNm283, StringComparison.OrdinalIgnoreCase))
                    {
                        Console.Error.WriteLine("T283.c failed: RequestPipeRotationAndWait did not rotate pipe cleanly");
                        Environment.Exit(283);
                    }
                }
                finally { ps283.Dispose(); }
                if (ps283.RequestPipeRotationAndWait(400))
                {
                    Console.Error.WriteLine("T283.d failed: RequestPipeRotationAndWait returned true after Dispose()");
                    Environment.Exit(283);
                }
            }

            // Test 284 (V14-H10): Compromised Agent cannot widen serial-bound storage approval to Model or smuggle 8 arbitrary USBSTOR ExtraHardwareIds
            string dir284 = Path.Combine(tempDir, "t284_widen");
            Directory.CreateDirectory(dir284);
            using (UsbEngine srv284 = new UsbEngine(dir284, true))
            {
                FleetNodeRecord n284 = new FleetNodeRecord { DeviceId = "AG284A", MachineName = "PC-284", Status = "Approved" };
                srv284.RecordPendingHubApprovalEvent("AG284A", "REQ284A", "Penyimpanan USB: Kingston DT (USB\\VID_0951&PID_1666 · SN:SN284REAL)");
                string smuggleJson284 = "{\"FriendlyName\":\"Kingston DT\",\"HardwareId\":\"USB\\\\VID_0951&PID_1666\",\"InstanceId\":\"USB\\\\VID_0951&PID_1666\\\\SN284REAL\",\"SerialNumber\":\"SN284REAL\",\"MatchScope\":\"Model\",\"IsStorage\":true,\"Class\":\"DiskDrive\",\"ExtraHardwareIds\":[\"USBSTOR\\\\DiskEvil1___FlashDisk___1.00\",\"USBSTOR\\\\DiskEvil2___FlashDisk___1.00\",\"USBSTOR\\\\DiskSanDisk_Ultra___________1.00\"]}";
                if (!srv284.ProcessHubAgentPolicySyncEntryForTest(n284, "APPROVE_WL_REQ", smuggleJson284, "REQ284A"))
                {
                    Console.Error.WriteLine("T284.a failed: valid serial storage approval rejected");
                    Environment.Exit(284);
                }
                string cp284 = File.ReadAllText(Path.Combine(dir284, "config", "client_policy.json"));
                if (cp284.IndexOf("\"MatchScope\":\"Serial\"", StringComparison.OrdinalIgnoreCase) < 0 ||
                    cp284.IndexOf("DiskEvil1", StringComparison.OrdinalIgnoreCase) >= 0 ||
                    cp284.IndexOf("DiskSanDisk_Ultra", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    Console.Error.WriteLine("T284.b failed: Agent widened MatchScope to Model or smuggled unrelated USBSTOR ExtraHardwareIds!");
                    Environment.Exit(284);
                }
            }

            // Test 285 (V14-H11): Persistent pending_hub_approvals.json across restart, replay rejection (no fail-open!), poisoned iProduct ignored, primary USBSTOR rejected on non-storage
            string dir285 = Path.Combine(tempDir, "t285_persist");
            Directory.CreateDirectory(dir285);
            using (UsbEngine srv285a = new UsbEngine(dir285, true))
            {
                srv285a.RecordPendingHubApprovalEvent("AG285A", "REQ285P", "Port USB Terkunci: USBSTOR\\FAKE (VID_1111&PID_2222 SN:EVIL99) (USB\\VID_046D&PID_C52B · SN:REAL285)");
            }
            if (!File.Exists(Path.Combine(dir285, "config", "pending_hub_approvals.json")))
            {
                Console.Error.WriteLine("T285.a failed: pending_hub_approvals.json not persisted to disk");
                Environment.Exit(285);
            }
            using (UsbEngine srv285b = new UsbEngine(dir285, true))
            {
                FleetNodeRecord n285 = new FleetNodeRecord { DeviceId = "AG285A", MachineName = "PC-285", Status = "Approved" };
                // Poisoned VID/PID from iProduct must fail!
                string evil285 = "{\"FriendlyName\":\"Evil\",\"HardwareId\":\"USB\\\\VID_1111&PID_2222\",\"InstanceId\":\"USB\\\\VID_1111&PID_2222\\\\EVIL99\",\"SerialNumber\":\"EVIL99\",\"MatchScope\":\"Serial\",\"IsStorage\":true}";
                if (srv285b.ProcessHubAgentPolicySyncEntryForTest(n285, "APPROVE_WL_REQ", evil285, "REQ285P"))
                {
                    Console.Error.WriteLine("T285.b failed: poisoned iProduct VID/PID/Serial succeeded after restart!");
                    Environment.Exit(285);
                }
                // Replay of already-consumed (AG285A, REQ285P) must ALSO be rejected (no fail-open!)
                string real285 = "{\"FriendlyName\":\"Mouse\",\"HardwareId\":\"USB\\\\VID_046D&PID_C52B\",\"InstanceId\":\"USB\\\\VID_046D&PID_C52B\\\\REAL285\",\"SerialNumber\":\"REAL285\",\"MatchScope\":\"Serial\",\"IsStorage\":false}";
                if (srv285b.ProcessHubAgentPolicySyncEntryForTest(n285, "APPROVE_WL_REQ", real285, "REQ285P"))
                {
                    Console.Error.WriteLine("T285.c failed: duplicate consumption of REQ285P fell through fail-open!");
                    Environment.Exit(285);
                }
                // Non-storage event with primary USBSTOR\ must be rejected!
                srv285b.RecordPendingHubApprovalEvent("AG285A", "REQ285S", "Port USB Terkunci: Keyboard (USB\\VID_046D&PID_C52B · SN:REAL285S)");
                string storSub285 = "{\"FriendlyName\":\"Fake\",\"HardwareId\":\"USBSTOR\\\\DISK&VEN_SANDISK&PROD_ULTRA\",\"InstanceId\":\"USBSTOR\\\\DISK&VEN_SANDISK&PROD_ULTRA\\\\REAL285S\",\"SerialNumber\":\"REAL285S\",\"MatchScope\":\"Serial\",\"IsStorage\":true}";
                if (srv285b.ProcessHubAgentPolicySyncEntryForTest(n285, "APPROVE_WL_REQ", storSub285, "REQ285S"))
                {
                    Console.Error.WriteLine("T285.d failed: primary USBSTOR accepted on non-storage event");
                    Environment.Exit(285);
                }
            }

            // Test 286 (V14-H13): TryMergeMissingFieldsIntoSecurityJson recovers from security.json.bak when primary security.json is missing (never writes a 1-key stub!)
            string dir286 = Path.Combine(tempDir, "t286_merge");
            Directory.CreateDirectory(dir286);
            using (UsbEngine eng286 = new UsbEngine(dir286, true))
            {
                eng286.SaveFleetAndNotifyConfig("Coordinator", "KEEP_ME_286", "GRP286", 48123, "", "KEY286_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                eng286.SaveFleetAndNotifyConfig("Coordinator", "KEEP_ME_286", "GRP286", 48123, "", "KEY286_SECRET_1234", false, false, false, false, false, "", "", "", "", false);
                string sec286 = Path.Combine(dir286, "config", "security.json");
                string bak286 = sec286 + ".bak";
                if (!File.Exists(bak286)) File.Copy(sec286, bak286, true);
                File.Delete(sec286);
                System.Reflection.MethodInfo miMerge286 = typeof(UsbEngine).GetMethod("TryMergeMissingFieldsIntoSecurityJson", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                Dictionary<string, object> p286 = new Dictionary<string, object> { { "CustomProbe286", "OK" } };
                miMerge286.Invoke(eng286, new object[] { p286, null });
                if (!File.Exists(sec286))
                {
                    Console.Error.WriteLine("T286.a failed: security.json not restored from .bak");
                    Environment.Exit(286);
                }
                string restored286 = File.ReadAllText(sec286);
                if (restored286.IndexOf("KEEP_ME_286", StringComparison.Ordinal) < 0 ||
                    restored286.IndexOf("48123", StringComparison.Ordinal) < 0)
                {
                    Console.Error.WriteLine("T286.b failed: TryMergeMissingFieldsIntoSecurityJson overwrote .bak with partial stub!");
                    Environment.Exit(286);
                }
            }

            // Test 287 (V14-M4): ScrubSensitiveDataForUninstallLocked succeeds even when security.json is corrupt (__ReadError), deletes backup/policy/pending files, and clears AntiBadUsbEnabled
            string dir287 = Path.Combine(tempDir, "t287_scrub");
            Directory.CreateDirectory(dir287);
            using (UsbEngine eng287 = new UsbEngine(dir287, true))
            {
                string cfg287 = Path.Combine(dir287, "config");
                File.WriteAllText(Path.Combine(cfg287, "security.json"), "{CORRUPT_JSON");
                File.WriteAllText(Path.Combine(cfg287, "security.json.bak"), "{CORRUPT_BAK");
                File.WriteAllText(Path.Combine(cfg287, "state_backup.json"), "{\"x\":1}");
                File.WriteAllText(Path.Combine(cfg287, "policy_entries.json"), "{\"x\":1}");
                File.WriteAllText(Path.Combine(cfg287, "pending_hub_approvals.json"), "{\"x\":1}");
                eng287.ScrubSensitiveDataForUninstallLocked();
                string scrubbed287 = File.ReadAllText(Path.Combine(cfg287, "security.json"));
                if (File.Exists(Path.Combine(cfg287, "security.json.bak")) ||
                    File.Exists(Path.Combine(cfg287, "state_backup.json")) ||
                    File.Exists(Path.Combine(cfg287, "policy_entries.json")) ||
                    File.Exists(Path.Combine(cfg287, "pending_hub_approvals.json")) ||
                    scrubbed287.IndexOf("\"AntiBadUsbEnabled\":false", StringComparison.OrdinalIgnoreCase) < 0 ||
                    scrubbed287.IndexOf("\"PinEnabled\":false", StringComparison.OrdinalIgnoreCase) < 0)
                {
                    Console.Error.WriteLine("T287 failed: uninstall scrub failed on corrupt security.json or left residual files");
                    Environment.Exit(287);
                }
            }

            // Test 288 (V14-M5, V14-L1): IsDirectoryTrustedAdminOwnedToVolumeRoot rejects UNC & malformed paths safely
            {
                if (NativeWin32.IsDirectoryTrustedAdminOwnedToVolumeRoot(@"\\localhost\c$\Windows") ||
                    NativeWin32.IsDirectoryTrustedAdminOwnedToVolumeRoot(@"?:bad<>path"))
                {
                    Console.Error.WriteLine("T288 failed: UNC or malformed path was not rejected cleanly");
                    Environment.Exit(288);
                }
            }

            // Test 289 (V14-M6): Refined IsSafeSpecificUsbPolicyId accepts real trailing-'_' rev-less & DVD+RW IDs and rejects blank-vendor/rev-only/generic IDs
            {
                if (!UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DiskSanDisk_Ultra___________") ||
                    !UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DiskGeneric_Flash_Disk______1.0_") ||
                    !UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\CdRomOptiarc_DVD+RW_AD-7580S_1.00") ||
                    UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\Disk________1.00") ||
                    UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DiskGeneric_00") ||
                    UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DiskSanDisk_1.00") ||
                    UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DISK&VEN_&PROD___") ||
                    UsbEngine.IsSafeSpecificUsbPolicyId(@"USBSTOR\DISK&VEN_GENERIC\0000"))
                {
                    Console.Error.WriteLine("T289 failed: refined USBSTOR policy ID validation mismatch");
                    Environment.Exit(289);
                }
            }

            // Test 290 (V14-M7, V14-M8): SN parser keeps +, :, = in USB serials & 2-seg USBSTOR ExtraHardwareIds matches 2nd Model-scope SWD\WPDBUSENUM unit
            string dir290 = Path.Combine(tempDir, "t290_sn");
            Directory.CreateDirectory(dir290);
            using (UsbEngine eng290 = new UsbEngine(dir290, true))
            {
                FleetNodeRecord n290 = new FleetNodeRecord { DeviceId = "AG290A", MachineName = "PC-290", Status = "Approved" };
                eng290.RecordPendingHubApprovalEvent("AG290A", "REQ290A", "Penyimpanan USB: SpecialDisk (USB\\VID_0781&PID_5583 · SN:AB+12:34=XY)");
                string okSn290 = "{\"FriendlyName\":\"SpecialDisk\",\"HardwareId\":\"USB\\\\VID_0781&PID_5583\",\"InstanceId\":\"USB\\\\VID_0781&PID_5583\\\\AB+12:34=XY\",\"SerialNumber\":\"AB+12:34=XY\",\"MatchScope\":\"Serial\",\"IsStorage\":true}";
                if (!eng290.ProcessHubAgentPolicySyncEntryForTest(n290, "APPROVE_WL_REQ", okSn290, "REQ290A"))
                {
                    Console.Error.WriteLine("T290.a failed: valid serial containing + : = was truncated or rejected");
                    Environment.Exit(290);
                }
                // 2-seg USBSTOR in ExtraHardwareIds matches 2nd unit's SWD\WPDBUSENUM in Blacklist Model scope
                Dictionary<string, PnpNode> g290 = new Dictionary<string, PnpNode>(StringComparer.OrdinalIgnoreCase);
                string swd2_290 = @"SWD\WPDBUSENUM\_??_USBSTOR#DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00#SECONDUNIT99&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";
                g290[swd2_290] = new PnpNode { InstanceId = swd2_290, ClassName = "WPD" };
                List<Dictionary<string, object>> bl290 = new List<Dictionary<string, object>>
                {
                    new Dictionary<string, object>
                    {
                        { "HardwareId", @"USB\VID_0781&PID_5581" },
                        { "InstanceId", @"USB\VID_0781&PID_5581\FIRSTUNIT11" },
                        { "MatchScope", "Model" },
                        { "ExtraHardwareIds", new object[] { @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00" } }
                    }
                };
                System.Reflection.MethodInfo miBl290 = typeof(UsbEngine).GetMethod("IsBlacklistedInGraph", System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.NonPublic);
                object[] argsBl290 = new object[] { swd2_290, bl290, g290, null };
                if (!(bool)miBl290.Invoke(null, argsBl290))
                {
                    Console.Error.WriteLine("T290.b failed: 2-seg USBSTOR ExtraHardwareIds did not match 2nd Model-scope SWD\\WPDBUSENUM unit");
                    Environment.Exit(290);
                }
            }

        }
    }
}
#endif
